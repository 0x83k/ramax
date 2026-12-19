#!/usr/bin/env python3
"""Minimal prompt-scoring server for ramax's `measure` feature.

Serves POST /v1/completions with `echo` log-probabilities computed directly
from a GGUF model's logits, in the OpenAI response shape that
`ramax::openai::CompletionsPrior` reads. It never generates text.

Why not the llama-cpp-python server: its `echo` + `logprobs` output (checked
on 0.3.2) is wrong. " Paris" after "The capital of France is" comes back at
-9.5 nats instead of about -1.1, which makes every pointer look useless.

    pip install llama-cpp-python numpy
    python3 scripts/score_server.py models/qwen2.5-1.5b-instruct-q8_0.gguf --port 8000
"""

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import numpy as np
from llama_cpp import Llama


def score(llm: Llama, prompt: str) -> dict:
    """Tokens, byte offsets and log p(token | previous tokens) for `prompt`."""
    tokens = llm.tokenize(prompt.encode("utf-8"), add_bos=False)
    llm.reset()
    llm.eval(tokens)
    scores = np.asarray(llm.scores[: len(tokens)], dtype=np.float64)

    # Offsets in characters, as in the OpenAI completions API and vLLM. A token
    # can end inside a multi-byte character, so count the whole characters
    # before each token's first byte instead of decoding tokens one by one.
    pieces = [llm.detokenize([t]) for t in tokens]
    prompt_bytes = b"".join(pieces)
    offsets, pos = [], 0
    for piece in pieces:
        offsets.append(len(prompt_bytes[:pos].decode("utf-8", errors="ignore")))
        pos += len(piece)

    logprobs = [None]
    for i in range(1, len(tokens)):
        row = scores[i - 1]
        top = row.max()
        log_z = top + np.log(np.exp(row - top).sum())
        logprobs.append(float(row[tokens[i]] - log_z))

    return {
        "tokens": [p.decode("utf-8", errors="replace") for p in pieces],
        "text_offset": offsets,
        "token_logprobs": logprobs,
    }


def make_handler(llm: Llama, model_name: str):
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/v1/models":
                self._send(200, {"data": [{"id": model_name}]})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/v1/completions":
                self._send(404, {"error": "not found"})
                return
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            prompt = req.get("prompt", "")
            if not prompt:
                self._send(400, {"error": "empty prompt"})
                return
            with lock:
                lp = score(llm, prompt)
            self._send(200, {
                "object": "text_completion",
                "model": model_name,
                "choices": [{"index": 0, "text": prompt, "logprobs": lp, "finish_reason": "length"}],
            })

        def log_message(self, *args):
            pass

    return Handler


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("model", help="path to a GGUF file")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--n-ctx", type=int, default=2048)
    args = ap.parse_args()

    llm = Llama(args.model, logits_all=True, n_ctx=args.n_ctx, verbose=False)
    name = args.model.rsplit("/", 1)[-1].removesuffix(".gguf")
    server = ThreadingHTTPServer((args.host, args.port), make_handler(llm, name))
    print(f"scoring {name} on http://{args.host}:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
