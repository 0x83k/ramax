#!/usr/bin/env python3
"""Minimal prompt-scoring server for ramax's `measure` feature.

Endpoints, both computed directly from a GGUF model's logits (it never
generates text):

- POST /v1/score {"context", "text"} -> {"bits", "tokens"}: what
  `ramax::score::ScorePrior` reads. The split between context and text is
  made on token ids, so no offset convention is involved.
- POST /v1/completions with `echo` log-probabilities, in the OpenAI response
  shape that `ramax::openai::CompletionsPrior` reads (offsets in characters).

Why not the llama-cpp-python server: its `echo` + `logprobs` output (checked
on 0.3.2) is wrong. " Paris" after "The capital of France is" comes back at
-9.5 nats instead of about -1.1, which makes every pointer look useless.

    pip install llama-cpp-python numpy
    python3 scripts/score_server.py models/qwen2.5-1.5b-instruct-q8_0.gguf --port 8000
"""

import argparse
import json
import math
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def text_start(context_ids: list, full_ids: list) -> int:
    """Index of the first token of `full_ids` that belongs to the text.

    `full_ids` tokenizes context + text. Tokens it shares with the context's own
    tokenization, from the start, are context. The rest is text, including a
    token that merges the end of the context with the start of the text
    (usually a trailing space glued to the next word).
    """
    k = 0
    for a, b in zip(context_ids, full_ids):
        if a != b:
            break
        k += 1
    return k


def token_logprobs(llm, tokens: list) -> list:
    """log p(token_i | tokens before it), in nats; None for the first token."""
    import numpy as np

    llm.reset()
    llm.eval(tokens)
    scores = np.asarray(llm.scores[: len(tokens)], dtype=np.float64)
    out = [None]
    for i in range(1, len(tokens)):
        row = scores[i - 1]
        top = row.max()
        log_z = top + np.log(np.exp(row - top).sum())
        out.append(float(row[tokens[i]] - log_z))
    return out


def score_text(llm, context: str, text: str) -> dict:
    """Bits to send `text` to a receiver that has read `context`."""
    context_ids = llm.tokenize(context.encode("utf-8"), add_bos=False)
    full_ids = llm.tokenize((context + text).encode("utf-8"), add_bos=False)
    start = max(text_start(context_ids, full_ids), 1)  # the first token has no probability
    if start >= len(full_ids):
        raise ValueError("no tokens of the text to score")
    logprobs = token_logprobs(llm, full_ids)
    nats = -sum(logprobs[start:])
    return {"bits": nats / math.log(2), "tokens": len(full_ids) - start}


def score_echo(llm, prompt: str) -> dict:
    """Tokens, character offsets and log-probabilities, OpenAI `echo` shape."""
    tokens = llm.tokenize(prompt.encode("utf-8"), add_bos=False)
    # A token can end inside a multi-byte character, so count the whole
    # characters before each token's first byte.
    pieces = [llm.detokenize([t]) for t in tokens]
    prompt_bytes = b"".join(pieces)
    offsets, pos = [], 0
    for piece in pieces:
        offsets.append(len(prompt_bytes[:pos].decode("utf-8", errors="ignore")))
        pos += len(piece)
    return {
        "tokens": [p.decode("utf-8", errors="replace") for p in pieces],
        "text_offset": offsets,
        "token_logprobs": token_logprobs(llm, tokens),
    }


def make_handler(llm, model_name: str):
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
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            try:
                if self.path == "/v1/score":
                    with lock:
                        body = score_text(llm, req.get("context", ""), req.get("text", ""))
                    self._send(200, {"model": model_name, **body})
                elif self.path == "/v1/completions":
                    prompt = req.get("prompt", "")
                    if not prompt:
                        raise ValueError("empty prompt")
                    with lock:
                        lp = score_echo(llm, prompt)
                    self._send(200, {
                        "object": "text_completion",
                        "model": model_name,
                        "choices": [{"index": 0, "text": prompt, "logprobs": lp,
                                     "finish_reason": "length"}],
                    })
                else:
                    self._send(404, {"error": "not found"})
            except ValueError as e:
                self._send(400, {"error": str(e)})

        def log_message(self, *args):
            pass

    return Handler


def main() -> None:
    from llama_cpp import Llama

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
