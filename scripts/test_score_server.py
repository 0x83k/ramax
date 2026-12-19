"""Tests for the context/text split of score_server.py on token ids.

    python3 -m pytest scripts/test_score_server.py
"""

import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from score_server import score_text, text_start  # noqa: E402


class FakeLlm:
    """Word-level tokenizer that glues a leading space to the next word, like
    BPE tokenizers do, and gives every token log-probability -1 nat."""

    def tokenize(self, data: bytes, add_bos: bool = False) -> list:
        text, tokens, word = data.decode(), [], ""
        for ch in text:
            if ch == " " and word.strip():
                tokens.append(word)
                word = " "
            else:
                word += ch
        if word:
            tokens.append(word)
        return tokens

    def reset(self):
        pass

    def eval(self, tokens):
        self.n = len(tokens)


def fake_logprobs(llm, tokens):
    return [None] + [-1.0] * (len(tokens) - 1)


def test_text_starts_after_shared_tokens():
    assert text_start(["a", " b"], ["a", " b", " c"]) == 2


def test_merged_boundary_token_counts_as_text():
    llm = FakeLlm()
    # "means: " ends with a space; tokenized alone it is a token of its own,
    # but in "means: page" the space glues to "page".
    ctx = llm.tokenize("X means: ".encode())
    full = llm.tokenize("X means: page".encode())
    assert ctx == ["X", " means:", " "]
    assert full == ["X", " means:", " page"]
    assert text_start(ctx, full) == 2


def test_score_text_counts_only_text_tokens(monkeypatch):
    import score_server

    monkeypatch.setattr(score_server, "token_logprobs", fake_logprobs)
    out = score_text(FakeLlm(), "X means: ", "the page was not found")
    # " the" " page" " was" " not" " found": 5 tokens at 1 nat each.
    assert out["tokens"] == 5
    assert math.isclose(out["bits"], 5 / math.log(2))


def test_non_ascii_needs_no_offsets(monkeypatch):
    import score_server

    monkeypatch.setattr(score_server, "token_logprobs", fake_logprobs)
    out = score_text(FakeLlm(), "Café: ", "configuración válida")
    assert out["tokens"] == 2
