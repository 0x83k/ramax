# ramax

**Compress toward the receiver's prior knowledge.**

> *"The theorem already exists in the receiver — you only need to point to it."*  
> — inspired by Srinivasa Ramanujan

## The idea

Shannon (1948) defined information as `H(M)` — the surprise in a message.  
But surprise is relative to the receiver. If the receiver already knows `K`,  
the actual information needed is the conditional entropy:

```
H(M|K) = H(M) - I(M; K)
```

Ramax exploits receivers with large priors — LLMs — to collapse that gap.  
A CVE number is 15 characters. The receiver already knows everything about it.  
You don't describe the exploit. You point to it.

## Usage

```rust
use ramax::{RamaxEncoder, Anchor};

let encoder = RamaxEncoder::new()
    .with_anchor(Anchor::new(
        ["container escape via runc open file descriptor leak"],
        "CVE-2024-21626",
        1200.0,  // bits the receiver reconstructs for free
    ));

let result = encoder.encode(
    "Escape from container via container escape via runc open file descriptor leak"
);

println!("{}", result.metrics);
// 78B → 42B  ratio=1.86×  prior=1200bits  density=28.57bits/B  anchors=1
```

With the `security` feature — ATT&CK, CVEs, container-escape vocabulary preloaded:

```rust
use ramax::security::security_encoder;

let enc = security_encoder();
let result = enc.encode("T1611 container escape via runc open file descriptor leak namespace=false");
println!("{}", result.metrics);
```

## Install

```toml
[dependencies]
ramax = "0.1"

# with security domain anchors
ramax = { version = "0.1", features = ["security"] }
```

## How it works

An `Anchor` maps verbose descriptions to compact references:

```rust
pub struct Anchor {
    pub patterns:   Vec<String>,  // verbose forms
    pub reference:  String,       // the pointer
    pub prior_bits: f64,          // H(expansion) — receiver fills in for free
}
```

The encoder applies anchors longest-match-first. `RamaxMetrics` reports  
compression ratio, prior bits activated, and information density per byte.

## Measured priors

`prior_bits` can be measured instead of guessed. With the `measure` feature,
a language model plays the receiver and its log-probabilities give the bits:

```text
bits(P)      cost of the verbose pattern, after a placebo pointer
bits(P | R)  cost of the pattern after the real pointer
I(P; R)      = bits(P) - bits(P | R)   → the anchor's measured prior_bits
```

The placebo pointer (`XQ-7741`) sits in the same framing as the real one, so
the framing itself is not counted as knowledge. A whole message is judged by
`bits(M)`, `bits(E)` and `bits(M | E)`: compression only counts if the receiver
can expand what was sent.

```rust
use ramax::{PriorConfig, security::security_encoder};
use ramax::score::ScorePrior;

let prior = ScorePrior::new("http://127.0.0.1:8000");
let mut enc = security_encoder();
let report = enc.calibrate(&prior, &PriorConfig::default())?;  // replaces prior_bits
```

Two backends:

- `ScorePrior` posts `{"context", "text"}` to `/v1/score` and gets the bits back.
  `scripts/score_server.py` serves it from a GGUF file and splits context from
  text on token ids, so no offset convention is involved.
- `CompletionsPrior` reads prompt log-probabilities from any `/v1/completions`
  endpoint with `echo`, such as vLLM. It locates the text by `text_offset`, in
  characters, as the OpenAI API counts them.

Both give the same numbers on the same model. The llama-cpp-python server is
not usable for either: its `echo` log-probabilities (0.3.2) are wrong.

### First results

Measured on Qwen2.5 Instruct, CPU, default framing (`"{ref} means: "`),
2026-12-19. Single runs, one framing, one test message: indicative, not a benchmark.

Positive controls (`examples/controls.rs`), share of a plain description's bits
that the pointer saves:

| pointer | 0.5B | 1.5B | 7B |
|---|---|---|---|
| HTTP 404 | 62% | 60% | 66% |
| TCP port 22 | 32% | 44% | 49% |
| E=mc² | 39% | 40% | 50% |
| CVE-2014-0160 (Heartbleed) | 30% | 33% | 35% |
| CVE-2021-44228 (Log4Shell) | 15% | 20% | 39% |

Security anchors (`examples/calibrate.rs`), total over 11 anchors:

| | hand-set | 0.5B | 1.5B | 7B |
|---|---|---|---|---|
| prior_bits | 6300 | 141 | 203 | 269 |
| test message fidelity, `1 - bits(M\|E)/bits(M)` | – | 24% | 33% | 24% |

What this shows:

- **The prior belongs to the receiver.** The same pointers carry more bits to a
  bigger model: 141 → 203 → 269.
- **The hand-set values were 23–45× too high.** By this definition an anchor
  cannot recover more bits than its pattern costs (about 30–300 here). The old
  numbers described all the knowledge behind a pointer, not what the pointer
  saves in this message.
- **Some anchors do not pay.** ATT&CK IDs (T1611, T1548) recover 2–11% even on
  7B; CVE IDs and `seccomp=off` recover 20–51%. An anchor the receiver does not
  know is noise, not a pointer.
- **Fidelity is low.** The receiver reconstructs a quarter to a third of the
  test message from its encoding.

### Pruning anchors the receiver does not know

`RamaxEncoder::prune(&report, min_recovery)` drops the anchors whose measured
recovery is below a threshold, so the encoding adapts to each receiver. At 15%
on the test message:

| receiver | anchors dropped | encoded | bytes ratio | fidelity |
|---|---|---|---|---|
| 1.5B | T1611, T1548, T1078, `namespace=false` | keeps "namespace marcado como inefectivo" | 2.29× → 1.77× | 33% → 44% |
| 7B | T1611, T1548 | unchanged | 2.29× | 24% |

The smaller receiver gets a longer message it can expand; the larger one keeps
the pointer it knows.

## Domain features

| feature | anchors included |
|---|---|
| `security` | CVE-2024-21626, CVE-2022-0492, T1611, T1548, CDK, deepce… |

Add your own domain with `with_anchor()` or `with_anchors()`.

## Prior art

- Shannon (1948) — source coding theorem, conditional entropy  
- Kolmogorov (1965) — algorithmic information theory  
- LLMLingua (Microsoft, 2023) — prompt compression for LLMs  
- Clark & Brennan (1991) — common ground in human communication  

Ramax is an informal, practical application of the same principle:  
*only send what the receiver does not already know.*

## License

PolyForm Noncommercial 1.0 — free for personal, educational and ludic use.  
Commercial use requires a written agreement.
