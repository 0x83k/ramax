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
