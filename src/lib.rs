//! # Ramax Encoding
//!
//! Compress toward the receiver's prior knowledge.
//!
//! ## Theory
//!
//! Shannon (1948) defines information as `H(M)` — the surprise in a message M.
//! But surprise is relative to the receiver. If the receiver already knows K,
//! the actual information transmitted is the conditional entropy:
//!
//! ```text
//! H(M|K) = H(M) - I(M; K)
//! ```
//!
//! Ramax approximates this by replacing the intersection `M ∩ K` with compact
//! pointers — identifiers the receiver can expand from their own priors.
//!
//! For an LLM receiver with weights encoding billions of tokens of text,
//! domain-specific identifiers (CVE numbers, ATT&CK IDs, tool names) carry
//! near-zero marginal entropy: `I(M; K)` ≈ `H(anchor_expansion)`.
//!
//! ## Name
//!
//! Named after Srinivasa Ramanujan. His theorems existed in the mathematical
//! universe before he wrote them — he only needed to point. Ramax does the same:
//! the full context already exists in the receiver's weights. You only point.

pub mod anchor;
pub mod encoder;
pub mod metrics;
pub mod prior;

#[cfg(feature = "measure")]
pub mod openai;

#[cfg(feature = "measure")]
pub mod score;

#[cfg(feature = "security")]
pub mod security;

pub use anchor::Anchor;
pub use encoder::{RamaxEncoder, RamaxEncoded};
pub use metrics::RamaxMetrics;
pub use prior::{PriorConfig, PriorModel};
