//! An Anchor maps verbose descriptions to compact references.
//!
//! Each anchor is a claim: "the receiver already knows what `reference` means,
//! so we do not need to explain it — we only need to point."
//!
//! `prior_bits` estimates how many bits of context the receiver can reconstruct
//! from the compact reference. This is the compression gain per anchor activation.

/// A single (pattern → reference) substitution with an entropy estimate.
#[derive(Debug, Clone)]
pub struct Anchor {
    /// Verbose patterns this anchor replaces (longest-match wins).
    pub patterns: Vec<String>,
    /// The compact pointer the receiver can expand from their priors.
    pub reference: String,
    /// Estimated bits of context the receiver reconstructs from `reference`.
    /// H(expansion) — how much the receiver fills in for free.
    pub prior_bits: f64,
}

impl Anchor {
    pub fn new(patterns: impl IntoIterator<Item = impl Into<String>>,
               reference: impl Into<String>,
               prior_bits: f64) -> Self {
        Self {
            patterns:   patterns.into_iter().map(Into::into).collect(),
            reference:  reference.into(),
            prior_bits,
        }
    }

    /// Bytes saved per activation: verbose form minus compact reference.
    pub fn byte_gain(&self) -> usize {
        let longest = self.patterns.iter().map(|p| p.len()).max().unwrap_or(0);
        longest.saturating_sub(self.reference.len())
    }
}
