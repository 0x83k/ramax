//! The Ramax encoder: applies anchors to compress a message.

use crate::{Anchor, RamaxMetrics};

/// A message encoded with Ramax.
#[derive(Debug, Clone)]
pub struct RamaxEncoded {
    pub text:    String,
    pub metrics: RamaxMetrics,
}

/// Encodes messages by replacing verbose patterns with compact anchor references.
///
/// Anchors are applied longest-pattern-first to avoid partial matches.
pub struct RamaxEncoder {
    anchors: Vec<Anchor>,
}

impl RamaxEncoder {
    pub fn new() -> Self {
        Self { anchors: Vec::new() }
    }

    pub fn with_anchor(mut self, anchor: Anchor) -> Self {
        self.anchors.push(anchor);
        self
    }

    pub fn with_anchors(mut self, anchors: impl IntoIterator<Item = Anchor>) -> Self {
        self.anchors.extend(anchors);
        self
    }

    /// The anchors, in insertion order.
    pub fn anchors(&self) -> &[Anchor] {
        &self.anchors
    }

    /// The anchors, mutable (e.g. to recalibrate `prior_bits`).
    pub fn anchors_mut(&mut self) -> &mut [Anchor] {
        &mut self.anchors
    }

    /// Keep only the anchors for which `keep` is true; return the others.
    pub fn retain_anchors(&mut self, mut keep: impl FnMut(&Anchor) -> bool) -> Vec<Anchor> {
        let (kept, removed) = std::mem::take(&mut self.anchors).into_iter().partition(|a| keep(a));
        self.anchors = kept;
        removed
    }

    /// Encode `text` by replacing known patterns with compact references.
    ///
    /// Applies each anchor's patterns (longest first) as literal substitutions.
    /// A pattern that appears multiple times in the text fires once per occurrence.
    pub fn encode(&self, text: &str) -> RamaxEncoded {
        let original_bytes = text.len();
        let mut result = text.to_string();
        let mut prior_bits    = 0.0f64;
        let mut anchors_fired = 0usize;

        // Sort patterns globally by length descending so longer matches win.
        let mut candidates: Vec<(&Anchor, &String)> = self.anchors.iter()
            .flat_map(|a| a.patterns.iter().map(move |p| (a, p)))
            .collect();
        candidates.sort_by(|a, b| b.1.len().cmp(&a.1.len()));

        // Track already-replaced ranges to avoid double-substitution.
        // Simple approach: rebuild string with replacements.
        for (anchor, pattern) in &candidates {
            if result.contains(pattern.as_str()) {
                let count = result.matches(pattern.as_str()).count();
                result = result.replace(pattern.as_str(), &anchor.reference);
                prior_bits    += anchor.prior_bits * count as f64;
                anchors_fired += count;
            }
        }

        let encoded_bytes = result.len();
        RamaxEncoded {
            text: result,
            metrics: RamaxMetrics {
                original_bytes,
                encoded_bytes,
                prior_bits_activated: prior_bits,
                anchors_fired,
            },
        }
    }

    /// Estimate compression without applying it.
    pub fn estimate(&self, text: &str) -> RamaxMetrics {
        self.encode(text).metrics
    }
}

impl Default for RamaxEncoder {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_substitution() {
        let encoder = RamaxEncoder::new().with_anchor(Anchor::new(
            ["container escape via runc working directory vulnerability"],
            "CVE-2024-21626",
            800.0,
        ));
        let msg = "Exploit: container escape via runc working directory vulnerability on host";
        let enc = encoder.encode(msg);
        assert!(enc.metrics.encoded_bytes < msg.len());
        assert!(enc.metrics.prior_bits_activated > 0.0);
        assert!(enc.text.contains("CVE-2024-21626"));
    }

    #[test]
    fn compression_ratio() {
        let encoder = RamaxEncoder::new().with_anchor(Anchor::new(
            ["Escape from container to host filesystem by exploiting runc file descriptor leak"],
            "CVE-2024-21626",
            1200.0,
        ));
        let verbose = "Escape from container to host filesystem by exploiting runc file descriptor leak";
        let enc = encoder.encode(verbose);
        assert!(enc.metrics.compression_ratio() > 4.0);
    }

    #[test]
    fn metrics_display() {
        let m = RamaxMetrics {
            original_bytes:       480,
            encoded_bytes:        80,
            prior_bits_activated: 3200.0,
            anchors_fired:        4,
        };
        let s = m.to_string();
        assert!(s.contains("480B"));
        assert!(s.contains("80B"));
        assert!(s.contains("6.00×"));
    }
}
