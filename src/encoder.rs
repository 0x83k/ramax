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

    /// Encode `text` by replacing known patterns with compact references.
    ///
    /// Patterns are applied longest first; on equal length, the earlier anchor
    /// and pattern win. Each occurrence fires once. Only original text is ever
    /// matched: a pattern never matches inside an inserted reference, nor across
    /// the edge of one. Empty patterns are ignored.
    pub fn encode(&self, text: &str) -> RamaxEncoded {
        let original_bytes = text.len();

        // Stable sort: equal lengths keep anchor and pattern order.
        let mut candidates: Vec<(&Anchor, &str)> = self.anchors.iter()
            .flat_map(|a| a.patterns.iter().map(move |p| (a, p.as_str())))
            .filter(|(_, p)| !p.is_empty())
            .collect();
        candidates.sort_by_key(|(_, p)| std::cmp::Reverse(p.len()));

        // The message as runs of untouched original text and inserted anchors.
        // Patterns only search the original runs, so a reference is never
        // rewritten and no match spans the edge of one.
        let mut segments = vec![Segment::Original(text)];
        for &(anchor, pattern) in &candidates {
            let mut next = Vec::with_capacity(segments.len());
            for segment in segments {
                match segment {
                    Segment::Original(run) => {
                        let mut rest = run;
                        while let Some(at) = rest.find(pattern) {
                            if at > 0 { next.push(Segment::Original(&rest[..at])); }
                            next.push(Segment::Anchor(anchor));
                            rest = &rest[at + pattern.len()..];
                        }
                        if !rest.is_empty() { next.push(Segment::Original(rest)); }
                    }
                    fired => next.push(fired),
                }
            }
            segments = next;
        }

        let mut result = String::with_capacity(text.len());
        let mut prior_bits    = 0.0f64;
        let mut anchors_fired = 0usize;
        for segment in &segments {
            match segment {
                Segment::Original(run) => result.push_str(run),
                Segment::Anchor(anchor) => {
                    result.push_str(&anchor.reference);
                    prior_bits    += anchor.prior_bits;
                    anchors_fired += 1;
                }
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

/// A run of the message being encoded.
enum Segment<'a> {
    /// Untouched original text, still open to matching.
    Original(&'a str),
    /// An anchor that fired; its reference is final.
    Anchor(&'a Anchor),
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

    #[test]
    fn reference_is_never_rewritten() {
        let enc = RamaxEncoder::new()
            .with_anchor(Anchor::new(["runc container escape overwrite binary"], "CVE-2019-5736", 1.0))
            .with_anchor(Anchor::new(["CVE-2019-5736 exploit"], "CDK", 1.0));
        let r = enc.encode("runc container escape overwrite binary exploit");
        assert_eq!(r.text, "CVE-2019-5736 exploit");
        assert_eq!(r.metrics.anchors_fired, 1);
    }

    #[test]
    fn no_match_across_the_edge_of_a_reference() {
        let enc = RamaxEncoder::new()
            .with_anchor(Anchor::new(["escape del contenedor al host"], "T1611", 1.0))
            .with_anchor(Anchor::new(["T1611 y"], "X", 1.0));
        let r = enc.encode("escape del contenedor al host y nada más");
        assert_eq!(r.text, "T1611 y nada más");
        assert_eq!(r.metrics.anchors_fired, 1);
    }

    #[test]
    fn empty_pattern_is_ignored() {
        let enc = RamaxEncoder::new().with_anchor(Anchor::new([""], "X", 1.0));
        let r = enc.encode("abc");
        assert_eq!(r.text, "abc");
        assert_eq!(r.metrics.anchors_fired, 0);
    }

    #[test]
    fn longest_pattern_still_wins() {
        let enc = RamaxEncoder::new()
            .with_anchor(Anchor::new(["xab"], "S", 1.0))
            .with_anchor(Anchor::new(["abcd"], "L", 1.0));
        assert_eq!(enc.encode("xabcd").text, "xL");
    }

    #[test]
    fn equal_length_keeps_anchor_order() {
        let enc = RamaxEncoder::new()
            .with_anchor(Anchor::new(["abc"], "1", 1.0))
            .with_anchor(Anchor::new(["bcd"], "2", 1.0));
        assert_eq!(enc.encode("abcd").text, "1d");
    }

    #[test]
    fn multibyte_text_is_kept_intact() {
        let enc = RamaxEncoder::new().with_anchor(Anchor::new(["contenedor"], "C", 1.0));
        assert_eq!(enc.encode("añadir contenedor ñu é").text, "añadir C ñu é");
    }

    /// Random texts over {a, b} and patterns that may contain references.
    /// References are tokens like <3> that the text never contains, so every
    /// token in the output must be one that fired, and the original text must
    /// come back by expanding each token into the pattern it replaced.
    #[test]
    fn output_is_original_text_plus_fired_references() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = |n: u64| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed % n };
        for _ in 0..2000 {
            let mut anchors = Vec::new();
            for k in 0..(1 + next(4)) {
                let mut pattern = String::new();
                for _ in 0..(1 + next(4)) {
                    match next(5) {
                        0 => pattern.push_str(&format!("<{}>", next(4))),
                        1 | 2 => pattern.push('a'),
                        _ => pattern.push('b'),
                    }
                }
                anchors.push(Anchor::new([pattern], format!("<{k}>"), 1.0));
            }
            let text: String = (0..next(12)).map(|_| if next(2) == 0 { 'a' } else { 'b' }).collect();
            let enc = RamaxEncoder::new().with_anchors(anchors.clone());
            let r = enc.encode(&text);

            let tokens = r.text.matches('<').count();
            assert_eq!(tokens, r.metrics.anchors_fired, "text={text:?} out={:?}", r.text);

            let mut expanded = r.text.clone();
            for a in &anchors {
                expanded = expanded.replace(&a.reference, &a.patterns[0]);
            }
            assert_eq!(expanded, text, "anchors={anchors:?} out={:?}", r.text);
        }
    }
}
