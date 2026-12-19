//! Measured priors: replace hand-estimated `prior_bits` with what a model knows.
//!
//! A language model assigns every text a probability. Its negative log, in bits,
//! is how surprising the text is to that model: the cost of sending it to a
//! receiver that shares the model's knowledge.
//!
//! ```text
//! bits(P)      = -log2 p(P)        cost of the verbose pattern
//! bits(P | R)  = -log2 p(P | R)    cost of the pattern once the receiver has the pointer
//! I(P; R)      = bits(P) - bits(P | R)
//! ```
//!
//! `I(P; R)` is the measured `prior_bits` of an anchor: how many bits of the
//! pattern the receiver reconstructs for free from the reference. `bits(P | R)`
//! is what it still cannot reconstruct.
//!
//! The framing around a pointer ("CVE-2024-21626 means: ") changes probabilities
//! by itself, even when the pointer means nothing to the receiver. So `bits(P)` is
//! measured in the same framing with a placebo pointer, and `I(P; R)` is the
//! difference between placebo and real pointer: only what the pointer adds.
//!
//! The same three quantities judge a whole encoded message `E` of an original `M`:
//! `bits(M)`, `bits(E)` and `bits(M | E)`. Compression only counts if `bits(M | E)`
//! stays small: a short message the receiver cannot expand is just loss.

use crate::{Anchor, RamaxEncoder};

/// Error from a prior model.
#[derive(Debug)]
pub struct PriorError(pub String);

impl std::fmt::Display for PriorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "prior model error: {}", self.0)
    }
}

impl std::error::Error for PriorError {}

/// A receiver whose knowledge can be measured.
pub trait PriorModel {
    /// Bits needed to send `text` to a receiver that has already read `context`:
    /// `-log2 p(text | context)`, summed over the tokens of `text`.
    fn bits(&self, context: &str, text: &str) -> Result<f64, PriorError>;
}

impl<T: PriorModel + ?Sized> PriorModel for &T {
    fn bits(&self, context: &str, text: &str) -> Result<f64, PriorError> {
        (**self).bits(context, text)
    }
}

/// How texts are framed before they are measured.
///
/// The numbers depend on these framings, so they are part of every report.
#[derive(Debug, Clone)]
pub struct PriorConfig {
    /// Context for unconditioned measurements, `bits(P)`. Not empty: the first
    /// token of a text has no probability without something before it.
    pub neutral: String,
    /// Context for `bits(P | R)`. `{ref}` is replaced by the anchor's reference.
    pub given_ref: String,
    /// A pointer that means nothing, used as control in the same framing.
    pub placebo:   String,
}

impl Default for PriorConfig {
    fn default() -> Self {
        Self {
            neutral:   "Text: ".into(),
            given_ref: "{ref} means: ".into(),
            placebo:   "XQ-7741".into(),
        }
    }
}

impl PriorConfig {
    fn ref_context(&self, reference: &str) -> String {
        self.given_ref.replace("{ref}", reference)
    }
}

/// One pattern of an anchor, measured.
#[derive(Debug, Clone)]
pub struct MeasuredPattern {
    pub reference:          String,
    pub pattern:            String,
    /// `bits(P)`: cost of the verbose pattern, framed with the placebo pointer.
    pub bits_pattern:       f64,
    /// `bits(R)`: cost of the pointer itself.
    pub bits_reference:     f64,
    /// `bits(P | R)`: what the receiver still cannot reconstruct from the pointer.
    pub bits_given_ref:     f64,
}

impl MeasuredPattern {
    /// `I(P; R)`: bits of the pattern the receiver reconstructs from the pointer.
    /// Negative when the pointer misleads the receiver.
    pub fn prior_bits(&self) -> f64 {
        self.bits_pattern - self.bits_given_ref
    }

    /// Share of the pattern's information recovered from the pointer, 0..1.
    pub fn recovery(&self) -> f64 {
        if self.bits_pattern <= 0.0 { return 0.0; }
        (self.prior_bits() / self.bits_pattern).clamp(0.0, 1.0)
    }
}

/// Measure one pattern of an anchor.
pub fn measure_pattern(
    model:   &impl PriorModel,
    config:  &PriorConfig,
    anchor:  &Anchor,
    pattern: &str,
) -> Result<MeasuredPattern, PriorError> {
    Ok(MeasuredPattern {
        reference:      anchor.reference.clone(),
        pattern:        pattern.to_string(),
        bits_pattern:   model.bits(&config.ref_context(&config.placebo), pattern)?,
        bits_reference: model.bits(&config.neutral, &anchor.reference)?,
        bits_given_ref: model.bits(&config.ref_context(&anchor.reference), pattern)?,
    })
}

/// Measure every pattern of an anchor.
pub fn measure_anchor(
    model:  &impl PriorModel,
    config: &PriorConfig,
    anchor: &Anchor,
) -> Result<Vec<MeasuredPattern>, PriorError> {
    anchor.patterns.iter()
        .map(|p| measure_pattern(model, config, anchor, p))
        .collect()
}

/// An anchor's hand-set estimate next to its measurement.
#[derive(Debug, Clone)]
pub struct Calibration {
    pub reference:       String,
    pub estimated_bits:  f64,
    /// Mean `I(P; R)` over the anchor's patterns, floored at 0.
    pub measured_bits:   f64,
    pub patterns:        Vec<MeasuredPattern>,
}

impl Calibration {
    /// Mean share of a pattern's bits that the pointer recovers, 0..1.
    pub fn recovery(&self) -> f64 {
        if self.patterns.is_empty() { return 0.0; }
        self.patterns.iter().map(|p| p.recovery()).sum::<f64>() / self.patterns.len() as f64
    }
}

impl RamaxEncoder {
    /// Drop the anchors whose pointer the receiver does not know: those whose
    /// measured `recovery` is below `min_recovery`. A pointer the receiver
    /// cannot expand saves bytes but loses the meaning. Anchors without an
    /// entry in `report` are kept. Returns the dropped anchors.
    pub fn prune(&mut self, report: &[Calibration], min_recovery: f64) -> Vec<Anchor> {
        self.retain_anchors(|a| {
            report.iter()
                .find(|c| c.reference == a.reference)
                .is_none_or(|c| c.recovery() >= min_recovery)
        })
    }

    /// Replace every anchor's `prior_bits` with the mean measured `I(P; R)` of its
    /// patterns, floored at 0. Returns the old and new values per anchor.
    pub fn calibrate(
        &mut self,
        model:  &impl PriorModel,
        config: &PriorConfig,
    ) -> Result<Vec<Calibration>, PriorError> {
        let mut report = Vec::new();
        for anchor in self.anchors_mut() {
            let patterns = measure_anchor(model, config, anchor)?;
            let mean = if patterns.is_empty() { 0.0 } else {
                patterns.iter().map(|m| m.prior_bits()).sum::<f64>() / patterns.len() as f64
            };
            let measured = mean.max(0.0);
            report.push(Calibration {
                reference:      anchor.reference.clone(),
                estimated_bits: anchor.prior_bits,
                measured_bits:  measured,
                patterns,
            });
            anchor.prior_bits = measured;
        }
        Ok(report)
    }
}

/// A whole message before and after encoding, measured.
#[derive(Debug, Clone)]
pub struct InfoMetrics {
    /// `bits(M)`: cost of the original message.
    pub bits_original:         f64,
    /// `bits(M)` in the expansion framing, after a placebo message: the control
    /// for `bits(M | E)`.
    pub bits_original_framed:  f64,
    /// `bits(E)`: cost of what is actually sent.
    pub bits_encoded:          f64,
    /// `bits(M | E)`: what the receiver cannot reconstruct from what was sent.
    pub bits_original_given_encoded: f64,
}

impl InfoMetrics {
    /// Information compression ratio, `bits(M) / bits(E)`.
    pub fn ratio(&self) -> f64 {
        if self.bits_encoded <= 0.0 { return f64::INFINITY; }
        self.bits_original / self.bits_encoded
    }

    /// Share of the original the receiver recovers from what was sent, 0..1:
    /// `1 - bits(M | E) / bits(M | placebo)`, both in the same framing.
    pub fn fidelity(&self) -> f64 {
        if self.bits_original_framed <= 0.0 { return 1.0; }
        (1.0 - self.bits_original_given_encoded / self.bits_original_framed).clamp(0.0, 1.0)
    }
}

impl std::fmt::Display for InfoMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f,
            "bits(M)={:.0}  bits(E)={:.0}  bits(M|E)={:.0}  ratio={:.2}×  fidelity={:.0}%",
            self.bits_original,
            self.bits_encoded,
            self.bits_original_given_encoded,
            self.ratio(),
            self.fidelity() * 100.0,
        )
    }
}

/// Measure an original message against its encoding.
///
/// `bits(M | E)` frames the encoding as `"{encoded}\nIn full: "` so the receiver
/// is asked to expand it; the control puts the placebo pointer in its place.
pub fn measure_message(
    model:    &impl PriorModel,
    config:   &PriorConfig,
    original: &str,
    encoded:  &str,
) -> Result<InfoMetrics, PriorError> {
    Ok(InfoMetrics {
        bits_original: model.bits(&config.neutral, original)?,
        bits_original_framed:
            model.bits(&format!("{}\nIn full: ", config.placebo), original)?,
        bits_encoded:  model.bits(&config.neutral, encoded)?,
        bits_original_given_encoded:
            model.bits(&format!("{encoded}\nIn full: "), original)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Toy receiver: each byte of `text` costs 8 bits, except bytes of words
    /// that already appear in `context`, which cost 1 bit.
    struct ToyModel;

    impl PriorModel for ToyModel {
        fn bits(&self, context: &str, text: &str) -> Result<f64, PriorError> {
            let known: std::collections::HashSet<&str> = context.split_whitespace().collect();
            Ok(text.split_whitespace()
                .map(|w| w.len() as f64 * if known.contains(w) { 1.0 } else { 8.0 })
                .sum())
        }
    }

    /// Receiver that knows the expansion of one reference.
    struct Dictionary;

    impl PriorModel for Dictionary {
        fn bits(&self, context: &str, text: &str) -> Result<f64, PriorError> {
            let ctx = context.replace("CVE-X", "runc fd leak escape");
            ToyModel.bits(&ctx, text)
        }
    }

    fn anchor() -> Anchor {
        Anchor::new(["runc fd leak escape"], "CVE-X", 9999.0)
    }

    #[test]
    fn measured_prior_is_information_recovered_from_pointer() {
        let m = measure_pattern(&Dictionary, &PriorConfig::default(), &anchor(), "runc fd leak escape")
            .unwrap();
        // 16 letters: 128 bits unconditioned, 16 bits once the pointer expands.
        assert_eq!(m.bits_pattern, 128.0);
        assert_eq!(m.bits_given_ref, 16.0);
        assert_eq!(m.prior_bits(), 112.0);
        assert!((m.recovery() - 0.875).abs() < 1e-9);
    }

    #[test]
    fn unknown_pointer_recovers_nothing() {
        let m = measure_pattern(&ToyModel, &PriorConfig::default(), &anchor(), "runc fd leak escape")
            .unwrap();
        assert_eq!(m.prior_bits(), 0.0);
        assert_eq!(m.recovery(), 0.0);
    }

    #[test]
    fn calibrate_replaces_hand_estimates() {
        let mut enc = RamaxEncoder::new().with_anchor(anchor());
        let report = enc.calibrate(&Dictionary, &PriorConfig::default()).unwrap();
        assert_eq!(report[0].estimated_bits, 9999.0);
        assert_eq!(report[0].measured_bits, 112.0);
        assert_eq!(enc.anchors()[0].prior_bits, 112.0);
    }

    #[test]
    fn prune_drops_pointers_the_receiver_does_not_know() {
        let mut enc = RamaxEncoder::new()
            .with_anchor(anchor())
            .with_anchor(Anchor::new(["kernel heap overflow"], "CVE-Y", 9999.0));
        let report = enc.calibrate(&Dictionary, &PriorConfig::default()).unwrap();
        let dropped = enc.prune(&report, 0.5);
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].reference, "CVE-Y");
        assert_eq!(enc.anchors().len(), 1);
        assert_eq!(enc.anchors()[0].reference, "CVE-X");
    }

    #[test]
    fn message_fidelity_drops_when_receiver_cannot_expand() {
        let original = "exploit runc fd leak escape now";
        let encoded  = "exploit CVE-X now";
        let cfg = PriorConfig::default();
        let known   = measure_message(&Dictionary, &cfg, original, encoded).unwrap();
        let unknown = measure_message(&ToyModel,   &cfg, original, encoded).unwrap();
        assert!(known.fidelity() > unknown.fidelity());
        assert!(known.ratio() > 1.0);
    }
}
