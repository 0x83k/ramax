//! Compression metrics for a Ranax-encoded message.

/// What Ranax did to a message.
#[derive(Debug, Clone)]
pub struct RanaxMetrics {
    pub original_bytes:       usize,
    pub encoded_bytes:        usize,
    /// Bits of prior knowledge activated in the receiver.
    /// Σ prior_bits over all anchor hits.
    pub prior_bits_activated: f64,
    /// How many distinct anchors fired.
    pub anchors_fired:        usize,
}

impl RanaxMetrics {
    /// Byte compression ratio: original / encoded.
    /// 1.0 = no compression. 3.0 = 3× smaller.
    pub fn compression_ratio(&self) -> f64 {
        if self.encoded_bytes == 0 { return f64::INFINITY; }
        self.original_bytes as f64 / self.encoded_bytes as f64
    }

    /// Bits transferred per byte of output.
    /// Higher = denser — receiver fills in more context per byte sent.
    pub fn density(&self) -> f64 {
        if self.encoded_bytes == 0 { return 0.0; }
        self.prior_bits_activated / self.encoded_bytes as f64
    }
}

impl std::fmt::Display for RanaxMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f,
            "{}B → {}B  ratio={:.2}×  prior={:.0}bits  density={:.2}bits/B  anchors={}",
            self.original_bytes,
            self.encoded_bytes,
            self.compression_ratio(),
            self.prior_bits_activated,
            self.density(),
            self.anchors_fired,
        )
    }
}
