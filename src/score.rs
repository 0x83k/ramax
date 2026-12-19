//! `PriorModel` over the `/v1/score` endpoint of `scripts/score_server.py`.
//!
//! The request sends context and text separately and the server returns the
//! bits of the text. The server splits them on token ids, so no offset
//! convention (bytes or characters) is involved, unlike `/v1/completions`.
//!
//! ```text
//! POST /v1/score  {"context": "...", "text": "..."}  →  {"bits": 12.3, "tokens": 4}
//! ```

use crate::prior::{PriorError, PriorModel};
use serde_json::{json, Value};

/// A receiver served by `scripts/score_server.py`.
pub struct ScorePrior {
    /// Base URL, e.g. `http://127.0.0.1:8000`. `/v1/score` is appended.
    pub base_url: String,
    agent:        ureq::Agent,
}

impl ScorePrior {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            agent:    ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_secs(120))
                .build(),
        }
    }
}

impl PriorModel for ScorePrior {
    fn bits(&self, context: &str, text: &str) -> Result<f64, PriorError> {
        let resp: Value = self.agent
            .post(&format!("{}/v1/score", self.base_url))
            .send_json(json!({"context": context, "text": text}))
            .map_err(|e| PriorError(e.to_string()))?
            .into_json()
            .map_err(|e| PriorError(e.to_string()))?;
        parse_bits(&resp)
    }
}

pub(crate) fn parse_bits(resp: &Value) -> Result<f64, PriorError> {
    resp["bits"].as_f64()
        .ok_or_else(|| PriorError(format!("response has no \"bits\": {resp}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_bits() {
        assert_eq!(parse_bits(&json!({"bits": 12.5, "tokens": 3})).unwrap(), 12.5);
    }

    #[test]
    fn error_body_is_an_error() {
        assert!(parse_bits(&json!({"error": "no tokens of the text to score"})).is_err());
    }
}
