//! `PriorModel` over an OpenAI-compatible `/v1/completions` endpoint.
//!
//! Needs a server that returns prompt log-probabilities with `echo: true` and
//! `logprobs`, such as vLLM or `scripts/score_server.py`. The request scores
//! `context + text` in one pass and sums the log-probabilities of the tokens
//! that overlap `text`.
//!
//! `text_offset` is counted in characters (Unicode scalar values), as in the
//! OpenAI completions API and vLLM, not in bytes: "Text: é" ends at 7, not 8.

use crate::prior::{PriorError, PriorModel};
use serde_json::{json, Value};

/// A receiver served over HTTP.
pub struct CompletionsPrior {
    /// Base URL, e.g. `http://127.0.0.1:8000`. `/v1/completions` is appended.
    pub base_url: String,
    /// Model name sent in the request.
    pub model:    String,
    agent:        ureq::Agent,
}

impl CompletionsPrior {
    pub fn new(base_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            model:    model.into(),
            agent:    ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_secs(120))
                .build(),
        }
    }
}

impl PriorModel for CompletionsPrior {
    fn bits(&self, context: &str, text: &str) -> Result<f64, PriorError> {
        let prompt = format!("{context}{text}");
        let body = json!({
            "model":       self.model,
            "prompt":      prompt,
            "max_tokens":  1,
            "temperature": 0.0,
            "echo":        true,
            "logprobs":    1,
        });
        let resp: Value = self.agent
            .post(&format!("{}/v1/completions", self.base_url))
            .send_json(body)
            .map_err(|e| PriorError(e.to_string()))?
            .into_json()
            .map_err(|e| PriorError(e.to_string()))?;
        sum_text_logprobs(&resp, context.chars().count(), prompt.chars().count())
    }
}

/// Sum, in bits, the log-probabilities of the tokens that overlap `[start, end)`,
/// in characters: the scored text, without the context or the generated token.
///
/// Tokenizers usually glue a space to the following word, so the first token of
/// the text often starts one character before it, on the context's trailing space.
/// Overlap, not start offset, decides what belongs to the text.
pub(crate) fn sum_text_logprobs(resp: &Value, start: usize, end: usize) -> Result<f64, PriorError> {
    let lp = &resp["choices"][0]["logprobs"];
    let offsets: Vec<usize> = lp["text_offset"].as_array()
        .ok_or_else(|| PriorError("response has no logprobs.text_offset: does the server support echo?".into()))?
        .iter().map(|o| o.as_u64().unwrap_or(0) as usize).collect();
    let logprobs = lp["token_logprobs"].as_array()
        .ok_or_else(|| PriorError("response has no logprobs.token_logprobs".into()))?;

    let mut nats = 0.0;
    let mut scored = 0usize;
    for (i, (&offset, logprob)) in offsets.iter().zip(logprobs).enumerate() {
        let token_end = offsets.get(i + 1).copied().unwrap_or(usize::MAX);
        if token_end <= start || offset >= end { continue; }
        let logprob = logprob.as_f64()
            .ok_or_else(|| PriorError(format!("token at offset {offset} has no log-probability")))?;
        nats -= logprob;
        scored += 1;
    }
    if scored == 0 {
        return Err(PriorError("no tokens of the text were scored".into()));
    }
    Ok(nats / std::f64::consts::LN_2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_only_text_tokens_in_bits() {
        // Prompt "Text: hi there" (text starts at byte 6), tokens
        // "Text" ":" " hi" " there", then one generated token at byte 14.
        let resp = json!({"choices": [{"logprobs": {
            "text_offset":    [0, 4, 5, 8, 14],
            "token_logprobs": [null, -1.0, -2.0, -3.0, -9.0],
        }}]});
        let bits = sum_text_logprobs(&resp, 6, 14).unwrap();
        // " hi" (glued space) and " there"; not the context, not the generated token.
        assert!((bits - 5.0 / std::f64::consts::LN_2).abs() < 1e-9);
    }

    #[test]
    fn offsets_are_characters_not_bytes() {
        // Prompt "Café: ñu" (context "Café: " = 6 chars, 7 bytes), tokens
        // "Caf" "é" ":" " ñ" "u" at character offsets, then a generated token.
        let resp = json!({"choices": [{"logprobs": {
            "text_offset":    [0, 3, 4, 5, 7, 8],
            "token_logprobs": [null, -1.0, -1.0, -2.0, -3.0, -9.0],
        }}]});
        let (context, prompt) = ("Café: ", "Café: ñu");
        let bits = sum_text_logprobs(&resp, context.chars().count(), prompt.chars().count()).unwrap();
        // " ñ" and "u"; byte lengths (7, 9) would also pull in the generated token.
        assert!((bits - 5.0 / std::f64::consts::LN_2).abs() < 1e-9);
    }

    #[test]
    fn missing_logprobs_is_an_error() {
        let resp = json!({"choices": [{"text": "x"}]});
        assert!(sum_text_logprobs(&resp, 0, 1).is_err());
    }
}
