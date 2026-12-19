//! Measure the security anchors against a real model and compare with the
//! hand-set estimates.
//!
//! ```text
//! RAMAX_URL=http://127.0.0.1:8000 RAMAX_MODEL=qwen \
//!   cargo run --example calibrate --features measure,security
//! ```
//!
//! Set `RAMAX_VERBOSE=1` to print every pattern.

use ramax::openai::CompletionsPrior;
use ramax::score::ScorePrior;
use ramax::PriorModel;
use ramax::prior::measure_message;
use ramax::security::security_encoder;
use ramax::PriorConfig;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url     = std::env::var("RAMAX_URL").unwrap_or_else(|_| "http://127.0.0.1:8000".into());
    let model   = std::env::var("RAMAX_MODEL").unwrap_or_else(|_| "default".into());
    let verbose = std::env::var("RAMAX_VERBOSE").is_ok();
    // RAMAX_BACKEND=completions for vLLM; default: /v1/score of score_server.py.
    let prior: Box<dyn PriorModel> = match std::env::var("RAMAX_BACKEND").as_deref() {
        Ok("completions") => Box::new(CompletionsPrior::new(url, model.clone())),
        _                 => Box::new(ScorePrior::new(url)),
    };
    let prior = prior.as_ref();
    let cfg     = PriorConfig::default();

    let message = "Escape de contenedor explotando que runc hereda fds abiertos del host \
                   en contenedor con namespace marcado como inefectivo y sin perfil seccomp";

    let mut enc = security_encoder();
    let before  = enc.encode(message);
    let report  = enc.calibrate(&prior, &cfg)?;

    println!("model: {model}");
    println!("framing: given_ref={:?} placebo={:?}\n", cfg.given_ref, cfg.placebo);
    println!("{:<16} {:>9} {:>9} {:>10}", "anchor", "estimated", "measured", "recovered");
    let (mut est, mut meas) = (0.0, 0.0);
    for c in &report {
        let recovered = c.patterns.iter().map(|p| p.recovery()).sum::<f64>() / c.patterns.len() as f64;
        println!("{:<16} {:>9.0} {:>9.1} {:>9.0}%", c.reference, c.estimated_bits, c.measured_bits, recovered * 100.0);
        est += c.estimated_bits;
        meas += c.measured_bits;
        if verbose {
            for p in &c.patterns {
                println!("    placebo {:>6.1} → real {:>6.1}  bits(R)={:>5.1}  {:?}",
                    p.bits_pattern, p.bits_given_ref, p.bits_reference, p.pattern);
            }
        }
    }
    println!("{:<16} {:>9.0} {:>9.1}", "total", est, meas);

    let after = enc.encode(message);
    println!("\nmessage:  {message}");
    println!("encoded:  {}", after.text);
    println!("bytes, hand-set priors:  {}", before.metrics);
    println!("bytes, measured priors:  {}", after.metrics);
    println!("measured information:    {}", measure_message(&prior, &cfg, message, &after.text)?);

    // Drop the pointers this receiver does not know (RAMAX_MIN_RECOVERY, default 0.15).
    let min: f64 = std::env::var("RAMAX_MIN_RECOVERY").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(0.15);
    let dropped = enc.prune(&report, min);
    let pruned = enc.encode(message);
    println!("\npruned below {:.0}% recovery: {:?}", min * 100.0,
        dropped.iter().map(|a| a.reference.as_str()).collect::<Vec<_>>());
    println!("encoded:  {}", pruned.text);
    println!("bytes:                   {}", pruned.metrics);
    println!("measured information:    {}", measure_message(&prior, &cfg, message, &pruned.text)?);
    Ok(())
}
