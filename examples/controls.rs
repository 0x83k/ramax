//! Positive controls: pointers any model should know, phrased as plain
//! descriptions. If these recover nothing, the measurement is broken, not the
//! receiver ignorant.
//!
//! ```text
//! RAMAX_URL=http://127.0.0.1:8000 cargo run --example controls --features measure
//! ```

use ramax::openai::CompletionsPrior;
use ramax::score::ScorePrior;
use ramax::PriorModel;
use ramax::prior::measure_anchor;
use ramax::{Anchor, PriorConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url   = std::env::var("RAMAX_URL").unwrap_or_else(|_| "http://127.0.0.1:8000".into());
    let model = std::env::var("RAMAX_MODEL").unwrap_or_else(|_| "default".into());
    // RAMAX_BACKEND=completions for vLLM; default: /v1/score of score_server.py.
    let prior: Box<dyn PriorModel> = match std::env::var("RAMAX_BACKEND").as_deref() {
        Ok("completions") => Box::new(CompletionsPrior::new(url, model.clone())),
        _                 => Box::new(ScorePrior::new(url)),
    };
    let prior = prior.as_ref();

    let anchors = [
        Anchor::new(["a buffer over-read in the OpenSSL heartbeat extension that leaks server memory"],
                    "CVE-2014-0160", 0.0),
        Anchor::new(["remote code execution in Apache Log4j through JNDI lookups in logged strings"],
                    "CVE-2021-44228", 0.0),
        Anchor::new(["the server could not find the requested page"], "HTTP 404", 0.0),
        Anchor::new(["the default port for the Secure Shell protocol"], "TCP port 22", 0.0),
        Anchor::new(["mass and energy are equivalent, scaled by the speed of light squared"], "E=mc²", 0.0),
    ];

    let framings = [
        ("means",  PriorConfig::default()),
        ("define", PriorConfig { given_ref: "Definition of {ref}: ".into(), ..PriorConfig::default() }),
        ("is",     PriorConfig { given_ref: "{ref} is ".into(), ..PriorConfig::default() }),
    ];

    println!("model: {model}\n");
    println!("{:<16} {:>8} {:>8} {:>8}", "pointer", "means", "define", "is");
    for a in &anchors {
        print!("{:<16}", a.reference);
        for (_, cfg) in &framings {
            let m = &measure_anchor(&prior, cfg, a)?[0];
            print!(" {:>7.0}%", m.recovery() * 100.0);
        }
        println!();
    }
    println!("\nrecovered = share of the description's bits the pointer saves against a placebo pointer");
    Ok(())
}
