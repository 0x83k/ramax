//! Security domain anchors — ATT&CK, CVE, container-escape vocabulary.
//!
//! These are the receivers (LLMs trained on security corpora) already know.
//! prior_bits estimates how much context each anchor activates.

use crate::{Anchor, RanaxEncoder};

/// Pre-built encoder for security/offensive domain messages.
pub fn security_encoder() -> RanaxEncoder {
    RanaxEncoder::new().with_anchors(security_anchors())
}

pub fn security_anchors() -> Vec<Anchor> {
    vec![
        // ── CVEs ─────────────────────────────────────────────────────────────
        Anchor::new(
            ["Escape de contenedor explotando que runc hereda fds abiertos del host",
             "container escape via runc open file descriptor leak",
             "runc leaky vessels working directory exploit"],
            "CVE-2024-21626",
            1200.0,
        ),
        Anchor::new(
            ["runc container escape overwrite binary",
             "runc < 1.0-rc2 host overwrite"],
            "CVE-2019-5736",
            900.0,
        ),
        Anchor::new(
            ["cgroup release_agent escape",
             "cgroup v1 escape via release_agent"],
            "CVE-2022-0492",
            800.0,
        ),
        Anchor::new(
            ["nf_tables use-after-free local privilege escalation",
             "nftables kernel exploit lpe"],
            "CVE-2024-1086",
            950.0,
        ),

        // ── ATT&CK ───────────────────────────────────────────────────────────
        Anchor::new(
            ["escape del contenedor al host",
             "container breakout to host",
             "container escape to host filesystem"],
            "T1611",
            600.0,
        ),
        Anchor::new(
            ["abuso de capabilities Linux",
             "exploit Linux capabilities",
             "capability abuse privilege escalation"],
            "T1548",
            500.0,
        ),
        Anchor::new(
            ["acceso con credenciales válidas",
             "valid account access",
             "ssh key lateral movement"],
            "T1078",
            400.0,
        ),

        // ── Herramientas ─────────────────────────────────────────────────────
        Anchor::new(
            ["CDK container exploitation framework",
             "CDK — container exploitation toolkit"],
            "CDK",
            300.0,
        ),
        Anchor::new(
            ["deepce docker enumeration script",
             "deepce container enumeration"],
            "deepce",
            250.0,
        ),

        // ── Condiciones de contención ─────────────────────────────────────────
        Anchor::new(
            ["namespace marcado como inefectivo",
             "namespace=false en secgraph",
             "contenedor sin namespace de red"],
            "namespace=false",
            200.0,
        ),
        Anchor::new(
            ["sin perfil seccomp",
             "seccomp=unconfined",
             "seccomp deshabilitado"],
            "seccomp=off",
            200.0,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_encoder_compresses() {
        let enc = security_encoder();
        let verbose = "Escape de contenedor explotando que runc hereda fds abiertos del host \
                       en contenedor con namespace marcado como inefectivo";
        let result = enc.encode(verbose);
        assert!(result.metrics.compression_ratio() > 2.0,
            "ratio={:.2}", result.metrics.compression_ratio());
        assert!(result.text.contains("CVE-2024-21626"));
        assert!(result.text.contains("namespace=false"));
        println!("{}", result.metrics);
    }
}
