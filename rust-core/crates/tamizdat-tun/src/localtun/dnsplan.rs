//! DNS-facing policy plan fingerprinting for hot-reload decisioning.
//!
//! 1:1 port of Go `internal/localtun/dnsplan.go`.

use std::fmt::Write;

use super::policy::IngressPolicy;

/// Captures the exact DNS-facing plan of an [`IngressPolicy`]: every domain
/// rule's position, action, constraint flags, and sorted domain list.
///
/// Two policies with the same fingerprint drive identical ChinaDNS group
/// declarations and the same fake-ip matcher, so hot policy apply can skip
/// every DNS restart.
pub fn dns_plan_fingerprint(policy: &IngressPolicy) -> String {
    let mut out = String::new();
    for rule in &policy.rules {
        if rule.domains.is_empty() {
            continue;
        }
        let mut domains = rule.domains.clone();
        domains.sort();
        let constrained = !rule.source4.is_empty()
            || !rule.source6.is_empty()
            || !rule.network.is_empty()
            || !rule.ports.is_empty();
        let _ = writeln!(
            out,
            "{}|{}|{}|{}",
            rule.index,
            rule.action,
            constrained,
            domains.join(",")
        );
    }
    out
}
