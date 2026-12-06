//! Tray connection log health classifier and physical network adapter
//! fingerprinting for automatic reconnect on network change.
//!
//! 1:1 port of Go `cmd/tamizdat-tray/health.go` + `onReadyHit`.

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionLogSignal {
    Neutral,
    Degraded,
}

const DEGRADED_MARKERS: &[&str] = &[
    "transient transport failure",
    "relay failed",
    "dial failed",
    "dial error",
    "connect failed",
    "network is unreachable",
    "dead network",
    "network name is no longer available",
    "no route to host",
    "connection refused",
    "connection reset",
    "broken pipe",
    "i/o timeout",
    "timed out",
    "tls handshake timeout",
    "server misbehaving",
];

/// Identify data-plane outage lines without false-triggering on benign startup
/// messages containing generic words like "error" or "failed".
pub fn classify_connection_log(line: &str) -> ConnectionLogSignal {
    let lower = line.to_ascii_lowercase();
    if lower.contains("0 dials retried after transient transport failure") {
        return ConnectionLogSignal::Neutral;
    }
    if DEGRADED_MARKERS.iter().any(|m| lower.contains(m)) {
        ConnectionLogSignal::Degraded
    } else {
        ConnectionLogSignal::Neutral
    }
}

/// Detect when a child TUN engine has actually installed routes and is ready.
pub fn on_ready_hit(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("auto-route: default")
        || lower.contains("auto-route: selective")
        || lower.contains("auto-routing configured")
        || lower.contains("routes installed")
        || lower.contains("default route installed")
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhysicalAdapterSnapshot {
    pub network_guid: String,
    pub if_index: u32,
    pub luid: u64,
    pub name: String,
    pub ipv4: Vec<String>,
    pub gateways: Vec<String>,
}

/// Produces an opaque SHA-256 fingerprint of physical network adapters so raw
/// IP addresses never leak to logs while network switches are detected cleanly.
pub fn fingerprint_physical_network(adapters: &[PhysicalAdapterSnapshot]) -> String {
    if adapters.is_empty() {
        return String::new();
    }
    let mut rows = Vec::with_capacity(adapters.len());
    for a in adapters {
        let mut ips = a.ipv4.clone();
        let mut gws = a.gateways.clone();
        ips.sort();
        gws.sort();
        rows.push(format!(
            "{}|{}|{}|{}",
            a.network_guid,
            a.name,
            ips.join(","),
            gws.join(",")
        ));
    }
    rows.sort();
    let mut h = Sha256::new();
    h.update(rows.join("\n").as_bytes());
    hex::encode(h.finalize())
}

pub fn short_network_fingerprint(fp: &str) -> &str {
    if fp.len() <= 12 {
        fp
    } else {
        &fp[..12]
    }
}
