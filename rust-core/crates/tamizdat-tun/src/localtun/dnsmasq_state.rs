//! Durable pre-Tamizdat dnsmasq state snapshot and sanitization.
//!
//! 1:1 port of Go `internal/localtun/dnsmasq_state.go`.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

pub const LOCAL_DNS_STATE: &str = "/etc/tamizdat/dnsmasq-state.json";
pub const LEGACY_LOCAL_DNS_STATE: &str = "/tmp/tamizdat-local-dns/dnsmasq-state.json";
pub const LEGACY_CHINA_DNS_TUNNEL_PORT: u16 = 5335;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsmasqSnapshot {
    pub servers: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub strict_order: String,
    pub strict_order_set: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub managed_servers: Vec<String>,
}

/// Load saved dnsmasq state from primary or legacy path, reporting corrupt files
/// explicitly and skipping empty remnant files.
pub fn read_dnsmasq_state_from(paths: &[&Path]) -> Result<Option<DnsmasqSnapshot>, String> {
    for path in paths {
        let raw = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("read dnsmasq state {}: {e}", path.display())),
        };
        let snap: DnsmasqSnapshot = serde_json::from_slice(&raw)
            .map_err(|e| format!("decode dnsmasq state {}: {e}", path.display()))?;
        if snap.managed_servers.is_empty() && snap.servers.is_empty() && !snap.strict_order_set {
            continue;
        }
        return Ok(Some(snap));
    }
    Ok(None)
}

pub fn read_dnsmasq_state() -> Result<Option<DnsmasqSnapshot>, String> {
    read_dnsmasq_state_from(&[
        Path::new(LOCAL_DNS_STATE),
        Path::new(LEGACY_LOCAL_DNS_STATE),
    ])
}

/// Strip current and legacy Tamizdat-managed ChinaDNS frontends while preserving
/// an empty original upstream list as-is.
pub fn clean_dnsmasq_snapshot(mut snapshot: DnsmasqSnapshot) -> DnsmasqSnapshot {
    let mut managed = HashSet::new();
    managed.insert(format!("127.0.0.1#{LEGACY_CHINA_DNS_TUNNEL_PORT}"));
    managed.insert("127.0.0.1#65353".to_string());
    for srv in &snapshot.managed_servers {
        let s = srv.trim();
        if !s.is_empty() {
            managed.insert(s.to_string());
        }
    }
    let servers: Vec<String> = unique_strings(&snapshot.servers)
        .into_iter()
        .filter(|s| !managed.contains(s))
        .collect();
    snapshot.servers = servers;
    snapshot
}

pub fn unique_strings(values: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(values.len());
    let mut out = Vec::with_capacity(values.len());
    for val in values {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}
