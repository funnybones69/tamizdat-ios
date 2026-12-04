//! JSON configuration types and validation for `tamizdat-node`.
//!
//! Direct Rust port of Go `node/config.go`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned while loading or validating a node JSON configuration.
#[derive(Debug, Error)]
pub enum NodeConfigError {
    #[error("read config: {0}")]
    Io(#[from] std::io::Error),
    #[error("parse config: {0}")]
    Json(#[from] serde_json::Error),
    #[error("validate config: {0}")]
    Validation(String),
}

/// Top-level JSON configuration for `tamizdat-node`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub geoip_dat_path: String,
    #[serde(default)]
    pub geosite_dat_path: String,

    #[serde(skip)]
    pub base_dir: PathBuf,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default)]
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundConfig {
    pub tag: String,
    pub protocol: String,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub settings: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundConfig {
    pub tag: String,
    pub protocol: String,
    #[serde(default)]
    pub settings: serde_json::Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default)]
    pub domain_strategy: String,
    #[serde(default)]
    pub default_outbound: String,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// A single routing rule entry (AND across categories, OR within each list).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rule {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub ip: Vec<String>,
    #[serde(default)]
    pub geoip: Vec<String>,
    #[serde(default)]
    pub geosite: Vec<String>,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub inbound_tag: Vec<String>,
    #[serde(default)]
    pub source: Vec<String>,
    #[serde(default)]
    pub user: Vec<String>,
    #[serde(default)]
    pub include_domain_file: Vec<String>,
    #[serde(default)]
    pub include_ip_file: Vec<String>,
    #[serde(default)]
    pub outbound: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SocksAccount {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SocksSettings {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub accounts: Vec<SocksAccount>,
    #[serde(default)]
    pub udp: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HttpSettings {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SamizdatServerSettings {
    #[serde(default)]
    pub private_key_hex: String,
    #[serde(default)]
    pub shortids_hex: Vec<String>,
    #[serde(default)]
    pub cert_pem_path: String,
    #[serde(default)]
    pub key_pem_path: String,
    #[serde(default)]
    pub masquerade_domain: String,
    #[serde(default)]
    pub masquerade_addr: String,
    #[serde(default)]
    pub masquerade_pool: HashMap<String, String>,
    #[serde(default)]
    pub replay_window_ms: u64,
    #[serde(default)]
    pub debug: bool,
    #[serde(default)]
    pub debug_listen_addr: String,
    #[serde(default)]
    pub server_db_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SamizdatClientSettings {
    #[serde(default)]
    pub uri: String,
    #[serde(default)]
    pub server_addr: String,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub public_key_hex: String,
    #[serde(default)]
    pub shortids_hex: Vec<String>,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub pool_variant: String,
    #[serde(default)]
    pub min_transports: u32,
    #[serde(default)]
    pub max_transports: u32,
    #[serde(default)]
    pub rotation_overlap_allowance: u32,
    #[serde(default)]
    pub bytes_per_transport_soft_cap: i64,
    #[serde(default)]
    pub cover_traffic_enabled: bool,
    #[serde(default)]
    pub cover_traffic_targets: Vec<String>,
    #[serde(default)]
    pub idle_timeout_ms: u64,
    #[serde(default)]
    pub connect_timeout_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SocksOutSettings {
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

impl Config {
    /// Read JSON from `path`, record `base_dir`, and validate invariants.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, NodeConfigError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path)?;
        let mut cfg: Config = serde_json::from_str(&raw)?;
        cfg.base_dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(PathBuf::new);
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse JSON from a string and validate invariants.
    pub fn parse_json(raw: &str) -> Result<Self, NodeConfigError> {
        let cfg: Config = serde_json::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate structural invariants matching Go `Config.Validate()`.
    pub fn validate(&self) -> Result<(), NodeConfigError> {
        if self.inbounds.is_empty() {
            return Err(NodeConfigError::Validation(
                "at least one inbound is required".into(),
            ));
        }
        if self.outbounds.is_empty() {
            return Err(NodeConfigError::Validation(
                "at least one outbound is required".into(),
            ));
        }

        let mut in_tags = HashSet::with_capacity(self.inbounds.len());
        for (i, inbound) in self.inbounds.iter().enumerate() {
            if inbound.tag.is_empty() {
                return Err(NodeConfigError::Validation(format!(
                    "inbounds[{i}]: tag required"
                )));
            }
            if !in_tags.insert(inbound.tag.as_str()) {
                return Err(NodeConfigError::Validation(format!(
                    "inbounds[{i}]: duplicate tag {:?}",
                    inbound.tag
                )));
            }
            match inbound.protocol.as_str() {
                "socks" | "http" | "tamizdat" | "samizdat" => {}
                other => {
                    return Err(NodeConfigError::Validation(format!(
                        "inbounds[{i}] {:?}: unknown protocol {other:?}",
                        inbound.tag
                    )));
                }
            }
        }

        let mut out_tags = HashSet::with_capacity(self.outbounds.len());
        for (i, ob) in self.outbounds.iter().enumerate() {
            if ob.tag.is_empty() {
                return Err(NodeConfigError::Validation(format!(
                    "outbounds[{i}]: tag required"
                )));
            }
            if !out_tags.insert(ob.tag.as_str()) {
                return Err(NodeConfigError::Validation(format!(
                    "outbounds[{i}]: duplicate tag {:?}",
                    ob.tag
                )));
            }
            match ob.protocol.as_str() {
                "freedom" | "blackhole" | "tamizdat" | "samizdat" | "socks" => {}
                other => {
                    return Err(NodeConfigError::Validation(format!(
                        "outbounds[{i}] {:?}: unknown protocol {other:?}",
                        ob.tag
                    )));
                }
            }
        }

        if !self.routing.default_outbound.is_empty()
            && !out_tags.contains(self.routing.default_outbound.as_str())
        {
            return Err(NodeConfigError::Validation(format!(
                "routing.default_outbound {:?}: no such outbound",
                self.routing.default_outbound
            )));
        }

        for (i, r) in self.routing.rules.iter().enumerate() {
            if r.outbound.is_empty() {
                return Err(NodeConfigError::Validation(format!(
                    "routing.rules[{i}]: outbound required"
                )));
            }
            if !out_tags.contains(r.outbound.as_str()) {
                return Err(NodeConfigError::Validation(format!(
                    "routing.rules[{i}]: outbound {:?} not defined",
                    r.outbound
                )));
            }
            for tag in &r.inbound_tag {
                if !in_tags.contains(tag.as_str()) {
                    return Err(NodeConfigError::Validation(format!(
                        "routing.rules[{i}]: inbound_tag {tag:?} not defined"
                    )));
                }
            }
        }

        Ok(())
    }
}

/// Convert milliseconds field to `Duration` (`0` => `Duration::ZERO`).
pub fn duration_ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}
