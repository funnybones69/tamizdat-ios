//! Tray multi-profile URI configuration loader and state persistence.
//!
//! 1:1 port of Go `cmd/tamizdat-tray/config.go`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tamizdat_core::configurl;
use url::Url;

pub const CONFIG_FILE_NAME: &str = "config.uri";
pub const STATE_FILE_NAME: &str = "tamizdat-tray.state";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunSection {
    pub name: String,
    pub mtu: usize,
    pub ip: String,
    pub prefix: u8,
}

impl Default for TunSection {
    fn default() -> Self {
        Self {
            name: "TUN".to_string(),
            mtu: 1500,
            ip: "10.255.0.2".to_string(),
            prefix: 24,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayProfile {
    pub label: String,
    pub uri: String,
    pub server: String,
    pub transport: String,
    pub debug: bool,
    pub debug_listen: String,
    pub fragpoc_workers: i32,
    pub fragpoc_down_window: i32,
    pub fragpoc_secure: bool,
    pub fragpoc_dial_concurrency: i32,
    pub fragpoc_active_concurrency: i32,
    pub fragpoc_dial_timeout_ms: i32,
    pub fragpoc_open_interval_ms: i32,
    pub fragpoc_target_cooldown_ms: i32,
    pub fragpoc_target_cooldown_max_ms: i32,
    pub fragpoc_min_attempt_ms: i32,
    pub fragpoc_recovery_threshold: i32,
    pub fragpoc_recovery_backoff_ms: i32,
    pub fragpoc_udp_policy: String,
    pub min_transports: u32,
    pub max_transports: u32,
    pub sni: String,
    pub pubkey_hex: String,
    pub shortid_hex: String,
    pub fp: String,
    pub bypass_routes: Vec<String>,
    pub tun: TunSection,
}

impl TrayProfile {
    pub fn state_key(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.uri.as_bytes());
        hex::encode(h.finalize())
    }
}

#[derive(Debug, Clone)]
pub struct TrayConfigSet {
    pub profiles: Vec<TrayProfile>,
    pub active_index: usize,
    pub state_path: PathBuf,
}

impl TrayConfigSet {
    pub fn active(&self) -> &TrayProfile {
        &self.profiles[self.active_index]
    }

    pub fn save_active(&self) -> std::io::Result<()> {
        save_active_profile(&self.state_path, self.active())
    }
}

pub fn load_tray_config(path: &Path) -> Result<TrayConfigSet, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let uris = config_uris(&raw);
    if uris.is_empty() {
        return Err("config: empty URI".to_string());
    }
    let mut profiles = Vec::with_capacity(uris.len());
    for (idx, raw_uri) in uris.iter().enumerate() {
        let p = parse_tray_uri(raw_uri).map_err(|e| format!("config URI #{}: {e}", idx + 1))?;
        profiles.push(p);
    }
    let labels = unique_server_labels(&profiles);
    for (p, label) in profiles.iter_mut().zip(labels) {
        p.label = label;
    }
    let state_path = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(STATE_FILE_NAME);
    let active_index = load_active_profile_index(&state_path, &profiles);
    Ok(TrayConfigSet {
        profiles,
        active_index,
        state_path,
    })
}

pub fn config_uris(raw: &str) -> Vec<String> {
    raw.replace("\r\n", "\n")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .map(ToString::to_string)
        .collect()
}

pub fn unique_server_labels(profiles: &[TrayProfile]) -> Vec<String> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut labels = Vec::with_capacity(profiles.len());
    for (i, p) in profiles.iter().enumerate() {
        let base = if p.server.is_empty() {
            format!("server-{}", i + 1)
        } else {
            p.server.clone()
        };
        let count = seen.entry(base.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            labels.push(format!("{base} ({count})"));
        } else {
            labels.push(base);
        }
    }
    labels
}

pub fn load_active_profile_index(state_path: &Path, profiles: &[TrayProfile]) -> usize {
    let Ok(data) = fs::read_to_string(state_path) else {
        return 0;
    };
    let mut key = String::new();
    for line in data.replace("\r\n", "\n").lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if let Some(v) = line.strip_prefix("active_uri_sha256=") {
            key = v.trim().to_string();
        } else {
            key = line.to_string();
        }
        break;
    }
    if key.is_empty() {
        return 0;
    }
    profiles
        .iter()
        .position(|p| p.state_key() == key)
        .unwrap_or(0)
}

pub fn save_active_profile(path: &Path, profile: &TrayProfile) -> std::io::Result<()> {
    let content = format!("active_uri_sha256={}\n", profile.state_key());
    let tmp = path.with_extension("state.tmp");
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)
}

pub fn parse_tray_uri(raw_uri: &str) -> Result<TrayProfile, String> {
    let raw_uri = raw_uri.trim();
    if raw_uri.is_empty() {
        return Err("empty URI".to_string());
    }
    let parsed = configurl::parse(raw_uri).map_err(|e| e.to_string())?;
    let u = Url::parse(raw_uri).map_err(|e| format!("parse config URI: {e}"))?;
    let mut params: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in u.query_pairs() {
        params
            .entry(k.into_owned())
            .or_default()
            .push(v.into_owned());
    }
    let get = |k: &str| -> &str {
        params
            .get(k)
            .and_then(|v| v.first())
            .map(String::as_str)
            .unwrap_or("")
    };

    let transport = match get("transport").trim().to_ascii_lowercase().as_str() {
        "" | "h2" => "h2".to_string(),
        "fragpoc" => "fragpoc".to_string(),
        _ => return Err("config: 'transport' must be 'h2' or 'fragpoc'".to_string()),
    };

    let debug = parse_optional_bool(get("debug"), "debug")?;
    let debug_listen = get("debug_listen").trim().to_string();
    let mut fragpoc_workers = parse_optional_int(get("fragpoc_workers"), "fragpoc_workers")?;
    if fragpoc_workers <= 0 {
        fragpoc_workers = 64;
    }
    if fragpoc_workers > 120 {
        fragpoc_workers = 120;
    }
    let mut fragpoc_down_window =
        parse_optional_int(get("fragpoc_down_window"), "fragpoc_down_window")?;
    if fragpoc_down_window < 0 {
        return Err("config: 'fragpoc_down_window' must be >= 0".to_string());
    }
    if fragpoc_down_window > 16 {
        fragpoc_down_window = 16;
    }
    let fragpoc_secure = parse_optional_bool(get("fragpoc_secure"), "fragpoc_secure")?;
    let fragpoc_dial_concurrency =
        parse_optional_int(get("fragpoc_dial_concurrency"), "fragpoc_dial_concurrency")?;
    let fragpoc_active_concurrency = parse_optional_int(
        get("fragpoc_active_concurrency"),
        "fragpoc_active_concurrency",
    )?;
    let fragpoc_dial_timeout_ms =
        parse_optional_int(get("fragpoc_dial_timeout_ms"), "fragpoc_dial_timeout_ms")?;
    let fragpoc_open_interval_ms =
        parse_optional_int(get("fragpoc_open_interval_ms"), "fragpoc_open_interval_ms")?;
    let fragpoc_target_cooldown_ms = parse_optional_int(
        get("fragpoc_target_cooldown_ms"),
        "fragpoc_target_cooldown_ms",
    )?;
    let fragpoc_target_cooldown_max_ms = parse_optional_int(
        get("fragpoc_target_cooldown_max_ms"),
        "fragpoc_target_cooldown_max_ms",
    )?;
    let fragpoc_min_attempt_ms =
        parse_optional_int(get("fragpoc_min_attempt_ms"), "fragpoc_min_attempt_ms")?;
    let fragpoc_recovery_threshold = parse_optional_int(
        get("fragpoc_recovery_threshold"),
        "fragpoc_recovery_threshold",
    )?;
    let fragpoc_recovery_backoff_ms = parse_optional_int(
        get("fragpoc_recovery_backoff_ms"),
        "fragpoc_recovery_backoff_ms",
    )?;

    if fragpoc_dial_concurrency < 0
        || fragpoc_active_concurrency < 0
        || fragpoc_dial_timeout_ms < 0
        || fragpoc_open_interval_ms < 0
        || fragpoc_min_attempt_ms < 0
    {
        return Err("config: negative fragpoc tuning parameter".to_string());
    }
    if fragpoc_target_cooldown_ms < -1
        || fragpoc_target_cooldown_max_ms < -1
        || fragpoc_recovery_threshold < -1
        || fragpoc_recovery_backoff_ms < -1
    {
        return Err("config: fragpoc cooldown/recovery parameter must be >= -1".to_string());
    }

    let fragpoc_udp_policy = match get("fragpoc_udp_policy")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "dns-only" => "dns-only".to_string(),
        "all" => "all".to_string(),
        "off" => "off".to_string(),
        _ => {
            return Err(
                "config: 'fragpoc_udp_policy' must be 'dns-only', 'all', or 'off'".to_string(),
            );
        }
    };

    let mut bypass_routes = Vec::new();
    if let Some(vals) = params.get("bypass_routes") {
        for raw in vals {
            for item in raw.split(',') {
                let s = item.trim();
                if !s.is_empty() {
                    bypass_routes.push(s.to_string());
                }
            }
        }
    }

    let mut tun = TunSection::default();
    let tn = get("tun_name").trim();
    if !tn.is_empty() {
        tun.name = tn.to_string();
    }
    let tip = get("tun_ip").trim();
    if !tip.is_empty() {
        tun.ip = tip.to_string();
    }
    let tp = parse_optional_int(get("tun_prefix"), "tun_prefix")?;
    if tp > 0 && tp <= 32 {
        tun.prefix = tp as u8;
    }
    let mtu_raw = if !get("tun_mtu").trim().is_empty() {
        get("tun_mtu")
    } else {
        get("mtu")
    };
    let mtu_val = parse_optional_int(mtu_raw, "tun_mtu")?;
    if mtu_val > 0 {
        tun.mtu = mtu_val as usize;
    }

    Ok(TrayProfile {
        label: parsed.server_addr.clone(),
        uri: raw_uri.to_string(),
        server: parsed.server_addr,
        transport,
        debug,
        debug_listen,
        fragpoc_workers,
        fragpoc_down_window,
        fragpoc_secure,
        fragpoc_dial_concurrency,
        fragpoc_active_concurrency,
        fragpoc_dial_timeout_ms,
        fragpoc_open_interval_ms,
        fragpoc_target_cooldown_ms,
        fragpoc_target_cooldown_max_ms,
        fragpoc_min_attempt_ms,
        fragpoc_recovery_threshold,
        fragpoc_recovery_backoff_ms,
        fragpoc_udp_policy,
        min_transports: parsed.min_transports,
        max_transports: parsed.max_transports,
        sni: parsed.server_name,
        pubkey_hex: hex::encode(&parsed.public_key),
        shortid_hex: hex::encode(parsed.master_short_id),
        fp: parsed.fingerprint,
        bypass_routes,
        tun,
    })
}

fn parse_optional_bool(raw: &str, name: &str) -> Result<bool, String> {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "" => Ok(false),
        "1" | "t" | "true" => Ok(true),
        "0" | "f" | "false" => Ok(false),
        _ => Err(format!("config: '{name}' must be bool")),
    }
}

fn parse_optional_int(raw: &str, name: &str) -> Result<i32, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(0);
    }
    s.parse::<i32>()
        .map_err(|_| format!("config: '{name}' must be an integer"))
}
