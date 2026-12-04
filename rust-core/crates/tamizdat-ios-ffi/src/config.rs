//! Configuration parsing and validation for `tamizdat_ios_*`.
//!
//! Accepts either:
//! - A raw `tamizdat://` or `samizdat://` URI (or newline-separated primary/backup blob), OR
//! - A JSON object matching `TamizdatCore.h` (`TunnelStartConfig`).

use serde::Deserialize;
use tamizdat_core::configurl;

/// Active upstream carrier mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamMode {
    Main,
    Vks,
}

impl UpstreamMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "main" | "h2" => Some(Self::Main),
            "vks" | "whitelist" => Some(Self::Vks),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Vks => "vks",
        }
    }
}

/// Optional VKS transport configuration nested inside [`TunnelStartConfig`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct VksStartConfig {
    /// `"native"` (default) or `"olc"`.
    #[serde(default)]
    pub mode: String,
    /// Comma-separated `provider:room` ladder specs.
    #[serde(default)]
    pub specs: String,
    /// 16-hex master short ID used for wake beacons and native/OLC auth.
    #[serde(default)]
    pub short_id_hex: String,
    #[serde(default)]
    pub wake_dns: String,
    #[serde(default)]
    pub wake_zone: String,
    /// Loopback SOCKS5 port for OLC mode (`0` picks an ephemeral loopback port).
    #[serde(default)]
    pub listen_port: u16,
}

/// JSON configuration accepted by `tamizdat_ios_start_tunnel` and `tamizdat_ios_rewire`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TunnelStartConfig {
    #[serde(default)]
    pub config_url: String,
    #[serde(default)]
    pub upstream_mode: String,
    #[serde(default)]
    pub pool_variant: String,
    #[serde(default)]
    pub ping_url: String,
    #[serde(default)]
    pub tun_ip: String,
    #[serde(default)]
    pub tun_prefix: u8,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub vks: Option<VksStartConfig>,
}

/// Normalized, validated tunnel startup / rewire configuration.
#[derive(Debug, Clone)]
pub struct ParsedTunnelConfig {
    pub config_url: String,
    pub parsed_url: configurl::Config,
    pub upstream_mode: UpstreamMode,
    pub pool_variant: String,
    pub ping_url: Option<String>,
    pub tun_ip: String,
    pub tun_prefix: u8,
    pub fingerprint_override: Option<String>,
    pub vks: Option<VksStartConfig>,
}

/// Extracts the primary URI line from a potentially newline-separated primary/backup blob.
pub fn extract_primary_url(raw: &str) -> &str {
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return trimmed;
        }
    }
    raw.trim()
}

/// Validates a `tamizdat://` / `samizdat://` URL (or primary/backup multiline blob).
/// Returns `Ok(())` on success or a human-readable error message.
pub fn validate_config_blob(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty config URL".to_string());
    }
    let mut validated_any = false;
    for line in trimmed.lines() {
        let entry = line.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        configurl::parse(entry).map_err(|e| e.to_string())?;
        validated_any = true;
    }
    if !validated_any {
        return Err("empty config URL".to_string());
    }
    Ok(())
}

/// Parses either a raw `tamizdat://` URI or a JSON [`TunnelStartConfig`].
pub fn parse_start_config(raw: &str) -> Result<ParsedTunnelConfig, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty config_json".to_string());
    }

    let start_cfg: TunnelStartConfig = if trimmed.starts_with('{') {
        serde_json::from_str(trimmed).map_err(|e| format!("invalid config_json: {e}"))?
    } else {
        TunnelStartConfig {
            config_url: trimmed.to_string(),
            ..Default::default()
        }
    };

    let primary_url = extract_primary_url(&start_cfg.config_url);
    let parsed_url = configurl::parse(primary_url).map_err(|e| e.to_string())?;

    let upstream_mode = UpstreamMode::parse(&start_cfg.upstream_mode)
        .ok_or_else(|| format!("unknown upstream_mode {:?}", start_cfg.upstream_mode))?;

    let pool_variant = match start_cfg.pool_variant.trim().to_ascii_lowercase().as_str() {
        "" => "v1".to_string(),
        v @ ("v1" | "v2" | "v3") => v.to_string(),
        other => return Err(format!("unknown pool_variant {other:?}")),
    };

    let tun_ip = if start_cfg.tun_ip.trim().is_empty() {
        "198.18.0.1".to_string()
    } else {
        start_cfg.tun_ip.trim().to_string()
    };
    let tun_prefix = if start_cfg.tun_prefix == 0 {
        15
    } else {
        start_cfg.tun_prefix
    };

    let ping_url = {
        let p = start_cfg.ping_url.trim();
        if p.is_empty() {
            None
        } else {
            Some(p.to_string())
        }
    };

    let fingerprint_override = {
        let f = start_cfg.fingerprint.trim();
        if f.is_empty() {
            None
        } else {
            Some(f.to_string())
        }
    };

    Ok(ParsedTunnelConfig {
        config_url: primary_url.to_string(),
        parsed_url,
        upstream_mode,
        pool_variant,
        ping_url,
        tun_ip,
        tun_prefix,
        fingerprint_override,
        vks: start_cfg.vks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_URL: &str = "tamizdat://0102030405060708@1.2.3.4:443?pbk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&sni=example.com";

    #[test]
    fn validate_single_and_multiline_blobs() {
        assert!(validate_config_blob(SAMPLE_URL).is_ok());
        let multi = format!("{SAMPLE_URL}\n{SAMPLE_URL}");
        assert!(validate_config_blob(&multi).is_ok());
        assert!(validate_config_blob("").is_err());
        assert!(validate_config_blob("http://example.com").is_err());
    }

    #[test]
    fn parse_raw_url_and_json_config() {
        let raw = parse_start_config(SAMPLE_URL).expect("parse raw");
        assert_eq!(raw.upstream_mode, UpstreamMode::Main);
        assert_eq!(raw.pool_variant, "v1");
        assert_eq!(raw.tun_ip, "198.18.0.1");

        let json_cfg = serde_json::json!({
            "config_url": SAMPLE_URL,
            "upstream_mode": "vks",
            "pool_variant": "v2",
            "ping_url": "http://example.com/204",
            "fingerprint": "ios",
            "vks": {
                "mode": "native",
                "specs": "telemost:https://telemost.yandex.ru/j/123",
                "short_id_hex": "0102030405060708"
            }
        })
        .to_string();
        let parsed = parse_start_config(&json_cfg).expect("parse json");
        assert_eq!(parsed.upstream_mode, UpstreamMode::Vks);
        assert_eq!(parsed.pool_variant, "v2");
        assert_eq!(parsed.fingerprint_override.as_deref(), Some("ios"));
        assert!(parsed.vks.is_some());
    }
}
