//! Parsing of `tamizdat://` and `samizdat://` client configuration URLs.
//!
//! 1:1 port of Go `internal/configurl.Parse` (see `URI-SCHEME.md`).

use std::collections::HashMap;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("empty config URL")]
    Empty,
    #[error("parse config URL: {0}")]
    Parse(String),
    #[error("unsupported config URL scheme {0:?} (want tamizdat:// or samizdat://)")]
    Scheme(String),
    #[error("config URL must include server host:port")]
    NoHost,
    #[error("config URL path must be empty or '/', got {0:?}")]
    BadPath(String),
    #[error("server address must be host:port: {0}")]
    NoPort(String),
    #[error("server address must include non-empty host and port")]
    EmptyHostPort,
    #[error("missing required {0} query parameter")]
    MissingParam(String),
    #[error("{0} must be hex: {1}")]
    BadHex(String, String),
    #[error("{0} must decode to {1} bytes, got {2}")]
    BadHexLen(String, usize, usize),
    #[error("missing required shortid (provide as ?shortid=, ?sid= or in URL userinfo)")]
    MissingShortId,
    #[error("{0} must be an integer: {1}")]
    BadInt(String, String),
    #[error("{0} must be non-negative, got {1}")]
    NegativeInt(String, i64),
    #[error("max_transports below min_transports")]
    MaxBelowMin,
}

/// Transport-neutral representation of a `tamizdat://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// `host:port` (IPv6 bracketed).
    pub server_addr: String,
    /// Legacy single SNI; first pool entry.
    pub server_name: String,
    /// Pool of SNIs from comma-separated `sni` query param.
    pub server_names: Vec<String>,
    /// 32-byte server public key (X25519).
    pub public_key: Vec<u8>,
    /// 8-byte master short ID.
    pub master_short_id: [u8; 8],
    /// Fingerprint mode; defaults to `"mix"`.
    pub fingerprint: String,
    pub min_transports: u32,
    pub max_transports: u32,
    /// SNI used for the very first transport when no bundle is cached.
    /// From `?bootstrap=<sni>`, falling back to the URI host literal.
    pub bootstrap_sni: String,
}

fn percent_decode_bytes(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_optional_non_negative_int(s: &str, name: &str) -> Result<u32, ConfigError> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    let v: i64 = s
        .parse()
        .map_err(|_| ConfigError::BadInt(name.to_string(), format!("{s}: invalid integer")))?;
    if v < 0 {
        return Err(ConfigError::NegativeInt(name.to_string(), v));
    }
    u32::try_from(v)
        .map_err(|_| ConfigError::BadInt(name.to_string(), format!("{s}: out of u32 range")))
}

fn decode_fixed_hex(s: &str, want_len: usize, name: &str) -> Result<Vec<u8>, ConfigError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(ConfigError::MissingParam(name.to_string()));
    }
    let bytes = hex::decode(s).map_err(|e| ConfigError::BadHex(name.to_string(), e.to_string()))?;
    if bytes.len() != want_len {
        return Err(ConfigError::BadHexLen(
            name.to_string(),
            want_len,
            bytes.len(),
        ));
    }
    Ok(bytes)
}

/// Split `host:port` matching Go `net.SplitHostPort` (including bracketed IPv6).
fn split_host_port(authority: &str) -> Result<(String, String), ConfigError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, port)) = rest.split_once("]:") else {
            return Err(ConfigError::NoPort(format!(
                "address {authority}: missing port in address"
            )));
        };
        return Ok((host.to_string(), port.to_string()));
    }
    let Some((host, port)) = authority.rsplit_once(':') else {
        return Err(ConfigError::NoPort(format!(
            "address {authority}: missing port in address"
        )));
    };
    if host.contains(':') {
        return Err(ConfigError::NoPort(format!(
            "address {authority}: too many colons in address"
        )));
    }
    Ok((host.to_string(), port.to_string()))
}

/// Format `host:port` matching Go `net.JoinHostPort`.
fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Parse a `tamizdat://` or `samizdat://` URL into a validated [`Config`].
pub fn parse(raw: &str) -> Result<Config, ConfigError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(ConfigError::Empty);
    }

    let u = Url::parse(raw).map_err(|e| ConfigError::Parse(e.to_string()))?;

    if u.scheme() != "tamizdat" && u.scheme() != "samizdat" {
        return Err(ConfigError::Scheme(u.scheme().to_string()));
    }
    if u.host_str().map(str::is_empty).unwrap_or(true) {
        return Err(ConfigError::NoHost);
    }
    let authority = u.authority();
    if authority.is_empty() {
        return Err(ConfigError::NoHost);
    }
    let authority = authority
        .rsplit_once('@')
        .map(|(_, a)| a)
        .unwrap_or(authority);

    if !u.path().is_empty() && u.path() != "/" {
        return Err(ConfigError::BadPath(u.path().to_string()));
    }

    let (host, port) = split_host_port(authority)?;
    if host.is_empty() || port.is_empty() {
        return Err(ConfigError::EmptyHostPort);
    }
    let server_addr = join_host_port(&host, &port);

    let query = u.query().unwrap_or("");
    let mut params: HashMap<String, String> = HashMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_bytes(raw_k, true);
        let val = percent_decode_bytes(raw_v, true);
        // Go `url.Values.Get` returns the first value for duplicate keys.
        params.entry(key).or_insert(val);
    }

    let get = |k: &str| params.get(k).map(String::as_str).unwrap_or("");

    let mut server_names = Vec::new();
    for part in get("sni").trim().split(',') {
        let part = part.trim();
        if !part.is_empty() {
            server_names.push(part.to_string());
        }
    }

    let bootstrap_param = get("bootstrap").trim();
    let bootstrap_sni = if bootstrap_param.is_empty() {
        host
    } else {
        bootstrap_param.to_string()
    };
    if server_names.is_empty() {
        server_names.push(bootstrap_sni.clone());
    }
    let server_name = server_names[0].clone();

    let pub_raw = get("pubkey");
    let pub_raw = if pub_raw.trim().is_empty() {
        get("pbk")
    } else {
        pub_raw
    };
    let public_key = decode_fixed_hex(pub_raw, 32, "pubkey/pbk")?;

    let mut short_id_owned: Option<String> = None;
    let mut short_id_str = get("shortid").trim();
    if short_id_str.is_empty() {
        short_id_str = get("sid").trim();
    }
    if short_id_str.is_empty() && !u.username().is_empty() {
        let decoded = percent_decode_bytes(u.username(), false);
        let trimmed = decoded.trim().to_string();
        if !trimmed.is_empty() {
            short_id_owned = Some(trimmed);
        }
    }
    let short_id_str = short_id_owned.as_deref().unwrap_or(short_id_str);
    if short_id_str.is_empty() {
        return Err(ConfigError::MissingShortId);
    }
    let sid_bytes = decode_fixed_hex(short_id_str, 8, "shortid")?;
    let mut master_short_id = [0u8; 8];
    master_short_id.copy_from_slice(&sid_bytes);

    let fp = get("fp").trim();
    let fingerprint = if fp.is_empty() {
        "mix".to_string()
    } else {
        fp.to_string()
    };

    let min_transports = parse_optional_non_negative_int(get("min_transports"), "min_transports")?;
    let max_transports = parse_optional_non_negative_int(get("max_transports"), "max_transports")?;
    if min_transports > 0 && max_transports > 0 && max_transports < min_transports {
        return Err(ConfigError::MaxBelowMin);
    }

    Ok(Config {
        server_addr,
        server_name,
        server_names,
        public_key,
        master_short_id,
        fingerprint,
        min_transports,
        max_transports,
        bootstrap_sni,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBKEY: &str = "1ecb6d89948bda812bcbd56eff43bd63f94d2a2a32c3d52ebfee0010e4634363";
    const SID: &str = "d1b122782219759f";

    fn url(extra: &str) -> String {
        format!("tamizdat://example.com:443/?pubkey={PUBKEY}&shortid={SID}{extra}")
    }

    #[test]
    fn parse_legacy_fields() {
        let cfg = parse(&format!(
            "tamizdat://llm2.detectqq.dpdns.org:8443/?sni=ok.ru&pubkey={PUBKEY}&shortid={SID}&fp=chrome"
        ))
        .unwrap();
        assert_eq!(cfg.server_addr, "llm2.detectqq.dpdns.org:8443");
        assert_eq!(cfg.server_name, "ok.ru");
        assert_eq!(cfg.public_key.len(), 32);
        assert_eq!(
            cfg.master_short_id,
            [0xd1, 0xb1, 0x22, 0x78, 0x22, 0x19, 0x75, 0x9f]
        );
        assert_eq!(cfg.fingerprint, "chrome");
    }

    #[test]
    fn parse_ipv6_host_port_properly() {
        let raw = format!("tamizdat://[2001:db8::1]:8443/?pubkey={PUBKEY}&shortid={SID}");
        let cfg = parse(&raw).unwrap();
        assert_eq!(cfg.server_addr, "[2001:db8::1]:8443");
        assert_eq!(cfg.bootstrap_sni, "2001:db8::1");
    }

    #[test]
    fn fingerprint_defaults_to_mix() {
        assert_eq!(parse(&url("")).unwrap().fingerprint, "mix");
    }

    #[test]
    fn clean_uri_uses_host_as_bootstrap_and_server_name() {
        let cfg = parse(&url("")).unwrap();
        assert_eq!(cfg.bootstrap_sni, "example.com");
        assert_eq!(cfg.server_name, "example.com");
    }

    #[test]
    fn explicit_bootstrap_overrides_host() {
        let cfg = parse(&url("&bootstrap=ya.ru")).unwrap();
        assert_eq!(cfg.bootstrap_sni, "ya.ru");
        assert_eq!(cfg.server_name, "ya.ru");
    }

    #[test]
    fn sni_pool_keeps_order_and_bootstrap_is_independent() {
        let cfg = parse(&url(
            "&sni=one.example,%20two.example&bootstrap=bootstrap.example",
        ))
        .unwrap();
        assert_eq!(cfg.server_names, ["one.example", "two.example"]);
        assert_eq!(cfg.server_name, "one.example");
        assert_eq!(cfg.bootstrap_sni, "bootstrap.example");
    }

    #[test]
    fn transport_bounds_roundtrip_and_reject_inversion() {
        let cfg = parse(&url("&min_transports=4&max_transports=4")).unwrap();
        assert_eq!((cfg.min_transports, cfg.max_transports), (4, 4));
        assert!(parse(&url("&min_transports=4&max_transports=2")).is_err());
    }

    #[test]
    fn missing_port_is_rejected() {
        let raw = format!("tamizdat://example.com/?pubkey={PUBKEY}&shortid={SID}");
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn legacy_pbk_and_userinfo_shortid_are_accepted() {
        let raw = format!("samizdat://{SID}@example.com:443/?sni=ok.ru&pbk={PUBKEY}&fp=chrome");
        let cfg = parse(&raw).unwrap();
        assert_eq!(cfg.server_addr, "example.com:443");
        assert_eq!(cfg.public_key.len(), 32);
        assert_eq!(
            cfg.master_short_id,
            [0xd1, 0xb1, 0x22, 0x78, 0x22, 0x19, 0x75, 0x9f]
        );
    }

    #[test]
    fn query_decodes_plus_keys_userinfo_and_keeps_first_duplicate() {
        let raw = format!(
            "tamizdat://%641b122782219759f@example.com:443/?%73ni=first.example,+second.example&sni=ignored.example&pubkey={PUBKEY}&fp=chrome&fp=firefox"
        );
        let cfg = parse(&raw).unwrap();
        assert_eq!(cfg.server_names, ["first.example", "second.example"]);
        assert_eq!(cfg.fingerprint, "chrome");
        assert_eq!(
            cfg.master_short_id,
            [0xd1, 0xb1, 0x22, 0x78, 0x22, 0x19, 0x75, 0x9f]
        );
    }
}
