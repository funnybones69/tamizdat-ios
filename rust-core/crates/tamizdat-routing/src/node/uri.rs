//! Canonical F-shape `tamizdat://` URI parser for `tamizdat-node`.
//!
//! Direct Rust port of Go `node/uri.go`.

use thiserror::Error;
use url::Url;

/// Parsed canonical F-shape `tamizdat://` profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub master_short_id: [u8; 8],
    pub primary_sni: String,
    pub pubkey: [u8; 32],
    pub host: String,
    pub port: u16,
    pub cover_traffic_targets: Vec<String>,
    pub label: String,
    pub pool_variant: String,
    pub min_transports: u32,
    pub max_transports: u32,
    pub rotation_overlap_allowance: u32,
    pub bytes_per_transport_soft_cap: i64,
}

impl Profile {
    /// Format `host:port` (bracketing IPv6 literals).
    pub fn server_addr(&self) -> String {
        join_host_port(&self.host, self.port)
    }
}

#[derive(Debug, Error)]
pub enum UriError {
    #[error("empty URI")]
    Empty,
    #[error("parse URI: {0}")]
    Parse(String),
    #[error("bad scheme {0:?}")]
    BadScheme(String),
    #[error("missing {0}")]
    Missing(&'static str),
    #[error("{0}")]
    Invalid(String),
}

/// Parse the canonical F-shape URI:
/// `tamizdat://<master_hex>@<host>:<port>?pbk=<hex>&sni=<hostname>[&cpool=<csv>]#<label>`
/// (also accepts `samizdat://` as a scheme alias).
pub fn parse_uri(raw: &str) -> Result<Profile, UriError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(UriError::Empty);
    }
    let u = Url::parse(raw).map_err(|e| UriError::Parse(e.to_string()))?;
    if u.scheme() != "tamizdat" && u.scheme() != "samizdat" {
        return Err(UriError::BadScheme(u.scheme().to_string()));
    }

    let master_hex = u.username();
    if master_hex.is_empty() {
        return Err(UriError::Missing("master shortID"));
    }
    let master_bytes = decode_fixed_hex(master_hex, 8, "master shortID")?;
    let mut master_short_id = [0u8; 8];
    master_short_id.copy_from_slice(&master_bytes);

    let authority = u
        .authority()
        .rsplit_once('@')
        .map(|(_, a)| a)
        .unwrap_or(u.authority());
    let (host, port) = split_host_port(authority)?;

    let raw_query = u.query().unwrap_or("");
    let params = parse_query_first_wins(raw_query)?;
    let get = |k: &str| params.get(k).map(String::as_str).unwrap_or("");

    let pub_bytes = decode_fixed_hex(get("pbk"), 32, "pbk")?;
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&pub_bytes);

    let primary_sni = get("sni").trim().to_string();
    if primary_sni.is_empty() {
        return Err(UriError::Missing("sni"));
    }

    let cover_traffic_targets = parse_cpool_raw(raw_query)?;

    let pool_variant = get("pool_variant").trim().to_string();
    if !pool_variant.is_empty()
        && pool_variant != "v1"
        && pool_variant != "v2"
        && pool_variant != "v3"
    {
        return Err(UriError::Invalid(format!(
            "pool_variant must be one of v1/v2/v3 (got {pool_variant:?})"
        )));
    }

    let min_transports = parse_opt_u32(get("min_transports"), "min_transports")?;
    let max_transports = parse_opt_u32(get("max_transports"), "max_transports")?;
    let rotation_overlap_allowance = parse_opt_u32(get("rotation_overlap"), "rotation_overlap")?;
    let bytes_per_transport_soft_cap =
        parse_opt_i64(get("bytes_per_transport"), "bytes_per_transport")?;

    if min_transports > 0 && max_transports > 0 && max_transports < min_transports {
        return Err(UriError::Invalid(format!(
            "max_transports ({max_transports}) below min_transports ({min_transports})"
        )));
    }

    let label = u
        .fragment()
        .map(|f| percent_decode(f, false))
        .transpose()?
        .unwrap_or_default();

    Ok(Profile {
        master_short_id,
        primary_sni,
        pubkey,
        host,
        port,
        cover_traffic_targets,
        label,
        pool_variant,
        min_transports,
        max_transports,
        rotation_overlap_allowance,
        bytes_per_transport_soft_cap,
    })
}

fn decode_fixed_hex(s: &str, want_len: usize, name: &'static str) -> Result<Vec<u8>, UriError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(UriError::Missing(name));
    }
    let bytes =
        hex::decode(s).map_err(|e| UriError::Invalid(format!("{name} must be hex: {e}")))?;
    if bytes.len() != want_len {
        return Err(UriError::Invalid(format!(
            "{name} must decode to {want_len} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn parse_opt_u32(s: &str, name: &str) -> Result<u32, UriError> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    let n: i64 = s
        .parse()
        .map_err(|e| UriError::Invalid(format!("{name}: {e}")))?;
    if n < 0 {
        return Err(UriError::Invalid(format!("{name}: must be >= 0 (got {n})")));
    }
    u32::try_from(n).map_err(|_| UriError::Invalid(format!("{name}: out of range ({n})")))
}

fn parse_opt_i64(s: &str, name: &str) -> Result<i64, UriError> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    let n: i64 = s
        .parse()
        .map_err(|e| UriError::Invalid(format!("{name}: {e}")))?;
    if n < 0 {
        return Err(UriError::Invalid(format!("{name}: must be >= 0 (got {n})")));
    }
    Ok(n)
}

pub(crate) fn split_host_port(authority: &str) -> Result<(String, u16), UriError> {
    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once("]:").ok_or_else(|| {
            UriError::Invalid(format!("server address must be host:port: {authority}"))
        })?
    } else {
        let (h, p) = authority.rsplit_once(':').ok_or_else(|| {
            UriError::Invalid(format!("server address must be host:port: {authority}"))
        })?;
        if h.contains(':') {
            return Err(UriError::Invalid(format!(
                "server address must be host:port: {authority}"
            )));
        }
        (h, p)
    };
    if host.is_empty() || port_str.is_empty() {
        return Err(UriError::Invalid(
            "server address must include host and port".into(),
        ));
    }
    let port = parse_port(port_str)?;
    Ok((host.to_string(), port))
}

pub(crate) fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_port(s: &str) -> Result<u16, UriError> {
    let p: u32 = s
        .parse()
        .map_err(|e| UriError::Invalid(format!("server port: {e}")))?;
    if !(1..=65535).contains(&p) {
        return Err(UriError::Invalid(format!("server port: out of range {p}")));
    }
    Ok(p as u16)
}

fn percent_decode(s: &str, plus_as_space: bool) -> Result<String, UriError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(UriError::Invalid(format!(
                    "invalid percent escape in {s:?}"
                )));
            }
            let hi = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| UriError::Invalid(format!("invalid percent escape in {s:?}")))?;
            out.push(hi);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn parse_query_first_wins(
    raw_query: &str,
) -> Result<std::collections::HashMap<String, String>, UriError> {
    let mut map = std::collections::HashMap::new();
    for pair in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(k, true)?;
        let val = percent_decode(v, true)?;
        map.entry(key).or_insert(val);
    }
    Ok(map)
}

fn parse_cpool_raw(raw_query: &str) -> Result<Vec<String>, UriError> {
    if raw_query.is_empty() {
        return Ok(Vec::new());
    }
    let mut raw_values = Vec::new();
    for part in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (k_raw, v_raw) = part.split_once('=').unwrap_or((part, ""));
        let key = percent_decode(k_raw, true)?;
        if key == "cpool" {
            raw_values.push(v_raw);
        }
    }
    if raw_values.is_empty() {
        return Ok(Vec::new());
    }
    if raw_values.len() > 1 {
        return Err(UriError::Invalid("cpool: duplicate parameter".into()));
    }
    let decoded = percent_decode(raw_values[0], true)?;
    if decoded.is_empty() {
        return Err(UriError::Invalid("cpool: empty value".into()));
    }
    if !decoded.is_ascii() {
        return Err(UriError::Invalid("cpool: non-ASCII byte".into()));
    }
    let parts: Vec<&str> = decoded.split(',').collect();
    if parts.len() > 32 {
        return Err(UriError::Invalid("cpool: too many entries".into()));
    }
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let entry = part.trim();
        if entry.is_empty() {
            return Err(UriError::Invalid("cpool: empty entry".into()));
        }
        let (host, port) = split_host_port(entry)
            .map_err(|e| UriError::Invalid(format!("cpool: {entry:?} is not host:port: {e}")))?;
        if host.is_empty() || port == 0 {
            return Err(UriError::Invalid("cpool: empty host".into()));
        }
        out.push(entry.to_string());
    }
    Ok(out)
}
