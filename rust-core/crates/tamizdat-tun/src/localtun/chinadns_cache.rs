//! ChinaDNS-NG binary cache validation, fingerprinting, and replay warm-up.
//!
//! 1:1 port of Go `internal/localtun/chinadns_cache_linux.go` (kept portable so
//! binary cache parsing and replay unit tests run on both Windows and Linux).

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::dns_forwarder::managed_dns_upstream_semantics;
use super::policy::normalize_ingress_domain;

pub const CHINA_DNS_CACHE_HEADER_LEN: usize = 24;
pub const CHINA_DNS_MESSAGE_HEADER_LEN: usize = 12;
pub const MANAGED_DNS_CACHE_SCHEMA: &str = "tamizdat-chinadns-cache-v1";
pub const MANAGED_DNS_CACHE_MAX_ENTRIES: usize = 10_000;
pub const MANAGED_DNS_CACHE_REPLAY_LIMIT: Duration = Duration::from_secs(10);
pub const MANAGED_DNS_CACHE_WORKERS: usize = 16;

static MANAGED_DNS_QUERY_ID: AtomicU32 = AtomicU32::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChinaDnsCacheQuery {
    pub name: String,
    pub qtype: u16,
}

/// SHA-256 cache fingerprint covering resolver-answer semantics only.
pub fn managed_dns_cache_fingerprint(upstreams: &[String]) -> String {
    let semantics = managed_dns_upstream_semantics(upstreams);
    let material = [
        MANAGED_DNS_CACHE_SCHEMA.to_string(),
        format!("china-dns={semantics}"),
        format!("trust-dns={semantics}"),
        "default-tag=chn".to_string(),
        "cache-stale=0".to_string(),
    ]
    .join("\n");
    let mut h = Sha256::new();
    h.update(material.as_bytes());
    hex::encode(h.finalize())
}

/// Validates and loads the binary ChinaDNS cache file, resetting invalid/truncated
/// cache files rather than feeding malformed native headers to `chinadns-ng`.
pub fn prepare_china_dns_cache(
    cache_path: &Path,
    meta_path: &Path,
    fingerprint: &str,
    now: SystemTime,
) -> Result<Vec<ChinaDnsCacheQuery>, String> {
    if let Some(parent) = cache_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create ChinaDNS cache directory: {e}"))?;
    }
    let meta = match fs::read_to_string(meta_path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("read ChinaDNS cache metadata: {e}")),
    };
    if meta.trim() != fingerprint {
        if let Err(e) = fs::remove_file(cache_path) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(format!("invalidate ChinaDNS cache: {e}"));
            }
        }
        write_atomic(meta_path, format!("{fingerprint}\n").as_bytes())
            .map_err(|e| format!("write ChinaDNS cache metadata: {e}"))?;
    }

    let _file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(cache_path)
        .map_err(|e| format!("open ChinaDNS cache: {e}"))?;

    let data = fs::read(cache_path).map_err(|e| format!("read ChinaDNS cache: {e}"))?;
    match parse_china_dns_cache(&data, now) {
        Ok(queries) => Ok(queries),
        Err(parse_err) => {
            fs::write(cache_path, []).map_err(|e| {
                format!("parse ChinaDNS cache: {parse_err}; reset ChinaDNS cache: {e}")
            })?;
            tracing::warn!("reset invalid ChinaDNS cache: {parse_err}");
            Ok(Vec::new())
        }
    }
}

/// Parse native `CacheMsg` records from a ChinaDNS-NG cache file and extract
/// non-expired `A` (1) and `AAAA` (28) queries sorted deterministically.
pub fn parse_china_dns_cache(
    data: &[u8],
    now: SystemTime,
) -> Result<Vec<ChinaDnsCacheQuery>, String> {
    let mut seen = HashSet::new();
    let now_unix = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let mut offset = 0usize;
    let mut entries = 0usize;

    while offset < data.len() {
        if entries >= MANAGED_DNS_CACHE_MAX_ENTRIES {
            return Err(format!(
                "ChinaDNS cache exceeds {MANAGED_DNS_CACHE_MAX_ENTRIES} entries"
            ));
        }
        if data.len() - offset < CHINA_DNS_CACHE_HEADER_LEN {
            return Err(format!("truncated ChinaDNS cache header at byte {offset}"));
        }
        let header = &data[offset..offset + CHINA_DNS_CACHE_HEADER_LEN];
        let updated_at = u64::from_ne_bytes(header[0..8].try_into().expect("8 bytes")) as i64;
        let ttl = i32::from_ne_bytes(header[12..16].try_into().expect("4 bytes")) as i64;
        let msg_len = u16::from_ne_bytes(header[20..22].try_into().expect("2 bytes")) as usize;
        let qname_len = header[22] as usize;

        if msg_len < CHINA_DNS_MESSAGE_HEADER_LEN + qname_len + 4
            || qname_len < 2
            || msg_len > 65_535
        {
            return Err(format!(
                "invalid ChinaDNS cache lengths at byte {offset}: msg={msg_len} qname={qname_len}"
            ));
        }
        let start = offset + CHINA_DNS_CACHE_HEADER_LEN;
        let end = start + msg_len;
        if end > data.len() {
            return Err(format!("truncated ChinaDNS cache message at byte {offset}"));
        }
        let msg = &data[start..end];
        let qname_end = CHINA_DNS_MESSAGE_HEADER_LEN + qname_len;
        let name = decode_dns_qname(&msg[CHINA_DNS_MESSAGE_HEADER_LEN..qname_end])
            .map_err(|e| format!("decode ChinaDNS cache qname at byte {offset}: {e}"))?;
        let qtype = u16::from_be_bytes([msg[qname_end], msg[qname_end + 1]]);

        let elapsed = if now_unix > updated_at {
            now_unix - updated_at
        } else {
            0
        };
        if ttl - elapsed > 0 && (qtype == 1 || qtype == 28) {
            seen.insert(ChinaDnsCacheQuery { name, qtype });
        }
        offset = end;
        entries += 1;
    }

    let mut queries: Vec<ChinaDnsCacheQuery> = seen.into_iter().collect();
    queries.sort();
    Ok(queries)
}

/// Decode wire-format DNS QNAME preserving original wire case.
pub fn decode_dns_qname(wire: &[u8]) -> Result<String, String> {
    let mut labels = Vec::with_capacity(4);
    let mut offset = 0usize;
    while offset < wire.len() {
        let len = wire[offset] as usize;
        offset += 1;
        if len == 0 {
            if offset != wire.len() || labels.is_empty() {
                return Err("invalid terminal label".to_string());
            }
            let name = labels.join(".");
            if normalize_ingress_domain(&name).is_empty() {
                return Err("invalid domain name".to_string());
            }
            return Ok(name);
        }
        if len > 63 || (len & 0xc0) != 0 || offset + len > wire.len() {
            return Err("invalid DNS label".to_string());
        }
        let label = std::str::from_utf8(&wire[offset..offset + len])
            .map_err(|_| "invalid UTF-8 in DNS label".to_string())?;
        labels.push(label.to_string());
        offset += len;
    }
    Err("unterminated DNS name".to_string())
}

/// Build a standard UDP DNS question packet for cache warm-up replay.
pub fn build_dns_question(query: &ChinaDnsCacheQuery) -> Result<(Vec<u8>, u16), String> {
    let name = query.name.trim().trim_end_matches('.');
    if normalize_ingress_domain(name).is_empty() || (query.qtype != 1 && query.qtype != 28) {
        return Err("invalid ChinaDNS cache question".to_string());
    }
    let id = MANAGED_DNS_QUERY_ID.fetch_add(1, Ordering::Relaxed) as u16;
    let mut packet = vec![0u8; CHINA_DNS_MESSAGE_HEADER_LEN];
    packet[0..2].copy_from_slice(&id.to_be_bytes());
    packet[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    packet[4..6].copy_from_slice(&1u16.to_be_bytes());
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid DNS label".to_string());
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&query.qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    Ok((packet, id))
}

/// Replay cached DNS questions against a local managed DNS listener so its nft
/// sets repopulate immediately after restart.
pub async fn warm_managed_dns_cache(
    port: u16,
    queries: &[ChinaDnsCacheQuery],
) -> Result<(), String> {
    if queries.is_empty() {
        return Ok(());
    }
    let target = format!("127.0.0.1:{port}");
    let run = async {
        for q in queries {
            let (pkt, id) = match build_dns_question(q) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let _ = query_once(&target, &pkt, id).await;
        }
    };
    timeout(MANAGED_DNS_CACHE_REPLAY_LIMIT, run)
        .await
        .map_err(|_| {
            format!(
                "cache replay timed out after {:?}",
                MANAGED_DNS_CACHE_REPLAY_LIMIT
            )
        })
}

async fn query_once(target: &str, packet: &[u8], id: u16) -> io::Result<()> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    sock.connect(target).await?;
    sock.send(packet).await?;
    let mut reply = vec![0u8; 4096];
    let n = timeout(Duration::from_secs(2), sock.recv(&mut reply))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "replay recv timeout"))??;
    if n < CHINA_DNS_MESSAGE_HEADER_LEN
        || u16::from_be_bytes([reply[0], reply[1]]) != id
        || (reply[2] & 0x80) == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ChinaDNS cache replay response",
        ));
    }
    Ok(())
}

pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)
}
