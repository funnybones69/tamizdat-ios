//! Deterministic fake-IPv4 allocation table (FNV-1a 64-bit) with crash-safe
//! durable persistence and an async UDP/TCP local DNS responder.
//!
//! 1:1 port of Go `internal/fakeip`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const STATE_VERSION: u32 = 2;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Error)]
pub enum FakeIpError {
    #[error("invalid IPv4 pool {0}")]
    InvalidPool(String),
    #[error("empty domain")]
    EmptyDomain,
    #[error("fake-IP pool exhausted")]
    PoolExhausted,
    #[error("table is closed")]
    Closed,
    #[error("no store path configured")]
    NoStorePath,
    #[error("store file does not exist")]
    NotExist,
    #[error("store pool does not match table pool")]
    PoolMismatch,
    #[error("store file corrupt: {0}")]
    Corrupt(String),
    #[error("persistence: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone, Debug)]
struct Entry {
    domain: String,
    addr: Ipv4Addr,
    expires_unix: u64,
    revision: u64,
}

#[derive(Serialize)]
struct EntryWireOut<'a> {
    domain: &'a str,
    addr: Ipv4Addr,
    expires: String,
}

#[derive(Deserialize)]
struct EntryWireIn {
    domain: String,
    addr: Ipv4Addr,
    #[serde(default)]
    expires: Option<String>,
    #[serde(default)]
    expires_unix: Option<u64>,
}

impl Serialize for Entry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let ts = i64::try_from(self.expires_unix).unwrap_or(0);
        let dt = OffsetDateTime::from_unix_timestamp(ts).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let expires = dt.format(&Rfc3339).map_err(serde::ser::Error::custom)?;
        EntryWireOut {
            domain: &self.domain,
            addr: self.addr,
            expires,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = EntryWireIn::deserialize(deserializer)?;
        let expires_unix = if let Some(s) = raw.expires.as_deref().filter(|s| !s.is_empty()) {
            let dt = OffsetDateTime::parse(s, &Rfc3339).map_err(serde::de::Error::custom)?;
            u64::try_from(dt.unix_timestamp()).unwrap_or(0)
        } else {
            raw.expires_unix.unwrap_or(0)
        };
        Ok(Self {
            domain: raw.domain,
            addr: raw.addr,
            expires_unix,
            revision: 0,
        })
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Persisted {
    version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pool: String,
    entries: Vec<Entry>,
}

struct State {
    by_domain: HashMap<String, Entry>,
    by_addr: HashMap<Ipv4Addr, String>,
    persistence: Option<PathBuf>,
    closed: bool,
    last_save_at: Option<SystemTime>,
    last_save_err: Option<String>,
}

/// Stable fake-IPv4 table. Leases are never reclaimed by TTL (TTL is metadata
/// only, matching Go `internal/fakeip`).
pub struct Table {
    pool: Ipv4Addr,
    prefix: u8,
    base: u32,
    size: u64,
    ttl: Duration,
    state: Mutex<State>,
    save_mu: Mutex<()>,
    revision: AtomicU64,
    durable_revision: AtomicU64,
}

impl Table {
    /// Construct a table from a valid masked IPv4 CIDR `pool/prefix`.
    pub fn new(pool: Ipv4Addr, prefix: u8, ttl: Duration) -> Result<Self, FakeIpError> {
        if prefix > 32 {
            return Err(FakeIpError::InvalidPool(format!("{pool}/{prefix}")));
        }
        let raw = u32::from(pool);
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        if raw & mask != raw {
            return Err(FakeIpError::InvalidPool(format!("{pool}/{prefix}")));
        }
        let host_bits = 32 - prefix as u32;
        let total = 1u64 << host_bits;
        let (base, size) = if total > 2 {
            (raw.wrapping_add(1), total - 2)
        } else {
            (raw, total)
        };
        Ok(Self {
            pool: Ipv4Addr::from(raw & mask),
            prefix,
            base,
            size,
            ttl: if ttl.is_zero() {
                Duration::from_secs(1)
            } else {
                ttl
            },
            state: Mutex::new(State {
                by_domain: HashMap::new(),
                by_addr: HashMap::new(),
                persistence: None,
                closed: false,
                last_save_at: None,
                last_save_err: None,
            }),
            save_mu: Mutex::new(()),
            revision: AtomicU64::new(0),
            durable_revision: AtomicU64::new(0),
        })
    }

    pub fn pool(&self) -> (Ipv4Addr, u8) {
        (self.pool, self.prefix)
    }

    pub fn pool_string(&self) -> String {
        format!("{}/{}", self.pool, self.prefix)
    }

    pub fn size(&self) -> (usize, usize) {
        let s = self.state.lock().unwrap();
        (s.by_domain.len(), self.size as usize)
    }

    pub fn set_persistence(&self, path: impl Into<PathBuf>) {
        let p = path.into();
        let mut s = self.state.lock().unwrap();
        if p.as_os_str().is_empty() {
            s.persistence = None;
        } else {
            s.persistence = Some(p);
        }
    }

    pub fn store_path(&self) -> Option<PathBuf> {
        self.state.lock().unwrap().persistence.clone()
    }

    pub fn pending(&self) -> u64 {
        self.revision
            .load(Ordering::Acquire)
            .saturating_sub(self.durable_revision.load(Ordering::Acquire))
    }

    pub fn last_save(&self) -> (Option<SystemTime>, Option<String>) {
        let s = self.state.lock().unwrap();
        (s.last_save_at, s.last_save_err.clone())
    }

    /// Deterministically allocate or return the existing fake IPv4 for `domain`.
    /// When persistence is configured, waits for durable publication before returning.
    pub fn allocate(&self, domain: &str) -> Result<Ipv4Addr, FakeIpError> {
        let key = normalize(domain);
        if key.is_empty() {
            return Err(FakeIpError::EmptyDomain);
        }
        let (addr, entry_rev, path) = {
            let mut s = self.state.lock().unwrap();
            if s.closed {
                return Err(FakeIpError::Closed);
            }
            if let Some(e) = s.by_domain.get(&key) {
                (e.addr, e.revision, s.persistence.clone())
            } else {
                let start = fnv1a_64(&key) % self.size;
                let mut found = None;
                for i in 0..self.size {
                    let offset = ((start + i) % self.size) as u32;
                    let addr = Ipv4Addr::from(self.base.wrapping_add(offset));
                    if !s.by_addr.contains_key(&addr) {
                        let rev = self.revision.fetch_add(1, Ordering::AcqRel) + 1;
                        let entry = Entry {
                            domain: key.clone(),
                            addr,
                            expires_unix: now_unix() + self.ttl.as_secs(),
                            revision: rev,
                        };
                        s.by_domain.insert(key.clone(), entry);
                        s.by_addr.insert(addr, key.clone());
                        found = Some((addr, rev));
                        break;
                    }
                }
                let (addr, rev) = found.ok_or(FakeIpError::PoolExhausted)?;
                (addr, rev, s.persistence.clone())
            }
        };
        if let Some(path) = path {
            self.commit_revision(&path, entry_rev, false)?;
        }
        Ok(addr)
    }

    pub fn lookup(&self, addr: Ipv4Addr) -> Option<String> {
        self.state.lock().unwrap().by_addr.get(&addr).cloned()
    }

    pub fn flush(&self) {
        let mut s = self.state.lock().unwrap();
        s.by_domain.clear();
        s.by_addr.clear();
    }

    /// Reject future allocations and join any in-flight durable snapshot writer.
    pub fn close(&self) {
        self.state.lock().unwrap().closed = true;
        let _guard = self.save_mu.lock().unwrap();
    }

    /// Force an explicit durable snapshot to `path`.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), FakeIpError> {
        let p = path.as_ref();
        if p.as_os_str().is_empty() {
            return Err(FakeIpError::NoStorePath);
        }
        self.commit_revision(p, 0, true)
    }

    /// Load a previously saved v1 or v2 snapshot into the table.
    pub fn load(&self, path: impl AsRef<Path>) -> Result<(), FakeIpError> {
        let bytes = fs::read(path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                FakeIpError::NotExist
            } else {
                e.into()
            }
        })?;
        let top: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| FakeIpError::Corrupt(e.to_string()))?;
        let Some(obj) = top.as_object() else {
            return Err(FakeIpError::Corrupt("store is not a JSON object".into()));
        };
        if !obj.get("entries").is_some_and(serde_json::Value::is_array) {
            return Err(FakeIpError::Corrupt("missing entries array".into()));
        }

        let persisted: Persisted =
            serde_json::from_slice(&bytes).map_err(|e| FakeIpError::Corrupt(e.to_string()))?;
        if persisted.version > STATE_VERSION {
            return Err(FakeIpError::Corrupt(format!(
                "store version {} newer than supported {STATE_VERSION}",
                persisted.version
            )));
        }
        if persisted.version >= STATE_VERSION {
            if persisted.pool.is_empty() {
                return Err(FakeIpError::Corrupt(
                    "v2 store without pool identity".into(),
                ));
            }
            if persisted.pool != self.pool_string() {
                return Err(FakeIpError::PoolMismatch);
            }
        }
        validate_snapshot(&persisted)?;

        let total_entries = persisted.entries.len();
        let mut s = self.state.lock().unwrap();
        let mut loaded = 0usize;
        for mut e in persisted.entries {
            if e.domain.is_empty()
                || !self.contains(e.addr)
                || s.by_domain.contains_key(&e.domain)
                || s.by_addr.contains_key(&e.addr)
            {
                continue;
            }
            e.revision = self.revision.fetch_add(1, Ordering::AcqRel) + 1;
            s.by_addr.insert(e.addr, e.domain.clone());
            s.by_domain.insert(e.domain.clone(), e);
            loaded += 1;
        }
        if loaded == 0 && total_entries > 0 {
            return Err(FakeIpError::Corrupt(format!(
                "no usable entries for pool {}",
                self.pool_string()
            )));
        }
        Ok(())
    }

    fn commit_revision(&self, path: &Path, want: u64, force: bool) -> Result<(), FakeIpError> {
        let _save_guard = self.save_mu.lock().unwrap();
        let (snapshot, rev) = {
            let s = self.state.lock().unwrap();
            if s.closed {
                return Err(FakeIpError::Closed);
            }
            if !force
                && self.durable_revision.load(Ordering::Acquire) >= want
                && s.last_save_at.is_some()
            {
                return Ok(());
            }
            let rev = self.revision.load(Ordering::Acquire);
            (
                Persisted {
                    version: STATE_VERSION,
                    pool: self.pool_string(),
                    entries: s.by_domain.values().cloned().collect(),
                },
                rev,
            )
        };
        validate_snapshot(&snapshot)?;
        let bytes = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| FakeIpError::Corrupt(e.to_string()))?;

        match self.durable_publish(path, &bytes) {
            Ok(()) => {
                let mut s = self.state.lock().unwrap();
                s.last_save_at = Some(SystemTime::now());
                s.last_save_err = None;
                self.durable_revision.store(rev, Ordering::Release);
                Ok(())
            }
            Err(err) => {
                let mut s = self.state.lock().unwrap();
                s.last_save_at = None;
                s.last_save_err = Some(err.to_string());
                Err(err)
            }
        }
    }

    fn durable_publish(&self, path: &Path, blob: &[u8]) -> Result<(), FakeIpError> {
        let marker = append_suffix(path, ".initialized");
        if !marker.exists() {
            let body = format!("{}\n", self.pool_string());
            write_atomic_unique(&marker, body.as_bytes())?;
        }
        write_atomic_unique(path, blob)?;
        let published = fs::read(path)?;
        let backup = append_suffix(path, ".bak");
        write_atomic_unique(&backup, &published)?;
        Ok(())
    }

    fn contains(&self, addr: Ipv4Addr) -> bool {
        let raw = u32::from(addr) as u64;
        let base = self.base as u64;
        raw >= base && raw < base + self.size
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        if let Ok(mut s) = self.state.lock() {
            s.closed = true;
        }
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn write_atomic_unique(path: &Path, blob: &[u8]) -> io::Result<()> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = append_suffix(path, &format!(".tmp-{}-{seq}", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(blob)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn validate_snapshot(state: &Persisted) -> Result<(), FakeIpError> {
    let mut seen_domain = HashSet::with_capacity(state.entries.len());
    let mut seen_addr = HashSet::with_capacity(state.entries.len());
    for e in &state.entries {
        if e.domain.is_empty() {
            return Err(FakeIpError::Corrupt("entry without domain".into()));
        }
        if !seen_domain.insert(e.domain.as_str()) {
            return Err(FakeIpError::Corrupt(format!(
                "duplicate domain {:?}",
                e.domain
            )));
        }
        if !seen_addr.insert(e.addr) {
            return Err(FakeIpError::Corrupt(format!(
                "duplicate address {}",
                e.addr
            )));
        }
    }
    Ok(())
}

fn normalize(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// FNV-1a 64-bit hash matching Go `hash/fnv.New64a()`.
fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// DNS query types handled by the fake-IP policy plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsType {
    A,
    Aaaa,
    Https,
    Svcb,
    Other(u16),
}

impl DnsType {
    fn from_wire(value: u16) -> Self {
        match value {
            1 => Self::A,
            28 => Self::Aaaa,
            65 => Self::Https,
            64 => Self::Svcb,
            other => Self::Other(other),
        }
    }
}

/// Parse one DNS query and synthesize a local fake-IP answer when `matches`
/// returns `true`. Matched `A` queries receive a durable fake IPv4; matched
/// `AAAA`/`HTTPS`/`SVCB` receive an empty NOERROR to suppress direct hints.
pub fn answer_query<F>(table: &Table, query: &[u8], mut matches: F) -> Option<Vec<u8>>
where
    F: FnMut(&str) -> bool,
{
    if query.len() < 12 {
        return None;
    }
    let (name, end) = parse_qname(query, 12)?;
    if end + 4 > query.len() {
        return None;
    }
    let qtype = DnsType::from_wire(u16::from_be_bytes([query[end], query[end + 1]]));
    let qclass = u16::from_be_bytes([query[end + 2], query[end + 3]]);
    if qclass != 1 {
        return None;
    }
    if !matches(&name) {
        return None;
    }

    // Go `internal/fakeip/responder.go`: only A gets a fake-IP answer, and only
    // AAAA/HTTPS/SVCB get empty NOERROR (suppressing direct IPv6/HTTP3 hints).
    // All other RR types (MX, TXT, SRV, CNAME, SOA, ...) return None so the
    // responder forwards them verbatim to upstream DNS.
    let is_a = match qtype {
        DnsType::A => true,
        DnsType::Aaaa | DnsType::Https | DnsType::Svcb => false,
        DnsType::Other(_) => return None,
    };

    let mut out = Vec::with_capacity(query.len() + 16);
    out.extend_from_slice(&query[..2]);
    let flags = u16::from_be_bytes([query[2], query[3]]) | 0x8000 | 0x0080;
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(u16::from(is_a)).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..end + 4]);

    if is_a {
        let addr = match table.allocate(&name) {
            Ok(addr) => addr,
            Err(_) => return Some(servfail(query)),
        };
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&addr.octets());
    }
    Some(out)
}

fn parse_qname(packet: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        let len = *packet.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            return Some((normalize(&labels.join(".")), pos));
        }
        if len & 0xc0 != 0 || len > 63 || pos.checked_add(len)? > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        labels.push(label.to_string());
        pos += len;
        if labels.len() > 127 {
            return None;
        }
    }
}

/// Async local DNS responder over caller-supplied UDP/TCP listeners.
pub struct DnsResponder {
    table: Arc<Table>,
    upstream: String,
    idle_timeout: Duration,
}

impl DnsResponder {
    pub fn new(table: Arc<Table>, upstream: impl Into<String>) -> Self {
        Self {
            table,
            upstream: upstream.into(),
            idle_timeout: Duration::from_secs(5),
        }
    }

    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    pub async fn serve_udp<F>(&self, socket: UdpSocket, matches: Arc<F>) -> io::Result<()>
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        let socket = Arc::new(socket);
        let mut buf = vec![0u8; 65_535];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await?;
            let query = buf[..n].to_vec();
            let socket = socket.clone();
            let table = self.table.clone();
            let upstream = self.upstream.clone();
            let idle = self.idle_timeout;
            let matches = matches.clone();
            tokio::spawn(async move {
                let response = answer_or_forward(&table, &upstream, idle, &query, &*matches).await;
                if !response.is_empty() {
                    let _ = socket.send_to(&response, peer).await;
                }
            });
        }
    }

    pub async fn serve_tcp<F>(&self, listener: TcpListener, matches: Arc<F>) -> io::Result<()>
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        loop {
            let (stream, _) = listener.accept().await?;
            let table = self.table.clone();
            let upstream = self.upstream.clone();
            let idle = self.idle_timeout;
            let matches = matches.clone();
            tokio::spawn(async move {
                let _ = serve_tcp_connection(stream, table, upstream, idle, matches).await;
            });
        }
    }
}

async fn answer_or_forward<F>(
    table: &Table,
    upstream: &str,
    idle: Duration,
    query: &[u8],
    matches: &F,
) -> Vec<u8>
where
    F: Fn(&str) -> bool,
{
    if let Some(response) = answer_query(table, query, |d| matches(d)) {
        return response;
    }
    forward_udp(upstream, query, idle)
        .await
        .unwrap_or_else(|_| servfail(query))
}

async fn serve_tcp_connection<F>(
    mut stream: TcpStream,
    table: Arc<Table>,
    upstream: String,
    idle: Duration,
    matches: Arc<F>,
) -> io::Result<()>
where
    F: Fn(&str) -> bool + Send + Sync + 'static,
{
    loop {
        let mut len = [0u8; 2];
        timeout(idle, stream.read_exact(&mut len))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP idle timeout"))??;
        let size = u16::from_be_bytes(len) as usize;
        if size == 0 {
            return Ok(());
        }
        let mut query = vec![0u8; size];
        timeout(idle, stream.read_exact(&mut query))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP query timeout"))??;
        let response = answer_or_forward(&table, &upstream, idle, &query, &*matches).await;
        if response.len() > u16::MAX as usize {
            return Ok(());
        }
        stream
            .write_all(&(response.len() as u16).to_be_bytes())
            .await?;
        stream.write_all(&response).await?;
    }
}

async fn forward_udp(upstream: &str, query: &[u8], wait: Duration) -> io::Result<Vec<u8>> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.send_to(query, upstream).await?;
    let mut response = vec![0u8; 65_535];
    let (n, _) = timeout(wait, socket.recv_from(&mut response))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS upstream timeout"))??;
    Ok(response[..n].to_vec())
}

fn servfail(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let mut response = query.to_vec();
    let flags = u16::from_be_bytes([response[2], response[3]]) | 0x8000 | 0x0080 | 0x0002;
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    response[6..12].fill(0);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> Table {
        Table::new(Ipv4Addr::new(198, 18, 0, 0), 24, Duration::from_secs(60)).unwrap()
    }

    #[test]
    fn deterministic_fnv64_and_normalized() {
        let t = table();
        let a = t.allocate("Example.COM.").unwrap();
        assert_eq!(Some("example.com".into()), t.lookup(a));
        assert_eq!(a, t.allocate("example.com").unwrap());
        assert_eq!(t.size(), (1, 254));
    }

    #[test]
    fn exhaustion_and_small_prefix_support() {
        let t = Table::new(Ipv4Addr::new(10, 0, 0, 4), 30, Duration::from_secs(1)).unwrap();
        t.allocate("a").unwrap();
        t.allocate("b").unwrap();
        assert!(matches!(t.allocate("c"), Err(FakeIpError::PoolExhausted)));

        let tiny = Table::new(Ipv4Addr::new(10, 0, 0, 8), 31, Duration::from_secs(1)).unwrap();
        assert_eq!(tiny.size(), (0, 2));
        tiny.allocate("x").unwrap();
        tiny.allocate("y").unwrap();
        assert!(matches!(
            tiny.allocate("z"),
            Err(FakeIpError::PoolExhausted)
        ));
    }

    #[test]
    fn durable_persistence_and_backup_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.json");
        let t = table();
        t.set_persistence(&p);
        let a = t.allocate("one.example").unwrap();
        assert_eq!(t.pending(), 0);
        assert!(append_suffix(&p, ".initialized").exists());
        assert!(append_suffix(&p, ".bak").exists());

        // Verify Go-compatible RFC3339 `"expires"` wire schema.
        let raw_json = fs::read_to_string(&p).unwrap();
        assert!(raw_json.contains("\"expires\""));
        assert!(!raw_json.contains("\"expires_unix\""));

        let u = table();
        u.load(&p).unwrap();
        assert_eq!(Some("one.example".into()), u.lookup(a));

        // Verify loading a Go-produced v2 snapshot directly.
        let go_path = d.path().join("go-v2.json");
        let go_raw = r#"{
            "version": 2,
            "pool": "198.18.0.0/24",
            "entries": [
                {"domain": "go.example", "addr": "198.18.0.42", "expires": "2026-12-04T00:00:00Z"}
            ]
        }"#;
        fs::write(&go_path, go_raw).unwrap();
        let g = table();
        g.load(&go_path).unwrap();
        assert_eq!(
            g.lookup(Ipv4Addr::new(198, 18, 0, 42)),
            Some("go.example".into())
        );
    }

    #[test]
    fn failed_persistence_fails_allocate_and_close_rejects() {
        let t = table();
        t.set_persistence("Z:/definitely-missing/state.json");
        assert!(t.allocate("one").is_err());

        let t2 = table();
        t2.close();
        assert!(matches!(t2.allocate("x"), Err(FakeIpError::Closed)));
    }

    #[test]
    fn loads_legacy_v1_entries_without_pool_metadata() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("legacy.json");
        let raw = r#"{"entries":[{"domain":"legacy.test","addr":"198.18.0.9","expires_unix":0}]}"#;
        fs::write(&p, raw).unwrap();
        let t = table();
        t.load(&p).unwrap();
        assert_eq!(
            t.lookup(Ipv4Addr::new(198, 18, 0, 9)),
            Some("legacy.test".into())
        );
    }

    fn dns_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut q = Vec::from(id.to_be_bytes());
        q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in domain.trim_end_matches('.').split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    async fn fake_upstream() -> (String, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let mut response = buf[..n].to_vec();
                if response.len() >= 12 {
                    let flags = u16::from_be_bytes([response[2], response[3]]) | 0x8000;
                    response[2..4].copy_from_slice(&flags.to_be_bytes());
                }
                let _ = socket.send_to(&response, peer).await;
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn udp_and_tcp_responders_work() {
        let t = Arc::new(table());
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let responder = Arc::new(
            DnsResponder::new(t, "127.0.0.1:9").with_idle_timeout(Duration::from_millis(200)),
        );
        let task = tokio::spawn({
            let responder = responder.clone();
            async move {
                responder
                    .serve_udp(socket, Arc::new(|d: &str| d == "fake.test"))
                    .await
            }
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&dns_query(0x4444, "fake.test", 1), addr)
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let _ = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..2], &[0x44, 0x44]);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1);

        client
            .send_to(&dns_query(0x7777, "real.test", 1), addr)
            .await
            .unwrap();
        let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..2], &[0x77, 0x77]);
        assert!(n >= 12);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]) & 0x000f, 2);
        task.abort();

        let (upstream, upstream_task) = fake_upstream().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let tcp_responder = Arc::new(DnsResponder::new(Arc::new(table()), upstream));
        let tcp_task = tokio::spawn({
            let tcp_responder = tcp_responder.clone();
            async move {
                tcp_responder
                    .serve_tcp(listener, Arc::new(|_: &str| false))
                    .await
            }
        });
        let mut tcp_client = TcpStream::connect(tcp_addr).await.unwrap();
        let q = dns_query(0x6666, "real.test", 1);
        tcp_client
            .write_all(&(q.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp_client.write_all(&q).await.unwrap();
        let mut len = [0u8; 2];
        timeout(Duration::from_secs(2), tcp_client.read_exact(&mut len))
            .await
            .unwrap()
            .unwrap();
        let mut response = vec![0u8; u16::from_be_bytes(len) as usize];
        tcp_client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..2], &[0x66, 0x66]);
        tcp_task.abort();
        upstream_task.await.unwrap();
    }

    #[test]
    fn matched_a_and_hint_suppression_and_other_types_forwarded() {
        let t = table();
        let a = answer_query(&t, &dns_query(0x1234, "Fake.TEST.", 1), |d| {
            d == "fake.test"
        })
        .unwrap();
        assert_eq!(u16::from_be_bytes([a[6], a[7]]), 1);
        for hint_type in [28u16, 64, 65] {
            let resp = answer_query(&t, &dns_query(0x1235, "fake.test", hint_type), |d| {
                d == "fake.test"
            })
            .unwrap();
            assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        }
        // MX (15), TXT (16), SRV (33) on matched domains MUST forward upstream (None).
        for passthrough_type in [15u16, 16, 33, 5, 6] {
            assert!(
                answer_query(&t, &dns_query(0x1237, "fake.test", passthrough_type), |d| {
                    d == "fake.test"
                })
                .is_none(),
                "qtype {passthrough_type} on matched domain must return None"
            );
        }
        assert!(
            answer_query(&t, &dns_query(0x1236, "real.test", 1), |d| d == "fake.test").is_none()
        );
    }

    #[tokio::test]
    async fn udp_responder_handles_queries_concurrently_without_hol_blocking() {
        // Bind a silent UDP socket that never replies so unmatched queries time out.
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap().to_string();

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let responder = Arc::new(
            DnsResponder::new(Arc::new(table()), blackhole_addr)
                .with_idle_timeout(Duration::from_secs(2)),
        );
        let task = tokio::spawn({
            let responder = responder.clone();
            async move {
                responder
                    .serve_udp(socket, Arc::new(|d: &str| d == "fast.test"))
                    .await
            }
        });

        let slow_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        slow_client
            .send_to(&dns_query(0xAAAA, "slow.test", 1), addr)
            .await
            .unwrap();

        let fast_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        fast_client
            .send_to(&dns_query(0xBBBB, "fast.test", 1), addr)
            .await
            .unwrap();

        let mut buf = [0u8; 512];
        let (n, _) = timeout(Duration::from_millis(500), fast_client.recv_from(&mut buf))
            .await
            .expect("local fake-IP answer must not block behind a 2s upstream timeout")
            .unwrap();
        assert!(n >= 12);
        assert_eq!(&buf[..2], &[0xBB, 0xBB]);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1);
        task.abort();
    }
}
