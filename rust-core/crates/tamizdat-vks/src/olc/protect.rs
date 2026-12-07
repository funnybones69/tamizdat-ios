//! Protected HTTP/DNS builder matching `internal/vks/olc/core/protect`.
//!
//! Provides consistent timeouts, optional HTTP proxy / custom UDP DNS resolver
//! configuration (bypassing system `getaddrinfo()` so iOS `NEDNSSettings` never
//! deadlocks bootstrap resolution), and SSRF IP validation helpers for OLC egress.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rand::Rng;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::net::UdpSocket;

const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(4);
const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

#[derive(Debug, Clone, Default)]
pub struct NetOptions {
    pub dns_server: String,
    pub proxy_addr: String,
    pub proxy_port: u16,
    pub timeout: Option<Duration>,
}

fn parse_dns_server_addr(dns_server: &str) -> io::Result<SocketAddr> {
    let trimmed = dns_server.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid dns_server address: {dns_server:?}"),
    ))
}

fn encode_dns_query(txid: u16, host: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&txid.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00]); // RD=1
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty hostname",
        ));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid DNS label in {host:?}"),
            ));
        }
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0x00);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Ok(msg)
}

/// Skips a DNS wire-format domain name at `off`, supporting RFC 1035 `0xC0` compression pointers.
fn skip_dns_name(msg: &[u8], mut off: usize) -> Option<usize> {
    for _ in 0..128 {
        let &b = msg.get(off)?;
        if b == 0 {
            return Some(off + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if off + 1 >= msg.len() {
                return None;
            }
            let ptr = (((b & 0x3F) as usize) << 8) | (msg[off + 1] as usize);
            if ptr >= msg.len() {
                return None;
            }
            return Some(off + 2);
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        let len = b as usize;
        off = off.checked_add(1 + len)?;
        if off > msg.len() {
            return None;
        }
    }
    None
}

fn parse_dns_ip_answers(msg: &[u8], expected_txid: u16) -> io::Result<Vec<IpAddr>> {
    if msg.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short DNS response",
        ));
    }
    let txid = u16::from_be_bytes([msg[0], msg[1]]);
    if txid != expected_txid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response TXID mismatch",
        ));
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if (flags & 0x8000) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS packet is not a response",
        ));
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(io::Error::other(format!(
            "DNS server returned RCODE={rcode}"
        )));
    }

    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(msg, off).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed DNS question name")
        })?;
        off = off
            .checked_add(4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated DNS question"))?;
        if off > msg.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS question",
            ));
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        off = skip_dns_name(msg, off).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed DNS answer name")
        })?;
        if off + 10 > msg.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS answer header",
            ));
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rclass = u16::from_be_bytes([msg[off + 2], msg[off + 3]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS answer RDATA",
            ));
        }
        let rdata = &msg[off..off + rdlen];
        off += rdlen;

        if rclass == 1 {
            if rtype == QTYPE_A && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
    }
    Ok(ips)
}

async fn query_udp_dns_once(
    dns_addr: SocketAddr,
    host: &str,
    qtype: u16,
) -> io::Result<Vec<IpAddr>> {
    let bind_addr: SocketAddr = if dns_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(dns_addr).await?;

    let txid: u16 = rand::thread_rng().gen();
    let query = encode_dns_query(txid, host, qtype)?;
    sock.send(&query).await?;

    let deadline = tokio::time::Instant::now() + DNS_QUERY_TIMEOUT;
    let mut buf = [0u8; 1500];
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("UDP DNS query timeout for {host} via {dns_addr}"),
            ));
        }
        let n = tokio::time::timeout(rem, sock.recv(&mut buf))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("UDP DNS query timeout for {host} via {dns_addr}"),
                )
            })??;
        if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) != txid {
            continue;
        }
        return parse_dns_ip_answers(&buf[..n], txid);
    }
}

/// Resolves `host` via UDP DNS A+AAAA queries directly to `dns_server` (`ip` or `ip:port`),
/// supporting RFC 1035 `0xC0` compression pointers, random TXID, and TXID/RCODE validation.
/// Falls back to system lookup when `dns_server.trim().is_empty()`.
pub async fn resolve_via_dns_server(host: &str, dns_server: &str) -> io::Result<Vec<IpAddr>> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let dns = dns_server.trim();
    if dns.is_empty() {
        let addrs = tokio::net::lookup_host((clean, 0)).await?;
        let mut out = Vec::new();
        for sa in addrs {
            if !out.contains(&sa.ip()) {
                out.push(sa.ip());
            }
        }
        if out.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("system DNS returned no addresses for {host}"),
            ));
        }
        return Ok(out);
    }

    let dns_addr = parse_dns_server_addr(dns)?;
    let (v4_res, v6_res) = tokio::join!(
        query_udp_dns_once(dns_addr, clean, QTYPE_A),
        query_udp_dns_once(dns_addr, clean, QTYPE_AAAA)
    );

    let mut out = Vec::new();
    if let Ok(v4) = &v4_res {
        out.extend(v4.iter().copied());
    }
    if let Ok(v6) = &v6_res {
        out.extend(v6.iter().copied());
    }
    if !out.is_empty() {
        return Ok(out);
    }
    v4_res?;
    v6_res?;
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no DNS A/AAAA records for {host} via {dns}"),
    ))
}

struct UdpDnsResolver {
    dns_server: String,
}

impl Resolve for UdpDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let dns = self.dns_server.clone();
        Box::pin(async move {
            let ips = resolve_via_dns_server(&host, &dns).await?;
            let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// Builds (or returns a cached) `reqwest::Client` configured with optional custom UDP DNS
/// resolver, proxy, and timeouts. Caching avoids re-allocating a full TLS root store +
/// hyper connection pool (~1-2 MiB) on every Telemost session reconnect.
pub fn build_http_client(opts: &NetOptions) -> reqwest::Client {
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::sync::OnceLock;

    type ClientCacheKey = (String, String, u16, u64);
    type ClientCache = Mutex<HashMap<ClientCacheKey, reqwest::Client>>;
    static CACHE: OnceLock<ClientCache> = OnceLock::new();

    let timeout = opts.timeout.unwrap_or(Duration::from_secs(20));
    let key = (
        opts.dns_server.trim().to_owned(),
        opts.proxy_addr.trim().to_owned(),
        opts.proxy_port,
        timeout.as_millis() as u64,
    );
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(existing) = cache.lock().get(&key).cloned() {
        return existing;
    }

    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(2);
    if !key.0.is_empty() {
        builder = builder.dns_resolver(Arc::new(UdpDnsResolver {
            dns_server: key.0.clone(),
        }));
    }
    if !key.1.is_empty() && key.2 > 0 {
        let proxy_url = format!("socks5h://{}:{}", key.1, key.2);
        if let Ok(proxy) = reqwest::Proxy::all(&proxy_url) {
            builder = builder.proxy(proxy);
        }
    }
    let client = builder.build().unwrap_or_else(|_| reqwest::Client::new());
    let mut g = cache.lock();
    if g.len() >= 8 {
        g.clear();
    }
    g.insert(key, client.clone());
    client
}

/// Returns `true` if `ip` is loopback, private, link-local, or otherwise non-public
/// (SSRF guard for UDP/TCP egress in OLC server).
pub fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // CGNAT 100.64/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00) // ULA fc00::/7
                || ((v6.segments()[0] & 0xffc0) == 0xfe80) // link-local fe80::/10
        }
    }
}
