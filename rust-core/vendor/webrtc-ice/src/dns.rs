//! Lightweight zero-dependency async UDP DNS A/AAAA resolver for STUN/TURN gathering.
//!
//! Allows ICE gathering to bypass the system resolver (critical on iOS when an active
//! `NEDNSSettings(matchDomains=[""])` routes system `getaddrinfo()` back into the VPN `utun`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use tokio::net::UdpSocket;

const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(4);
const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

static CUSTOM_DNS_SERVER: OnceLock<RwLock<Option<String>>> = OnceLock::new();

fn dns_slot() -> &'static RwLock<Option<String>> {
    CUSTOM_DNS_SERVER.get_or_init(|| RwLock::new(None))
}

/// Sets (or clears) a process-wide fallback UDP DNS server (`host:port` or `ip`, default port 53)
/// used by `webrtc-ice` STUN/TURN gathering whenever `AgentConfig::dns_server` is `None`.
pub fn set_custom_dns_server(dns_server: Option<String>) {
    let normalized = dns_server
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Ok(mut g) = dns_slot().write() {
        *g = normalized;
    }
}

/// Returns the currently configured fallback UDP DNS server, if any.
pub fn custom_dns_server() -> Option<String> {
    dns_slot().read().ok().and_then(|g| g.clone())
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
        format!("invalid custom DNS server address: {dns_server:?}"),
    ))
}

fn encode_dns_query(txid: u16, host: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&txid.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00]); // RD=1
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR=0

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
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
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
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("DNS server returned RCODE={rcode}"),
        ));
    }

    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(msg, off).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed DNS question name")
        })?;
        off = off.checked_add(4).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated DNS question")
        })?;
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

async fn query_dns_once(dns_addr: SocketAddr, host: &str, qtype: u16) -> io::Result<Vec<IpAddr>> {
    let bind_addr: SocketAddr = if dns_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(dns_addr).await?;

    let txid: u16 = rand::random();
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

/// Resolves `host` directly against `dns_server` (`ip` or `ip:port`) via UDP DNS A + AAAA.
/// If `host` is already an IP literal, returns it directly without network I/O.
pub async fn resolve_host_udp_dns(host: &str, dns_server: &str) -> io::Result<Vec<IpAddr>> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let dns_addr = parse_dns_server_addr(dns_server)?;

    let (v4_res, v6_res) = tokio::join!(
        query_dns_once(dns_addr, clean, QTYPE_A),
        query_dns_once(dns_addr, clean, QTYPE_AAAA)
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
        format!("no DNS A/AAAA records for {host} via {dns_server}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolve_host_udp_dns_handles_compression_and_txid() {
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let server_addr = server.local_addr().expect("addr");

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let mut req = [0u8; 512];
                let (n, peer) = server.recv_from(&mut req).await.expect("recv");
                let txid = [req[0], req[1]];
                let qend = skip_dns_name(&req[..n], 12).expect("qname");
                let qtype = u16::from_be_bytes([req[qend], req[qend + 1]]);
                let mut resp = Vec::new();
                resp.extend_from_slice(&txid);
                resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, RCODE=0
                resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
                if qtype == QTYPE_A {
                    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]); // ANCOUNT=1
                    resp.extend_from_slice(&req[12..qend + 4]);
                    // Compression pointer to offset 12 (0xC00C)
                    resp.extend_from_slice(&[
                        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
                        203, 0, 113, 42,
                    ]);
                } else {
                    resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // ANCOUNT=0
                    resp.extend_from_slice(&req[12..qend + 4]);
                }
                server.send_to(&resp, peer).await.expect("send");
            }
        });

        let ips = resolve_host_udp_dns("turn.example.test", &server_addr.to_string())
            .await
            .expect("resolve");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]);
        let _ = srv.await;
    }
}
