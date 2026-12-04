//! In-process UDP+TCP DNS forwarder with TC->TCP retry, DNS query ID verification,
//! and bounded in-flight concurrency.
//!
//! 1:1 port of Go `internal/localtun/dns_forwarder.go`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

pub const DEFAULT_DNS_FORWARDER_UPSTREAMS: &[&str] = &["1.1.1.1:53", "8.8.8.8:53", "77.88.8.8:53"];
pub const DNS_FORWARDER_TIMEOUT: Duration = Duration::from_secs(5);
pub const DNS_MAX_UDP_REPLY_SIZE: usize = 4096;
pub const DNS_MAX_TCP_MESSAGE_SIZE: usize = 65_535;
pub const DNS_FORWARDER_MAX_IN_FLIGHT: usize = 128;

pub fn default_dns_upstreams() -> Vec<String> {
    DEFAULT_DNS_FORWARDER_UPSTREAMS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Names the forwarder's resolver-answer semantics for ChinaDNS cache
/// fingerprinting (ephemeral loopback port intentionally excluded).
pub fn managed_dns_upstream_semantics(upstreams: &[String]) -> String {
    format!("in-process-forwarder[{}]", upstreams.join(","))
}

fn is_safe_resolver_host(host: &str) -> bool {
    let bytes = host.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'-')
}

/// Normalizes a panel-supplied `localtun_dns_fallback_servers` spec (newline or
/// comma separated `host`, `host:port`, or `[v6]:port`). Empty returns defaults.
pub fn parse_dns_fallback_servers(spec: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for field in spec.split(['\n', '\r', ',']) {
        let entry = field.trim();
        if entry.is_empty() {
            continue;
        }
        let (host, port_str) = if let Some(rest) = entry.strip_prefix('[') {
            let Some((h, after)) = rest.split_once(']') else {
                return Err(format!("invalid DNS resolver {entry:?}"));
            };
            if let Some(p) = after.strip_prefix(':') {
                (h, p)
            } else if after.is_empty() {
                (h, "")
            } else {
                return Err(format!("invalid DNS resolver {entry:?}"));
            }
        } else if entry.contains('[') || entry.contains(']') {
            return Err(format!("invalid DNS resolver {entry:?}"));
        } else if entry.parse::<IpAddr>().is_ok() {
            // Bare IPv4 or bare IPv6 literal without port.
            (entry, "")
        } else if let Some((h, p)) = entry.rsplit_once(':') {
            if h.contains(':') {
                return Err(format!("invalid DNS resolver {entry:?}"));
            }
            (h, p)
        } else {
            (entry, "")
        };

        let is_ip = host.parse::<IpAddr>().is_ok();
        if !is_ip && !is_safe_resolver_host(host) {
            return Err(format!("invalid DNS resolver host {entry:?}"));
        }
        let port: u16 = if port_str.is_empty() {
            53
        } else {
            let n: i32 = port_str
                .parse()
                .map_err(|_| format!("invalid DNS resolver port in {entry:?}"))?;
            if !(1..=65535).contains(&n) {
                return Err(format!("invalid DNS resolver port in {entry:?}"));
            }
            n as u16
        };
        let joined = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        out.push(joined);
    }
    if out.is_empty() {
        return Ok(default_dns_upstreams());
    }
    Ok(out)
}

/// In-process async UDP+TCP DNS forwarder bound to the same ephemeral port on `127.0.0.1`.
pub struct DnsForwarder {
    port: u16,
    closed: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl DnsForwarder {
    /// Start forwarding UDP and TCP queries on a shared ephemeral `127.0.0.1` port.
    pub async fn start(upstreams: Vec<String>) -> io::Result<Self> {
        let upstreams = if upstreams.is_empty() {
            default_dns_upstreams()
        } else {
            upstreams
        };
        let mut last_err = None;
        for _ in 0..8 {
            let udp = UdpSocket::bind("127.0.0.1:0").await?;
            let port = udp.local_addr()?.port();
            match TcpListener::bind(("127.0.0.1", port)).await {
                Ok(tcp) => {
                    return Ok(Self::from_bound(udp, tcp, port, upstreams));
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("failed to bind shared UDP/TCP DNS port")))
    }

    fn from_bound(udp: UdpSocket, tcp: TcpListener, port: u16, upstreams: Vec<String>) -> Self {
        let udp = Arc::new(udp);
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let in_flight = Arc::new(Semaphore::new(DNS_FORWARDER_MAX_IN_FLIGHT));
        let tcp_slots = Arc::new(Semaphore::new(DNS_FORWARDER_MAX_IN_FLIGHT));
        let upstreams = Arc::new(upstreams);

        let udp_task = {
            let udp = Arc::clone(&udp);
            let closed = Arc::clone(&closed);
            let mut shutdown_rx = shutdown_rx.clone();
            let in_flight = Arc::clone(&in_flight);
            let upstreams = Arc::clone(&upstreams);
            tokio::spawn(async move {
                let mut buf = vec![0u8; DNS_MAX_UDP_REPLY_SIZE];
                loop {
                    if closed.load(Ordering::Acquire) {
                        break;
                    }
                    let (n, peer) = tokio::select! {
                        biased;
                        _ = wait_dns_shutdown(&mut shutdown_rx) => break,
                        res = udp.recv_from(&mut buf) => match res {
                            Ok(pair) => pair,
                            Err(_) if closed.load(Ordering::Acquire) => break,
                            Err(_) => continue,
                        }
                    };
                    let Ok(permit) = Arc::clone(&in_flight).try_acquire_owned() else {
                        continue;
                    };
                    let query = buf[..n].to_vec();
                    let udp = Arc::clone(&udp);
                    let upstreams = Arc::clone(&upstreams);
                    let closed = Arc::clone(&closed);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(reply) = resolve_query(&upstreams, &closed, &query).await {
                            let _ = udp.send_to(&reply, peer).await;
                        }
                    });
                }
            })
        };

        let tcp_task = {
            let closed = Arc::clone(&closed);
            let mut shutdown_rx = shutdown_rx;
            let in_flight = Arc::clone(&in_flight);
            let tcp_slots = Arc::clone(&tcp_slots);
            let upstreams = Arc::clone(&upstreams);
            tokio::spawn(async move {
                loop {
                    if closed.load(Ordering::Acquire) {
                        break;
                    }
                    let (stream, _) = tokio::select! {
                        biased;
                        _ = wait_dns_shutdown(&mut shutdown_rx) => break,
                        res = tcp.accept() => match res {
                            Ok(pair) => pair,
                            Err(_) if closed.load(Ordering::Acquire) => break,
                            Err(_) => continue,
                        }
                    };
                    let Ok(tcp_permit) = Arc::clone(&tcp_slots).try_acquire_owned() else {
                        continue;
                    };
                    let in_flight = Arc::clone(&in_flight);
                    let upstreams = Arc::clone(&upstreams);
                    let closed = Arc::clone(&closed);
                    tokio::spawn(async move {
                        let _tcp_permit = tcp_permit;
                        serve_tcp_conn(stream, upstreams, closed, in_flight).await;
                    });
                }
            })
        };

        Self {
            port,
            closed,
            shutdown_tx,
            udp_task,
            tcp_task,
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    pub async fn close(self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        let _ = self.udp_task.await;
        let _ = self.tcp_task.await;
    }
}

async fn wait_dns_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn serve_tcp_conn(
    mut stream: TcpStream,
    upstreams: Arc<Vec<String>>,
    closed: Arc<AtomicBool>,
    in_flight: Arc<Semaphore>,
) {
    loop {
        let Ok(Ok(query)) = timeout(DNS_FORWARDER_TIMEOUT, read_tcp_message(&mut stream)).await
        else {
            return;
        };
        let Ok(permit) = Arc::clone(&in_flight).try_acquire_owned() else {
            return;
        };
        let reply = resolve_query(&upstreams, &closed, &query).await;
        drop(permit);
        let Some(reply) = reply else {
            return;
        };
        if timeout(
            DNS_FORWARDER_TIMEOUT,
            write_tcp_message(&mut stream, &reply),
        )
        .await
        .map(|r| r.is_err())
        .unwrap_or(true)
        {
            return;
        }
    }
}

async fn resolve_query(upstreams: &[String], closed: &AtomicBool, query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    for upstream in upstreams {
        if closed.load(Ordering::Acquire) {
            return None;
        }
        let Ok(reply) = query_udp(upstream, query).await else {
            continue;
        };
        // TC bit (0x02) clear -> valid UDP answer.
        if reply.len() < 4 || (reply[2] & 0x02) == 0 {
            return Some(reply);
        }
        if let Ok(tcp_reply) = query_tcp(upstream, query).await {
            return Some(tcp_reply);
        }
    }
    None
}

async fn query_udp(upstream: &str, query: &[u8]) -> io::Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    timeout(DNS_FORWARDER_TIMEOUT, sock.connect(upstream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS UDP connect timeout"))??;
    timeout(DNS_FORWARDER_TIMEOUT, sock.send(query))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS UDP send timeout"))??;
    let mut reply = vec![0u8; DNS_MAX_UDP_REPLY_SIZE];
    let n = timeout(DNS_FORWARDER_TIMEOUT, sock.recv(&mut reply))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS UDP recv timeout"))??;
    reply.truncate(n);
    if reply.len() < 2 || reply[0..2] != query[0..2] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mismatched DNS reply id",
        ));
    }
    Ok(reply)
}

async fn query_tcp(upstream: &str, query: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = timeout(DNS_FORWARDER_TIMEOUT, TcpStream::connect(upstream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP connect timeout"))??;
    timeout(DNS_FORWARDER_TIMEOUT, write_tcp_message(&mut stream, query))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP write timeout"))??;
    let reply = timeout(DNS_FORWARDER_TIMEOUT, read_tcp_message(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP read timeout"))??;
    if reply.len() < 2 || reply[0..2] != query[0..2] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mismatched DNS TCP reply id",
        ));
    }
    Ok(reply)
}

pub async fn read_tcp_message<R: AsyncReadExt + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut prefix = [0u8; 2];
    r.read_exact(&mut prefix).await?;
    let size = u16::from_be_bytes(prefix) as usize;
    if !(12..=DNS_MAX_TCP_MESSAGE_SIZE).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DNS-over-TCP message length",
        ));
    }
    let mut msg = vec![0u8; size];
    r.read_exact(&mut msg).await?;
    Ok(msg)
}

pub async fn write_tcp_message<W: AsyncWriteExt + Unpin>(w: &mut W, msg: &[u8]) -> io::Result<()> {
    if !(12..=DNS_MAX_TCP_MESSAGE_SIZE).contains(&msg.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DNS-over-TCP message length",
        ));
    }
    let prefix = (msg.len() as u16).to_be_bytes();
    w.write_all(&prefix).await?;
    w.write_all(msg).await?;
    Ok(())
}
