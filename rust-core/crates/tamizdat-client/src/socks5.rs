//! Local SOCKS5 proxy server (RFC 1928 + RFC 1929 USER/PASS auth + UDP ASSOCIATE)
//! — 1:1 port of Go `cmd/tamizdat-client/{main.go,udp_associate.go}`.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tamizdat_core::{AsyncDialer, AsyncPacketConn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::{debug, warn};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_PROXY_COPY_BUF: usize = 64 * 1024;
const LOW_MEMORY_PROXY_COPY_BUF: usize = 32 * 1024;

fn is_low_memory_host() -> bool {
    if let Ok(raw) = std::env::var("TAMIZDAT_LOW_MEMORY") {
        let v = raw.trim().to_ascii_lowercase();
        if matches!(v.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(v.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/meminfo") {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        return kb < 768 * 1024;
                    }
                }
            }
        }
    }
    false
}

/// Returns the per-direction `copy_bidirectional_with_sizes` buffer size:
/// 32 KiB on `<768 MiB` routers / `TAMIZDAT_LOW_MEMORY=1`, 64 KiB on desktop.
pub(crate) fn proxy_copy_buf_size() -> usize {
    static BUF_SIZE: OnceLock<usize> = OnceLock::new();
    *BUF_SIZE.get_or_init(|| {
        if is_low_memory_host() {
            LOW_MEMORY_PROXY_COPY_BUF
        } else {
            DEFAULT_PROXY_COPY_BUF
        }
    })
}

/// SOCKS5 server options.
#[derive(Debug, Clone, Default)]
pub struct Socks5Config {
    pub auth_user: String,
    pub auth_pass: String,
    pub debug: bool,
}

impl Socks5Config {
    pub fn auth_configured(&self) -> bool {
        !self.auth_user.is_empty() || !self.auth_pass.is_empty()
    }
}

/// Serve SOCKS5 (`CONNECT` + `UDP ASSOCIATE` + optional RFC 1929 auth) on `listener`.
pub async fn serve_socks5(
    listener: TcpListener,
    dialer: Arc<dyn AsyncDialer>,
    cfg: Socks5Config,
) -> io::Result<()> {
    let cfg = Arc::new(cfg);
    loop {
        let (stream, peer) = listener.accept().await?;
        let dialer = Arc::clone(&dialer);
        let cfg = Arc::clone(&cfg);
        tokio::spawn(async move {
            if let Err(err) = handle_socks5_conn(stream, dialer, &cfg).await {
                if cfg.debug {
                    debug!(%peer, %err, "socks5 connection ended");
                }
            }
        });
    }
}

/// Handle a single accepted SOCKS5 TCP client connection.
pub async fn handle_socks5_conn(
    mut client: TcpStream,
    dialer: Arc<dyn AsyncDialer>,
    cfg: &Socks5Config,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    timeout(HANDSHAKE_TIMEOUT, negotiate_auth(&mut client, cfg))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 auth timeout"))??;

    // Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR(var) DST.PORT(2)
    let mut head = [0u8; 4];
    timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 request timeout"))??;
    if head[0] != 0x05 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 version",
        ));
    }

    let (host, port) = read_socks5_addr(&mut client, head[3]).await?;
    let dest = format_host_port(&host, port);

    match head[1] {
        0x01 => handle_connect(client, dialer, &dest, cfg).await,
        0x03 => handle_udp_associate(client, dialer, cfg).await,
        _ => {
            let _ = client
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Ok(())
        }
    }
}

async fn negotiate_auth(client: &mut TcpStream, cfg: &Socks5Config) -> io::Result<()> {
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported SOCKS version {}", hdr[0]),
        ));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods).await?;

    let want = if cfg.auth_configured() { 0x02 } else { 0x00 };
    if !methods.contains(&want) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no acceptable SOCKS5 auth method",
        ));
    }
    client.write_all(&[0x05, want]).await?;
    if want != 0x02 {
        return Ok(());
    }

    // RFC 1929: VER(0x01) ULEN UNAME PLEN PASSWD
    let mut ver_ulen = [0u8; 2];
    client.read_exact(&mut ver_ulen).await?;
    if ver_ulen[0] != 0x01 {
        let _ = client.write_all(&[0x01, 0x01]).await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported RFC 1929 auth version",
        ));
    }
    let mut uname = vec![0u8; ver_ulen[1] as usize];
    client.read_exact(&mut uname).await?;
    let mut plen = [0u8; 1];
    client.read_exact(&mut plen).await?;
    let mut pass = vec![0u8; plen[0] as usize];
    client.read_exact(&mut pass).await?;

    let user_ok = constant_time_str_eq(&uname, cfg.auth_user.as_bytes());
    let pass_ok = constant_time_str_eq(&pass, cfg.auth_pass.as_bytes());
    if !(user_ok && pass_ok) {
        let _ = client.write_all(&[0x01, 0x01]).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 auth failed",
        ));
    }
    client.write_all(&[0x01, 0x00]).await
}

async fn read_socks5_addr(client: &mut TcpStream, atyp: u8) -> io::Result<(String, u16)> {
    let host = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            String::from_utf8(domain)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 SOCKS5 domain"))?
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported SOCKS5 ATYP",
            ));
        }
    };
    let mut p = [0u8; 2];
    client.read_exact(&mut p).await?;
    Ok((host, u16::from_be_bytes(p)))
}

async fn handle_connect(
    mut client: TcpStream,
    dialer: Arc<dyn AsyncDialer>,
    dest: &str,
    cfg: &Socks5Config,
) -> io::Result<()> {
    let tunnel = match timeout(DIAL_TIMEOUT, dialer.dial_tcp(dest)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            if cfg.debug {
                debug!(%dest, %e, "socks5 dial failed");
            }
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
        Err(_) => {
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tunnel dial timeout",
            ));
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    let mut tunnel = tunnel;
    let buf_size = proxy_copy_buf_size();
    let _ = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut tunnel, buf_size, buf_size)
        .await;
    Ok(())
}

/// RFC 1928 §6/7 UDP ASSOCIATE relay tied to the lifetime of control TCP `client`.
async fn handle_udp_associate(
    mut client: TcpStream,
    dialer: Arc<dyn AsyncDialer>,
    cfg: &Socks5Config,
) -> io::Result<()> {
    let relay = match UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            let _ = client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
    };
    let bnd = relay.local_addr()?;
    let mut reply = [0u8; 10];
    reply[0] = 0x05;
    reply[1] = 0x00;
    reply[2] = 0x00;
    reply[3] = 0x01;
    if let IpAddr::V4(ip) = bnd.ip() {
        reply[4..8].copy_from_slice(&ip.octets());
    }
    reply[8..10].copy_from_slice(&bnd.port().to_be_bytes());
    client.write_all(&reply).await?;

    let flows: Arc<Mutex<HashMap<String, Arc<dyn AsyncPacketConn>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let client_srcs: Arc<Mutex<HashMap<String, SocketAddr>>> = Arc::new(Mutex::new(HashMap::new()));

    let mut rbuf = vec![0u8; 65_535];
    let mut ctl_buf = [0u8; 16];

    loop {
        tokio::select! {
            ctl = client.read(&mut ctl_buf) => {
                // Control TCP EOF or error terminates the UDP association.
                if matches!(ctl, Ok(0) | Err(_)) {
                    break;
                }
            }
            pkt = relay.recv_from(&mut rbuf) => {
                let (n, src) = match pkt {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let Some((dest_host, dest_port, payload)) = parse_socks5_udp_packet(&rbuf[..n]) else {
                    continue;
                };
                let dest = format_host_port(&dest_host, dest_port);
                client_srcs.lock().await.insert(dest.clone(), src);

                let pc = {
                    let guard = flows.lock().await;
                    guard.get(&dest).cloned()
                };
                let pc = match pc {
                    Some(existing) => existing,
                    None => {
                        match timeout(Duration::from_secs(10), dialer.dial_udp(&dest)).await {
                            Ok(Ok(conn)) => {
                                let conn: Arc<dyn AsyncPacketConn> = Arc::from(conn);
                                flows.lock().await.insert(dest.clone(), Arc::clone(&conn));
                                spawn_udp_return_pump(
                                    Arc::clone(&relay),
                                    Arc::clone(&conn),
                                    dest_host,
                                    dest_port,
                                    dest.clone(),
                                    src,
                                    Arc::clone(&client_srcs),
                                    Arc::clone(&flows),
                                );
                                conn
                            }
                            Ok(Err(e)) => {
                                if cfg.debug {
                                    warn!(%dest, %e, "SOCKS5 UDP DialUDP failed");
                                }
                                continue;
                            }
                            Err(_) => continue,
                        }
                    }
                };
                let target_addr = dest
                    .parse::<SocketAddr>()
                    .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], dest_port)));
                if let Err(e) = pc.send_to(payload, target_addr).await {
                    if cfg.debug {
                        debug!(%dest, %e, "SOCKS5 UDP send_to failed");
                    }
                    let mut guard = flows.lock().await;
                    if guard.get(&dest).is_some_and(|cur| Arc::ptr_eq(cur, &pc)) {
                        guard.remove(&dest);
                    }
                    drop(guard);
                    let _ = pc.close().await;
                }
            }
        }
    }

    let all: Vec<Arc<dyn AsyncPacketConn>> = flows.lock().await.drain().map(|(_, v)| v).collect();
    for pc in all {
        let _ = pc.close().await;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_udp_return_pump(
    relay: Arc<UdpSocket>,
    pc: Arc<dyn AsyncPacketConn>,
    host: String,
    port: u16,
    dest_key: String,
    initial_client: SocketAddr,
    client_srcs: Arc<Mutex<HashMap<String, SocketAddr>>>,
    flows: Arc<Mutex<HashMap<String, Arc<dyn AsyncPacketConn>>>>,
) {
    let header = build_socks5_udp_header(&host, port);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, _)) = pc.recv_from(&mut buf).await {
            let client = client_srcs
                .lock()
                .await
                .get(&dest_key)
                .copied()
                .unwrap_or(initial_client);
            let mut out = Vec::with_capacity(header.len() + n);
            out.extend_from_slice(&header);
            out.extend_from_slice(&buf[..n]);
            let _ = relay.send_to(&out, client).await;
        }
        let mut guard = flows.lock().await;
        if guard
            .get(&dest_key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &pc))
        {
            guard.remove(&dest_key);
        }
    });
}

/// Parse an RFC 1928 §7 SOCKS5 UDP datagram header (`RSV=0, FRAG=0`).
pub fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<(String, u16, &[u8])> {
    if pkt.len() < 4 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
        return None;
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return None;
            }
            let host = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]).to_string();
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((host, port, &pkt[10..]))
        }
        0x03 => {
            if pkt.len() < 5 {
                return None;
            }
            let dlen = pkt[4] as usize;
            if pkt.len() < 5 + dlen + 2 {
                return None;
            }
            let host = std::str::from_utf8(&pkt[5..5 + dlen]).ok()?.to_string();
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[5 + dlen + 1]]);
            Some((host, port, &pkt[5 + dlen + 2..]))
        }
        0x04 => {
            if pkt.len() < 22 {
                return None;
            }
            let octets: [u8; 16] = pkt[4..20].try_into().ok()?;
            let host = Ipv6Addr::from(octets).to_string();
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((host, port, &pkt[22..]))
        }
        _ => None,
    }
}

/// Build an RFC 1928 §7 SOCKS5 UDP header (`RSV(2)=0 || FRAG(1)=0 || ATYP || ADDR || PORT`).
pub fn build_socks5_udp_header(host: &str, port: u16) -> Vec<u8> {
    let mut hdr = vec![0u8, 0, 0];
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                hdr.push(0x01);
                hdr.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                hdr.push(0x04);
                hdr.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let b = host.as_bytes();
        hdr.push(0x03);
        hdr.push(b.len().min(255) as u8);
        hdr.extend_from_slice(&b[..b.len().min(255)]);
    }
    hdr.extend_from_slice(&port.to_be_bytes());
    hdr
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) fn constant_time_str_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    let mut diff = (a.len() ^ b.len()) as u64;
    for (&x, &y) in ha.iter().zip(hb.iter()) {
        diff |= u64::from(x ^ y);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use tamizdat_core::AsyncStream;
    use tokio::sync::mpsc;

    struct LoopbackDialer;

    struct EchoPacketConn {
        tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
        rx: Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    }

    #[async_trait]
    impl AsyncPacketConn for EchoPacketConn {
        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let Some((data, addr)) = self.rx.lock().await.recv().await else {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed"));
            };
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, addr))
        }
        async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
            let mut reply = b"udp-echo:".to_vec();
            reply.extend_from_slice(buf);
            let _ = self.tx.send((reply, target));
            Ok(buf.len())
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
        }
        async fn close(&self) -> io::Result<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl AsyncDialer for LoopbackDialer {
        async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
            let (client_end, mut peer_end) = tokio::io::duplex(4096);
            let banner = format!("tcp:{addr}:");
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = peer_end.read(&mut buf).await {
                    let _ = peer_end.write_all(banner.as_bytes()).await;
                    let _ = peer_end.write_all(&buf[..n]).await;
                    let _ = peer_end.shutdown().await;
                }
            });
            Ok(Box::new(client_end))
        }

        async fn dial_udp(&self, _addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
            let (tx, rx) = mpsc::unbounded_channel();
            Ok(Box::new(EchoPacketConn {
                tx,
                rx: Mutex::new(rx),
            }))
        }
    }

    #[tokio::test]
    async fn socks5_tcp_connect_with_rfc1929_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Socks5Config {
            auth_user: "alice".into(),
            auth_pass: "s3cr3t".into(),
            debug: false,
        };
        let srv = tokio::spawn(serve_socks5(listener, Arc::new(LoopbackDialer), cfg));

        // Bad password must fail RFC 1929 with 0x01 0x01.
        let mut bad = TcpStream::connect(addr).await.unwrap();
        bad.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        bad.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);
        bad.write_all(&[0x01, 5, b'a', b'l', b'i', b'c', b'e', 3, b'b', b'a', b'd'])
            .await
            .unwrap();
        let mut st = [0u8; 2];
        bad.read_exact(&mut st).await.unwrap();
        assert_eq!(st, [0x01, 0x01]);

        // Good credentials + domain CONNECT.
        let mut ok = TcpStream::connect(addr).await.unwrap();
        ok.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
        ok.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);
        ok.write_all(b"\x01\x05alice\x06s3cr3t").await.unwrap();
        ok.read_exact(&mut st).await.unwrap();
        assert_eq!(st, [0x01, 0x00]);

        // CONNECT example.com:443
        ok.write_all(b"\x05\x01\x00\x03\x0bexample.com\x01\xbb")
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        ok.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        ok.write_all(b"hi").await.unwrap();
        let mut out = Vec::new();
        ok.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"tcp:example.com:443:hi");
        srv.abort();
    }

    #[tokio::test]
    async fn socks5_udp_associate_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(serve_socks5(
            listener,
            Arc::new(LoopbackDialer),
            Socks5Config::default(),
        ));

        let mut ctl = TcpStream::connect(addr).await.unwrap();
        ctl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        ctl.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);

        // UDP ASSOCIATE 0.0.0.0:0
        ctl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        ctl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
        let relay_addr = SocketAddr::from(([127, 0, 0, 1], relay_port));

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = build_socks5_udp_header("8.8.8.8", 53);
        pkt.extend_from_slice(b"dns-q");
        udp.send_to(&pkt, relay_addr).await.unwrap();

        let mut buf = [0u8; 512];
        let (n, _) = timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (h, p, payload) = parse_socks5_udp_packet(&buf[..n]).unwrap();
        assert_eq!(h, "8.8.8.8");
        assert_eq!(p, 53);
        assert_eq!(payload, b"udp-echo:dns-q");

        drop(ctl);
        srv.abort();
    }
}
