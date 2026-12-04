//! Outbound dialers (`direct`, `blackhole`, `socks`, `tamizdat` hook).
//!
//! Direct Rust port of Go `internal/outbounds/dialer.go` + `accounting.go`.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use socket2::{Domain, Protocol, Socket, Type};
use tamizdat_core::configurl::{self, Config as TamizdatUrlConfig};
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream, TrafficAccounting};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::node::uri::split_host_port;
use crate::outbounds::bind::{bind_socket_to_device, bind_socket_to_ip};

/// Error message returned when a connection is intentionally blocked by a blackhole outbound.
pub const ERR_BLACKHOLED: &str = "outbound: blackholed";

/// RTT probe snapshot exposed by upstream dialers (`tamizdat.Client` or test stubs)
/// to drive high-RTT failover and consecutive-failure demotion in [`super::BalancerDialer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttSnapshot {
    pub p50_ms: i64,
    pub count: usize,
    pub last_ms: i64,
    pub consec_fails: usize,
}

impl Default for RttSnapshot {
    fn default() -> Self {
        Self {
            p50_ms: -1,
            count: 0,
            last_ms: -1,
            consec_fails: 0,
        }
    }
}

/// Upstream Tamizdat client interface injected by `tamizdat-client` / `tamizdat-server`.
#[async_trait]
pub trait TamizdatClient: Send + Sync {
    async fn dial_tcp(&self, target: &str) -> io::Result<Box<dyn AsyncStream>>;
    async fn dial_udp(&self, target: &str) -> io::Result<Box<dyn AsyncPacketConn>>;
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
    fn rtt_probe_snapshot(&self) -> RttSnapshot {
        RttSnapshot::default()
    }
}

/// Factory constructing an upstream [`TamizdatClient`] lazily from a parsed `tamizdat://` URL.
pub type ClientFactory =
    Arc<dyn Fn(TamizdatUrlConfig) -> io::Result<Arc<dyn TamizdatClient>> + Send + Sync>;

/// Per-outbound traffic accounting recorder alias (`tamizdat_core::traits::TrafficAccounting`).
pub type Recorder = Arc<dyn TrafficAccounting>;

/// Core outbound dialer trait implemented by `direct`, `blackhole`, `socks`, `tamizdat`, `balancer`.
#[async_trait]
pub trait OutboundDialer: Send + Sync {
    /// Outbound kind (`"direct"`, `"blackhole"`, `"socks"`, `"tamizdat"`, `"balancer"`).
    fn kind(&self) -> &'static str;

    /// Establish a TCP connection to `target` (`host:port`).
    async fn dial_tcp(&self, target: &str) -> io::Result<Box<dyn AsyncStream>>;

    /// Open a UDP packet connection suitable for sending/receiving to `target`.
    async fn dial_udp(&self, target: &str) -> io::Result<Box<dyn AsyncPacketConn>>;

    /// Release resources owned by this dialer.
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }

    /// Optional RTT probe stats for balancer health decisions.
    fn rtt_probe_snapshot(&self) -> Option<RttSnapshot> {
        None
    }

    /// Equality key used by `Registry::reload` to reuse unchanged dialers across SIGHUP.
    fn config_key(&self) -> DialerConfigKey;
}

/// Comparable configuration identity for deciding whether a dialer can be reused on reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialerConfigKey {
    Direct {
        bind_iface: String,
        bind_ip: Option<IpAddr>,
        timeout: Duration,
    },
    Blackhole,
    Socks {
        addr: String,
        username: String,
        password: String,
    },
    Tamizdat {
        uri: String,
    },
    Balancer {
        tag: String,
        mode: String,
        members: Vec<String>,
        failover_on_high_rtt: bool,
        rtt_threshold_ms: i64,
    },
    Custom(String),
}

// ============================================================================
// DirectDialer
// ============================================================================

/// Dials targets directly from the local host with optional `SO_BINDTODEVICE`
/// (Linux) and/or explicit local source IP binding.
#[derive(Debug, Clone)]
pub struct DirectDialer {
    pub timeout: Duration,
    pub bind_iface: String,
    pub bind_ip: Option<IpAddr>,
}

impl Default for DirectDialer {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            bind_iface: String::new(),
            bind_ip: None,
        }
    }
}

impl DirectDialer {
    pub fn new(bind_iface: impl Into<String>) -> Self {
        Self {
            bind_iface: bind_iface.into(),
            ..Self::default()
        }
    }

    fn effective_timeout(&self) -> Duration {
        if self.timeout.is_zero() {
            Duration::from_secs(10)
        } else {
            self.timeout
        }
    }

    async fn connect_one(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        if self.bind_iface.is_empty() && self.bind_ip.is_none() {
            return tokio::time::timeout(self.effective_timeout(), TcpStream::connect(addr))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "direct tcp dial timed out")
                })?;
        }

        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_nonblocking(true)?;
        let matching_bind_ip = self.bind_ip.filter(|ip| ip.is_ipv6() == addr.is_ipv6());
        let mut bound = false;
        if !self.bind_iface.is_empty() {
            // Skip auto source-IP bind when an explicit matching bind_ip will be bound below.
            let hint = if matching_bind_ip.is_some() {
                None
            } else {
                Some(addr.ip())
            };
            bound = bind_socket_to_device(&sock, &self.bind_iface, hint)?;
        }
        if let Some(ip) = matching_bind_ip {
            if !bound {
                bind_socket_to_ip(&sock, ip)?;
            }
        }
        let std_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
        tokio::time::timeout(self.effective_timeout(), std_sock.connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct tcp dial timed out"))?
    }
}

#[async_trait]
impl OutboundDialer for DirectDialer {
    fn kind(&self) -> &'static str {
        "direct"
    }

    async fn dial_tcp(&self, target: &str) -> io::Result<Box<dyn AsyncStream>> {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(target).await?.collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no addresses resolved for {target}"),
            ));
        }
        let mut last_err = None;
        for addr in addrs {
            match self.connect_one(addr).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(Box::new(stream));
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("direct tcp dial failed")))
    }

    async fn dial_udp(&self, target: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        let target_is_v6 = match target.parse::<SocketAddr>() {
            Ok(sa) => sa.is_ipv6(),
            Err(_) => tokio::net::lookup_host(target)
                .await
                .ok()
                .and_then(|mut iter| iter.next())
                .map(|sa| sa.is_ipv6())
                .unwrap_or(false),
        };
        let domain = if target_is_v6 {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_nonblocking(true)?;
        let matching_bind_ip = self.bind_ip.filter(|ip| ip.is_ipv6() == target_is_v6);
        let mut bound = false;
        if !self.bind_iface.is_empty() {
            let family_hint = if matching_bind_ip.is_some() {
                None
            } else if target_is_v6 {
                Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
            } else {
                Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            };
            bound = bind_socket_to_device(&sock, &self.bind_iface, family_hint)?;
        }
        if !bound {
            if let Some(ip) = matching_bind_ip {
                bind_socket_to_ip(&sock, ip)?;
            } else {
                let unspecified = if target_is_v6 {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };
                sock.bind(&unspecified.into())?;
            }
        }
        let std_udp: std::net::UdpSocket = sock.into();
        let udp = UdpSocket::from_std(std_udp)?;
        Ok(Box::new(UdpPacketConnAdapter { inner: udp }))
    }

    fn config_key(&self) -> DialerConfigKey {
        DialerConfigKey::Direct {
            bind_iface: self.bind_iface.clone(),
            bind_ip: self.bind_ip,
            timeout: self.timeout,
        }
    }
}

/// Wrapper implementing [`AsyncPacketConn`] over an unconnected `tokio::net::UdpSocket`.
pub struct UdpPacketConnAdapter {
    inner: UdpSocket,
}

impl UdpPacketConnAdapter {
    pub fn new(inner: UdpSocket) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl AsyncPacketConn for UdpPacketConnAdapter {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.inner.send_to(buf, target).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

// ============================================================================
// BlackholeDialer
// ============================================================================

/// Drops every TCP and UDP dial immediately (`kind = "blackhole"`).
#[derive(Debug, Default, Clone, Copy)]
pub struct BlackholeDialer;

#[async_trait]
impl OutboundDialer for BlackholeDialer {
    fn kind(&self) -> &'static str {
        "blackhole"
    }

    async fn dial_tcp(&self, _target: &str) -> io::Result<Box<dyn AsyncStream>> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            ERR_BLACKHOLED,
        ))
    }

    async fn dial_udp(&self, _target: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "blackhole outbound: udp blocked",
        ))
    }

    fn config_key(&self) -> DialerConfigKey {
        DialerConfigKey::Blackhole
    }
}

// ============================================================================
// SocksDialer (upstream SOCKS5 CONNECT)
// ============================================================================

/// Upstream SOCKS5 TCP CONNECT dialer (NO AUTH `0x00` and RFC 1929 USER/PASS `0x02`).
#[derive(Debug, Clone)]
pub struct SocksDialer {
    pub addr: String,
    pub username: String,
    pub password: String,
    pub timeout: Duration,
}

impl SocksDialer {
    pub fn new(
        addr: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            addr: addr.into(),
            username: username.into(),
            password: password.into(),
            timeout: Duration::from_secs(10),
        }
    }

    /// Parse `socks5://[user:pass@]host:port` (or `socks://...`).
    pub fn from_uri(raw: &str) -> io::Result<Self> {
        let u = url::Url::parse(raw.trim()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("parse socks uri: {e}"))
        })?;
        if u.scheme() != "socks5" && u.scheme() != "socks" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported socks scheme {:?}", u.scheme()),
            ));
        }
        let host = u
            .host_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socks uri missing host"))?;
        let port = u
            .port()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socks uri missing port"))?;
        let addr = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok(Self::new(
            addr,
            u.username().to_string(),
            u.password().unwrap_or("").to_string(),
        ))
    }

    async fn handshake(&self, stream: &mut TcpStream, target: &str) -> io::Result<()> {
        let (host, port) = split_host_port(target)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let want_auth = !self.username.is_empty() || !self.password.is_empty();
        let greet: [u8; 3] = if want_auth {
            [0x05, 0x01, 0x02]
        } else {
            [0x05, 0x01, 0x00]
        };
        stream.write_all(&greet).await?;

        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x05 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("upstream not SOCKS5 (ver={})", resp[0]),
            ));
        }
        match resp[1] {
            0x00 => {}
            0x02 => {
                if !want_auth {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "upstream wants USER/PASS but none configured",
                    ));
                }
                if self.username.len() > 255 || self.password.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "socks5 credentials exceed 255 bytes",
                    ));
                }
                let mut buf = Vec::with_capacity(3 + self.username.len() + self.password.len());
                buf.push(0x01);
                buf.push(self.username.len() as u8);
                buf.extend_from_slice(self.username.as_bytes());
                buf.push(self.password.len() as u8);
                buf.extend_from_slice(self.password.as_bytes());
                stream.write_all(&buf).await?;

                let mut ar = [0u8; 2];
                stream.read_exact(&mut ar).await?;
                if ar[1] != 0x00 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("upstream auth rejected (status={})", ar[1]),
                    ));
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("upstream rejected auth methods (selected=0x{other:02x})"),
                ));
            }
        }

        // Request: VER CMD RSV ATYP DST.ADDR DST.PORT
        let mut req_buf = vec![0x05, 0x01, 0x00];
        encode_socks_addr(&host, &mut req_buf)?;
        req_buf.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req_buf).await?;

        // Reply: VER REP RSV ATYP BND.ADDR BND.PORT
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("upstream CONNECT failed (rep={})", hdr[1]),
            ));
        }
        match hdr[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut skip = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("upstream bad ATYP {other}"),
                ));
            }
        }
        Ok(())
    }
}

fn encode_socks_addr(host: &str, out: &mut Vec<u8>) -> io::Result<()> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
        return Ok(());
    }
    let lower = host.to_ascii_lowercase();
    if lower.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("hostname too long ({})", lower.len()),
        ));
    }
    out.push(0x03);
    out.push(lower.len() as u8);
    out.extend_from_slice(lower.as_bytes());
    Ok(())
}

#[async_trait]
impl OutboundDialer for SocksDialer {
    fn kind(&self) -> &'static str {
        "socks"
    }

    async fn dial_tcp(&self, target: &str) -> io::Result<Box<dyn AsyncStream>> {
        let timeout = if self.timeout.is_zero() {
            Duration::from_secs(10)
        } else {
            self.timeout
        };
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(&self.addr))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "upstream socks dial timed out")
            })??;
        let _ = stream.set_nodelay(true);
        tokio::time::timeout(timeout, self.handshake(&mut stream, target))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream socks handshake timed out",
                )
            })??;
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, _target: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "socks outbound supports tcp CONNECT only",
        ))
    }

    fn config_key(&self) -> DialerConfigKey {
        DialerConfigKey::Socks {
            addr: self.addr.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
        }
    }
}

// ============================================================================
// TamizdatDialer (lazy client construction via injected factory)
// ============================================================================

struct TamizdatDialerState {
    client: Option<Arc<dyn TamizdatClient>>,
    closed: bool,
}

/// Lazily constructs one upstream [`TamizdatClient`] on first dial and
/// delegates TCP/UDP connections through it (`internal/outbounds/dialer.go`).
pub struct TamizdatDialer {
    uri: String,
    cfg: TamizdatUrlConfig,
    factory: ClientFactory,
    state: Mutex<TamizdatDialerState>,
}

impl fmt::Debug for TamizdatDialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TamizdatDialer")
            .field("uri", &self.uri)
            .field("server_addr", &self.cfg.server_addr)
            .finish()
    }
}

impl TamizdatDialer {
    pub fn new(uri: impl Into<String>, factory: ClientFactory) -> io::Result<Self> {
        let uri = uri.into();
        let cfg = configurl::parse(&uri)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        Ok(Self {
            uri,
            cfg,
            factory,
            state: Mutex::new(TamizdatDialerState {
                client: None,
                closed: false,
            }),
        })
    }

    pub fn uri(&self) -> &str {
        &self.uri
    }

    pub fn config(&self) -> &TamizdatUrlConfig {
        &self.cfg
    }

    fn ensure_client(&self) -> io::Result<Arc<dyn TamizdatClient>> {
        let mut guard = self.state.lock();
        if guard.closed {
            return Err(io::Error::other("tamizdat outbound is closed"));
        }
        if let Some(cli) = &guard.client {
            return Ok(Arc::clone(cli));
        }
        let cli = (self.factory)(self.cfg.clone())
            .map_err(|e| io::Error::other(format!("create tamizdat client: {e}")))?;
        guard.client = Some(Arc::clone(&cli));
        Ok(cli)
    }
}

#[async_trait]
impl OutboundDialer for TamizdatDialer {
    fn kind(&self) -> &'static str {
        "tamizdat"
    }

    async fn dial_tcp(&self, target: &str) -> io::Result<Box<dyn AsyncStream>> {
        let cli = self.ensure_client()?;
        cli.dial_tcp(target).await
    }

    async fn dial_udp(&self, target: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        let cli = self.ensure_client()?;
        cli.dial_udp(target).await
    }

    async fn close(&self) -> io::Result<()> {
        let client = {
            let mut guard = self.state.lock();
            if guard.closed {
                return Ok(());
            }
            guard.closed = true;
            guard.client.take()
        };
        if let Some(cli) = client {
            cli.close().await?;
        }
        Ok(())
    }

    fn rtt_probe_snapshot(&self) -> Option<RttSnapshot> {
        let cli = self.state.lock().client.clone()?;
        let st = cli.rtt_probe_snapshot();
        if st.p50_ms < 0 && st.last_ms < 0 && st.consec_fails == 0 {
            None
        } else {
            Some(st)
        }
    }

    fn config_key(&self) -> DialerConfigKey {
        DialerConfigKey::Tamizdat {
            uri: self.uri.clone(),
        }
    }
}

/// Newtype adapter exposing any `Arc<dyn OutboundDialer>` as [`AsyncDialer`].
#[derive(Clone)]
pub struct OutboundAsyncDialer(pub Arc<dyn OutboundDialer>);

#[async_trait]
impl AsyncDialer for OutboundAsyncDialer {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        self.0.dial_tcp(addr).await
    }

    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        self.0.dial_udp(addr).await
    }
}
