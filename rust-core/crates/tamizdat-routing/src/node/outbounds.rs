//! Node outbound implementations (`freedom` with SSRF guard, `blackhole`,
//! `socks`, and `samizdat` client hook).
//!
//! Direct Rust port of Go `node/outbound*.go` and `ssrf_guard.go`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tamizdat_core::traits::{AsyncPacketConn, AsyncStream};
use tokio::net::{TcpStream, UdpSocket};

use crate::node::config::{SamizdatClientSettings, SocksOutSettings};
use crate::node::dispatcher::{DispatchError, NodeOutbound};
use crate::node::rules::Request;
use crate::node::uri::{join_host_port, parse_uri};
use crate::outbounds::dialer::{OutboundDialer, SocksDialer, TamizdatClient, UdpPacketConnAdapter};

/// Returns `true` if `ip` is private, loopback, link-local, CGNAT, multicast,
/// unspecified, broadcast/reserved, or IPv6 ULA (`ssrf_guard.go`).
pub fn is_unsafe_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || a == 0
                || (a == 100 && (b & 0xC0) == 0x40) // 100.64.0.0/10 CGNAT
                || a >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0) // 64:ff9b::/96 NAT64 well-known
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001) // 64:ff9b:1::/48 NAT64 local
                || (segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0xffff && segs[5] == 0) // ::ffff:0:0:0/96 IPv4-translated
                || (segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0) // ::/96 deprecated IPv4-compatible
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // 100::/64 discard-only
        }
    }
}

/// Resolve `host:port` and return the first non-reserved `SocketAddr` to
/// prevent SSRF and DNS-rebinding TOCTOU (`ssrf_guard.go`).
pub async fn resolve_and_validate_destination(host: &str, port: u16) -> io::Result<SocketAddr> {
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "destination resolves to unsafe address: invalid port 0",
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_unsafe_ip(ip) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "destination resolves to unsafe address: literal IP {ip} in reserved range"
                ),
            ));
        }
        return Ok(SocketAddr::new(ip, port));
    }

    let lookup = tokio::net::lookup_host((host, port)).await?;
    let addrs: Vec<SocketAddr> = lookup.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("dns lookup {host:?}: no records"),
        ));
    }
    for sa in addrs {
        if !is_unsafe_ip(sa.ip()) {
            return Ok(sa);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "destination resolves to unsafe address: all resolved IPs for {host:?} are private/reserved"
        ),
    ))
}

/// Direct outbound (`protocol = "freedom"`) protected by the SSRF guard.
#[derive(Debug, Clone)]
pub struct FreedomOutbound {
    tag: String,
    timeout: Duration,
    enforce_ssrf_guard: bool,
}

impl FreedomOutbound {
    pub fn new(tag: impl Into<String>, timeout: Duration) -> Self {
        Self {
            tag: tag.into(),
            timeout: if timeout.is_zero() {
                Duration::from_secs(10)
            } else {
                timeout
            },
            enforce_ssrf_guard: true,
        }
    }

    /// Create a freedom outbound with SSRF guard toggled (useful in localhost integration tests).
    pub fn with_ssrf_guard(mut self, enabled: bool) -> Self {
        self.enforce_ssrf_guard = enabled;
        self
    }

    async fn resolve_target(&self, req: &Request) -> io::Result<SocketAddr> {
        if self.enforce_ssrf_guard {
            resolve_and_validate_destination(&req.target_host, req.target_port).await
        } else {
            let mut addrs =
                tokio::net::lookup_host((req.target_host.as_str(), req.target_port)).await?;
            addrs.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no address for {}", req.address()),
                )
            })
        }
    }
}

#[async_trait]
impl NodeOutbound for FreedomOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, req: &Request) -> Result<Box<dyn AsyncStream>, DispatchError> {
        let target = self.resolve_target(req).await?;
        let stream = tokio::time::timeout(self.timeout, TcpStream::connect(target))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "freedom dial timed out"))??;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, req: &Request) -> Result<Box<dyn AsyncPacketConn>, DispatchError> {
        let target = self.resolve_target(req).await?;
        let bind_addr: SocketAddr = if target.is_ipv6() {
            "[::]:0".parse().expect("valid ipv6 unspecified")
        } else {
            "0.0.0.0:0".parse().expect("valid ipv4 unspecified")
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(target).await?;
        Ok(Box::new(ConnectedUdpPacketConn {
            inner: sock,
            peer: target,
        }))
    }
}

/// Connected UDP socket implementing [`AsyncPacketConn`] with a fixed peer
/// (matches Go `udpConnAdapter` in `node/outbound_freedom.go`).
struct ConnectedUdpPacketConn {
    inner: UdpSocket,
    peer: SocketAddr,
}

#[async_trait]
impl AsyncPacketConn for ConnectedUdpPacketConn {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let n = self.inner.recv(buf).await?;
        Ok((n, self.peer))
    }

    async fn send_to(&self, buf: &[u8], _target: SocketAddr) -> io::Result<usize> {
        self.inner.send(buf).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Sink outbound (`protocol = "blackhole"`) that drops every connection.
#[derive(Debug, Clone)]
pub struct BlackholeOutbound {
    tag: String,
}

impl BlackholeOutbound {
    pub fn new(tag: impl Into<String>) -> Self {
        Self { tag: tag.into() }
    }
}

#[async_trait]
impl NodeOutbound for BlackholeOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, _req: &Request) -> Result<Box<dyn AsyncStream>, DispatchError> {
        Err(DispatchError::Blackholed)
    }
}

/// Upstream SOCKS5 outbound (`protocol = "socks"`).
#[derive(Debug, Clone)]
pub struct SocksOutbound {
    tag: String,
    dialer: SocksDialer,
}

impl SocksOutbound {
    pub fn new(tag: impl Into<String>, settings: &serde_json::Value) -> io::Result<Self> {
        let tag = tag.into();
        let s: SocksOutSettings = if settings.is_null() {
            SocksOutSettings::default()
        } else {
            serde_json::from_value(settings.clone()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("socks outbound {tag:?} settings: {e}"),
                )
            })?
        };
        if s.addr.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("socks outbound {tag:?}: addr required"),
            ));
        }
        Ok(Self {
            tag,
            dialer: SocksDialer::new(s.addr, s.username, s.password),
        })
    }
}

#[async_trait]
impl NodeOutbound for SocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, req: &Request) -> Result<Box<dyn AsyncStream>, DispatchError> {
        let stream = self.dialer.dial_tcp(&req.address()).await?;
        Ok(stream)
    }
}

/// Validated settings resolved for a `tamizdat`/`samizdat` node outbound.
#[derive(Debug, Clone)]
pub struct ResolvedSamizdatClientConfig {
    pub server_addr: String,
    pub server_names: Vec<String>,
    pub public_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub fingerprint: String,
    pub pool_variant: String,
    pub min_transports: u32,
    pub max_transports: u32,
    pub rotation_overlap_allowance: u32,
    pub bytes_per_transport_soft_cap: i64,
    pub cover_traffic_enabled: bool,
    pub cover_traffic_targets: Vec<String>,
    pub idle_timeout: Duration,
    pub connect_timeout: Duration,
}

/// Hook allowing higher crates (`tamizdat-client`) to back `node` tamizdat outbounds
/// without introducing a cyclic dependency.
pub type SamizdatOutboundFactory =
    Arc<dyn Fn(&ResolvedSamizdatClientConfig) -> io::Result<Arc<dyn TamizdatClient>> + Send + Sync>;

/// Tamizdat/Samizdat tunnel outbound (`protocol = "tamizdat" | "samizdat"`).
pub struct SamizdatOutbound {
    tag: String,
    config: ResolvedSamizdatClientConfig,
    client: Option<Arc<dyn TamizdatClient>>,
}

impl SamizdatOutbound {
    pub fn new(
        tag: impl Into<String>,
        settings: &serde_json::Value,
        factory: Option<&SamizdatOutboundFactory>,
    ) -> io::Result<Self> {
        let tag = tag.into();
        let s: SamizdatClientSettings = if settings.is_null() {
            SamizdatClientSettings::default()
        } else {
            serde_json::from_value(settings.clone()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("samizdat outbound {tag:?} settings: {e}"),
                )
            })?
        };
        let config = resolve_samizdat_client_settings(&tag, &s)?;
        let client = match factory {
            Some(f) => Some(f(&config)?),
            None => None,
        };
        Ok(Self {
            tag,
            config,
            client,
        })
    }

    pub fn config(&self) -> &ResolvedSamizdatClientConfig {
        &self.config
    }
}

fn resolve_samizdat_client_settings(
    tag: &str,
    s: &SamizdatClientSettings,
) -> io::Result<ResolvedSamizdatClientConfig> {
    if !s.uri.is_empty() {
        let profile = parse_uri(&s.uri).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("samizdat outbound {tag:?} uri: {e}"),
            )
        })?;
        return Ok(ResolvedSamizdatClientConfig {
            server_addr: join_host_port(&profile.host, profile.port),
            server_names: vec![profile.primary_sni],
            public_key: profile.pubkey,
            short_ids: vec![profile.master_short_id],
            fingerprint: s.fingerprint.clone(),
            pool_variant: profile.pool_variant,
            min_transports: profile.min_transports,
            max_transports: profile.max_transports,
            rotation_overlap_allowance: profile.rotation_overlap_allowance,
            bytes_per_transport_soft_cap: profile.bytes_per_transport_soft_cap,
            cover_traffic_enabled: s.cover_traffic_enabled,
            cover_traffic_targets: profile.cover_traffic_targets,
            idle_timeout: Duration::from_millis(s.idle_timeout_ms),
            connect_timeout: Duration::from_millis(s.connect_timeout_ms),
        });
    }

    if s.server_addr.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("samizdat outbound {tag:?}: server_addr required"),
        ));
    }
    if s.server_names.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("samizdat outbound {tag:?}: server_names required"),
        ));
    }
    let pub_vec = hex::decode(s.public_key_hex.trim()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("samizdat outbound {tag:?}: public_key_hex must be 64 hex chars"),
        )
    })?;
    let public_key: [u8; 32] = pub_vec.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("samizdat outbound {tag:?}: public_key_hex must be 64 hex chars"),
        )
    })?;

    if s.shortids_hex.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("samizdat outbound {tag:?}: shortids_hex required"),
        ));
    }
    let mut short_ids = Vec::with_capacity(s.shortids_hex.len());
    for h in &s.shortids_hex {
        let bytes = hex::decode(h.trim()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("samizdat outbound {tag:?}: shortid {h:?} must be 16 hex chars"),
            )
        })?;
        let id: [u8; 8] = bytes.try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("samizdat outbound {tag:?}: shortid {h:?} must be 16 hex chars"),
            )
        })?;
        short_ids.push(id);
    }

    Ok(ResolvedSamizdatClientConfig {
        server_addr: s.server_addr.clone(),
        server_names: s.server_names.clone(),
        public_key,
        short_ids,
        fingerprint: s.fingerprint.clone(),
        pool_variant: s.pool_variant.clone(),
        min_transports: s.min_transports,
        max_transports: s.max_transports,
        rotation_overlap_allowance: s.rotation_overlap_allowance,
        bytes_per_transport_soft_cap: s.bytes_per_transport_soft_cap,
        cover_traffic_enabled: s.cover_traffic_enabled,
        cover_traffic_targets: s.cover_traffic_targets.clone(),
        idle_timeout: Duration::from_millis(s.idle_timeout_ms),
        connect_timeout: Duration::from_millis(s.connect_timeout_ms),
    })
}

#[async_trait]
impl NodeOutbound for SamizdatOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, req: &Request) -> Result<Box<dyn AsyncStream>, DispatchError> {
        let Some(cli) = &self.client else {
            return Err(DispatchError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "samizdat outbound {:?}: no tamizdat client hook registered",
                    self.tag
                ),
            )));
        };
        Ok(cli.dial_tcp(&req.address()).await?)
    }

    async fn dial_udp(&self, req: &Request) -> Result<Box<dyn AsyncPacketConn>, DispatchError> {
        let Some(cli) = &self.client else {
            return Err(DispatchError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "samizdat outbound {:?}: no tamizdat client hook registered",
                    self.tag
                ),
            )));
        };
        Ok(cli.dial_udp(&req.address()).await?)
    }

    async fn close(&self) -> Result<(), DispatchError> {
        if let Some(cli) = &self.client {
            cli.close().await?;
        }
        Ok(())
    }
}

/// Re-export for consumers wrapping an unconnected UDP socket.
pub fn unconnected_udp_packet_conn(sock: UdpSocket) -> Box<dyn AsyncPacketConn> {
    Box::new(UdpPacketConnAdapter::new(sock))
}
