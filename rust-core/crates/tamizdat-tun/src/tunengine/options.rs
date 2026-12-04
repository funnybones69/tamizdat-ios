//! TUN engine options, flow metadata, and device/client traits.
//!
//! 1:1 port of Go `internal/tunengine/options.go`.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};

/// Transport protocol of an intercepted IP flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkKind {
    Tcp,
    Udp,
}

impl fmt::Display for NetworkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
        }
    }
}

/// Flow metadata extracted by the userspace TCP/IP stack (`tun2socks/metadata` parity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowMetadata {
    pub network: NetworkKind,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

impl FlowMetadata {
    pub fn source_addr(&self) -> SocketAddr {
        SocketAddr::new(self.src_ip, self.src_port)
    }

    pub fn destination_addr(&self) -> SocketAddr {
        SocketAddr::new(self.dst_ip, self.dst_port)
    }

    pub fn source_string(&self) -> String {
        self.source_addr().to_string()
    }

    pub fn destination_string(&self) -> String {
        self.destination_addr().to_string()
    }
}

/// Richer per-flow request preserved for source-, inbound-, and user-scoped routing
/// (port of Go `node.Request` + `tunengine.RequestProxyClient`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRequest {
    pub network: NetworkKind,
    pub target_host: String,
    pub target_port: u16,
    pub source_ip: Option<IpAddr>,
    pub inbound_tag: String,
    pub user: String,
}

impl FlowRequest {
    pub fn from_metadata(meta: &FlowMetadata) -> Self {
        Self {
            network: meta.network,
            target_host: meta.dst_ip.to_string(),
            target_port: meta.dst_port,
            source_ip: Some(meta.src_ip),
            inbound_tag: "tun".to_string(),
            user: String::new(),
        }
    }

    pub fn address(&self) -> String {
        if self.target_host.contains(':') && !self.target_host.starts_with('[') {
            format!("[{}]:{}", self.target_host, self.target_port)
        } else {
            format!("{}:{}", self.target_host, self.target_port)
        }
    }
}

/// Optional extension trait over [`AsyncDialer`] preserving full [`FlowRequest`]
/// metadata (`source_ip`, `inbound_tag`, `user`) for local router inbounds.
#[async_trait]
pub trait RequestProxyClient: Send + Sync {
    async fn dial_request(&self, req: &FlowRequest) -> io::Result<Box<dyn AsyncStream>>;
    async fn dial_packet_request(&self, req: &FlowRequest) -> io::Result<Box<dyn AsyncPacketConn>>;
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Blanket adapter turning any `Arc<dyn AsyncDialer>` into a [`RequestProxyClient`].
pub struct AsyncDialerAdapter {
    inner: Arc<dyn AsyncDialer>,
}

impl AsyncDialerAdapter {
    pub fn new(inner: Arc<dyn AsyncDialer>) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl RequestProxyClient for AsyncDialerAdapter {
    async fn dial_request(&self, req: &FlowRequest) -> io::Result<Box<dyn AsyncStream>> {
        self.inner.dial_tcp(&req.address()).await
    }

    async fn dial_packet_request(&self, req: &FlowRequest) -> io::Result<Box<dyn AsyncPacketConn>> {
        self.inner.dial_udp(&req.address()).await
    }
}

/// Abstract L3 TUN packet device implemented by Linux `/dev/net/tun`,
/// Windows WinTun, and in-memory virtual devices for testing.
#[async_trait]
pub trait TunDevice: Send + Sync {
    fn name(&self) -> &str;
    fn kind(&self) -> &'static str;
    fn mtu(&self) -> usize;
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize>;
    async fn write_packet(&self, pkt: &[u8]) -> io::Result<usize>;
    /// Write a batch of outbound L3 packets. Implementations backed by a
    /// non-blocking OS descriptor (e.g. Darwin `utun`) override this to drain
    /// the whole batch under a single readiness wait.
    async fn write_packets(&self, pkts: &[Vec<u8>]) -> io::Result<usize> {
        let mut written = 0usize;
        for pkt in pkts {
            written += self.write_packet(pkt).await?;
        }
        Ok(written)
    }
    fn close(&self);
}

/// Callback executed once the TUN device and userspace netstack are up.
pub type PostTunUpFn = Arc<dyn Fn() -> io::Result<()> + Send + Sync>;

/// Full TUN engine configuration matching Go `tunengine.Options`.
#[derive(Clone)]
pub struct Options {
    pub name: String,
    pub mtu: usize,
    pub debug: bool,
    pub tcp_moderate_receive_buffer: bool,
    pub tcp_send_buffer_size: usize,
    pub tcp_receive_buffer_size: usize,
    pub tun_ip: String,
    pub tun_prefix: u8,
    pub auto_route: bool,
    pub dial_attempt_timeout: Duration,
    pub dial_concurrency: usize,
    pub dial_active_concurrency: usize,
    pub dial_open_interval: Duration,
    pub dial_target_cooldown: Option<Duration>,
    pub dial_target_cooldown_max: Option<Duration>,
    pub dial_min_attempt_budget: Duration,
    pub dial_recovery_threshold: usize,
    pub dial_recovery_backoff: Duration,
    pub udp_idle_timeout: Duration,
    pub drop_private_destinations: bool,
    pub drop_all_udp: bool,
    pub drop_non_dns_udp: bool,
    pub drop_quic: bool,
    pub blocked_endpoints: Vec<SocketAddr>,
    pub post_tun_up: Option<PostTunUpFn>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            name: "tun0".to_string(),
            mtu: 1500,
            debug: false,
            tcp_moderate_receive_buffer: true,
            tcp_send_buffer_size: 0,
            tcp_receive_buffer_size: 0,
            tun_ip: "10.255.0.2".to_string(),
            tun_prefix: 24,
            auto_route: false,
            dial_attempt_timeout: Duration::from_secs(3),
            dial_concurrency: 0,
            dial_active_concurrency: 0,
            dial_open_interval: Duration::ZERO,
            dial_target_cooldown: None,
            dial_target_cooldown_max: None,
            dial_min_attempt_budget: Duration::ZERO,
            dial_recovery_threshold: 0,
            dial_recovery_backoff: Duration::ZERO,
            udp_idle_timeout: Duration::from_secs(120),
            drop_private_destinations: false,
            drop_all_udp: false,
            drop_non_dns_udp: false,
            drop_quic: false,
            blocked_endpoints: Vec::new(),
            post_tun_up: None,
        }
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("name", &self.name)
            .field("mtu", &self.mtu)
            .field("debug", &self.debug)
            .field("tun_ip", &self.tun_ip)
            .field("tun_prefix", &self.tun_prefix)
            .field("auto_route", &self.auto_route)
            .field("dial_attempt_timeout", &self.dial_attempt_timeout)
            .field("dial_concurrency", &self.dial_concurrency)
            .field("dial_active_concurrency", &self.dial_active_concurrency)
            .field("drop_private_destinations", &self.drop_private_destinations)
            .field("drop_all_udp", &self.drop_all_udp)
            .field("drop_non_dns_udp", &self.drop_non_dns_udp)
            .field("drop_quic", &self.drop_quic)
            .finish()
    }
}
