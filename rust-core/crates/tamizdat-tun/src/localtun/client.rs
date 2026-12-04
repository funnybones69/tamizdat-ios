//! Local TUN client adapting router TUN flows to an outbound resolver,
//! [`RoutingResolver`], [`TrafficAccounting`], and [`tamizdat_fakeip::Table`].
//!
//! 1:1 port of Go `internal/localtun/client.go`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use ipnet::Ipv4Net;
use parking_lot::RwLock;
use tamizdat_core::traits::{
    AsyncDialer, AsyncPacketConn, AsyncStream, RoutingResolver, TrafficAccounting,
};
use tamizdat_fakeip::Table as FakeIpTable;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tunengine::options::{FlowRequest, NetworkKind, RequestProxyClient};

/// Error surfaced for a destination inside the fake-IP pool with no table entry.
pub const ERR_UNKNOWN_FAKE_IP: &str =
    "local TUN: unknown fake-IP destination (stale mapping, re-resolve DNS)";

/// Immutable per-flow routing decision plan swapped atomically on `ApplyRouting`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagPlan {
    pub preselected_tag: String,
    pub per_flow_fallback: String,
    pub user_fallback: String,
    pub multi_tunnel: bool,
}

impl TagPlan {
    pub fn default_with_fallback(fallback: &str) -> Self {
        let fb = fallback.trim();
        let fb = if fb.is_empty() { "direct" } else { fb }.to_string();
        Self {
            preselected_tag: String::new(),
            per_flow_fallback: fb.clone(),
            user_fallback: fb,
            multi_tunnel: false,
        }
    }
}

/// Classification of a flow's destination relative to the fake-IP pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeClass {
    /// Destination outside the fake-IP pool (real IP classified by nft).
    Real,
    /// Pool address successfully recovered to its original domain name.
    Known,
    /// Pool address missing from table (stale/lost mapping — must be refused).
    Unknown,
}

/// Resolves an exact outbound tag to an [`AsyncDialer`] (abstraction over
/// `outbounds::Registry::resolve_exact`).
pub trait OutboundResolver: Send + Sync {
    fn resolve_exact(&self, tag: &str) -> io::Result<(Arc<dyn AsyncDialer>, String)>;
}

/// Optional DNS resolver override for fake->direct UDP associations (production
/// uses external resolvers bypassing the fake DNS plane; tests inject stubs).
#[async_trait]
pub trait DirectUdpResolver: Send + Sync {
    async fn lookup_ipv4(&self, domain: &str) -> io::Result<Ipv4Addr>;
}

/// Default direct UDP resolver resolving via `tokio::net::lookup_host`.
pub struct SystemDirectUdpResolver;

#[async_trait]
impl DirectUdpResolver for SystemDirectUdpResolver {
    async fn lookup_ipv4(&self, domain: &str) -> io::Result<Ipv4Addr> {
        let addrs = tokio::net::lookup_host((domain, 0)).await?;
        for addr in addrs {
            if let IpAddr::V4(v4) = addr.ip() {
                return Ok(v4);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no A records for {domain:?}"),
        ))
    }
}

/// Router local-TUN client bridging `tunengine` flows to outbounds, routing
/// rules, fake-IP recovery, and byte accounting.
pub struct LocalTunClient {
    registry: Arc<dyn OutboundResolver>,
    routing: Option<Arc<dyn RoutingResolver>>,
    accounting: Option<Arc<dyn TrafficAccounting>>,
    user_id: String,
    user_name: String,
    sniff: bool,
    closed: AtomicBool,
    plan: RwLock<TagPlan>,
    fake_table: RwLock<Option<Arc<FakeIpTable>>>,
    direct_udp_resolver: RwLock<Arc<dyn DirectUdpResolver>>,
}

impl LocalTunClient {
    pub fn new(
        registry: Arc<dyn OutboundResolver>,
        routing: Option<Arc<dyn RoutingResolver>>,
        accounting: Option<Arc<dyn TrafficAccounting>>,
        user_id: impl Into<String>,
        user_name: impl Into<String>,
        fallback_tag: &str,
        sniff_enabled: bool,
    ) -> Self {
        Self {
            registry,
            routing,
            accounting,
            user_id: user_id.into(),
            user_name: user_name.into(),
            sniff: sniff_enabled,
            closed: AtomicBool::new(false),
            plan: RwLock::new(TagPlan::default_with_fallback(fallback_tag)),
            fake_table: RwLock::new(None),
            direct_udp_resolver: RwLock::new(Arc::new(SystemDirectUdpResolver)),
        }
    }

    pub fn set_fake_ip_table(&self, table: Option<Arc<FakeIpTable>>) {
        *self.fake_table.write() = table;
    }

    pub fn set_direct_udp_resolver(&self, resolver: Arc<dyn DirectUdpResolver>) {
        *self.direct_udp_resolver.write() = resolver;
    }

    pub fn use_preselected_outbound(&self, tag: &str) {
        let mut guard = self.plan.write();
        guard.preselected_tag = tag.trim().to_string();
    }

    pub fn update_tag_plan(&self, mut plan: TagPlan) {
        if plan.per_flow_fallback.trim().is_empty() {
            plan.per_flow_fallback = "direct".to_string();
        }
        if plan.user_fallback.trim().is_empty() {
            plan.user_fallback = plan.per_flow_fallback.clone();
        }
        *self.plan.write() = plan;
    }

    pub fn current_plan(&self) -> TagPlan {
        self.plan.read().clone()
    }

    pub fn sniff_enabled(&self) -> bool {
        self.sniff
    }

    /// Map a fake-pool destination back to its domain, rewriting `req.target_host`.
    pub fn restore_fake_class(&self, req: &mut FlowRequest) -> (String, FakeClass) {
        let table = self.fake_table.read().clone();
        let Some(table) = table else {
            return (String::new(), FakeClass::Real);
        };
        if req.target_host.is_empty() {
            return (String::new(), FakeClass::Real);
        }
        let Ok(addr) = req.target_host.parse::<Ipv4Addr>() else {
            return (String::new(), FakeClass::Real);
        };
        let (pool_ip, prefix) = table.pool();
        let Ok(pool_net) = Ipv4Net::new(pool_ip, prefix) else {
            return (String::new(), FakeClass::Real);
        };
        if !pool_net.contains(&addr) {
            return (String::new(), FakeClass::Real);
        }
        match table.lookup(addr) {
            Some(domain) => {
                req.target_host = domain.clone();
                (domain, FakeClass::Known)
            }
            None => (String::new(), FakeClass::Unknown),
        }
    }

    /// Select outbound tag for a flow following Go `resolveOutboundForFlow`:
    /// - Real-IP flow with `preselected_tag` keeps that nft-classified tag.
    /// - Fake-recovered flows always evaluate full routing rules and fall back
    ///   to `user_fallback` (never `preselected_tag`).
    pub fn resolve_outbound_for_flow(&self, req: &FlowRequest, fake_recovered: bool) -> String {
        let plan = self.current_plan();
        if !fake_recovered && !plan.preselected_tag.is_empty() {
            return plan.preselected_tag;
        }
        if let Some(router) = &self.routing {
            let network = req.network.to_string();
            let tag = router.resolve(
                &network,
                &req.target_host,
                req.target_port,
                &req.inbound_tag,
                &req.user,
            );
            let trimmed = tag.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if fake_recovered && !plan.user_fallback.is_empty() {
            return plan.user_fallback;
        }
        plan.per_flow_fallback
    }
}

#[async_trait]
impl RequestProxyClient for LocalTunClient {
    async fn dial_request(&self, req: &FlowRequest) -> io::Result<Box<dyn AsyncStream>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "local TUN client is closed",
            ));
        }
        if req.network != NetworkKind::Tcp {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("local TUN: unsupported TCP network {}", req.network),
            ));
        }
        if req.target_host.is_empty() || req.target_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "local TUN: invalid TCP destination",
            ));
        }

        let mut request = req.clone();
        request.network = NetworkKind::Tcp;
        request.inbound_tag = "local-tun".to_string();
        request.user = self.user_name.clone();

        let (restored_domain, cls) = self.restore_fake_class(&mut request);
        if cls == FakeClass::Unknown {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                ERR_UNKNOWN_FAKE_IP,
            ));
        }

        let tag_pick = self.resolve_outbound_for_flow(&request, !restored_domain.is_empty());
        if tag_pick == "block" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local TUN: TCP blocked by routing rule",
            ));
        }

        let (dialer, resolved_tag) = self.registry.resolve_exact(&tag_pick)?;
        let upstream = dialer.dial_tcp(&request.address()).await?;
        Ok(Box::new(MeteredTcpStream {
            inner: upstream,
            accounting: self.accounting.clone(),
            user_id: self.user_id.clone(),
            tag: resolved_tag,
            up: AtomicI64::new(0),
            down: AtomicI64::new(0),
        }))
    }

    async fn dial_packet_request(&self, req: &FlowRequest) -> io::Result<Box<dyn AsyncPacketConn>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "local TUN client is closed",
            ));
        }
        let mut request = req.clone();
        request.network = NetworkKind::Udp;
        request.inbound_tag = "local-tun".to_string();
        request.user = self.user_name.clone();

        let fake_host = req.target_host.clone();
        let (restored_domain, cls) = self.restore_fake_class(&mut request);
        if cls == FakeClass::Unknown {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                ERR_UNKNOWN_FAKE_IP,
            ));
        }

        let tag_pick = self.resolve_outbound_for_flow(&request, !restored_domain.is_empty());
        if tag_pick == "block" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local TUN: UDP blocked by routing rule",
            ));
        }

        let (dialer, resolved_tag) = self.registry.resolve_exact(&tag_pick)?;
        let pc = dialer.dial_udp(&request.address()).await?;
        let mut conn: Box<dyn AsyncPacketConn> = Box::new(MeteredPacketConn {
            inner: pc,
            accounting: self.accounting.clone(),
            user_id: self.user_id.clone(),
            tag: resolved_tag,
            up: AtomicI64::new(0),
            down: AtomicI64::new(0),
            flushed: AtomicBool::new(false),
        });

        // Fake-recovered flow on a direct outbound: translate fake <-> real IPv4 endpoint.
        if !restored_domain.is_empty() && tag_pick == "direct" {
            let fake_ip: Ipv4Addr = fake_host.parse().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid fake host {fake_host:?}"),
                )
            })?;
            let resolver = self.direct_udp_resolver.read().clone();
            let real_ip = resolver.lookup_ipv4(&restored_domain).await.map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("local TUN: direct UDP for recovered domain {restored_domain:?}: {e}"),
                )
            })?;
            conn = Box::new(FakeDirectPacketConn {
                inner: conn,
                fake: SocketAddr::new(IpAddr::V4(fake_ip), request.target_port),
                real: SocketAddr::new(IpAddr::V4(real_ip), request.target_port),
            });
        }

        Ok(conn)
    }

    async fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

struct MeteredTcpStream {
    inner: Box<dyn AsyncStream>,
    accounting: Option<Arc<dyn TrafficAccounting>>,
    user_id: String,
    tag: String,
    up: AtomicI64,
    down: AtomicI64,
}

impl AsyncRead for MeteredTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before) as i64;
            if delta > 0 {
                self.down.fetch_add(delta, Ordering::Relaxed);
            }
        }
        res
    }
}

impl AsyncWrite for MeteredTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.up.fetch_add(*n as i64, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl Drop for MeteredTcpStream {
    fn drop(&mut self) {
        let up = self.up.load(Ordering::Relaxed);
        let down = self.down.load(Ordering::Relaxed);
        if let Some(acc) = &self.accounting {
            if up != 0 || down != 0 {
                acc.add_user(&self.user_id, "", up, down);
                acc.add_outbound(&self.tag, up, down);
            }
        }
    }
}

struct MeteredPacketConn {
    inner: Box<dyn AsyncPacketConn>,
    accounting: Option<Arc<dyn TrafficAccounting>>,
    user_id: String,
    tag: String,
    up: AtomicI64,
    down: AtomicI64,
    flushed: AtomicBool,
}

impl MeteredPacketConn {
    fn flush_accounting(&self) {
        if !self.flushed.swap(true, Ordering::SeqCst) {
            let up = self.up.load(Ordering::Relaxed);
            let down = self.down.load(Ordering::Relaxed);
            if let Some(acc) = &self.accounting {
                if up != 0 || down != 0 {
                    acc.add_user(&self.user_id, "", up, down);
                    acc.add_outbound(&self.tag, up, down);
                }
            }
        }
    }
}

#[async_trait]
impl AsyncPacketConn for MeteredPacketConn {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (n, addr) = self.inner.recv_from(buf).await?;
        self.down.fetch_add(n as i64, Ordering::Relaxed);
        Ok((n, addr))
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        let n = self.inner.send_to(buf, target).await?;
        self.up.fetch_add(n as i64, Ordering::Relaxed);
        Ok(n)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.flush_accounting();
        self.inner.close().await
    }
}

impl Drop for MeteredPacketConn {
    fn drop(&mut self) {
        self.flush_accounting();
    }
}

/// Translates endpoints in both directions for fake->direct UDP associations
/// (`send_to(fake) -> real`, `recv_from(real) -> fake`).
pub struct FakeDirectPacketConn {
    pub inner: Box<dyn AsyncPacketConn>,
    pub fake: SocketAddr,
    pub real: SocketAddr,
}

#[async_trait]
impl AsyncPacketConn for FakeDirectPacketConn {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (n, addr) = self.inner.recv_from(buf).await?;
        let out_addr = if addr == self.real { self.fake } else { addr };
        Ok((n, out_addr))
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        let dst = if target == self.fake {
            self.real
        } else {
            target
        };
        self.inner.send_to(buf, dst).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}
