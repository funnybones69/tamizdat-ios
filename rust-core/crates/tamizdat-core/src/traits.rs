//! Frozen cross-crate traits enabling parallel Phase 2 development without
//! cyclic crate dependencies (see `docs/PARITY_SPEC.md` §4).

use std::io;
use std::net::SocketAddr;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::bundle::TurnCredsEntry;

/// Object-safe bidirectional async byte stream (`net.Conn` equivalent).
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + Sync {}

/// Object-safe async UDP packet connection (`net.PacketConn` equivalent).
#[async_trait]
pub trait AsyncPacketConn: Send + Sync {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize>;
    fn local_addr(&self) -> io::Result<SocketAddr>;
    async fn close(&self) -> io::Result<()>;
}

/// Outbound/tunnel dialer abstraction shared by routing, server, client, and TUN.
#[async_trait]
pub trait AsyncDialer: Send + Sync {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>>;
    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>>;
}

/// Network-aware routing resolver matching Go `RoutingResolverNet`.
pub trait RoutingResolver: Send + Sync {
    /// `network` is `"tcp"` or `"udp"`; returns `""` for default outbound or
    /// `"block"` to reject/drop the connection.
    fn resolve(
        &self,
        network: &str,
        host: &str,
        port: u16,
        inbound_tag: &str,
        user: &str,
    ) -> String;
}

/// Per-user and per-outbound byte accounting sink.
pub trait TrafficAccounting: Send + Sync {
    fn add_user(&self, user_id: &str, session_id: &str, up: i64, down: i64);
    fn add_outbound(&self, tag: &str, up: i64, down: i64);
}

/// Short-ID authenticator for alternative transports (WGTURN, VKS, FragPoC).
pub trait ShortIdAuthenticator: Send + Sync {
    /// Validate a 16-hex short ID; returns `(user_id, user_name, session_id)` on success.
    fn authenticate_shortid(
        &self,
        shortid_hex: &str,
        transport: &str,
    ) -> Option<(String, String, String)>;

    /// Notify session teardown for accounting/online-session tracking.
    fn end_session(&self, user_id: &str, session_id: &str);
}

/// Dynamic VK TURN relay credential supplier for cover-config bundles.
pub trait TurnCredsProvider: Send + Sync {
    fn current_turn_creds(&self) -> Option<TurnCredsEntry>;
}

/// In-tunnel reserved authority interceptor (e.g. `vks-creds.tamizdat.invalid:80`).
#[async_trait]
pub trait InTunnelInterceptor: Send + Sync {
    fn matches_authority(&self, authority: &str) -> bool;
    async fn serve(&self, stream: Box<dyn AsyncStream>) -> io::Result<()>;
}
