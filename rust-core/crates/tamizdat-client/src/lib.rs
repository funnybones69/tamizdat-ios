//! Tamizdat client library: authenticated TLS 1.3 + HTTP/2 dialer, connection
//! pool, SessionID v2 nonce cache, handshake rate limiter, atomic disk bundle
//! cache, background cover traffic, and local SOCKS5 + HTTP proxy servers.

pub mod bundlecache;
pub mod client;
pub mod connpool;
pub mod cover_traffic;
pub mod dial;
pub mod handshake_limiter;
pub mod http_proxy;
pub mod sessionid_cache;
pub mod socks5;
#[cfg(feature = "full")]
pub mod transport;

pub use bundlecache::{host_key_from_addr, BundleCache, CacheKey};
pub use client::{Client, ClientConfig, NotificationHook};
pub use connpool::{ConnPool, PoolConfig, PoolError, PoolVariant};
pub use cover_traffic::{default_cover_targets, CoverDriver};
pub use dial::{
    dial_authenticated, dial_authenticated_with_options, global_geneva_bandit,
    global_session_id_cache, ClientError, DialOptions, H2Transport, PoolTransport, RawDialHook,
    ServerIdentity,
};
pub use handshake_limiter::{HandshakeLimiter, HandshakeRateLimited};
pub use http_proxy::{serve_http_proxy, HttpProxyConfig};
pub use sessionid_cache::{Clock, ManualClock, NonceRng, SessionIdCache};
pub use socks5::{serve_socks5, Socks5Config};
#[cfg(feature = "full")]
pub use transport::{
    build_transport_dialer, build_vks_ladder_configs, run_vks_ladder, tamizdat_client_factory,
    FragpocTransportConfig, TransportConfig, TransportDialer, TransportMode, VkTurnTransportConfig,
    VksTransportConfig,
};
