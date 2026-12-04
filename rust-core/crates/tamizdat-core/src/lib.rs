//! Core shared types, frozen cross-crate traits, wire constants, URI parsing,
//! cover-config bundles, curated cover-SNI pool helpers, telemetry counters,
//! CLI argument normalization, rotating log writer, RTT probe, TCP quickack,
//! and pure DPI-evasion byte transforms.

use thiserror::Error;

pub mod bundle;
pub mod cli_args;
pub mod configurl;
pub mod dpi;
pub mod quickack;
pub mod rotating_writer;
pub mod rtt_probe;
pub mod sni_pool;
pub mod telemetry;
pub mod traits;

pub use bundle::{
    BundleError, ConfigBundle, FingerprintEntry, NotificationEntry, SniEntry, TurnCredsEntry,
    TurnProfileEntry, MAX_COVER_CONFIG_BUNDLE_BYTES,
};
pub use cli_args::{normalize_go_args, normalize_os_args};
pub use rotating_writer::{
    RotatingWriter, DEFAULT_SHAPE_EVENT_LOG_MAX_BACKUPS, DEFAULT_SHAPE_EVENT_LOG_MAX_BYTES,
};
pub use rtt_probe::{RttProbe, RttProbeStats};
pub use telemetry::{global_telemetry, TelemetryCounters};
pub use traits::{
    AsyncDialer, AsyncPacketConn, AsyncStream, InTunnelInterceptor, RoutingResolver,
    ShortIdAuthenticator, TrafficAccounting, TurnCredsProvider,
};

/// Global error type shared across the Tamizdat workspace.
#[derive(Debug, Error)]
pub enum TamizdatError {
    #[error("config: {0}")]
    Config(#[from] configurl::ConfigError),
    #[error("bundle: {0}")]
    Bundle(#[from] bundle::BundleError),
    #[error("auth: {0}")]
    Auth(String),
    #[error("tls: {0}")]
    Tls(String),
    #[error("h2: {0}")]
    H2(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

impl TamizdatError {
    pub fn auth(msg: impl std::fmt::Display) -> Self {
        Self::Auth(msg.to_string())
    }
}

/// Authenticated client identity resolved pre-TLS via SessionID verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identity {
    /// 8-byte master short ID.
    pub short_id: [u8; 8],
}

impl Identity {
    pub fn short_id_hex(&self) -> String {
        hex::encode(self.short_id)
    }
}

/// Wire-protocol constants shared by client and server.
pub mod protocol {
    /// Request/response header negotiating sub-protocols inside H2 CONNECT.
    pub const PROTOCOL_HEADER: &str = "Samizdat-Protocol";
    pub const PROTOCOL_TCP: &str = "tcp/1";
    pub const PROTOCOL_UDP: &str = "udp/1";
    pub const PROTOCOL_CONFIG: &str = "config/1";
    /// Fixed authority used by the client's config-bundle request.
    pub const CONFIG_AUTHORITY: &str = "tamizdat-config.invalid:443";
    /// Reserved in-tunnel authority for VKS provider credential uploads.
    pub const VKS_CREDS_AUTHORITY: &str = "vks-creds.tamizdat.invalid:80";
    /// Maximum tunneled UDP datagram wire length (uint16 BE prefix).
    pub const MAX_UDP_DATAGRAM: usize = 65_535;
    /// Safe UDP payload cap preventing OS-level EMSGSIZE errors.
    pub const MAX_SAFE_UDP_PAYLOAD: usize = 65_000;
    /// Maximum concurrent streams announced by the server.
    pub const MAX_STREAMS: u32 = 1000;
    /// TLS 1.3 ALPN for HTTP/2.
    pub const ALPN_H2: &[u8] = b"h2";
}
