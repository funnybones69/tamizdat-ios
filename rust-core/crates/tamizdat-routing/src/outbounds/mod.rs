//! Outbound registry, dialers (`direct`, `blackhole`, `socks`, `tamizdat`),
//! multi-outbound `balancer`, Linux `SO_BINDTODEVICE`, and `tamizdat_outbounds`
//! expvar snapshots.
//!
//! Direct Rust port of Go `internal/outbounds/*.go`, `outbound_stream_tracker.go`,
//! and `outbound_expvar.go`.

pub mod balancer;
pub mod bind;
pub mod dialer;
pub mod expvar;
pub mod registry;

pub use balancer::{
    parse_balancer_config, BalancerConfig, BalancerDialer, BALANCER_ALIVE_FAILURE_COOLDOWN,
    BALANCER_MEMBER_ATTEMPT_TIMEOUT, BALANCER_MODE_ALIVE, BALANCER_MODE_ROUND_ROBIN,
    BALANCER_PROBE_FAIL_DEMOTE,
};
pub use bind::{bind_socket_to_device, bind_socket_to_ip};
pub use dialer::{
    BlackholeDialer, ClientFactory, DialerConfigKey, DirectDialer, OutboundAsyncDialer,
    OutboundDialer, Recorder, RttSnapshot, SocksDialer, TamizdatClient, TamizdatDialer,
    UdpPacketConnAdapter, ERR_BLACKHOLED,
};
pub use expvar::{
    outbound_expvar_snapshot, persist_outbound_stream_peak, OutboundExpvarEntry,
    OutboundStreamGuard, OutboundStreamPeak, OutboundStreamSnapshot, OutboundStreamTracker,
};
pub use registry::{
    ensure_schema, open_sqlite, LeasedDialer, Registry, RegistryError, TrackedDialer,
};
