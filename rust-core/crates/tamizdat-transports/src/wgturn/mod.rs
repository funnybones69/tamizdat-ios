//! DTLS + userspace WireGuard (`boringtun`) + `smoltcp` userspace netstack +
//! outbound bridge inbound — 1:1 port of Go `internal/wgturn/*.go`.

pub mod dtls_conn;
pub mod keys;
pub mod outbound_bridge;
pub mod server;
pub mod usertun;
pub mod wireguard;

pub use keys::{b64_to_hex, generate_keypair, load_or_generate_keys, WgKeys};
pub use outbound_bridge::{ClientIdentityLookup, OutboundBridge, OutboundResolver};
pub use server::{
    build_client_config, AuthenticatorFn, ClientIdentity, Config, Flow, FlowRouterFn, Server,
    TokenBucketPacer, WG_MTU,
};
pub use usertun::{TcpFlow, UdpFlow, UserTun, UserTunConfig};
pub use wireguard::{WgDevice, WgPeerConfig};
