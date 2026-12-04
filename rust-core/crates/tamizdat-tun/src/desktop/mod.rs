//! Shared desktop, tray, GUI, Linux router CLI, and expvar HTTP helpers.

pub mod expvar_http;
pub mod health;
pub mod linux_helpers;
pub mod logring;
pub mod node_routing;
pub mod tray_config;

pub use expvar_http::{build_expvar_snapshot, spawn_expvar_server, ExpvarExtras};
pub use health::{
    classify_connection_log, fingerprint_physical_network, on_ready_hit, short_network_fingerprint,
    ConnectionLogSignal, PhysicalAdapterSnapshot,
};
#[cfg(target_os = "linux")]
pub use linux_helpers::apply_so_mark_fd;
pub use linux_helpers::{parse_go_duration, parse_so_mark, PidFileGuard};
pub use logring::{LogRing, RotatingLogWriter, TRAY_LOG_MAX_BACKUPS, TRAY_LOG_MAX_BYTES};
pub use node_routing::NodeRoutingProxyClient;
pub use tray_config::{
    config_uris, load_active_profile_index, load_tray_config, parse_tray_uri, save_active_profile,
    unique_server_labels, TrayConfigSet, TrayProfile, TunSection, CONFIG_FILE_NAME,
    STATE_FILE_NAME,
};
