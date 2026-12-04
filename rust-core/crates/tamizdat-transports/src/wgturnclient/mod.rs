//! Multi-room VK TURN bonding WireGuard client — 1:1 port of Go
//! `internal/wgturnclient/*.go`.

pub mod creds;
pub mod dispatcher;
pub mod multiroom;
pub mod protocol;
pub mod reorder;
pub mod runner;
pub mod session;
pub mod split_tunnel;
pub mod stats;
pub mod vkcalls;
pub mod wireguard_attach;

pub use crate::vkcreds::botgen;
pub use crate::vkcreds::captcha as slider_captcha;
pub use creds::{credential_reuse_duration, Credentials, TurnServer};
pub use dispatcher::{Dispatcher, WorkerSlot};
pub use multiroom::{build_worker_group_plans, WorkerGroupPlan};
pub use protocol::request_config;
pub use reorder::WgReorderer;
pub use runner::{normalize_vk_call_hashes, parse_hashes, Config, Runner, TurnParams};
pub use session::{run_session, select_turn_endpoint, SessionParams, TurnEndpoint};
pub use split_tunnel::modify_config_for_split_tunnel;
pub use stats::Stats;
pub use vkcalls::{get_vk_calls_creds, normalize_vk_call_hash, VkCallsEndpoints};
pub use wireguard_attach::{parse_wg_quick, AttachResult, WgQuickConfig};
