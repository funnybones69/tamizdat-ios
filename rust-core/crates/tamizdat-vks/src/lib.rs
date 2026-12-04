//! VKS conference-room transport, authoritative wake beacon DNS, mutable credential
//! store/upload interceptor, room factory, failover ladder, mobile FFI, and the complete
//! `olc` protocol/carrier/auth/WebRTC-SFU stack.
//!
//! 100% Go parity with `internal/vks/**` on `feat/vks-transport` HEAD.

pub mod beacon_dns;
pub mod client;
pub mod credstore;
pub mod credupload;
pub mod ladder;
pub mod mobile;
pub mod names;
pub mod nativeconn;
pub mod olc;
pub mod roomfactory;
pub mod server;
pub mod telemost_rooms;
pub mod watch;

use std::sync::Arc;
use std::time::Duration;

use crate::olc::engine::EngineSession;
use crate::olc::transport::{seichannel, vp8channel, TransportOptions};

/// Describes one VKS room endpoint shared by client and server wrappers (`internal/vks/vks.go`).
#[derive(Clone, Default)]
pub struct VksConfig {
    /// Provider service: `"telemost"`, `"wbstream"`, `"jitsi"`, `"jazz"`, `"mts"`, or `"builtin"`.
    pub provider: String,
    /// Provider room identifier / URL.
    pub room_url: String,
    /// Optional multi-tenant frame-binding token seed (empty derives from `room_url`).
    pub channel_id: String,
    /// Optional owner/account Bearer token (WB Stream). Empty = anonymous guest.
    pub provider_token: String,
    /// Optional in-room carrier override (`"vp8channel"`, `"seichannel"`, `"datachannel"`, `"videochannel"`).
    pub transport: String,
    /// Legacy 64-hex olcRTC wire key (ignored by native transport and beacon DNS).
    pub key_hex: String,
    /// Participant display name (empty = generated via [`names::display_name`]).
    pub name: String,
    /// Optional DNS server override for provider endpoints.
    pub dns_server: String,
    /// On-demand idle teardown window (0 = never auto-release).
    pub idle_timeout: Duration,
    /// Use low-memory smux buffers (`1 MiB` recv / `256 KiB` stream) for iOS NE jetsam headroom.
    pub low_memory_smux: bool,
    /// Runtime-only cleanup hook invoked after idle room release (e.g. MTS meeting deletion).
    pub cleanup_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Optional injected engine session for loopback testing.
    pub engine_override: Option<Arc<dyn EngineSession>>,
}

impl VksConfig {
    /// Picks the in-room carrier matching Go `Config.transportName()`.
    pub fn transport_name(&self) -> String {
        if !self.transport.is_empty() {
            return self.transport.clone();
        }
        match self.provider.as_str() {
            "jazz" | "builtin" | "loopback" => "datachannel".to_owned(),
            "mts" => "seichannel".to_owned(),
            _ => "vp8channel".to_owned(),
        }
    }

    /// Builds per-transport options honoring `VKS_VP8_FPS`, `VKS_SEI_FPS`, `VKS_SEI_BATCH`,
    /// `VKS_SEI_FRAG`, and `VKS_SEI_ACK` environment overrides.
    pub fn transport_options(&self) -> TransportOptions {
        match self.transport_name().as_str() {
            "vp8channel" => {
                let mut opts = vp8channel::Options {
                    fps: 90,
                    batch_size: 64,
                    auto_confirm_targeted: false,
                };
                if let Some(fps) = env_u32("VKS_VP8_FPS") {
                    opts.fps = fps;
                }
                TransportOptions::Vp8(opts)
            }
            "seichannel" => {
                let mut opts = seichannel::Options {
                    fps: 30,
                    batch_size: 64,
                    fragment_size: 0,
                    ack_timeout_ms: 0,
                    auto_confirm_targeted: false,
                };
                if let Some(fps) = env_u32("VKS_SEI_FPS") {
                    opts.fps = fps;
                }
                if let Some(batch) = env_usize("VKS_SEI_BATCH") {
                    opts.batch_size = batch;
                }
                if let Some(frag) = env_usize("VKS_SEI_FRAG") {
                    opts.fragment_size = frag;
                }
                if let Some(ack) = env_u32("VKS_SEI_ACK") {
                    opts.ack_timeout_ms = ack;
                }
                TransportOptions::Sei(opts)
            }
            _ => TransportOptions::None,
        }
    }

    /// Returns a non-empty participant display name (generating a realistic Russian name if unset).
    pub fn resolved_name(&self) -> String {
        if self.name.trim().is_empty() {
            names::display_name()
        } else {
            self.name.clone()
        }
    }
}

/// Parses `"provider:roomURL"` or `"provider://roomURL"` shorthand (matching Go `vks.ParseSpec`).
pub fn parse_spec(spec: &str) -> anyhow::Result<VksConfig> {
    let spec = spec.trim();
    if spec.is_empty() {
        anyhow::bail!("empty vks spec");
    }
    let Some(idx) = spec.find(':') else {
        anyhow::bail!("vks spec {spec:?}: want provider:room");
    };
    if idx == 0 {
        anyhow::bail!("vks spec {spec:?}: want provider:room");
    }
    let provider = spec[..idx].trim().to_ascii_lowercase();
    let mut room = spec[idx + 1..].trim();
    if let Some(stripped) = room.strip_prefix("//") {
        room = stripped;
    }
    if room.is_empty() {
        anyhow::bail!("vks spec {spec:?}: empty room");
    }
    Ok(VksConfig {
        provider,
        room_url: room.to_owned(),
        ..Default::default()
    })
}

fn env_u32(name: &str) -> Option<u32> {
    std::env::var(name).ok()?.trim().parse().ok()
}

fn env_usize(name: &str) -> Option<usize> {
    std::env::var(name).ok()?.trim().parse().ok()
}
