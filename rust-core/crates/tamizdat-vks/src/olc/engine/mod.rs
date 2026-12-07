//! SFU/WebRTC engine abstractions, shared ICE/reconnector helpers, and engines:
//! `goolom` (Yandex Telemost) and `builtin` (provider dispatch + in-process loopback test engine).

pub mod builtin;
pub mod goolom;

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::RwLock;
use webrtc::ice_transport::ice_server::RTCIceServer;

pub type DataCallback = Arc<dyn Fn(&[u8]) + Send + Sync>;
pub type PeerDataCallback = Arc<dyn Fn(&str, &[u8]) + Send + Sync>;
pub type VideoSampleCallback = Arc<dyn Fn(&[u8]) + Send + Sync>;

#[derive(Debug, Clone, Default)]
pub struct EngineCredentials {
    pub url: String,
    pub token: String,
    pub extra: HashMap<String, String>,
}

pub type RefreshFn = Arc<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<EngineCredentials>> + Send>,
        > + Send
        + Sync,
>;

#[derive(Clone, Default)]
pub struct EngineConfig {
    pub url: String,
    pub token: String,
    pub name: String,
    pub extra: HashMap<String, String>,
    pub on_data: Option<DataCallback>,
    pub on_peer_data: Option<PeerDataCallback>,
    pub on_datagram: Option<DataCallback>,
    pub on_peer_datagram: Option<PeerDataCallback>,
    pub dns_server: String,
    pub proxy_addr: String,
    pub proxy_port: u16,
    pub require_targeted_peer: bool,
    pub refresh: Option<RefreshFn>,
}

/// Unified SFU/WebRTC engine session trait matching Go `engine.Session` + mixins.
#[async_trait]
pub trait EngineSession: Send + Sync {
    async fn connect(&self) -> anyhow::Result<()>;
    fn send(&self, data: &[u8]) -> io::Result<()>;
    fn close(&self) -> io::Result<()>;
    fn set_reconnect_callback(&self, cb: Arc<dyn Fn() + Send + Sync>);
    fn set_should_reconnect(&self, f: Arc<dyn Fn() -> bool + Send + Sync>);
    fn set_ended_callback(&self, cb: Arc<dyn Fn(String) + Send + Sync>);
    async fn watch_connection(&self);
    fn can_send(&self) -> bool;
    fn subscriber_can_send(&self) -> bool {
        self.can_send()
    }
    fn buffered_amount(&self) -> u64 {
        0
    }
    fn reconnect(&self, _reason: &str) {}

    // Optional video sample carrier hook (VP8 / H264 SEI tracks and loopback tests)
    fn write_video_sample(&self, _mime: &str, _data: &[u8], _duration: Duration) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "video track unsupported",
        ))
    }
    /// Atomically advances the RTP clock by `advance` (if non-zero) and writes `data` with
    /// `Duration::ZERO`. Engines with an async TX queue should override this to enqueue both
    /// as a single item so backpressure never splits a clock advance from its payload.
    fn write_video_sample_paced(
        &self,
        mime: &str,
        data: &[u8],
        advance: Duration,
    ) -> io::Result<()> {
        if !advance.is_zero() {
            self.write_video_sample(mime, &[], advance)?;
        }
        self.write_video_sample(mime, data, Duration::ZERO)
    }
    fn set_video_sample_handler(&self, _cb: VideoSampleCallback) {}
    /// Optional hook invoked when the remote peer/SFU requests a video keyframe (RTCP PLI/FIR).
    fn set_pli_callback(&self, _cb: Arc<dyn Fn() + Send + Sync>) {}

    // Optional peer-addressed data / datagram / identity hooks
    fn supports_peer_routing(&self) -> bool {
        false
    }
    fn send_to(&self, _peer_id: &str, data: &[u8]) -> io::Result<()> {
        self.send(data)
    }
    fn supports_datagrams(&self) -> bool {
        false
    }
    fn send_datagram(&self, _data: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "datagram unsupported",
        ))
    }
    fn send_datagram_to(&self, _peer_id: &str, data: &[u8]) -> io::Result<()> {
        self.send_datagram(data)
    }
    fn datagram_can_send(&self) -> bool {
        false
    }
    fn local_peer_id(&self) -> String {
        String::new()
    }
    fn confirm_peer(&self, _peer_id: &str) -> anyhow::Result<()> {
        anyhow::bail!("peer identity unsupported")
    }
    fn reset_peer(&self) {}
    fn publish_rate_limit(&self) -> usize {
        0
    }
    async fn wait_for_peer(&self, _timeout: Duration) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Normalises ICE server URL lists (drops empty URLs, ensures schemes).
pub fn normalise_ice_servers(servers: Vec<RTCIceServer>) -> Vec<RTCIceServer> {
    servers
        .into_iter()
        .filter_map(|mut s| {
            s.urls.retain(|u| !u.trim().is_empty());
            if s.urls.is_empty() {
                None
            } else {
                Some(s)
            }
        })
        .collect()
}

pub type ReconnectCallback = Arc<dyn Fn() + Send + Sync>;
pub type ShouldReconnectCallback = Arc<dyn Fn() -> bool + Send + Sync>;
pub type EndedCallback = Arc<dyn Fn(String) + Send + Sync>;
pub type PliCallback = Arc<dyn Fn() + Send + Sync>;

/// Shared callback slots embedded by engine implementations to cut boilerplate.
#[derive(Default)]
pub struct SessionCallbacks {
    pub reconnect_cb: RwLock<Option<ReconnectCallback>>,
    pub should_reconnect: RwLock<Option<ShouldReconnectCallback>>,
    pub ended_cb: RwLock<Option<EndedCallback>>,
    pub video_handler: RwLock<Option<VideoSampleCallback>>,
    pub pli_cb: RwLock<Option<PliCallback>>,
}

impl SessionCallbacks {
    pub fn fire_pli(&self) {
        if let Some(cb) = self.pli_cb.read().clone() {
            cb();
        }
    }

    pub fn fire_ended(&self, reason: impl Into<String>) {
        if let Some(cb) = self.ended_cb.read().clone() {
            cb(reason.into());
        }
    }

    pub fn should_reconnect_now(&self) -> bool {
        self.should_reconnect
            .read()
            .as_ref()
            .map(|f| f())
            .unwrap_or(true)
    }

    pub fn fire_reconnect(&self) {
        if self.should_reconnect_now() {
            if let Some(cb) = self.reconnect_cb.read().clone() {
                cb();
            }
        }
    }

    /// Drops all registered callback closures to break strong `Arc` reference cycles
    /// between sessions, transports, and connection caches upon close/drop.
    pub fn clear(&self) {
        *self.reconnect_cb.write() = None;
        *self.should_reconnect.write() = None;
        *self.ended_cb.write() = None;
        *self.video_handler.write() = None;
        *self.pli_cb.write() = None;
    }
}

type EngineFactory =
    Arc<dyn Fn(EngineConfig) -> anyhow::Result<Arc<dyn EngineSession>> + Send + Sync>;

static ENGINE_REGISTRY: OnceLock<RwLock<HashMap<String, EngineFactory>>> = OnceLock::new();

fn engine_registry() -> &'static RwLock<HashMap<String, EngineFactory>> {
    ENGINE_REGISTRY.get_or_init(|| {
        let mut m: HashMap<String, EngineFactory> = HashMap::new();
        m.insert(
            "goolom".to_owned(),
            Arc::new(|cfg| Ok(Arc::new(goolom::GoolomSession::new(cfg)?))),
        );
        m.insert(
            "builtin".to_owned(),
            Arc::new(|cfg| Ok(builtin::open_loopback_session(cfg))),
        );
        RwLock::new(m)
    })
}

pub fn register_engine(name: impl Into<String>, factory: EngineFactory) {
    engine_registry().write().insert(name.into(), factory);
}

pub fn new_engine(name: &str, cfg: EngineConfig) -> anyhow::Result<Arc<dyn EngineSession>> {
    let f = engine_registry()
        .read()
        .get(name)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("engine not found: {name:?}"))?;
    f(cfg)
}

pub fn available_engines() -> Vec<String> {
    let mut names: Vec<String> = engine_registry().read().keys().cloned().collect();
    names.sort();
    names
}
