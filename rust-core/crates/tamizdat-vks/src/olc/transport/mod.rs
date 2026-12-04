//! Shared OLC transport abstractions, registry, `common` wire/rate-limit/KCP helpers,
//! and all 4 carriers (`datachannel`, `seichannel`, `vp8channel`, `videochannel`).

pub mod common;
pub mod datachannel;
pub mod seichannel;
pub mod videochannel;
pub mod vp8channel;

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::RwLock;

use crate::olc::engine::{self, EngineSession};

pub const MAX_FPS: u32 = 240;

pub fn normalize_fps(fps: u32, default_fps: u32) -> u32 {
    if fps == 0 {
        default_fps.clamp(1, MAX_FPS)
    } else {
        fps.min(MAX_FPS)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Features {
    pub max_payload_size: usize,
    pub datagram: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TrafficConfig {
    pub max_payload_size: usize,
    pub min_delay: Duration,
}

#[derive(Debug, Clone, Default)]
pub enum TransportOptions {
    #[default]
    None,
    Vp8(vp8channel::Options),
    Sei(seichannel::Options),
    Video(videochannel::Options),
}

pub type DataCallback = Arc<dyn Fn(&[u8]) + Send + Sync>;
pub type PeerDataCallback = Arc<dyn Fn(&str, &[u8]) + Send + Sync>;

#[derive(Clone, Default)]
pub struct TransportConfig {
    pub provider: String,
    pub room_url: String,
    pub channel_id: String,
    pub name: String,
    pub device_id: String,
    pub dns_server: String,
    pub proxy_addr: String,
    pub proxy_port: u16,
    pub provider_token: String,
    pub engine: String,
    pub url: String,
    pub token: String,
    pub require_targeted_peer: bool,
    pub options: TransportOptions,
    pub traffic: TrafficConfig,
    pub on_data: Option<DataCallback>,
    pub on_peer_data: Option<PeerDataCallback>,
    pub on_datagram: Option<DataCallback>,
    pub on_peer_datagram: Option<PeerDataCallback>,
    /// Optional pre-built engine session (used by loopback / builtin tests).
    pub engine_override: Option<Arc<dyn EngineSession>>,
}

impl TransportConfig {
    pub async fn open_engine(&self) -> anyhow::Result<Arc<dyn EngineSession>> {
        if let Some(sess) = &self.engine_override {
            return Ok(Arc::clone(sess));
        }
        engine::builtin::open(
            &self.provider,
            engine::builtin::BuiltinConfig {
                room_url: self.room_url.clone(),
                name: self.name.clone(),
                on_data: self.on_data.clone(),
                on_peer_data: self.on_peer_data.clone(),
                on_datagram: self.on_datagram.clone(),
                on_peer_datagram: self.on_peer_datagram.clone(),
                dns_server: self.dns_server.clone(),
                proxy_addr: self.proxy_addr.clone(),
                proxy_port: self.proxy_port,
                require_targeted_peer: self.require_targeted_peer,
                engine: self.engine.clone(),
                url: self.url.clone(),
                token: self.token.clone(),
                provider_token: self.provider_token.clone(),
            },
        )
        .await
    }
}

/// Core carrier trait matching Go `transport.Transport` plus optional peer/control/datagram mixins.
#[async_trait]
pub trait Transport: Send + Sync {
    async fn connect(&self) -> anyhow::Result<()>;
    fn send(&self, data: &[u8]) -> io::Result<()>;
    fn close(&self) -> io::Result<()>;
    fn set_reconnect_callback(&self, cb: Arc<dyn Fn() + Send + Sync>);
    fn set_should_reconnect(&self, f: Arc<dyn Fn() -> bool + Send + Sync>);
    fn set_ended_callback(&self, cb: Arc<dyn Fn(String) + Send + Sync>);
    async fn watch_connection(&self);
    fn can_send(&self) -> bool;
    fn features(&self) -> Features;
    fn reconnect(&self, reason: &str);

    // Optional capabilities (defaulting to unsupported / broadcast fallback):
    fn supports_peer_routing(&self) -> bool {
        false
    }
    fn send_to(&self, _peer_id: &str, data: &[u8]) -> io::Result<()> {
        self.send(data)
    }

    fn has_control_plane(&self) -> bool {
        false
    }
    fn control_send(&self, _data: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "control plane unsupported",
        ))
    }
    fn set_control_on_data(&self, _cb: DataCallback) {}
    fn control_can_send(&self) -> bool {
        false
    }

    fn has_peer_control_plane(&self) -> bool {
        false
    }
    fn control_send_to(&self, _peer_id: &str, _data: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer control plane unsupported",
        ))
    }
    fn set_control_on_peer_data(&self, _cb: PeerDataCallback) {}
    fn control_peer_can_send(&self, _peer_id: &str) -> bool {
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
    fn relaxed_keepalive(&self) -> bool {
        false
    }
    async fn wait_for_peer(&self, _timeout: Duration) -> anyhow::Result<()> {
        Ok(())
    }
}

type TransportFactory = Arc<
    dyn Fn(
            TransportConfig,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<Arc<dyn Transport>>> + Send>,
        > + Send
        + Sync,
>;

static TRANSPORT_REGISTRY: OnceLock<RwLock<HashMap<String, TransportFactory>>> = OnceLock::new();

fn registry() -> &'static RwLock<HashMap<String, TransportFactory>> {
    TRANSPORT_REGISTRY.get_or_init(|| {
        let mut m: HashMap<String, TransportFactory> = HashMap::new();
        m.insert(
            "datachannel".to_owned(),
            Arc::new(|cfg| Box::pin(async move { datachannel::new_transport(cfg).await })),
        );
        m.insert(
            "vp8channel".to_owned(),
            Arc::new(|cfg| Box::pin(async move { vp8channel::new_transport(cfg).await })),
        );
        m.insert(
            "seichannel".to_owned(),
            Arc::new(|cfg| Box::pin(async move { seichannel::new_transport(cfg).await })),
        );
        m.insert(
            "videochannel".to_owned(),
            Arc::new(|cfg| Box::pin(async move { videochannel::new_transport(cfg).await })),
        );
        RwLock::new(m)
    })
}

pub fn register_transport(name: impl Into<String>, factory: TransportFactory) {
    registry().write().insert(name.into(), factory);
}

pub async fn new_transport(name: &str, cfg: TransportConfig) -> anyhow::Result<Arc<dyn Transport>> {
    let factory = registry()
        .read()
        .get(name)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("transport not found: {name:?}"))?;
    factory(cfg).await
}

pub fn available_transports() -> Vec<String> {
    let mut keys: Vec<String> = registry().read().keys().cloned().collect();
    keys.sort();
    keys
}
