//! Built-in provider→engine wiring (`olc/core/engine/builtin/builtin.go`) PLUS
//! an in-process multi-participant `LoopbackHub` engine for deterministic testing.
//!
//! When provider is `"builtin"` (or `"loopback"`), participants joining the same `room_url`
//! exchange reliable data frames, peer-addressed frames, datagrams, and raw video samples
//! (VP8/H264 SEI) directly in memory without network/SFU dependencies.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::olc::auth::{self, AuthConfig};
use crate::olc::engine::{
    new_engine, DataCallback, EngineConfig, EngineCredentials, EngineSession, PeerDataCallback,
    RefreshFn, SessionCallbacks, VideoSampleCallback,
};

pub const DEFAULT_DIRECT_ENGINE: &str = "livekit";

#[derive(Clone, Default)]
pub struct BuiltinConfig {
    pub room_url: String,
    pub name: String,
    pub on_data: Option<DataCallback>,
    pub on_peer_data: Option<PeerDataCallback>,
    pub on_datagram: Option<DataCallback>,
    pub on_peer_datagram: Option<PeerDataCallback>,
    pub dns_server: String,
    pub proxy_addr: String,
    pub proxy_port: u16,
    pub require_targeted_peer: bool,
    pub engine: String,
    pub url: String,
    pub token: String,
    pub provider_token: String,
}

/// Resolves credentials via the named auth provider and opens its engine session.
pub async fn open(
    provider_name: &str,
    cfg: BuiltinConfig,
) -> anyhow::Result<Arc<dyn EngineSession>> {
    if provider_name == "builtin" || provider_name == "loopback" {
        let mut extra = HashMap::new();
        extra.insert("roomURL".to_owned(), cfg.room_url.clone());
        return Ok(open_loopback_session(EngineConfig {
            url: cfg.room_url,
            name: cfg.name,
            extra,
            on_data: cfg.on_data,
            on_peer_data: cfg.on_peer_data,
            on_datagram: cfg.on_datagram,
            on_peer_datagram: cfg.on_peer_datagram,
            require_targeted_peer: cfg.require_targeted_peer,
            ..Default::default()
        }));
    }

    if provider_name == "none" {
        let eng = if cfg.engine.is_empty() {
            DEFAULT_DIRECT_ENGINE
        } else {
            &cfg.engine
        };
        return new_engine(
            eng,
            EngineConfig {
                url: cfg.url,
                token: cfg.token,
                name: cfg.name,
                on_data: cfg.on_data,
                on_peer_data: cfg.on_peer_data,
                on_datagram: cfg.on_datagram,
                on_peer_datagram: cfg.on_peer_datagram,
                dns_server: cfg.dns_server,
                proxy_addr: cfg.proxy_addr,
                proxy_port: cfg.proxy_port,
                require_targeted_peer: cfg.require_targeted_peer,
                ..Default::default()
            },
        );
    }

    let provider = auth::get_provider(provider_name)
        .ok_or_else(|| anyhow::anyhow!("auth provider not found: {provider_name:?}"))?;
    let auth_cfg = AuthConfig {
        room_url: cfg.room_url.clone(),
        name: cfg.name.clone(),
        token: cfg.provider_token.clone(),
        dns_server: cfg.dns_server.clone(),
        proxy_addr: cfg.proxy_addr.clone(),
        proxy_port: cfg.proxy_port,
        api_base_override: None,
    };
    let creds = provider.issue(&auth_cfg).await?;
    let p_refresh = Arc::clone(&provider);
    let auth_cfg_refresh = auth_cfg.clone();
    let refresh: RefreshFn = Arc::new(move || {
        let p = Arc::clone(&p_refresh);
        let c = auth_cfg_refresh.clone();
        Box::pin(async move {
            let fresh = p.issue(&c).await?;
            Ok(EngineCredentials {
                url: fresh.url,
                token: fresh.token,
                extra: fresh.extra,
            })
        })
    });

    new_engine(
        provider.engine(),
        EngineConfig {
            url: creds.url,
            token: creds.token,
            name: cfg.name,
            extra: creds.extra,
            on_data: cfg.on_data,
            on_peer_data: cfg.on_peer_data,
            on_datagram: cfg.on_datagram,
            on_peer_datagram: cfg.on_peer_datagram,
            dns_server: cfg.dns_server,
            proxy_addr: cfg.proxy_addr,
            proxy_port: cfg.proxy_port,
            require_targeted_peer: cfg.require_targeted_peer,
            refresh: Some(refresh),
        },
    )
}

// ---------------------------------------------------------------------------
// In-process LoopbackHub / LoopbackSession (multi-participant room emulator)
// ---------------------------------------------------------------------------

static NEXT_LOOPBACK_ID: AtomicU64 = AtomicU64::new(1);
static LOOPBACK_HUB: OnceLock<Mutex<HashMap<String, Vec<Arc<LoopbackParticipant>>>>> =
    OnceLock::new();

fn hub() -> &'static Mutex<HashMap<String, Vec<Arc<LoopbackParticipant>>>> {
    LOOPBACK_HUB.get_or_init(|| Mutex::new(HashMap::new()))
}

struct LoopbackParticipant {
    peer_id: String,
    room: String,
    connected: AtomicBool,
    closed: AtomicBool,
    on_data: Option<DataCallback>,
    on_peer_data: Option<PeerDataCallback>,
    on_datagram: Option<DataCallback>,
    on_peer_datagram: Option<PeerDataCallback>,
    callbacks: SessionCallbacks,
    closed_notify: Notify,
}

pub struct LoopbackSession {
    me: Arc<LoopbackParticipant>,
}

pub fn open_loopback_session(cfg: EngineConfig) -> Arc<dyn EngineSession> {
    let room = if !cfg.url.is_empty() {
        cfg.url
    } else {
        cfg.extra
            .get("roomURL")
            .cloned()
            .unwrap_or_else(|| "default".to_owned())
    };
    let id_num = NEXT_LOOPBACK_ID.fetch_add(1, Ordering::Relaxed);
    let peer_id = format!("lb-{id_num:06x}");
    let me = Arc::new(LoopbackParticipant {
        peer_id,
        room,
        connected: AtomicBool::new(false),
        closed: AtomicBool::new(false),
        on_data: cfg.on_data,
        on_peer_data: cfg.on_peer_data,
        on_datagram: cfg.on_datagram,
        on_peer_datagram: cfg.on_peer_datagram,
        callbacks: SessionCallbacks::default(),
        closed_notify: Notify::new(),
    });
    Arc::new(LoopbackSession { me })
}

impl LoopbackSession {
    fn peers_in_room(&self) -> Vec<Arc<LoopbackParticipant>> {
        let g = hub().lock();
        g.get(&self.me.room)
            .map(|list| {
                list.iter()
                    .filter(|p| {
                        p.peer_id != self.me.peer_id
                            && p.connected.load(Ordering::Acquire)
                            && !p.closed.load(Ordering::Acquire)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[async_trait]
impl EngineSession for LoopbackSession {
    async fn connect(&self) -> anyhow::Result<()> {
        if self.me.closed.load(Ordering::Acquire) {
            anyhow::bail!("loopback session closed");
        }
        let mut g = hub().lock();
        let room = g.entry(self.me.room.clone()).or_default();
        if !room.iter().any(|p| p.peer_id == self.me.peer_id) {
            room.push(Arc::clone(&self.me));
        }
        self.me.connected.store(true, Ordering::Release);
        Ok(())
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        if !self.can_send() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "loopback not connected",
            ));
        }
        let peers = self.peers_in_room();
        for p in peers {
            if let Some(cb) = &p.on_peer_data {
                cb(&self.me.peer_id, data);
            } else if let Some(cb) = &p.on_data {
                cb(data);
            }
        }
        Ok(())
    }

    fn send_to(&self, peer_id: &str, data: &[u8]) -> io::Result<()> {
        if peer_id.is_empty() {
            return self.send(data);
        }
        if !self.can_send() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "loopback not connected",
            ));
        }
        let peers = self.peers_in_room();
        for p in peers {
            if p.peer_id == peer_id {
                if let Some(cb) = &p.on_peer_data {
                    cb(&self.me.peer_id, data);
                } else if let Some(cb) = &p.on_data {
                    cb(data);
                }
            }
        }
        Ok(())
    }

    fn supports_peer_routing(&self) -> bool {
        true
    }

    fn supports_datagrams(&self) -> bool {
        true
    }

    fn send_datagram(&self, data: &[u8]) -> io::Result<()> {
        if !self.can_send() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "loopback not connected",
            ));
        }
        for p in self.peers_in_room() {
            if let Some(cb) = &p.on_peer_datagram {
                cb(&self.me.peer_id, data);
            } else if let Some(cb) = &p.on_datagram {
                cb(data);
            }
        }
        Ok(())
    }

    fn send_datagram_to(&self, peer_id: &str, data: &[u8]) -> io::Result<()> {
        if peer_id.is_empty() {
            return self.send_datagram(data);
        }
        if !self.can_send() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "loopback not connected",
            ));
        }
        for p in self.peers_in_room() {
            if p.peer_id == peer_id {
                if let Some(cb) = &p.on_peer_datagram {
                    cb(&self.me.peer_id, data);
                } else if let Some(cb) = &p.on_datagram {
                    cb(data);
                }
            }
        }
        Ok(())
    }

    fn datagram_can_send(&self) -> bool {
        self.can_send()
    }

    fn write_video_sample(&self, _mime: &str, data: &[u8], _duration: Duration) -> io::Result<()> {
        if !self.can_send() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "loopback not connected",
            ));
        }
        if data.is_empty() {
            // Empty sample = SkipSamples RTP clock advance.
            return Ok(());
        }
        for p in self.peers_in_room() {
            if let Some(cb) = p.callbacks.video_handler.read().clone() {
                cb(data);
            }
        }
        Ok(())
    }

    fn set_video_sample_handler(&self, cb: VideoSampleCallback) {
        *self.me.callbacks.video_handler.write() = Some(cb);
    }

    fn local_peer_id(&self) -> String {
        self.me.peer_id.clone()
    }

    fn close(&self) -> io::Result<()> {
        if !self.me.closed.swap(true, Ordering::AcqRel) {
            self.me.connected.store(false, Ordering::Release);
            let mut g = hub().lock();
            if let Some(list) = g.get_mut(&self.me.room) {
                list.retain(|p| p.peer_id != self.me.peer_id);
                if list.is_empty() {
                    g.remove(&self.me.room);
                }
            }
            drop(g);
            self.me.closed_notify.notify_waiters();
            self.me.callbacks.fire_ended("closed");
        }
        Ok(())
    }

    fn set_reconnect_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.me.callbacks.reconnect_cb.write() = Some(cb);
    }

    fn set_should_reconnect(&self, f: Arc<dyn Fn() -> bool + Send + Sync>) {
        *self.me.callbacks.should_reconnect.write() = Some(f);
    }

    fn set_ended_callback(&self, cb: Arc<dyn Fn(String) + Send + Sync>) {
        *self.me.callbacks.ended_cb.write() = Some(cb);
    }

    async fn watch_connection(&self) {
        if self.me.closed.load(Ordering::Acquire) {
            return;
        }
        self.me.closed_notify.notified().await;
    }

    fn can_send(&self) -> bool {
        self.me.connected.load(Ordering::Acquire) && !self.me.closed.load(Ordering::Acquire)
    }
}

/// Drops any leftover rooms in the global loopback hub (useful for test isolation).
pub fn clear_loopback_room(room: &str) {
    hub().lock().remove(room);
}
