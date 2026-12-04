//! Jitsi Meet Colibri-WS / XMPP bridge engine (`internal/vks/olc/core/engine/jitsi`).
//!
//! Preserves exact JVB `EndpointMessage` JSON field ordering (`colibriClass`, `to`,
//! `msgPayload: { raw: base64 }`) required by Jitsi Videobridge's Jackson parser, plus
//! `"OLR1"` epoch framing, per-endpoint routing (`SendTo`), and `LocalPeerID`/`ConfirmPeer`.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Notify};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::olc::engine::{EngineConfig, EngineSession, SessionCallbacks};

pub const BRIDGE_MAGIC: [u8; 4] = *b"OLR1";
pub const BRIDGE_MAX_MESSAGE_SIZE: usize = 16 * 1024;
pub const COLIBRI_CLASS_ENDPOINT_MESSAGE: &str = "EndpointMessage";
const MAX_PEER_EPOCHS: usize = 256;

/// JVB EndpointMessage preserving exact key order: `colibriClass`, `to`, `msgPayload`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointMessage {
    #[serde(rename = "colibriClass")]
    pub colibri_class: String,
    pub to: String,
    #[serde(rename = "msgPayload")]
    pub msg_payload: EndpointRawPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointRawPayload {
    pub raw: String,
}

pub fn encode_endpoint_message(to: &str, data: &[u8]) -> anyhow::Result<String> {
    let msg = EndpointMessage {
        colibri_class: COLIBRI_CLASS_ENDPOINT_MESSAGE.to_owned(),
        to: to.to_owned(),
        msg_payload: EndpointRawPayload {
            raw: BASE64_STD.encode(data),
        },
    };
    Ok(serde_json::to_string(&msg)?)
}

pub fn decode_endpoint_message(txt: &str) -> Option<(String, Vec<u8>)> {
    let val: serde_json::Value = serde_json::from_str(txt).ok()?;
    let cls = val.get("colibriClass").and_then(|v| v.as_str())?;
    if cls != COLIBRI_CLASS_ENDPOINT_MESSAGE {
        return None;
    }
    let from = val
        .get("from")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let raw_b64 = val
        .pointer("/msgPayload/raw")
        .or_else(|| val.get("raw"))
        .and_then(|v| v.as_str())?;
    let bytes = BASE64_STD.decode(raw_b64).ok()?;
    Some((from, bytes))
}

pub struct JitsiSession {
    cfg: EngineConfig,
    host: String,
    room: String,
    callbacks: Arc<SessionCallbacks>,
    local_epoch: AtomicU32,
    peer_epoch: AtomicU32,
    peer_epochs: Mutex<HashMap<String, u32>>,
    ws_tx: RwLock<Option<mpsc::UnboundedSender<String>>>,
    bridge_ready: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl JitsiSession {
    pub fn new(cfg: EngineConfig) -> anyhow::Result<Self> {
        let host = cfg.url.trim().trim_end_matches('/').to_owned();
        if host.is_empty() {
            anyhow::bail!("jitsi host required");
        }
        let room = cfg
            .extra
            .get("room")
            .map(|s| s.trim().to_owned())
            .unwrap_or_default();
        if room.is_empty() {
            anyhow::bail!("jitsi room required");
        }
        let mut b = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut b);
        let ep = u32::from_be_bytes(b).max(1);
        Ok(Self {
            cfg,
            host,
            room,
            callbacks: Arc::new(SessionCallbacks::default()),
            local_epoch: AtomicU32::new(ep),
            peer_epoch: AtomicU32::new(0),
            peer_epochs: Mutex::new(HashMap::new()),
            ws_tx: RwLock::new(None),
            bridge_ready: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            closed_notify: Arc::new(Notify::new()),
            tasks: Mutex::new(Vec::new()),
        })
    }

    pub fn encode_bridge_frame(&self, data: &[u8], peer_id: &str) -> io::Result<Vec<u8>> {
        let total = 12 + data.len();
        if total > BRIDGE_MAX_MESSAGE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "jitsi payload exceeds bridge max-message-size",
            ));
        }
        let dst = if peer_id.is_empty() || self.cfg.on_peer_data.is_none() {
            self.peer_epoch.load(Ordering::Acquire)
        } else {
            self.peer_epochs.lock().get(peer_id).copied().unwrap_or(0)
        };
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&BRIDGE_MAGIC);
        out.extend_from_slice(&self.local_epoch.load(Ordering::Relaxed).to_be_bytes());
        out.extend_from_slice(&dst.to_be_bytes());
        out.extend_from_slice(data);
        Ok(out)
    }

    pub fn handle_bridge_frame(&self, from: &str, payload: &[u8]) {
        if payload.len() < 12 || payload[..4] != BRIDGE_MAGIC {
            return;
        }
        let local = self.local_epoch.load(Ordering::Relaxed);
        let sender = u32::from_be_bytes(payload[4..8].try_into().expect("4"));
        let receiver = u32::from_be_bytes(payload[8..12].try_into().expect("4"));
        let body = &payload[12..];
        if sender == 0 || sender == local {
            return;
        }
        if receiver != 0 && receiver != local {
            return;
        }
        if let Some(on_peer) = &self.cfg.on_peer_data {
            {
                let mut map = self.peer_epochs.lock();
                if map.contains_key(from) || map.len() < MAX_PEER_EPOCHS {
                    map.insert(from.to_owned(), sender);
                }
            }
            on_peer(from, body);
            return;
        }
        if self.cfg.require_targeted_peer && receiver != local {
            return;
        }
        let confirmed = self.peer_epoch.load(Ordering::Acquire);
        if self.cfg.require_targeted_peer && confirmed != 0 && sender != confirmed {
            return;
        }
        if confirmed == 0 || (!self.cfg.require_targeted_peer && confirmed != sender) {
            self.peer_epoch.store(sender, Ordering::Release);
        }
        if let Some(cb) = &self.cfg.on_data {
            cb(body);
        }
    }
}

#[async_trait]
impl EngineSession for JitsiSession {
    async fn connect(&self) -> anyhow::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            anyhow::bail!("jitsi session closed");
        }
        let ws_url = format!("wss://{}/colibri-ws/{}", self.host, self.room);
        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await?;
        let (mut ws_sink, mut ws_rx) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
        *self.ws_tx.write() = Some(out_tx);
        self.bridge_ready.store(true, Ordering::Release);

        let closed_w = Arc::clone(&self.closed);
        let write_h = tokio::spawn(async move {
            while let Some(txt) = out_rx.recv().await {
                if closed_w.load(Ordering::Acquire) {
                    break;
                }
                if ws_sink.send(WsMessage::Text(txt.into())).await.is_err() {
                    break;
                }
            }
        });

        let closed_r = Arc::clone(&self.closed);
        let ready_r = Arc::clone(&self.bridge_ready);
        let notify_r = Arc::clone(&self.closed_notify);
        let cbs_r = Arc::clone(&self.callbacks);
        let on_data = self.cfg.on_data.clone();
        let on_peer_data = self.cfg.on_peer_data.clone();
        let local_ep = self.local_epoch.load(Ordering::Relaxed);
        let req_target = self.cfg.require_targeted_peer;

        let read_h = tokio::spawn(async move {
            while let Some(Ok(msg)) = ws_rx.next().await {
                if closed_r.load(Ordering::Acquire) {
                    break;
                }
                if let WsMessage::Text(txt) = msg {
                    if let Some((from, raw)) = decode_endpoint_message(&txt) {
                        if raw.len() >= 12 && raw[..4] == BRIDGE_MAGIC {
                            let sender = u32::from_be_bytes(raw[4..8].try_into().expect("4"));
                            let receiver = u32::from_be_bytes(raw[8..12].try_into().expect("4"));
                            if sender != 0
                                && sender != local_ep
                                && (receiver == 0 || receiver == local_ep)
                            {
                                if let Some(cb) = &on_peer_data {
                                    cb(&from, &raw[12..]);
                                } else if (!req_target || receiver == local_ep) && on_data.is_some()
                                {
                                    if let Some(cb) = &on_data {
                                        cb(&raw[12..]);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ready_r.store(false, Ordering::Release);
            if !closed_r.load(Ordering::Acquire) {
                cbs_r.fire_reconnect();
            }
            notify_r.notify_waiters();
        });

        self.tasks.lock().extend([write_h, read_h]);
        Ok(())
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        self.send_to("", data)
    }

    fn send_to(&self, peer_id: &str, data: &[u8]) -> io::Result<()> {
        if !self.can_send() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "jitsi bridge not ready",
            ));
        }
        let framed = self.encode_bridge_frame(data, peer_id)?;
        let json_str = encode_endpoint_message(peer_id, &framed)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let tx = self
            .ws_tx
            .read()
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "jitsi ws closed"))?;
        tx.send(json_str)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "jitsi ws send failed"))
    }

    fn supports_peer_routing(&self) -> bool {
        true
    }

    fn local_peer_id(&self) -> String {
        format!("{:08x}", self.local_epoch.load(Ordering::Relaxed))
    }

    fn confirm_peer(&self, peer_id: &str) -> anyhow::Result<()> {
        let ep = u32::from_str_radix(peer_id.trim(), 16)?;
        if ep == 0 {
            anyhow::bail!("jitsi: invalid zero epoch");
        }
        self.peer_epoch.store(ep, Ordering::Release);
        Ok(())
    }

    fn reset_peer(&self) {
        self.peer_epoch.store(0, Ordering::Release);
        self.peer_epochs.lock().clear();
    }

    fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.bridge_ready.store(false, Ordering::Release);
            *self.ws_tx.write() = None;
            let mut tasks = self.tasks.lock();
            for h in tasks.drain(..) {
                h.abort();
            }
            self.closed_notify.notify_waiters();
            self.callbacks.fire_ended("closed");
        }
        Ok(())
    }

    fn set_reconnect_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.callbacks.reconnect_cb.write() = Some(cb);
    }

    fn set_should_reconnect(&self, f: Arc<dyn Fn() -> bool + Send + Sync>) {
        *self.callbacks.should_reconnect.write() = Some(f);
    }

    fn set_ended_callback(&self, cb: Arc<dyn Fn(String) + Send + Sync>) {
        *self.callbacks.ended_cb.write() = Some(cb);
    }

    async fn watch_connection(&self) {
        if !self.closed.load(Ordering::Acquire) {
            self.closed_notify.notified().await;
        }
    }

    fn can_send(&self) -> bool {
        self.bridge_ready.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire)
    }

    fn reconnect(&self, _reason: &str) {
        self.callbacks.fire_reconnect();
    }
}
