//! SaluteJazz (Sber) WebRTC SFU engine (`internal/vks/olc/core/engine/jazz`).
//!
//! Includes:
//!   - Protobuf `DataPacket` envelope (`field 1 = varint 0`, `field 2 = { field 2: payload, field 8: uuid }`)
//!   - `"OLJ1"` epoch framing + `STALE_LATCH_GRACE = 15s` + `reset_peer`
//!   - WebSocket signaling (`join` -> `join-response` + `groupId`, `media-out`/`media-in`:
//!     `rtc:config`, `rtc:offer`, `rtc:answer`, `rtc:ice`, `rtc:ping`/`rtc:pong` 5s keepalive)
//!   - Dual `RTCPeerConnection` (sub+pub) + `_reliable` ordered DataChannel

use std::io;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use serde_json::{json, Value};
use tokio::sync::{mpsc, Notify};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;
use webrtc::api::APIBuilder;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;

use crate::olc::engine::{normalise_ice_servers, EngineConfig, EngineSession, SessionCallbacks};

pub const JAZZ_DC_LABEL: &str = "_reliable";
pub const JAZZ_EPOCH_MAGIC: [u8; 4] = *b"OLJ1";
pub const MAX_DATACHANNEL_MESSAGE: usize = 12_288;
pub const STALE_LATCH_GRACE: Duration = Duration::from_secs(15);
const TX_QUEUE_CAPACITY: usize = 256;

fn spawn_fifo_writer<T, F, Fut>(
    closed: Arc<AtomicBool>,
    capacity: usize,
    mut write_fn: F,
) -> (mpsc::Sender<T>, tokio::task::JoinHandle<()>)
where
    T: Send + 'static,
    F: FnMut(T) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
{
    let (tx, mut rx) = mpsc::channel::<T>(capacity);
    let handle = tokio::spawn(async move {
        while let Some(item) = rx.recv().await {
            if closed.load(Ordering::Acquire) {
                break;
            }
            if let Err(err) = write_fn(item).await {
                if !closed.load(Ordering::Acquire) {
                    tracing::warn!("{err}");
                }
            }
        }
    });
    (tx, handle)
}

// ---------------------------------------------------------------------------
// Jazz protobuf DataPacket codec (exact parity with engine/jazz/datapacket.go)
// ---------------------------------------------------------------------------

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn decode_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        result |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn encode_field(field_num: u64, wire_type: u64, data: &[u8], out: &mut Vec<u8>) {
    encode_varint((field_num << 3) | wire_type, out);
    if wire_type == 2 {
        encode_varint(data.len() as u64, out);
    }
    out.extend_from_slice(data);
}

pub fn encode_data_packet(payload: &[u8]) -> Vec<u8> {
    let msg_id = Uuid::new_v4().to_string();
    let mut user = Vec::with_capacity(payload.len() + msg_id.len() + 16);
    encode_field(2, 2, payload, &mut user);
    encode_field(8, 2, msg_id.as_bytes(), &mut user);

    let mut dp = Vec::with_capacity(user.len() + 16);
    encode_field(1, 0, &[0u8], &mut dp);
    encode_field(2, 2, &user, &mut dp);
    dp
}

fn parse_field_bytes<'a>(data: &'a [u8], target_field: u64) -> Option<&'a [u8]> {
    let mut pos = 0usize;
    let mut found: Option<&'a [u8]> = None;
    while pos < data.len() {
        let tag = decode_varint(data, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 0x07;
        match wt {
            0 => {
                decode_varint(data, &mut pos)?;
            }
            1 => {
                if pos + 8 > data.len() {
                    return None;
                }
                pos += 8;
            }
            2 => {
                let len = decode_varint(data, &mut pos)? as usize;
                if pos + len > data.len() {
                    return None;
                }
                let slice = &data[pos..pos + len];
                pos += len;
                if field == target_field {
                    found = Some(slice);
                }
            }
            5 => {
                if pos + 4 > data.len() {
                    return None;
                }
                pos += 4;
            }
            _ => return None,
        }
    }
    found.filter(|s| !s.is_empty())
}

pub fn decode_data_packet(raw: &[u8]) -> Option<Vec<u8>> {
    let user = parse_field_bytes(raw, 2)?;
    let payload = parse_field_bytes(user, 2)?;
    Some(payload.to_vec())
}

// ---------------------------------------------------------------------------
// Jazz "OLJ1" epoch state (exact parity with engine/jazz/epoch.go)
// ---------------------------------------------------------------------------

pub struct JazzEpochState {
    local_epoch: AtomicU32,
    peer_epoch: AtomicU32,
    require_target: bool,
    latched: AtomicBool,
    last_peer_ns: AtomicI64,
}

impl JazzEpochState {
    pub fn new(require_target: bool) -> Self {
        let mut b = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut b);
        let ep = u32::from_be_bytes(b).max(1);
        Self {
            local_epoch: AtomicU32::new(ep),
            peer_epoch: AtomicU32::new(0),
            require_target,
            latched: AtomicBool::new(false),
            last_peer_ns: AtomicI64::new(0),
        }
    }

    pub fn local_epoch(&self) -> u32 {
        self.local_epoch.load(Ordering::Relaxed)
    }

    pub fn peer_epoch(&self) -> u32 {
        self.peer_epoch.load(Ordering::Acquire)
    }

    pub fn encode_frame(&self, data: &[u8], receiver: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&JAZZ_EPOCH_MAGIC);
        out.extend_from_slice(&self.local_epoch().to_be_bytes());
        out.extend_from_slice(&receiver.to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    pub fn accept(&self, payload: &[u8]) -> Option<(Vec<u8>, u32)> {
        if payload.len() < 12 || payload[..4] != JAZZ_EPOCH_MAGIC {
            return None;
        }
        let sender = u32::from_be_bytes(payload[4..8].try_into().expect("4"));
        let receiver = u32::from_be_bytes(payload[8..12].try_into().expect("4"));
        let body = &payload[12..];
        let local = self.local_epoch();
        if sender == 0 || sender == local {
            return None;
        }
        if receiver != 0 && receiver != local {
            return None;
        }
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        if self.require_target {
            if receiver == 0 && self.latched.load(Ordering::Acquire) {
                return None;
            }
            if receiver != 0 {
                self.latched.store(true, Ordering::Release);
            }
            self.peer_epoch.store(sender, Ordering::Release);
        } else {
            let latched = self.peer_epoch.load(Ordering::Acquire);
            if latched == 0 {
                self.peer_epoch.store(sender, Ordering::Release);
                self.latched.store(true, Ordering::Release);
            } else if sender != latched {
                let last = self.last_peer_ns.load(Ordering::Acquire);
                if (now_ns - last) < STALE_LATCH_GRACE.as_nanos() as i64 {
                    return None;
                }
                self.peer_epoch.store(sender, Ordering::Release);
                self.latched.store(true, Ordering::Release);
            }
        }
        self.last_peer_ns.store(now_ns, Ordering::Release);
        Some((body.to_vec(), sender))
    }

    pub fn reset(&self) {
        self.peer_epoch.store(0, Ordering::Release);
        self.latched.store(false, Ordering::Release);
        self.last_peer_ns.store(0, Ordering::Release);
    }
}

pub struct JazzSession {
    cfg: EngineConfig,
    callbacks: Arc<SessionCallbacks>,
    epoch: Arc<JazzEpochState>,
    pc_sub: RwLock<Option<Arc<RTCPeerConnection>>>,
    pc_pub: RwLock<Option<Arc<RTCPeerConnection>>>,
    dc_tx: RwLock<Option<mpsc::Sender<Bytes>>>,
    dc_open: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl JazzSession {
    pub fn new(cfg: EngineConfig) -> anyhow::Result<Self> {
        Ok(Self {
            epoch: Arc::new(JazzEpochState::new(cfg.require_targeted_peer)),
            cfg,
            callbacks: Arc::new(SessionCallbacks::default()),
            pc_sub: RwLock::new(None),
            pc_pub: RwLock::new(None),
            dc_tx: RwLock::new(None),
            dc_open: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            closed_notify: Arc::new(Notify::new()),
            tasks: Mutex::new(Vec::new()),
        })
    }

    fn send_ws(tx: &mpsc::UnboundedSender<String>, val: &Value) {
        if let Ok(s) = serde_json::to_string(val) {
            let _ = tx.send(s);
        }
    }
}

impl Drop for JazzSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.dc_open.store(false, Ordering::Release);
        *self.dc_tx.write() = None;
        for h in self.tasks.lock().drain(..) {
            h.abort();
        }
    }
}

#[async_trait]
impl EngineSession for JazzSession {
    async fn connect(&self) -> anyhow::Result<()> {
        let room_id = self.cfg.extra.get("roomID").cloned().unwrap_or_default();
        let password = self.cfg.extra.get("password").cloned().unwrap_or_default();
        if room_id.is_empty() {
            anyhow::bail!("jazz: missing roomID");
        }

        let api = APIBuilder::new().build();
        let pc_sub = Arc::new(api.new_peer_connection(RTCConfiguration::default()).await?);
        let pc_pub = Arc::new(api.new_peer_connection(RTCConfiguration::default()).await?);
        let dc = pc_pub
            .create_data_channel(
                JAZZ_DC_LABEL,
                Some(RTCDataChannelInit {
                    ordered: Some(true),
                    ..Default::default()
                }),
            )
            .await?;

        *self.pc_sub.write() = Some(Arc::clone(&pc_sub));
        *self.pc_pub.write() = Some(Arc::clone(&pc_pub));
        let dc_w = Arc::clone(&dc);
        let (dc_tx, dc_write_h) = spawn_fifo_writer(
            Arc::clone(&self.closed),
            TX_QUEUE_CAPACITY,
            move |pkt: Bytes| {
                let dc = Arc::clone(&dc_w);
                async move {
                    dc.send(&pkt)
                        .await
                        .map(|_| ())
                        .map_err(|e| format!("jazz: dc send failed: {e}"))
                }
            },
        );
        *self.dc_tx.write() = Some(dc_tx);
        self.tasks.lock().push(dc_write_h);

        let dc_ready = Arc::new(Notify::new());
        let dc_open_flag = Arc::clone(&self.dc_open);
        let dc_ready_open = Arc::clone(&dc_ready);
        dc.on_open(Box::new(move || {
            dc_open_flag.store(true, Ordering::Release);
            dc_ready_open.notify_waiters();
            Box::pin(async {})
        }));

        let cbs_close = Arc::clone(&self.callbacks);
        dc.on_close(Box::new(move || {
            cbs_close.fire_reconnect();
            Box::pin(async {})
        }));

        let deliver_fn = {
            let epoch = Arc::clone(&self.epoch);
            let on_data = self.cfg.on_data.clone();
            Arc::new(move |raw: &[u8]| {
                let payload = decode_data_packet(raw).unwrap_or_else(|| raw.to_vec());
                if let Some((body, _)) = epoch.accept(&payload) {
                    if !body.is_empty() {
                        if let Some(cb) = &on_data {
                            cb(&body);
                        }
                    }
                }
            })
        };

        let d1 = Arc::clone(&deliver_fn);
        dc.on_message(Box::new(move |m| {
            let f = Arc::clone(&d1);
            Box::pin(async move { f(&m.data) })
        }));
        let d2 = Arc::clone(&deliver_fn);
        pc_sub.on_data_channel(Box::new(move |remote_dc| {
            let f = Arc::clone(&d2);
            Box::pin(async move {
                if remote_dc.label() != JAZZ_DC_LABEL {
                    return;
                }
                remote_dc.on_message(Box::new(move |m| {
                    let f2 = Arc::clone(&f);
                    Box::pin(async move { f2(&m.data) })
                }));
            })
        }));

        let (ws_stream, _) = tokio_tungstenite::connect_async(&self.cfg.url).await?;
        let (mut ws_sink, mut ws_rx) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();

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

        // Send join
        Self::send_ws(
            &out_tx,
            &json!({
                "roomId": room_id,
                "event": "join",
                "requestId": Uuid::new_v4().to_string(),
                "payload": {
                    "password": password,
                    "participantName": self.cfg.name,
                    "supportedFeatures": {
                        "attachedRooms": true,
                        "sessionGroups": true,
                        "transcription": true,
                    },
                    "isSilent": false,
                }
            }),
        );

        let group_id = Arc::new(RwLock::new(String::new()));
        let group_sig = Arc::clone(&group_id);
        let tx_sig = out_tx.clone();
        let room_sig = room_id.clone();
        let sub_sig = Arc::clone(&pc_sub);
        let pub_sig = Arc::clone(&pc_pub);
        let closed_sig = Arc::clone(&self.closed);
        let notify_sig = Arc::clone(&self.closed_notify);
        let cbs_sig = Arc::clone(&self.callbacks);

        let read_h = tokio::spawn(async move {
            while let Some(Ok(msg)) = ws_rx.next().await {
                if closed_sig.load(Ordering::Acquire) {
                    break;
                }
                let WsMessage::Text(txt) = msg else {
                    continue;
                };
                let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let event = val.get("event").and_then(Value::as_str).unwrap_or("");
                let payload = val.get("payload").unwrap_or(&Value::Null);
                match event {
                    "join-response" => {
                        if let Some(gid) = payload
                            .pointer("/participantGroup/groupId")
                            .and_then(Value::as_str)
                        {
                            *group_sig.write() = gid.to_owned();
                        }
                    }
                    "media-out" => {
                        let method = payload.get("method").and_then(Value::as_str).unwrap_or("");
                        let gid = group_sig.read().clone();
                        match method {
                            "rtc:config" => {
                                if let Some(arr) = payload
                                    .pointer("/configuration/iceServers")
                                    .and_then(Value::as_array)
                                {
                                    let servers: Vec<RTCIceServer> = arr
                                        .iter()
                                        .filter_map(|s| {
                                            let urls: Vec<String> = s
                                                .get("urls")
                                                .and_then(Value::as_array)?
                                                .iter()
                                                .filter_map(|u| u.as_str().map(ToOwned::to_owned))
                                                .collect();
                                            Some(RTCIceServer {
                                                urls,
                                                username: s
                                                    .get("username")
                                                    .and_then(Value::as_str)
                                                    .unwrap_or_default()
                                                    .to_owned(),
                                                credential: s
                                                    .get("credential")
                                                    .and_then(Value::as_str)
                                                    .unwrap_or_default()
                                                    .to_owned(),
                                            })
                                        })
                                        .collect();
                                    let ice = normalise_ice_servers(servers);
                                    if !ice.is_empty() {
                                        let c = RTCConfiguration {
                                            ice_servers: ice,
                                            ..Default::default()
                                        };
                                        let _ = sub_sig.set_configuration(c.clone()).await;
                                        let _ = pub_sig.set_configuration(c).await;
                                    }
                                }
                            }
                            "rtc:offer" => {
                                if let Some(sdp) =
                                    payload.pointer("/description/sdp").and_then(Value::as_str)
                                {
                                    if let Ok(desc) = RTCSessionDescription::offer(sdp.to_owned()) {
                                        if sub_sig.set_remote_description(desc).await.is_ok() {
                                            if let Ok(ans) = sub_sig.create_answer(None).await {
                                                if sub_sig
                                                    .set_local_description(ans.clone())
                                                    .await
                                                    .is_ok()
                                                {
                                                    Self::send_ws(
                                                        &tx_sig,
                                                        &json!({
                                                            "roomId": room_sig,
                                                            "event": "media-in",
                                                            "groupId": gid,
                                                            "requestId": Uuid::new_v4().to_string(),
                                                            "payload": {
                                                                "method": "rtc:answer",
                                                                "description": { "type": "answer", "sdp": ans.sdp }
                                                            }
                                                        }),
                                                    );
                                                    tokio::time::sleep(Duration::from_millis(300))
                                                        .await;
                                                    if let Ok(offer) =
                                                        pub_sig.create_offer(None).await
                                                    {
                                                        if pub_sig
                                                            .set_local_description(offer.clone())
                                                            .await
                                                            .is_ok()
                                                        {
                                                            Self::send_ws(
                                                                &tx_sig,
                                                                &json!({
                                                                    "roomId": room_sig,
                                                                    "event": "media-in",
                                                                    "groupId": gid,
                                                                    "requestId": Uuid::new_v4().to_string(),
                                                                    "payload": {
                                                                        "method": "rtc:offer",
                                                                        "description": { "type": "offer", "sdp": offer.sdp }
                                                                    }
                                                                }),
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            "rtc:answer" => {
                                if let Some(sdp) =
                                    payload.pointer("/description/sdp").and_then(Value::as_str)
                                {
                                    if let Ok(desc) = RTCSessionDescription::answer(sdp.to_owned())
                                    {
                                        let _ = pub_sig.set_remote_description(desc).await;
                                    }
                                }
                            }
                            "rtc:ice" => {
                                if let Some(cands) =
                                    payload.get("rtcIceCandidates").and_then(Value::as_array)
                                {
                                    for c in cands {
                                        let init = RTCIceCandidateInit {
                                            candidate: c
                                                .get("candidate")
                                                .and_then(Value::as_str)
                                                .unwrap_or_default()
                                                .to_owned(),
                                            sdp_mid: c
                                                .get("sdpMid")
                                                .and_then(Value::as_str)
                                                .map(ToOwned::to_owned),
                                            sdp_mline_index: c
                                                .get("sdpMLineIndex")
                                                .and_then(Value::as_u64)
                                                .map(|v| v as u16),
                                            username_fragment: None,
                                        };
                                        match c.get("target").and_then(Value::as_str) {
                                            Some("SUBSCRIBER") => {
                                                let _ = sub_sig.add_ice_candidate(init).await;
                                            }
                                            Some("PUBLISHER") => {
                                                let _ = pub_sig.add_ice_candidate(init).await;
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            "rtc:ping" => {
                                let ts = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_millis() as u64)
                                    .unwrap_or(0);
                                Self::send_ws(
                                    &tx_sig,
                                    &json!({
                                        "roomId": room_sig,
                                        "event": "media-in",
                                        "groupId": gid,
                                        "requestId": Uuid::new_v4().to_string(),
                                        "payload": { "method": "rtc:pong", "pingRes": { "timestamp": ts, "rtt": 0 } }
                                    }),
                                );
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            if !closed_sig.load(Ordering::Acquire) {
                cbs_sig.fire_reconnect();
            }
            notify_sig.notify_waiters();
        });

        // 5s rtc:ping keepalive (SFU drops WS after 15s without it)
        let closed_p = Arc::clone(&self.closed);
        let group_p = Arc::clone(&group_id);
        let tx_p = out_tx;
        let room_p = room_id;
        let ping_h = tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(5));
            loop {
                iv.tick().await;
                if closed_p.load(Ordering::Acquire) {
                    break;
                }
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let gid = group_p.read().clone();
                Self::send_ws(
                    &tx_p,
                    &json!({
                        "roomId": room_p,
                        "event": "media-in",
                        "groupId": gid,
                        "requestId": Uuid::new_v4().to_string(),
                        "payload": { "method": "rtc:ping", "pingReq": { "timestamp": ts, "rtt": 0 } }
                    }),
                );
            }
        });

        self.tasks.lock().extend([write_h, read_h, ping_h]);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while !self.dc_open.load(Ordering::Acquire) {
            if tokio::time::Instant::now() >= deadline {
                let _ = self.close();
                anyhow::bail!("jazz: datachannel open timeout");
            }
            let _ = tokio::time::timeout(Duration::from_millis(200), dc_ready.notified()).await;
        }
        Ok(())
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        if !self.dc_open.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "jazz: datachannel not ready",
            ));
        }
        if data.len() > MAX_DATACHANNEL_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "jazz: payload too large",
            ));
        }
        let tx = self
            .dc_tx
            .read()
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "jazz: dc missing"))?;
        let epoch_framed = self.epoch.encode_frame(data, self.epoch.peer_epoch());
        let packet = encode_data_packet(&epoch_framed);
        tx.try_send(Bytes::from(packet)).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "jazz: tx queue full")
            }
            mpsc::error::TrySendError::Closed(_) => {
                io::Error::new(io::ErrorKind::BrokenPipe, "jazz: tx writer closed")
            }
        })
    }

    fn reset_peer(&self) {
        self.epoch.reset();
    }

    fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.dc_open.store(false, Ordering::Release);
            *self.dc_tx.write() = None;
            let mut tasks = self.tasks.lock();
            for h in tasks.drain(..) {
                h.abort();
            }
            let sub = self.pc_sub.write().take();
            let pub_pc = self.pc_pub.write().take();
            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::spawn(async move {
                    if let Some(p) = sub {
                        let _ = p.close().await;
                    }
                    if let Some(p) = pub_pc {
                        let _ = p.close().await;
                    }
                });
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
        self.dc_open.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire)
    }

    fn reconnect(&self, _reason: &str) {
        self.callbacks.fire_reconnect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn jazz_send_preserves_strict_fifo_order_across_multi_chunk_burst() {
        let session = JazzSession::new(EngineConfig::default()).expect("jazz session");
        let received = Arc::new(Mutex::new(Vec::<Bytes>::new()));
        let recv_cb = Arc::clone(&received);

        // Split 64 KiB (>12 KiB) into nativeconn-sized 12,260 B chunks across multiple bursts.
        const CHUNK_SIZE: usize = 12_260;
        const TOTAL_CHUNKS: usize = 16;
        let expected_stream: Vec<u8> = (0..(CHUNK_SIZE * TOTAL_CHUNKS))
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
            .collect();

        let (tx, writer_h) = spawn_fifo_writer(
            Arc::clone(&session.closed),
            TX_QUEUE_CAPACITY,
            move |pkt: Bytes| {
                let recv_cb = Arc::clone(&recv_cb);
                async move {
                    // Decode chunk sequence number from first 4 bytes of OLJ1 body and apply
                    // inverse delay so unserialized tokio::spawn would scramble delivery order.
                    let inner = decode_data_packet(&pkt).expect("valid protobuf DataPacket");
                    let seq = u32::from_be_bytes(inner[12..16].try_into().expect("seq"));
                    let delay_ms = (TOTAL_CHUNKS as u64).saturating_sub(u64::from(seq));
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    recv_cb.lock().push(pkt);
                    Ok(())
                }
            },
        );
        *session.dc_tx.write() = Some(tx);
        session.dc_open.store(true, Ordering::Release);
        session.tasks.lock().push(writer_h);

        // Rapid burst send of all >12 KiB chunks back-to-back without yielding.
        for seq in 0..TOTAL_CHUNKS {
            let mut chunk = Vec::with_capacity(4 + CHUNK_SIZE);
            chunk.extend_from_slice(&(seq as u32).to_be_bytes());
            chunk.extend_from_slice(&expected_stream[seq * CHUNK_SIZE..(seq + 1) * CHUNK_SIZE]);
            // Note: MAX_DATACHANNEL_MESSAGE = 12_288 >= 4 + 12_260 = 12_264.
            session.send(&chunk).expect("fifo send");
        }

        // Wait for writer to drain all chunks in strict FIFO order.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while received.lock().len() < TOTAL_CHUNKS {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for jazz FIFO writer"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let frames = received.lock().clone();
        assert_eq!(frames.len(), TOTAL_CHUNKS);
        let mut reassembled = Vec::with_capacity(expected_stream.len());
        for (expected_seq, raw) in frames.iter().enumerate() {
            let inner = decode_data_packet(raw).expect("decode DataPacket");
            assert_eq!(&inner[..4], &JAZZ_EPOCH_MAGIC);
            let body = &inner[12..];
            let got_seq = u32::from_be_bytes(body[..4].try_into().expect("seq")) as usize;
            assert_eq!(got_seq, expected_seq, "jazz FIFO order violated");
            reassembled.extend_from_slice(&body[4..]);
        }
        assert_eq!(reassembled, expected_stream);

        // Clean shutdown on close(): channel dropped and subsequent send fails.
        session.close().expect("close");
        let err = session.send(b"after-close").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }

    #[tokio::test]
    async fn jazz_send_backpressure_and_drop_shutdown() {
        let session = JazzSession::new(EngineConfig::default()).expect("jazz session");
        let blocker = Arc::new(Notify::new());
        let blocker_w = Arc::clone(&blocker);
        let (tx, writer_h) =
            spawn_fifo_writer(Arc::clone(&session.closed), 2, move |_pkt: Bytes| {
                let b = Arc::clone(&blocker_w);
                async move {
                    b.notified().await;
                    Ok(())
                }
            });
        *session.dc_tx.write() = Some(tx);
        session.dc_open.store(true, Ordering::Release);
        session.tasks.lock().push(writer_h);

        // Fill capacity + in-flight slot until WouldBlock is observed.
        let mut saw_would_block = false;
        for _ in 0..8 {
            match session.send(b"burst") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    saw_would_block = true;
                    break;
                }
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert!(saw_would_block, "bounded tx queue must apply backpressure");

        // Dropping session aborts writer task cleanly without hanging.
        let closed_flag = Arc::clone(&session.closed);
        drop(session);
        assert!(closed_flag.load(Ordering::Acquire));
    }
}
