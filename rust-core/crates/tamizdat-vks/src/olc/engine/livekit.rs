//! LiveKit SFU WebRTC engine for WB Stream (`internal/vks/olc/core/engine/livekit`).
//!
//! Uses direct WebSocket signaling (`/rtc?access_token=...&protocol=12&sdk=go&auto_subscribe=1`)
//! with compact hand-rolled LiveKit protobuf `SignalRequest`/`SignalResponse` and `DataPacket`
//! wire framing (topics `"olcrtc"` reliable and `"olcrtc.udp"` lossy) over `webrtc-rs`.
//! Enforces `PUBLISH_RATE_LIMIT = 1_200_000` B/s (~9.6 Mbit/s) so WB Stream room-manager
//! never removes the participant for sustained >12 Mbit/s video publishing.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use parking_lot::{Mutex, RwLock};
use tokio::sync::{mpsc, Notify};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::APIBuilder;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::media::Sample;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtp::codecs::vp8::Vp8Packet;
use webrtc::rtp::packetizer::Depacketizer;
use webrtc::rtp_transceiver::rtp_codec::{RTCRtpCodecCapability, RTPCodecType};
use webrtc::track::track_local::track_local_static_sample::TrackLocalStaticSample;
use webrtc::track::track_local::TrackLocal;

use crate::olc::engine::{EngineConfig, EngineSession, SessionCallbacks, VideoSampleCallback};

pub const DATA_PUBLISH_TOPIC: &str = "olcrtc";
pub const DATAGRAM_PUBLISH_TOPIC: &str = "olcrtc.udp";
pub const VIDEO_TRACK_NAME: &str = "videochannel";
pub const MAX_RECONNECTS: usize = 30;
pub const PUBLISH_RATE_LIMIT: usize = 1_200_000;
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
// Minimal LiveKit protobuf wire encoder/decoder (DataPacket + SignalRequest/Response)
// ---------------------------------------------------------------------------

fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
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

fn pb_read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut r = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        r |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(r);
        }
        shift += 7;
    }
    None
}

fn pb_bytes(field: u64, bytes: &[u8], out: &mut Vec<u8>) {
    pb_varint((field << 3) | 2, out);
    pb_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn pb_u64(field: u64, val: u64, out: &mut Vec<u8>) {
    pb_varint(field << 3, out);
    pb_varint(val, out);
}

/// Encodes a LiveKit `DataPacket` (`kind`: 0=RELIABLE, 1=LOSSY; `user` = field 2).
pub fn encode_lk_data_packet(
    reliable: bool,
    topic: &str,
    payload: &[u8],
    dest_identity: Option<&str>,
) -> Vec<u8> {
    let mut user = Vec::with_capacity(payload.len() + topic.len() + 32);
    pb_bytes(2, payload, &mut user); // UserPacket.payload = field 2
    if let Some(dest) = dest_identity {
        if !dest.is_empty() {
            pb_bytes(6, dest.as_bytes(), &mut user); // destination_identities = field 6
        }
    }
    if !topic.is_empty() {
        pb_bytes(5, topic.as_bytes(), &mut user); // topic = field 5
    }
    let mut pkt = Vec::with_capacity(user.len() + 8);
    pb_u64(1, if reliable { 0 } else { 1 }, &mut pkt); // DataPacket.kind = field 1
    pb_bytes(2, &user, &mut pkt); // DataPacket.user = field 2
    pkt
}

/// Decodes `(topic, participant_identity, payload)` from a LiveKit `DataPacket`.
pub fn decode_lk_data_packet(raw: &[u8]) -> Option<(String, String, Vec<u8>)> {
    let mut pos = 0usize;
    let mut user_slice: Option<&[u8]> = None;
    let mut top_ident = String::new();
    while pos < raw.len() {
        let tag = pb_read_varint(raw, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 7;
        match wt {
            0 => {
                pb_read_varint(raw, &mut pos)?;
            }
            2 => {
                let len = pb_read_varint(raw, &mut pos)? as usize;
                if pos + len > raw.len() {
                    return None;
                }
                let s = &raw[pos..pos + len];
                pos += len;
                if field == 2 {
                    user_slice = Some(s);
                } else if field == 4 {
                    top_ident = String::from_utf8_lossy(s).into_owned();
                }
            }
            1 => {
                pos = pos.checked_add(8)?;
            }
            5 => {
                pos = pos.checked_add(4)?;
            }
            _ => return None,
        }
    }
    let user = user_slice?;
    let mut upos = 0usize;
    let mut ident = top_ident;
    let mut topic = String::new();
    let mut payload = Vec::new();
    while upos < user.len() {
        let tag = pb_read_varint(user, &mut upos)?;
        let field = tag >> 3;
        let wt = tag & 7;
        match wt {
            0 => {
                pb_read_varint(user, &mut upos)?;
            }
            2 => {
                let len = pb_read_varint(user, &mut upos)? as usize;
                if upos + len > user.len() {
                    return None;
                }
                let s = &user[upos..upos + len];
                upos += len;
                match field {
                    1 => ident = String::from_utf8_lossy(s).into_owned(),
                    2 => payload = s.to_vec(),
                    5 => topic = String::from_utf8_lossy(s).into_owned(),
                    _ => {}
                }
            }
            1 => {
                upos = upos.checked_add(8)?;
            }
            5 => {
                upos = upos.checked_add(4)?;
            }
            _ => return None,
        }
    }
    if payload.is_empty() {
        None
    } else {
        Some((topic, ident, payload))
    }
}

fn encode_signal_sdp(field_num: u64, sdp_type: &str, sdp: &str) -> Vec<u8> {
    let mut desc = Vec::with_capacity(sdp.len() + 24);
    pb_bytes(1, sdp_type.as_bytes(), &mut desc);
    pb_bytes(2, sdp.as_bytes(), &mut desc);
    let mut req = Vec::with_capacity(desc.len() + 8);
    pb_bytes(field_num, &desc, &mut req);
    req
}

fn decode_signal_sdp(msg: &[u8], target_field: u64) -> Option<String> {
    let mut pos = 0usize;
    while pos < msg.len() {
        let tag = pb_read_varint(msg, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 7;
        match wt {
            0 => {
                pb_read_varint(msg, &mut pos)?;
            }
            2 => {
                let len = pb_read_varint(msg, &mut pos)? as usize;
                if pos + len > msg.len() {
                    return None;
                }
                let s = &msg[pos..pos + len];
                pos += len;
                if field == target_field {
                    let mut p = 0;
                    while p < s.len() {
                        let t2 = pb_read_varint(s, &mut p)?;
                        let f2 = t2 >> 3;
                        let w2 = t2 & 7;
                        if w2 == 2 {
                            let l2 = pb_read_varint(s, &mut p)? as usize;
                            if p + l2 > s.len() {
                                return None;
                            }
                            if f2 == 2 {
                                return Some(String::from_utf8_lossy(&s[p..p + l2]).into_owned());
                            }
                            p += l2;
                        } else if w2 == 0 {
                            pb_read_varint(s, &mut p)?;
                        } else {
                            return None;
                        }
                    }
                }
            }
            1 => {
                pos = pos.checked_add(8)?;
            }
            5 => {
                pos = pos.checked_add(4)?;
            }
            _ => return None,
        }
    }
    None
}

pub struct LiveKitSession {
    cfg: EngineConfig,
    callbacks: Arc<SessionCallbacks>,
    pc_pub: RwLock<Option<Arc<RTCPeerConnection>>>,
    pc_sub: RwLock<Option<Arc<RTCPeerConnection>>>,
    dc_reliable_tx: RwLock<Option<mpsc::Sender<Bytes>>>,
    dc_lossy_tx: RwLock<Option<mpsc::Sender<Bytes>>>,
    video_tx: RwLock<Option<mpsc::Sender<Sample>>>,
    connected: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl LiveKitSession {
    pub fn new(cfg: EngineConfig) -> anyhow::Result<Self> {
        if cfg.url.trim().is_empty() {
            anyhow::bail!("livekit signaling URL required");
        }
        if cfg.token.trim().is_empty() {
            anyhow::bail!("livekit access token required");
        }
        Ok(Self {
            cfg,
            callbacks: Arc::new(SessionCallbacks::default()),
            pc_pub: RwLock::new(None),
            pc_sub: RwLock::new(None),
            dc_reliable_tx: RwLock::new(None),
            dc_lossy_tx: RwLock::new(None),
            video_tx: RwLock::new(None),
            connected: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            closed_notify: Arc::new(Notify::new()),
            tasks: Mutex::new(Vec::new()),
        })
    }

    fn build_ws_url(&self) -> anyhow::Result<String> {
        let base = self.cfg.url.trim_end_matches('/');
        let mut u = url::Url::parse(&format!("{base}/rtc"))?;
        u.query_pairs_mut()
            .append_pair("access_token", &self.cfg.token)
            .append_pair("auto_subscribe", "1")
            .append_pair("sdk", "go")
            .append_pair("protocol", "12");
        Ok(u.to_string())
    }
}

#[async_trait]
impl EngineSession for LiveKitSession {
    async fn connect(&self) -> anyhow::Result<()> {
        let ws_url = self.build_ws_url()?;
        let mut m = MediaEngine::default();
        m.register_default_codecs()?;
        let api = APIBuilder::new().with_media_engine(m).build();
        let pc_pub = Arc::new(api.new_peer_connection(RTCConfiguration::default()).await?);
        let pc_sub = Arc::new(api.new_peer_connection(RTCConfiguration::default()).await?);

        let dc_rel = pc_pub
            .create_data_channel(
                "_reliable",
                Some(RTCDataChannelInit {
                    ordered: Some(true),
                    ..Default::default()
                }),
            )
            .await?;
        let dc_lossy = pc_pub
            .create_data_channel(
                "_lossy",
                Some(RTCDataChannelInit {
                    ordered: Some(false),
                    max_retransmits: Some(0),
                    ..Default::default()
                }),
            )
            .await?;

        let track = Arc::new(TrackLocalStaticSample::new(
            RTCRtpCodecCapability {
                mime_type: "video/VP8".to_owned(),
                clock_rate: 90_000,
                ..Default::default()
            },
            VIDEO_TRACK_NAME.to_owned(),
            "livekit-stream".to_owned(),
        ));
        let _ = pc_pub
            .add_track(Arc::clone(&track) as Arc<dyn TrackLocal + Send + Sync>)
            .await?;

        *self.pc_pub.write() = Some(Arc::clone(&pc_pub));
        *self.pc_sub.write() = Some(Arc::clone(&pc_sub));

        let dc_rel_w = Arc::clone(&dc_rel);
        let (dc_rel_tx, dc_rel_h) = spawn_fifo_writer(
            Arc::clone(&self.closed),
            TX_QUEUE_CAPACITY,
            move |pkt: Bytes| {
                let dc = Arc::clone(&dc_rel_w);
                async move {
                    dc.send(&pkt)
                        .await
                        .map(|_| ())
                        .map_err(|e| format!("livekit: reliable dc send failed: {e}"))
                }
            },
        );
        let dc_lossy_w = Arc::clone(&dc_lossy);
        let (dc_lossy_tx, dc_lossy_h) = spawn_fifo_writer(
            Arc::clone(&self.closed),
            TX_QUEUE_CAPACITY,
            move |pkt: Bytes| {
                let dc = Arc::clone(&dc_lossy_w);
                async move {
                    dc.send(&pkt)
                        .await
                        .map(|_| ())
                        .map_err(|e| format!("livekit: lossy dc send failed: {e}"))
                }
            },
        );
        let track_w = Arc::clone(&track);
        let (video_tx, video_h) = spawn_fifo_writer(
            Arc::clone(&self.closed),
            TX_QUEUE_CAPACITY,
            move |sample: Sample| {
                let track = Arc::clone(&track_w);
                async move {
                    track
                        .write_sample(&sample)
                        .await
                        .map_err(|e| format!("livekit: video write_sample failed: {e}"))
                }
            },
        );
        *self.dc_reliable_tx.write() = Some(dc_rel_tx);
        *self.dc_lossy_tx.write() = Some(dc_lossy_tx);
        *self.video_tx.write() = Some(video_tx);
        self.tasks.lock().extend([dc_rel_h, dc_lossy_h, video_h]);

        let cbs_track = Arc::clone(&self.callbacks);
        pc_sub.on_track(Box::new(move |t, _, _| {
            let cbs = Arc::clone(&cbs_track);
            Box::pin(async move {
                if t.kind() != RTPCodecType::Video {
                    return;
                }
                let mut depkt = Vp8Packet::default();
                let mut frame = Vec::with_capacity(64 * 1024);
                while let Ok((pkt, _)) = t.read_rtp().await {
                    if let Ok(part) = depkt.depacketize(&pkt.payload) {
                        if depkt.s != 0 && depkt.pid == 0 {
                            frame.clear();
                        }
                        frame.extend_from_slice(&part);
                        if pkt.header.marker && !frame.is_empty() {
                            if let Some(cb) = cbs.video_handler.read().clone() {
                                cb(&frame);
                            }
                            frame.clear();
                        }
                    }
                }
            })
        }));

        let on_data = self.cfg.on_data.clone();
        let on_peer_data = self.cfg.on_peer_data.clone();
        let on_dgram = self.cfg.on_datagram.clone();
        let on_peer_dgram = self.cfg.on_peer_datagram.clone();
        pc_sub.on_data_channel(Box::new(move |remote_dc| {
            let od = on_data.clone();
            let opd = on_peer_data.clone();
            let odg = on_dgram.clone();
            let opdg = on_peer_dgram.clone();
            Box::pin(async move {
                remote_dc.on_message(Box::new(move |msg| {
                    let od = od.clone();
                    let opd = opd.clone();
                    let odg = odg.clone();
                    let opdg = opdg.clone();
                    Box::pin(async move {
                        if let Some((topic, ident, payload)) = decode_lk_data_packet(&msg.data) {
                            if topic == DATAGRAM_PUBLISH_TOPIC {
                                if let Some(cb) = &opdg {
                                    cb(&ident, &payload);
                                } else if let Some(cb) = &odg {
                                    cb(&payload);
                                }
                            } else if topic == DATA_PUBLISH_TOPIC || topic.is_empty() {
                                if let Some(cb) = &opd {
                                    cb(&ident, &payload);
                                } else if let Some(cb) = &od {
                                    cb(&payload);
                                }
                            }
                        }
                    })
                }));
            })
        }));

        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await?;
        let (mut ws_sink, mut ws_rx) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();

        let closed_w = Arc::clone(&self.closed);
        let write_h = tokio::spawn(async move {
            while let Some(bin) = out_rx.recv().await {
                if closed_w.load(Ordering::Acquire) {
                    break;
                }
                if ws_sink.send(WsMessage::Binary(bin.into())).await.is_err() {
                    break;
                }
            }
        });

        let connected_r = Arc::clone(&self.connected);
        let closed_r = Arc::clone(&self.closed);
        let notify_r = Arc::clone(&self.closed_notify);
        let pub_r = Arc::clone(&pc_pub);
        let sub_r = Arc::clone(&pc_sub);
        let tx_r = out_tx.clone();
        let cbs_r = Arc::clone(&self.callbacks);
        let ready = Arc::new(Notify::new());
        let ready_r = Arc::clone(&ready);

        let read_h = tokio::spawn(async move {
            while let Some(Ok(msg)) = ws_rx.next().await {
                if closed_r.load(Ordering::Acquire) {
                    break;
                }
                let WsMessage::Binary(bin) = msg else {
                    continue;
                };
                // SignalResponse.answer = field 2, SignalResponse.offer = field 3
                if let Some(ans_sdp) = decode_signal_sdp(&bin, 2) {
                    if let Ok(d) = RTCSessionDescription::answer(ans_sdp) {
                        let _ = pub_r.set_remote_description(d).await;
                    }
                    connected_r.store(true, Ordering::Release);
                    ready_r.notify_waiters();
                } else if let Some(off_sdp) = decode_signal_sdp(&bin, 3) {
                    if let Ok(d) = RTCSessionDescription::offer(off_sdp) {
                        if sub_r.set_remote_description(d).await.is_ok() {
                            if let Ok(ans) = sub_r.create_answer(None).await {
                                if sub_r.set_local_description(ans.clone()).await.is_ok() {
                                    // SignalRequest.answer = field 2
                                    let _ = tx_r.send(encode_signal_sdp(2, "answer", &ans.sdp));
                                }
                            }
                        }
                    }
                    connected_r.store(true, Ordering::Release);
                    ready_r.notify_waiters();
                } else {
                    // JoinResponse (field 1): send initial publisher offer (SignalRequest.offer = field 1)
                    if let Ok(offer) = pub_r.create_offer(None).await {
                        if pub_r.set_local_description(offer.clone()).await.is_ok() {
                            let _ = tx_r.send(encode_signal_sdp(1, "offer", &offer.sdp));
                        }
                    }
                }
            }
            if !closed_r.load(Ordering::Acquire) {
                cbs_r.fire_reconnect();
            }
            notify_r.notify_waiters();
        });

        self.tasks.lock().extend([write_h, read_h]);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        while !self.connected.load(Ordering::Acquire) {
            if tokio::time::Instant::now() >= deadline {
                let _ = self.close();
                anyhow::bail!("livekit: connect timeout");
            }
            let _ = tokio::time::timeout(Duration::from_millis(200), ready.notified()).await;
        }
        Ok(())
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        let tx =
            self.dc_reliable_tx.read().clone().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "livekit not connected")
            })?;
        let pkt = encode_lk_data_packet(true, DATA_PUBLISH_TOPIC, data, None);
        tx.try_send(Bytes::from(pkt)).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "livekit: reliable tx queue full")
            }
            mpsc::error::TrySendError::Closed(_) => io::Error::new(
                io::ErrorKind::BrokenPipe,
                "livekit: reliable tx writer closed",
            ),
        })
    }

    fn supports_datagrams(&self) -> bool {
        true
    }

    fn send_datagram(&self, data: &[u8]) -> io::Result<()> {
        self.send_datagram_to("", data)
    }

    fn send_datagram_to(&self, peer_id: &str, data: &[u8]) -> io::Result<()> {
        let tx = self.dc_lossy_tx.read().clone().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "livekit lossy dc not ready")
        })?;
        let dest = if peer_id.is_empty() {
            None
        } else {
            Some(peer_id)
        };
        let pkt = encode_lk_data_packet(false, DATAGRAM_PUBLISH_TOPIC, data, dest);
        tx.try_send(Bytes::from(pkt)).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "livekit: lossy tx queue full")
            }
            mpsc::error::TrySendError::Closed(_) => {
                io::Error::new(io::ErrorKind::BrokenPipe, "livekit: lossy tx writer closed")
            }
        })
    }

    fn datagram_can_send(&self) -> bool {
        self.can_send()
    }

    fn write_video_sample(&self, _mime: &str, data: &[u8], duration: Duration) -> io::Result<()> {
        let tx = self.video_tx.read().clone().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "livekit video track not ready")
        })?;
        let sample = Sample {
            data: Bytes::copy_from_slice(data),
            duration,
            ..Default::default()
        };
        tx.try_send(sample).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "livekit: video tx queue full")
            }
            mpsc::error::TrySendError::Closed(_) => {
                io::Error::new(io::ErrorKind::BrokenPipe, "livekit: video tx writer closed")
            }
        })
    }

    fn set_video_sample_handler(&self, cb: VideoSampleCallback) {
        *self.callbacks.video_handler.write() = Some(cb);
    }

    fn publish_rate_limit(&self) -> usize {
        PUBLISH_RATE_LIMIT
    }

    fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.connected.store(false, Ordering::Release);
            *self.dc_reliable_tx.write() = None;
            *self.dc_lossy_tx.write() = None;
            *self.video_tx.write() = None;
            let mut tasks = self.tasks.lock();
            for h in tasks.drain(..) {
                h.abort();
            }
            let p1 = self.pc_pub.write().take();
            let p2 = self.pc_sub.write().take();
            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::spawn(async move {
                    if let Some(p) = p1 {
                        let _ = p.close().await;
                    }
                    if let Some(p) = p2 {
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
        self.connected.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire)
    }

    fn reconnect(&self, _reason: &str) {
        self.callbacks.fire_reconnect();
    }
}

impl Drop for LiveKitSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        *self.dc_reliable_tx.write() = None;
        *self.dc_lossy_tx.write() = None;
        *self.video_tx.write() = None;
        for h in self.tasks.lock().drain(..) {
            h.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn livekit_all_tx_lanes_preserve_strict_fifo_order() {
        let session = LiveKitSession::new(EngineConfig {
            url: "wss://example.invalid".to_owned(),
            token: "tok-1".to_owned(),
            ..Default::default()
        })
        .expect("livekit session");

        const CHUNK_SIZE: usize = 12_260;
        const TOTAL: usize = 12;

        let rel_out = Arc::new(Mutex::new(Vec::<u32>::new()));
        let rel_cb = Arc::clone(&rel_out);
        let (rel_tx, rel_h) = spawn_fifo_writer(
            Arc::clone(&session.closed),
            TX_QUEUE_CAPACITY,
            move |pkt: Bytes| {
                let rel_cb = Arc::clone(&rel_cb);
                async move {
                    let (topic, _, payload) =
                        decode_lk_data_packet(&pkt).expect("valid LiveKit DataPacket");
                    assert_eq!(topic, DATA_PUBLISH_TOPIC);
                    assert_eq!(payload.len(), CHUNK_SIZE);
                    let seq = u32::from_be_bytes(payload[..4].try_into().expect("seq"));
                    let delay_ms = (TOTAL as u64).saturating_sub(u64::from(seq));
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    rel_cb.lock().push(seq);
                    Ok(())
                }
            },
        );

        let lossy_out = Arc::new(Mutex::new(Vec::<u32>::new()));
        let lossy_cb = Arc::clone(&lossy_out);
        let (lossy_tx, lossy_h) = spawn_fifo_writer(
            Arc::clone(&session.closed),
            TX_QUEUE_CAPACITY,
            move |pkt: Bytes| {
                let lossy_cb = Arc::clone(&lossy_cb);
                async move {
                    let (topic, _, payload) =
                        decode_lk_data_packet(&pkt).expect("valid LiveKit lossy packet");
                    assert_eq!(topic, DATAGRAM_PUBLISH_TOPIC);
                    let seq = u32::from_be_bytes(payload[..4].try_into().expect("seq"));
                    let delay_ms = (TOTAL as u64).saturating_sub(u64::from(seq));
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    lossy_cb.lock().push(seq);
                    Ok(())
                }
            },
        );

        let vid_out = Arc::new(Mutex::new(Vec::<u32>::new()));
        let vid_cb = Arc::clone(&vid_out);
        let (vid_tx, vid_h) = spawn_fifo_writer(
            Arc::clone(&session.closed),
            TX_QUEUE_CAPACITY,
            move |sample: Sample| {
                let vid_cb = Arc::clone(&vid_cb);
                async move {
                    let seq = u32::from_be_bytes(sample.data[..4].try_into().expect("seq"));
                    let delay_ms = (TOTAL as u64).saturating_sub(u64::from(seq));
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    vid_cb.lock().push(seq);
                    Ok(())
                }
            },
        );

        *session.dc_reliable_tx.write() = Some(rel_tx);
        *session.dc_lossy_tx.write() = Some(lossy_tx);
        *session.video_tx.write() = Some(vid_tx);
        session.tasks.lock().extend([rel_h, lossy_h, vid_h]);

        for seq in 0..TOTAL {
            let mut rel_buf = vec![0x11u8; CHUNK_SIZE];
            rel_buf[..4].copy_from_slice(&(seq as u32).to_be_bytes());
            session.send(&rel_buf).expect("livekit send");

            let mut dgram = vec![0x22u8; 1200];
            dgram[..4].copy_from_slice(&(seq as u32).to_be_bytes());
            session
                .send_datagram_to("peer-a", &dgram)
                .expect("livekit datagram");

            let mut frame = vec![0x33u8; 13_000];
            frame[..4].copy_from_slice(&(seq as u32).to_be_bytes());
            session
                .write_video_sample("video/VP8", &frame, Duration::from_millis(16))
                .expect("livekit video");
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while rel_out.lock().len() < TOTAL
            || lossy_out.lock().len() < TOTAL
            || vid_out.lock().len() < TOTAL
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for livekit FIFO writers"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let expected: Vec<u32> = (0..TOTAL as u32).collect();
        assert_eq!(*rel_out.lock(), expected, "livekit reliable FIFO violated");
        assert_eq!(*lossy_out.lock(), expected, "livekit lossy FIFO violated");
        assert_eq!(*vid_out.lock(), expected, "livekit video FIFO violated");

        session.close().expect("close");
        assert_eq!(
            session.send(b"closed").unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            session.send_datagram(b"closed").unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            session
                .write_video_sample("video/VP8", b"closed", Duration::ZERO)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
    }
}
