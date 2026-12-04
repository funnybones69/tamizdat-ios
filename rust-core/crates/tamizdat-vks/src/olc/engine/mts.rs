//! MTS Link `odin` SFU WebRTC engine (`internal/vks/olc/core/engine/mts`).
//!
//! Full parity with verified live MTS Link protocol:
//!   - `GET /rtc/room/{esid}/ice-settings`
//!   - `POST /rtc/room/{esid}/join?userId&userName&joinToken&publishToken&svcMode=&twcc=&useSimulcast=false`
//!   - `POST /rtc/peer/{peerId}/{audio,video}` + `POST /rtc/peer/{peerId}/update`
//!   - 20ms Opus noise floor RTP keepalive (`TOC 0xFC` + random bytes, `SSRC 0x4d54534b`)
//!     so the odin switcher marks this stream audio-active and forwards video!
//!   - 5s roster polling `GET /api/eventsessions/{esid}/conferences` + per-stream recvonly H264
//!     player PCs via `POST /rtc/room/{esid}/stream/{name}/player`
//!   - `"OLM1"` epoch framing for datachannel payloads

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use serde_json::Value;
use tokio::sync::{mpsc, Notify};
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::APIBuilder;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::media::Sample;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtp::codecs::h264::H264Packet;
use webrtc::rtp::header::Header as RtpHeader;
use webrtc::rtp::packet::Packet as RtpPacket;
use webrtc::rtp::packetizer::Depacketizer;
use webrtc::rtp_transceiver::rtp_codec::{RTCRtpCodecCapability, RTPCodecType};
use webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection;
use webrtc::rtp_transceiver::RTCRtpTransceiverInit;
use webrtc::track::track_local::track_local_static_rtp::TrackLocalStaticRTP;
use webrtc::track::track_local::track_local_static_sample::TrackLocalStaticSample;
use webrtc::track::track_local::{TrackLocal, TrackLocalWriter};

use crate::olc::engine::{
    normalise_ice_servers, EngineConfig, EngineSession, SessionCallbacks, VideoSampleCallback,
};
use crate::olc::protect::{build_http_client, NetOptions};

pub const MTS_DC_LABEL: &str = "test";
pub const MTS_EPOCH_MAGIC: [u8; 4] = *b"OLM1";
pub const MAX_DATACHANNEL_MESSAGE: usize = 12_288;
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

/// Normalises MTS `rtcUrl` (e.g. `//sfu.mts-link.ru/event/{esid}/rtc` -> `https://sfu.mts-link.ru`).
pub fn rtc_base(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(i) = s.find("/event/") {
        s = &s[..i];
    }
    if s.is_empty() {
        return "https://sfu.mts-link.ru".to_owned();
    }
    let owned = if s.starts_with("//") {
        format!("https:{s}")
    } else {
        s.to_owned()
    };
    owned.trim_end_matches('/').to_owned()
}

/// Extracts `peerId` from the SDP `s=<id>` line returned by odin SFU.
pub fn peer_id_from_sdp(sdp: &str) -> String {
    for line in sdp.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("s=") {
            return rest.to_owned();
        }
    }
    String::new()
}

/// Parses MTS conference list JSON in all live shapes (`{data:[...]}`, `{_embedded:[...]}`, or bare `[...]`).
pub fn parse_conference_public_keys(body: &[u8]) -> anyhow::Result<Vec<String>> {
    let val: Value = serde_json::from_slice(body)?;
    let mut keys = Vec::new();
    let mut collect = |arr: &[Value]| {
        for item in arr {
            if let Some(pk) = item.get("publicKey").and_then(Value::as_str) {
                if !pk.is_empty() {
                    keys.push(pk.to_owned());
                }
            }
        }
    };
    if let Some(arr) = val.as_array() {
        collect(arr);
    } else {
        if let Some(arr) = val.get("data").and_then(Value::as_array) {
            collect(arr);
        }
        if let Some(arr) = val.get("_embedded").and_then(Value::as_array) {
            collect(arr);
        }
    }
    Ok(keys)
}

/// Encodes an `"OLM1"` datachannel epoch frame (`magic(4) | sender(4) | receiver(4) | body`).
pub fn encode_epoch_frame(sender: u32, receiver: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + body.len());
    out.extend_from_slice(&MTS_EPOCH_MAGIC);
    out.extend_from_slice(&sender.to_be_bytes());
    out.extend_from_slice(&receiver.to_be_bytes());
    out.extend_from_slice(body);
    out
}

pub fn decode_epoch_frame(payload: &[u8]) -> Option<(u32, u32, &[u8])> {
    if payload.len() < 12 || payload[..4] != MTS_EPOCH_MAGIC {
        return None;
    }
    let sender = u32::from_be_bytes(payload[4..8].try_into().expect("4"));
    let receiver = u32::from_be_bytes(payload[8..12].try_into().expect("4"));
    Some((sender, receiver, &payload[12..]))
}

pub struct MtsSession {
    cfg: EngineConfig,
    callbacks: Arc<SessionCallbacks>,
    client: reqwest::Client,
    player_client: reqwest::Client,
    pc: RwLock<Option<Arc<RTCPeerConnection>>>,
    dc_tx: RwLock<Option<mpsc::Sender<Bytes>>>,
    video_tx: RwLock<Option<mpsc::Sender<Sample>>>,
    player_pcs: Arc<Mutex<HashMap<String, Arc<RTCPeerConnection>>>>,
    local_epoch: AtomicU32,
    peer_epoch: AtomicU32,
    connected: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

struct PlayerSubCtx<'a> {
    client: &'a reqwest::Client,
    player_client: &'a reqwest::Client,
    base: &'a str,
    room_id: &'a str,
    user_id: &'a str,
    join_token: &'a str,
    callbacks: Arc<SessionCallbacks>,
    player_pcs: Arc<Mutex<HashMap<String, Arc<RTCPeerConnection>>>>,
}

impl MtsSession {
    pub fn new(cfg: EngineConfig) -> anyhow::Result<Self> {
        let mut ep_bytes = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut ep_bytes);
        let ep = u32::from_be_bytes(ep_bytes).max(1);
        Ok(Self {
            cfg,
            callbacks: Arc::new(SessionCallbacks::default()),
            client: build_http_client(&NetOptions {
                timeout: Some(Duration::from_secs(20)),
                ..Default::default()
            }),
            player_client: build_http_client(&NetOptions {
                timeout: Some(Duration::from_secs(9)),
                ..Default::default()
            }),
            pc: RwLock::new(None),
            dc_tx: RwLock::new(None),
            video_tx: RwLock::new(None),
            player_pcs: Arc::new(Mutex::new(HashMap::new())),
            local_epoch: AtomicU32::new(ep),
            peer_epoch: AtomicU32::new(0),
            connected: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            closed_notify: Arc::new(Notify::new()),
            tasks: Mutex::new(Vec::new()),
        })
    }

    async fn fetch_ice_servers(&self, base: &str, room_id: &str) -> Vec<RTCIceServer> {
        if self.closed.load(Ordering::Acquire) {
            return Vec::new();
        }
        let Ok(resp) = self
            .client
            .get(format!("{base}/rtc/room/{room_id}/ice-settings"))
            .send()
            .await
        else {
            return Vec::new();
        };
        if !resp.status().is_success() {
            return Vec::new();
        }
        let Ok(val) = resp.json::<Value>().await else {
            return Vec::new();
        };
        let Some(arr) = val.get("iceServers").and_then(Value::as_array) else {
            return Vec::new();
        };
        let servers = arr
            .iter()
            .filter_map(|s| {
                let urls: Vec<String> = s
                    .get("urls")
                    .and_then(Value::as_array)?
                    .iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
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
        normalise_ice_servers(servers)
    }

    async fn subscribe_player(ctx: &PlayerSubCtx<'_>, stream: &str) -> anyhow::Result<()> {
        let client = ctx.client;
        let player_client = ctx.player_client;
        let base = ctx.base;
        let room_id = ctx.room_id;
        let user_id = ctx.user_id;
        let join_token = ctx.join_token;
        let callbacks = Arc::clone(&ctx.callbacks);
        let player_pcs = Arc::clone(&ctx.player_pcs);
        let mut m = MediaEngine::default();
        m.register_default_codecs()?;
        let api = APIBuilder::new().with_media_engine(m).build();
        let ice = if let Ok(r) = client
            .get(format!("{base}/rtc/room/{room_id}/ice-settings"))
            .send()
            .await
        {
            if let Ok(v) = r.json::<Value>().await {
                v.get("iceServers")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        normalise_ice_servers(
                            arr.iter()
                                .filter_map(|s| {
                                    let urls: Vec<String> = s
                                        .get("urls")
                                        .and_then(Value::as_array)?
                                        .iter()
                                        .filter_map(|x| x.as_str().map(ToOwned::to_owned))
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
                                .collect(),
                        )
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let pc = Arc::new(
            api.new_peer_connection(RTCConfiguration {
                ice_servers: ice,
                ..Default::default()
            })
            .await?,
        );

        let cbs_track = Arc::clone(&callbacks);
        pc.on_track(Box::new(move |track, _, _| {
            let cbs = Arc::clone(&cbs_track);
            Box::pin(async move {
                if track.kind() != RTPCodecType::Video {
                    return;
                }
                let mut depkt = H264Packet::default();
                let mut au_buf = Vec::with_capacity(64 * 1024);
                while let Ok((pkt, _)) = track.read_rtp().await {
                    if let Ok(nal_bytes) = depkt.depacketize(&pkt.payload) {
                        au_buf.extend_from_slice(&nal_bytes);
                        if pkt.header.marker && !au_buf.is_empty() {
                            if let Some(cb) = cbs.video_handler.read().clone() {
                                cb(&au_buf);
                            }
                            au_buf.clear();
                        }
                    }
                }
            })
        }));

        pc.add_transceiver_from_kind(
            RTPCodecType::Video,
            Some(RTCRtpTransceiverInit {
                direction: RTCRtpTransceiverDirection::Recvonly,
                send_encodings: Vec::new(),
            }),
        )
        .await?;

        let mut gather_complete = pc.gathering_complete_promise().await;
        let offer = pc.create_offer(None).await?;
        pc.set_local_description(offer).await?;
        let _ = tokio::time::timeout(Duration::from_secs(5), gather_complete.recv()).await;

        let local_sdp = pc
            .local_description()
            .await
            .map(|d| d.sdp)
            .unwrap_or_default();
        let mut endpoint =
            url::Url::parse(&format!("{base}/rtc/room/{room_id}/stream/{stream}/player"))?;
        {
            let mut q = endpoint.query_pairs_mut();
            if !user_id.is_empty() {
                q.append_pair("userId", user_id);
            }
            if !join_token.is_empty() {
                q.append_pair("joinToken", join_token);
            }
            q.append_pair("svcMode", "");
        }
        let resp = player_client
            .post(endpoint)
            .header("Content-Type", "application/sdp")
            .header("Referer", "https://my.mts-link.ru/")
            .body(local_sdp)
            .send()
            .await?;
        if !resp.status().is_success() {
            let st = resp.status();
            let _ = pc.close().await;
            anyhow::bail!("mts player status {st}");
        }
        let answer_sdp = resp.text().await?;
        pc.set_remote_description(RTCSessionDescription::answer(answer_sdp)?)
            .await?;
        player_pcs.lock().insert(stream.to_owned(), pc);
        Ok(())
    }
}

#[async_trait]
impl EngineSession for MtsSession {
    async fn connect(&self) -> anyhow::Result<()> {
        let room_id = self
            .cfg
            .extra
            .get("eventSessionID")
            .cloned()
            .unwrap_or_default();
        if room_id.is_empty() {
            anyhow::bail!("mts: missing eventSessionID");
        }
        let user_id = self.cfg.extra.get("userID").cloned().unwrap_or_default();
        let pub_token = self
            .cfg
            .extra
            .get("publishToken")
            .cloned()
            .unwrap_or_default();
        let join_token = self.cfg.extra.get("joinToken").cloned().unwrap_or_default();
        let base = rtc_base(&self.cfg.url);

        let ice = self.fetch_ice_servers(&base, &room_id).await;
        let mut m = MediaEngine::default();
        m.register_default_codecs()?;
        let api = APIBuilder::new().with_media_engine(m).build();
        let pc = Arc::new(
            api.new_peer_connection(RTCConfiguration {
                ice_servers: ice,
                ..Default::default()
            })
            .await?,
        );

        // Attach H.264 video track for seichannel
        let video_track = Arc::new(TrackLocalStaticSample::new(
            RTCRtpCodecCapability {
                mime_type: "video/H264".to_owned(),
                clock_rate: 90_000,
                sdp_fmtp_line:
                    "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"
                        .to_owned(),
                ..Default::default()
            },
            "video0".to_owned(),
            "mts-stream".to_owned(),
        ));
        let _ = pc
            .add_track(Arc::clone(&video_track) as Arc<dyn TrackLocal + Send + Sync>)
            .await?;
        let track_w = Arc::clone(&video_track);
        let (video_tx, video_write_h) = spawn_fifo_writer(
            Arc::clone(&self.closed),
            TX_QUEUE_CAPACITY,
            move |sample: Sample| {
                let track = Arc::clone(&track_w);
                async move {
                    track
                        .write_sample(&sample)
                        .await
                        .map_err(|e| format!("mts: video write_sample failed: {e}"))
                }
            },
        );
        *self.video_tx.write() = Some(video_tx);
        self.tasks.lock().push(video_write_h);

        // Attach Opus audio track + 20ms noise keepalive (TOC 0xFC) so odin switcher slots us
        let audio_track = Arc::new(TrackLocalStaticRTP::new(
            RTCRtpCodecCapability {
                mime_type: "audio/opus".to_owned(),
                clock_rate: 48_000,
                channels: 2,
                sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
                ..Default::default()
            },
            "audio0".to_owned(),
            "stream0".to_owned(),
        ));
        let _ = pc
            .add_track(Arc::clone(&audio_track) as Arc<dyn TrackLocal + Send + Sync>)
            .await?;

        let dc = pc
            .create_data_channel(
                MTS_DC_LABEL,
                Some(RTCDataChannelInit {
                    ordered: Some(false),
                    max_retransmits: Some(0),
                    ..Default::default()
                }),
            )
            .await?;

        *self.pc.write() = Some(Arc::clone(&pc));
        let dc_w = Arc::clone(&dc);
        let (dc_tx, dc_write_h) = spawn_fifo_writer(
            Arc::clone(&self.closed),
            TX_QUEUE_CAPACITY,
            move |frame: Bytes| {
                let dc = Arc::clone(&dc_w);
                async move {
                    dc.send(&frame)
                        .await
                        .map(|_| ())
                        .map_err(|e| format!("mts: dc send failed: {e}"))
                }
            },
        );
        *self.dc_tx.write() = Some(dc_tx);
        self.tasks.lock().push(dc_write_h);

        // Gather candidates (non-trickle ICE)
        let mut gather_complete = pc.gathering_complete_promise().await;
        let offer = pc.create_offer(None).await?;
        pc.set_local_description(offer).await?;
        let _ = tokio::time::timeout(Duration::from_secs(5), gather_complete.recv()).await;

        let local_sdp = pc
            .local_description()
            .await
            .map(|d| d.sdp)
            .unwrap_or_default();

        // POST /rtc/room/{roomID}/join
        let mut join_url = url::Url::parse(&format!("{base}/rtc/room/{room_id}/join"))?;
        {
            let mut q = join_url.query_pairs_mut();
            q.append_pair("userId", &user_id)
                .append_pair("userName", &self.cfg.name)
                .append_pair("svcMode", "")
                .append_pair("twcc", "")
                .append_pair("useSimulcast", "false");
            if !join_token.is_empty() {
                q.append_pair("joinToken", &join_token);
            }
            if !pub_token.is_empty() {
                q.append_pair("publishToken", &pub_token);
            }
        }
        let join_resp = self
            .client
            .post(join_url)
            .header("Content-Type", "application/sdp")
            .header("Referer", "https://my.mts-link.ru/")
            .body(local_sdp)
            .send()
            .await?;
        if !join_resp.status().is_success() {
            let st = join_resp.status();
            let b = join_resp.text().await.unwrap_or_default();
            anyhow::bail!("mts join: status {st} {b}");
        }
        let answer_sdp = join_resp.text().await?;
        let peer_id = peer_id_from_sdp(&answer_sdp);
        pc.set_remote_description(RTCSessionDescription::answer(answer_sdp)?)
            .await?;

        // Activate peer audio/video + publish update (best effort)
        if !peer_id.is_empty() {
            for ep in ["audio", "video"] {
                let _ = self
                    .client
                    .post(format!("{base}/rtc/peer/{peer_id}/{ep}"))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Referer", "https://my.mts-link.ru/")
                    .body("enabled=true")
                    .send()
                    .await;
            }
            if !pub_token.is_empty() {
                let _ = self
                    .client
                    .post(format!(
                        "{base}/rtc/peer/{peer_id}/update?publishToken={pub_token}"
                    ))
                    .header("Referer", "https://my.mts-link.ru/")
                    .body("")
                    .send()
                    .await;
            }
        }

        self.connected.store(true, Ordering::Release);

        // Start 20ms Opus noise keepalive
        let closed_rtp = Arc::clone(&self.closed);
        let rtp_h = tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_millis(20));
            let mut seq: u16 = 0;
            let mut ts: u32 = 0;
            let mut payload = [0u8; 41];
            loop {
                iv.tick().await;
                if closed_rtp.load(Ordering::Acquire) {
                    break;
                }
                seq = seq.wrapping_add(1);
                ts = ts.wrapping_add(960);
                payload[0] = 0xFC;
                rand::thread_rng().fill_bytes(&mut payload[1..]);
                let pkt = RtpPacket {
                    header: RtpHeader {
                        version: 2,
                        payload_type: 111,
                        sequence_number: seq,
                        timestamp: ts,
                        ssrc: 0x4d54_534b, // "MTSK"
                        ..Default::default()
                    },
                    payload: Bytes::copy_from_slice(&payload),
                };
                if audio_track.write_rtp(&pkt).await.is_err() {
                    break;
                }
            }
        });

        // Start 5s automatic foreign stream discovery loop (session-scoped)
        let own_pk = self.cfg.extra.get("publicKey").cloned().unwrap_or_default();
        let cookie_hdr = self
            .cfg
            .extra
            .get("cookieHeader")
            .cloned()
            .unwrap_or_default();
        let closed_disc = Arc::clone(&self.closed);
        let disc_client = self.client.clone();
        let disc_pclient = self.player_client.clone();
        let disc_cbs = Arc::clone(&self.callbacks);
        let disc_pcs = Arc::clone(&self.player_pcs);
        let disc_base = base.clone();
        let disc_room = room_id.clone();
        let disc_uid = user_id.clone();
        let disc_jt = join_token.clone();
        let disc_h = tokio::spawn(async move {
            if cookie_hdr.is_empty() {
                return;
            }
            let mut iv = tokio::time::interval(Duration::from_secs(5));
            let mut subscribed = HashSet::new();
            loop {
                iv.tick().await;
                if closed_disc.load(Ordering::Acquire) {
                    break;
                }
                let url =
                    format!("https://my.mts-link.ru/api/eventsessions/{disc_room}/conferences");
                let Ok(resp) = disc_client
                    .get(url)
                    .header("Cookie", &cookie_hdr)
                    .header("Accept", "application/json")
                    .send()
                    .await
                else {
                    continue;
                };
                if !resp.status().is_success() {
                    continue;
                }
                let Ok(bytes) = resp.bytes().await else {
                    continue;
                };
                let Ok(keys) = parse_conference_public_keys(&bytes) else {
                    continue;
                };
                let sub_ctx = PlayerSubCtx {
                    client: &disc_client,
                    player_client: &disc_pclient,
                    base: &disc_base,
                    room_id: &disc_room,
                    user_id: &disc_uid,
                    join_token: &disc_jt,
                    callbacks: Arc::clone(&disc_cbs),
                    player_pcs: Arc::clone(&disc_pcs),
                };
                for k in keys {
                    if k.is_empty() || k == own_pk || subscribed.contains(&k) {
                        continue;
                    }
                    subscribed.insert(k.clone());
                    let _ = Self::subscribe_player(&sub_ctx, &k).await;
                }
            }
        });

        self.tasks.lock().extend([rtp_h, disc_h]);
        Ok(())
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        if data.len() > MAX_DATACHANNEL_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mts: payload too large",
            ));
        }
        let tx = self
            .dc_tx
            .read()
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "mts dc not ready"))?;
        let frame = encode_epoch_frame(
            self.local_epoch.load(Ordering::Relaxed),
            self.peer_epoch.load(Ordering::Acquire),
            data,
        );
        tx.try_send(Bytes::from(frame)).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "mts: dc tx queue full")
            }
            mpsc::error::TrySendError::Closed(_) => {
                io::Error::new(io::ErrorKind::BrokenPipe, "mts: dc tx writer closed")
            }
        })
    }

    fn write_video_sample(&self, _mime: &str, data: &[u8], duration: Duration) -> io::Result<()> {
        let tx = self.video_tx.read().clone().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "mts video track not ready")
        })?;
        let sample = Sample {
            data: Bytes::copy_from_slice(data),
            duration,
            ..Default::default()
        };
        tx.try_send(sample).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "mts: video tx queue full")
            }
            mpsc::error::TrySendError::Closed(_) => {
                io::Error::new(io::ErrorKind::BrokenPipe, "mts: video tx writer closed")
            }
        })
    }

    fn set_video_sample_handler(&self, cb: VideoSampleCallback) {
        *self.callbacks.video_handler.write() = Some(cb);
    }

    fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.connected.store(false, Ordering::Release);
            *self.dc_tx.write() = None;
            *self.video_tx.write() = None;
            let mut tasks = self.tasks.lock();
            for h in tasks.drain(..) {
                h.abort();
            }
            let pc = self.pc.write().take();
            let players: Vec<Arc<RTCPeerConnection>> =
                self.player_pcs.lock().drain().map(|(_, p)| p).collect();
            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::spawn(async move {
                    if let Some(p) = pc {
                        let _ = p.close().await;
                    }
                    for p in players {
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

impl Drop for MtsSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        *self.dc_tx.write() = None;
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
    async fn mts_dc_and_video_preserve_strict_fifo_order() {
        let session = MtsSession::new(EngineConfig::default()).expect("mts session");

        const CHUNK_SIZE: usize = 12_260;
        const TOTAL_CHUNKS: usize = 12;
        let dc_out = Arc::new(Mutex::new(Vec::<u32>::new()));
        let dc_cb = Arc::clone(&dc_out);
        let (dc_tx, dc_h) = spawn_fifo_writer(
            Arc::clone(&session.closed),
            TX_QUEUE_CAPACITY,
            move |frame: Bytes| {
                let dc_cb = Arc::clone(&dc_cb);
                async move {
                    let (_sender, _recv, body) =
                        decode_epoch_frame(&frame).expect("valid OLM1 frame");
                    let seq = u32::from_be_bytes(body[..4].try_into().expect("seq"));
                    let delay_ms = (TOTAL_CHUNKS as u64).saturating_sub(u64::from(seq));
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    assert_eq!(body.len(), CHUNK_SIZE);
                    dc_cb.lock().push(seq);
                    Ok(())
                }
            },
        );
        *session.dc_tx.write() = Some(dc_tx);
        session.tasks.lock().push(dc_h);

        const TOTAL_VID: usize = 12;
        let vid_out = Arc::new(Mutex::new(Vec::<u32>::new()));
        let vid_cb = Arc::clone(&vid_out);
        let (vid_tx, vid_h) = spawn_fifo_writer(
            Arc::clone(&session.closed),
            TX_QUEUE_CAPACITY,
            move |sample: Sample| {
                let vid_cb = Arc::clone(&vid_cb);
                async move {
                    let seq = u32::from_be_bytes(sample.data[..4].try_into().expect("seq"));
                    let delay_ms = (TOTAL_VID as u64).saturating_sub(u64::from(seq));
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    vid_cb.lock().push(seq);
                    Ok(())
                }
            },
        );
        *session.video_tx.write() = Some(vid_tx);
        session.tasks.lock().push(vid_h);

        for seq in 0..TOTAL_CHUNKS {
            let mut buf = vec![0x33u8; CHUNK_SIZE];
            buf[..4].copy_from_slice(&(seq as u32).to_be_bytes());
            session.send(&buf).expect("mts send");
        }
        for seq in 0..TOTAL_VID {
            let mut au = vec![0x67u8; 14_000];
            au[..4].copy_from_slice(&(seq as u32).to_be_bytes());
            session
                .write_video_sample("video/H264", &au, Duration::from_millis(16))
                .expect("mts write_video_sample");
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while dc_out.lock().len() < TOTAL_CHUNKS || vid_out.lock().len() < TOTAL_VID {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for mts FIFO writers"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let expected_dc: Vec<u32> = (0..TOTAL_CHUNKS as u32).collect();
        let expected_vid: Vec<u32> = (0..TOTAL_VID as u32).collect();
        assert_eq!(*dc_out.lock(), expected_dc, "mts DC FIFO violated");
        assert_eq!(*vid_out.lock(), expected_vid, "mts video FIFO violated");

        session.close().expect("close");
        assert_eq!(
            session.send(b"closed").unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            session
                .write_video_sample("video/H264", b"closed", Duration::ZERO)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
    }
}
