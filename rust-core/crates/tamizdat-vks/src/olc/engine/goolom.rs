//! Yandex Telemost Goolom SFU WebRTC engine (`internal/vks/olc/core/engine/goolom`).
//!
//! Speaks the full Goolom WebSocket signaling protocol:
//!   - `hello` with full `goolomCapabilitiesOffer()`
//!   - `serverHello` -> ICE servers + optional HTTPS telemetry loop
//!   - `subscriberSdpOffer` -> `subscriberSdpAnswer` + `setSlots` (8x 1280x720)
//!   - `publisherSdpOffer` (with track descriptions) -> `publisherSdpAnswer`
//!   - `webrtcIceCandidate`, `ack`, `ping`/`pong`, conference termination detection
//!   - Dual `RTCPeerConnection` (sub + pub) via `webrtc` crate with VP8 video track & DataChannel

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use parking_lot::{Mutex, RwLock};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Notify};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;
use webrtc::api::interceptor_registry::register_default_interceptors;
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::APIBuilder;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::interceptor::registry::Registry;
use webrtc::media::Sample;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtp::codecs::vp8::Vp8Packet;
use webrtc::rtp::packetizer::Depacketizer;
use webrtc::rtp_transceiver::rtp_codec::{RTCRtpCodecCapability, RTPCodecType};
use webrtc::track::track_local::track_local_static_sample::TrackLocalStaticSample;
use webrtc::track::track_local::TrackLocal;

use crate::olc::engine::{
    normalise_ice_servers, EngineConfig, EngineSession, SessionCallbacks, VideoSampleCallback,
};
use crate::olc::protect::{build_http_client, NetOptions};

pub const MAX_DATACHANNEL_MESSAGE: usize = 12_288;
const DEFAULT_TELEMETRY_INTERVAL: Duration = Duration::from_secs(20);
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

/// Builds the exact `capabilitiesOffer` matrix expected by the Goolom SFU.
pub fn goolom_capabilities_offer() -> Value {
    json!({
        "offerAnswerMode": ["SEPARATE"],
        "initialSubscriberOffer": ["ON_HELLO"],
        "slotsMode": ["FROM_CONTROLLER"],
        "simulcastMode": ["DISABLED", "STATIC"],
        "selfVadStatus": ["FROM_SERVER", "FROM_CLIENT"],
        "dataChannelSharing": ["TO_RTP"],
        "videoEncoderConfig": ["NO_CONFIG", "ONLY_INIT_CONFIG", "RUNTIME_CONFIG"],
        "dataChannelVideoCodec": ["VP8", "UNIQUE_CODEC_FROM_TRACK_DESCRIPTION"],
        "bandwidthLimitationReason": ["BANDWIDTH_REASON_DISABLED", "BANDWIDTH_REASON_ENABLED"],
        "sdkDefaultDeviceManagement": ["SDK_DEFAULT_DEVICE_MANAGEMENT_DISABLED", "SDK_DEFAULT_DEVICE_MANAGEMENT_ENABLED"],
        "joinOrderLayout": ["JOIN_ORDER_LAYOUT_DISABLED", "JOIN_ORDER_LAYOUT_ENABLED"],
        "pinLayout": ["PIN_LAYOUT_DISABLED"],
        "sendSelfViewVideoSlot": ["SEND_SELF_VIEW_VIDEO_SLOT_DISABLED", "SEND_SELF_VIEW_VIDEO_SLOT_ENABLED"],
        "serverLayoutTransition": ["SERVER_LAYOUT_TRANSITION_DISABLED"],
        "sdkPublisherOptimizeBitrate": [
            "SDK_PUBLISHER_OPTIMIZE_BITRATE_DISABLED",
            "SDK_PUBLISHER_OPTIMIZE_BITRATE_FULL",
            "SDK_PUBLISHER_OPTIMIZE_BITRATE_ONLY_SELF"
        ],
        "sdkNetworkLostDetection": ["SDK_NETWORK_LOST_DETECTION_DISABLED"],
        "sdkNetworkPathMonitor": ["SDK_NETWORK_PATH_MONITOR_DISABLED"],
        "publisherVp9": ["PUBLISH_VP9_DISABLED", "PUBLISH_VP9_ENABLED"],
        "svcMode": ["SVC_MODE_DISABLED", "SVC_MODE_L3T3", "SVC_MODE_L3T3_KEY"],
        "subscriberOfferAsyncAck": ["SUBSCRIBER_OFFER_ASYNC_ACK_DISABLED", "SUBSCRIBER_OFFER_ASYNC_ACK_ENABLED"],
        "androidBluetoothRoutingFix": ["ANDROID_BLUETOOTH_ROUTING_FIX_DISABLED"],
        "fixedIceCandidatesPoolSize": ["FIXED_ICE_CANDIDATES_POOL_SIZE_DISABLED"],
        "sdkAndroidTelecomIntegration": ["SDK_ANDROID_TELECOM_INTEGRATION_DISABLED"],
        "setActiveCodecsMode": ["SET_ACTIVE_CODECS_MODE_DISABLED", "SET_ACTIVE_CODECS_MODE_VIDEO_ONLY"],
        "subscriberDtlsPassiveMode": ["SUBSCRIBER_DTLS_PASSIVE_MODE_DISABLED"],
        "publisherOpusDred": ["PUBLISHER_OPUS_DRED_DISABLED"],
        "publisherOpusLowBitrate": ["PUBLISHER_OPUS_LOW_BITRATE_DISABLED"],
        "sdkAndroidDestroySessionOnTaskRemoved": ["SDK_ANDROID_DESTROY_SESSION_ON_TASK_REMOVED_DISABLED"],
        "svcModes": ["FALSE"],
        "reportTelemetryModes": ["TRUE"],
        "keepDefaultDevicesModes": ["FALSE"],
    })
}

pub fn telemetry_endpoint_allowed(endpoint: &str) -> bool {
    url::Url::parse(endpoint)
        .map(|u| u.scheme() == "https" && u.host_str().is_some())
        .unwrap_or(false)
}

pub struct GoolomSession {
    cfg: EngineConfig,
    callbacks: Arc<SessionCallbacks>,
    pc_sub: RwLock<Option<Arc<RTCPeerConnection>>>,
    pc_pub: RwLock<Option<Arc<RTCPeerConnection>>>,
    dc_tx: RwLock<Option<mpsc::Sender<Bytes>>>,
    video_tx: RwLock<Option<mpsc::Sender<Sample>>>,
    ws_tx: RwLock<Option<mpsc::UnboundedSender<String>>>,
    sub_ready: Arc<AtomicBool>,
    pub_ready: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl GoolomSession {
    pub fn new(cfg: EngineConfig) -> anyhow::Result<Self> {
        if cfg.url.trim().is_empty() {
            anyhow::bail!("goolom media server URL required");
        }
        let room_id = cfg.extra.get("roomID").map(String::as_str).unwrap_or("");
        if room_id.is_empty() {
            anyhow::bail!("goolom room ID required");
        }
        if cfg.token.trim().is_empty() {
            anyhow::bail!("goolom peer ID required");
        }
        Ok(Self {
            cfg,
            callbacks: Arc::new(SessionCallbacks::default()),
            pc_sub: RwLock::new(None),
            pc_pub: RwLock::new(None),
            dc_tx: RwLock::new(None),
            video_tx: RwLock::new(None),
            ws_tx: RwLock::new(None),
            sub_ready: Arc::new(AtomicBool::new(false)),
            pub_ready: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            closed_notify: Arc::new(Notify::new()),
            tasks: Mutex::new(Vec::new()),
        })
    }

    fn send_json(tx: &mpsc::UnboundedSender<String>, val: &Value) {
        if let Ok(s) = serde_json::to_string(val) {
            let _ = tx.send(s);
        }
    }

    fn build_hello(&self, send_video: bool) -> Value {
        let room_id = self.cfg.extra.get("roomID").cloned().unwrap_or_default();
        let credentials = self
            .cfg
            .extra
            .get("credentials")
            .cloned()
            .unwrap_or_default();
        let disable_pub = !send_video && self.cfg.on_data.is_none();
        json!({
            "uid": Uuid::new_v4().to_string(),
            "hello": {
                "participantMeta": {
                    "name": self.cfg.name,
                    "role": "SPEAKER",
                    "description": "",
                    "sendAudio": false,
                    "sendVideo": send_video,
                },
                "participantAttributes": {
                    "name": self.cfg.name,
                    "role": "SPEAKER",
                    "description": "",
                },
                "sendAudio": false,
                "sendVideo": send_video,
                "sendSharing": false,
                "participantId": self.cfg.token,
                "roomId": room_id,
                "serviceName": "telemost",
                "credentials": credentials,
                "capabilitiesOffer": goolom_capabilities_offer(),
                "sdkInfo": {
                    "implementation": "browser",
                    "version": "5.27.0",
                    "userAgent": "Mozilla/5.0 (X11; Linux x86_64; rv:149.0) Gecko/20100101 Firefox/149.0",
                    "hwConcurrency": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4),
                },
                "sdkInitializationId": Uuid::new_v4().to_string(),
                "disablePublisher": disable_pub,
                "disableSubscriber": false,
                "disableSubscriberAudio": true,
            }
        })
    }

    fn build_set_slots() -> Value {
        let slots: Vec<Value> = (0..8)
            .map(|_| json!({ "width": 1280, "height": 720 }))
            .collect();
        json!({
            "uid": Uuid::new_v4().to_string(),
            "setSlots": {
                "slots": slots,
                "audioSlotsCount": 0,
                "key": 1,
                "shutdownAllVideo": Value::Null,
                "withSelfView": false,
                "selfViewVisibility": "ON_LOADING_THEN_SHOW",
                "gridConfig": {},
            }
        })
    }

    fn parse_ice_servers(server_hello: &Value) -> Vec<RTCIceServer> {
        let Some(arr) = server_hello
            .pointer("/rtcConfiguration/iceServers")
            .and_then(Value::as_array)
        else {
            return Vec::new();
        };
        let mut servers = Vec::new();
        for item in arr {
            let urls: Vec<String> = item
                .get("urls")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            if urls.is_empty() {
                continue;
            }
            servers.push(RTCIceServer {
                urls,
                username: item
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                credential: item
                    .get("credential")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
        normalise_ice_servers(servers)
    }

    async fn build_api() -> anyhow::Result<webrtc::api::API> {
        let mut m = MediaEngine::default();
        m.register_default_codecs()?;
        let mut registry = Registry::new();
        registry = register_default_interceptors(registry, &mut m)?;
        Ok(APIBuilder::new()
            .with_media_engine(m)
            .with_interceptor_registry(registry)
            .build())
    }
}

#[async_trait]
impl EngineSession for GoolomSession {
    async fn connect(&self) -> anyhow::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            anyhow::bail!("goolom session closed");
        }
        let api = Self::build_api().await?;
        let rtc_cfg = RTCConfiguration::default();
        let pc_sub = Arc::new(api.new_peer_connection(rtc_cfg.clone()).await?);
        let pc_pub = Arc::new(api.new_peer_connection(rtc_cfg).await?);

        let wants_video = self.callbacks.video_handler.read().is_some();
        if wants_video {
            let track = Arc::new(TrackLocalStaticSample::new(
                RTCRtpCodecCapability {
                    mime_type: "video/VP8".to_owned(),
                    clock_rate: 90_000,
                    ..Default::default()
                },
                "video0".to_owned(),
                "goolom-stream".to_owned(),
            ));
            let _sender = pc_pub
                .add_track(Arc::clone(&track) as Arc<dyn TrackLocal + Send + Sync>)
                .await?;
            let track_w = Arc::clone(&track);
            let (video_tx, video_write_h) = spawn_fifo_writer(
                Arc::clone(&self.closed),
                TX_QUEUE_CAPACITY,
                move |sample: Sample| {
                    let track = Arc::clone(&track_w);
                    async move {
                        track
                            .write_sample(&sample)
                            .await
                            .map_err(|e| format!("goolom: video write_sample failed: {e}"))
                    }
                },
            );
            *self.video_tx.write() = Some(video_tx);
            self.tasks.lock().push(video_write_h);
        }

        let dc = pc_pub.create_data_channel("data", None).await?;
        let dc_w = Arc::clone(&dc);
        let (dc_tx, dc_write_h) = spawn_fifo_writer(
            Arc::clone(&self.closed),
            TX_QUEUE_CAPACITY,
            move |payload: Bytes| {
                let dc = Arc::clone(&dc_w);
                async move {
                    dc.send(&payload)
                        .await
                        .map(|_| ())
                        .map_err(|e| format!("goolom: dc send failed: {e}"))
                }
            },
        );
        *self.dc_tx.write() = Some(dc_tx);
        self.tasks.lock().push(dc_write_h);
        *self.pc_sub.write() = Some(Arc::clone(&pc_sub));
        *self.pc_pub.write() = Some(Arc::clone(&pc_pub));

        // Wire remote video VP8 depacketizer -> video_handler callback.
        let cbs_track = Arc::clone(&self.callbacks);
        pc_sub.on_track(Box::new(move |track, _receiver, _transceiver| {
            let cbs = Arc::clone(&cbs_track);
            Box::pin(async move {
                if track.kind() != RTPCodecType::Video {
                    return;
                }
                let mut depkt = Vp8Packet::default();
                let mut frame_buf = Vec::with_capacity(64 * 1024);
                while let Ok((pkt, _)) = track.read_rtp().await {
                    if let Ok(part) = depkt.depacketize(&pkt.payload) {
                        if depkt.s != 0 && depkt.pid == 0 {
                            frame_buf.clear();
                        }
                        frame_buf.extend_from_slice(&part);
                        if pkt.header.marker && !frame_buf.is_empty() {
                            if let Some(cb) = cbs.video_handler.read().clone() {
                                cb(&frame_buf);
                            }
                            frame_buf.clear();
                        }
                    }
                }
            })
        }));

        if let Some(on_data) = self.cfg.on_data.clone() {
            let on_d1 = Arc::clone(&on_data);
            dc.on_message(Box::new(move |m| {
                let cb = Arc::clone(&on_d1);
                Box::pin(async move {
                    if !m.data.is_empty() {
                        cb(&m.data);
                    }
                })
            }));
            pc_sub.on_data_channel(Box::new(move |remote_dc| {
                let cb = Arc::clone(&on_data);
                Box::pin(async move {
                    remote_dc.on_message(Box::new(move |m| {
                        let cb2 = Arc::clone(&cb);
                        Box::pin(async move {
                            if !m.data.is_empty() {
                                cb2(&m.data);
                            }
                        })
                    }));
                })
            }));
        }

        let ready_notify = Arc::new(Notify::new());
        let sub_flag = Arc::clone(&self.sub_ready);
        let ready_sub = Arc::clone(&ready_notify);
        pc_sub.on_peer_connection_state_change(Box::new(move |st| {
            if st == RTCPeerConnectionState::Connected {
                sub_flag.store(true, Ordering::Release);
                ready_sub.notify_waiters();
            }
            Box::pin(async {})
        }));

        let pub_flag = Arc::clone(&self.pub_ready);
        let ready_pub = Arc::clone(&ready_notify);
        pc_pub.on_peer_connection_state_change(Box::new(move |st| {
            if st == RTCPeerConnectionState::Connected {
                pub_flag.store(true, Ordering::Release);
                ready_pub.notify_waiters();
            }
            Box::pin(async {})
        }));

        let (ws_stream, _) = tokio_tungstenite::connect_async(&self.cfg.url).await?;
        let (mut ws_sink, mut ws_rx) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
        *self.ws_tx.write() = Some(out_tx.clone());

        // Forward local ICE candidates for SUBSCRIBER and PUBLISHER
        let tx_sub_ice = out_tx.clone();
        pc_sub.on_ice_candidate(Box::new(move |cand| {
            let tx = tx_sub_ice.clone();
            Box::pin(async move {
                if let Some(c) = cand {
                    if let Ok(init) = c.to_json() {
                        Self::send_json(
                            &tx,
                            &json!({
                                "uid": Uuid::new_v4().to_string(),
                                "webrtcIceCandidate": {
                                    "candidate": init.candidate,
                                    "sdpMid": init.sdp_mid,
                                    "sdpMlineIndex": init.sdp_mline_index,
                                    "target": "SUBSCRIBER",
                                    "pcSeq": 1,
                                }
                            }),
                        );
                    }
                }
            })
        }));

        let tx_pub_ice = out_tx.clone();
        pc_pub.on_ice_candidate(Box::new(move |cand| {
            let tx = tx_pub_ice.clone();
            Box::pin(async move {
                if let Some(c) = cand {
                    if let Ok(init) = c.to_json() {
                        Self::send_json(
                            &tx,
                            &json!({
                                "uid": Uuid::new_v4().to_string(),
                                "webrtcIceCandidate": {
                                    "candidate": init.candidate,
                                    "sdpMid": init.sdp_mid,
                                    "sdpMlineIndex": init.sdp_mline_index,
                                    "target": "PUBLISHER",
                                    "pcSeq": 1,
                                }
                            }),
                        );
                    }
                }
            })
        }));

        // WS writer task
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

        // Send initial hello
        Self::send_json(&out_tx, &self.build_hello(wants_video));

        // WS signaling reader task
        let tx_sig = out_tx.clone();
        let sub_sig = Arc::clone(&pc_sub);
        let pub_sig = Arc::clone(&pc_pub);
        let closed_sig = Arc::clone(&self.closed);
        let notify_sig = Arc::clone(&self.closed_notify);
        let cbs_sig = Arc::clone(&self.callbacks);
        let peer_id = self.cfg.token.clone();
        let room_id = self.cfg.extra.get("roomID").cloned().unwrap_or_default();
        let name = self.cfg.name.clone();
        let referer = self
            .cfg
            .extra
            .get("telemetryReferer")
            .cloned()
            .unwrap_or_default();

        let read_h = tokio::spawn(async move {
            let mut pub_sent = false;
            let mut telemetry_started = false;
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
                let uid = val.get("uid").and_then(Value::as_str).unwrap_or("");

                if val.get("serverHello").is_some() {
                    let sh = &val["serverHello"];
                    let ice = Self::parse_ice_servers(sh);
                    if !ice.is_empty() {
                        let c = RTCConfiguration {
                            ice_servers: ice,
                            ..Default::default()
                        };
                        let _ = sub_sig.set_configuration(c.clone()).await;
                        let _ = pub_sig.set_configuration(c).await;
                    }
                    if !telemetry_started {
                        if let Some(ep) = sh
                            .pointer("/telemetryConfiguration/logEndpoint")
                            .or_else(|| sh.pointer("/telemetryConfiguration/endpoint"))
                            .or_else(|| sh.pointer("/telemetryConfiguration/url"))
                            .and_then(Value::as_str)
                        {
                            if telemetry_endpoint_allowed(ep) {
                                telemetry_started = true;
                                let ep_owned = ep.to_owned();
                                let interval_ms = sh
                                    .pointer("/telemetryConfiguration/sendingInterval")
                                    .and_then(Value::as_f64)
                                    .unwrap_or(DEFAULT_TELEMETRY_INTERVAL.as_millis() as f64)
                                    .clamp(1000.0, 300_000.0);
                                let closed_t = Arc::clone(&closed_sig);
                                let pid_t = peer_id.clone();
                                let rid_t = room_id.clone();
                                let name_t = name.clone();
                                let ref_t = referer.clone();
                                tokio::spawn(async move {
                                    let client = build_http_client(&NetOptions::default());
                                    let mut iv = tokio::time::interval(Duration::from_millis(
                                        interval_ms as u64,
                                    ));
                                    let mut first = true;
                                    while !closed_t.load(Ordering::Acquire) {
                                        let ev = if first {
                                            first = false;
                                            "join"
                                        } else {
                                            "stats"
                                        };
                                        let ts = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .map(|d| d.as_millis() as u64)
                                            .unwrap_or(0);
                                        let mut req = client
                                            .post(&ep_owned)
                                            .header("X-Requested-With", "XMLHttpRequest")
                                            .header(
                                                "Client-Instance-Id",
                                                Uuid::new_v4().to_string(),
                                            )
                                            .header("X-Telemost-Client-Version", "187.1.0")
                                            .header("Idempotency-Key", Uuid::new_v4().to_string())
                                            .json(&json!({
                                                "event": ev,
                                                "timestamp": ts,
                                                "peerId": pid_t,
                                                "roomId": rid_t,
                                                "displayName": name_t,
                                                "implementation": "browser",
                                            }));
                                        if !ref_t.is_empty() {
                                            req = req.header("Referer", &ref_t);
                                        }
                                        let _ = req.send().await;
                                        iv.tick().await;
                                    }
                                });
                            }
                        }
                    }
                    if !uid.is_empty() {
                        Self::send_json(
                            &tx_sig,
                            &json!({ "uid": uid, "ack": { "status": { "code": "OK" } } }),
                        );
                    }
                }

                if val.get("ping").is_some() {
                    Self::send_json(&tx_sig, &json!({ "uid": uid, "pong": {} }));
                }
                for ack_key in [
                    "updateDescription",
                    "upsertDescription",
                    "removeDescription",
                    "slotsConfig",
                    "slotsMeta",
                    "vadActivity",
                    "pong",
                ] {
                    if val.get(ack_key).is_some() && !uid.is_empty() {
                        Self::send_json(
                            &tx_sig,
                            &json!({ "uid": uid, "ack": { "status": { "code": "OK" } } }),
                        );
                    }
                }

                if val.get("bye").is_some() || val.get("conferenceEnded").is_some() {
                    cbs_sig.fire_ended("conference ended");
                    notify_sig.notify_waiters();
                    break;
                }

                if let Some(offer) = val.get("subscriberSdpOffer") {
                    if let Some(sdp) = offer.get("sdp").and_then(Value::as_str) {
                        let pc_seq = offer.get("pcSeq").and_then(Value::as_i64).unwrap_or(1);
                        if let Ok(desc) = RTCSessionDescription::offer(sdp.to_owned()) {
                            if sub_sig.set_remote_description(desc).await.is_ok() {
                                if let Ok(ans) = sub_sig.create_answer(None).await {
                                    if sub_sig.set_local_description(ans.clone()).await.is_ok() {
                                        Self::send_json(
                                            &tx_sig,
                                            &json!({
                                                "uid": Uuid::new_v4().to_string(),
                                                "subscriberSdpAnswer": { "pcSeq": pc_seq, "sdp": ans.sdp }
                                            }),
                                        );
                                        if !uid.is_empty() {
                                            Self::send_json(
                                                &tx_sig,
                                                &json!({ "uid": uid, "ack": { "status": { "code": "OK" } } }),
                                            );
                                        }
                                        Self::send_json(&tx_sig, &Self::build_set_slots());
                                        if !pub_sent {
                                            pub_sent = true;
                                            tokio::time::sleep(Duration::from_millis(300)).await;
                                            if let Ok(pub_offer) = pub_sig.create_offer(None).await
                                            {
                                                if pub_sig
                                                    .set_local_description(pub_offer.clone())
                                                    .await
                                                    .is_ok()
                                                {
                                                    Self::send_json(
                                                        &tx_sig,
                                                        &json!({
                                                            "uid": Uuid::new_v4().to_string(),
                                                            "publisherSdpOffer": {
                                                                "pcSeq": 1,
                                                                "sdp": pub_offer.sdp,
                                                                "tracks": [{
                                                                    "mid": "0",
                                                                    "transceiverMid": "0",
                                                                    "kind": "VIDEO",
                                                                    "priority": 0,
                                                                    "label": "video0",
                                                                    "codecs": {},
                                                                    "groupId": 1,
                                                                    "description": ""
                                                                }]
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
                }

                if let Some(ans) = val.get("publisherSdpAnswer") {
                    if let Some(sdp) = ans.get("sdp").and_then(Value::as_str) {
                        if let Ok(desc) = RTCSessionDescription::answer(sdp.to_owned()) {
                            let _ = pub_sig.set_remote_description(desc).await;
                        }
                    }
                    if !uid.is_empty() {
                        Self::send_json(
                            &tx_sig,
                            &json!({ "uid": uid, "ack": { "status": { "code": "OK" } } }),
                        );
                    }
                }

                if let Some(cand) = val.get("webrtcIceCandidate") {
                    let cand_str = cand.get("candidate").and_then(Value::as_str).unwrap_or("");
                    if cand_str.split_whitespace().count() >= 8 {
                        let init = RTCIceCandidateInit {
                            candidate: cand_str.to_owned(),
                            sdp_mid: cand
                                .get("sdpMid")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned),
                            sdp_mline_index: cand
                                .get("sdpMlineIndex")
                                .and_then(Value::as_u64)
                                .map(|v| v as u16),
                            username_fragment: None,
                        };
                        match cand.get("target").and_then(Value::as_str) {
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
            if !closed_sig.load(Ordering::Acquire) {
                cbs_sig.fire_reconnect();
            }
            notify_sig.notify_waiters();
        });

        self.tasks.lock().extend([write_h, read_h]);

        // Wait up to 25s for subscriber or publisher PC to connect.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        while !self.sub_ready.load(Ordering::Acquire) && !self.pub_ready.load(Ordering::Acquire) {
            if tokio::time::Instant::now() >= deadline {
                let _ = self.close();
                anyhow::bail!("goolom: subscriber/publisher media connect timeout");
            }
            let _ = tokio::time::timeout(Duration::from_millis(200), ready_notify.notified()).await;
        }
        Ok(())
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        if data.len() > MAX_DATACHANNEL_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "goolom: payload too large",
            ));
        }
        let tx =
            self.dc_tx.read().clone().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "goolom dc not ready")
            })?;
        let payload = Bytes::copy_from_slice(data);
        tx.try_send(payload).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "goolom: dc tx queue full")
            }
            mpsc::error::TrySendError::Closed(_) => {
                io::Error::new(io::ErrorKind::BrokenPipe, "goolom: dc tx writer closed")
            }
        })
    }

    fn write_video_sample(&self, _mime: &str, data: &[u8], duration: Duration) -> io::Result<()> {
        let tx = self.video_tx.read().clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "goolom video track not attached",
            )
        })?;
        let sample = Sample {
            data: Bytes::copy_from_slice(data),
            duration,
            ..Default::default()
        };
        tx.try_send(sample).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "goolom: video tx queue full")
            }
            mpsc::error::TrySendError::Closed(_) => {
                io::Error::new(io::ErrorKind::BrokenPipe, "goolom: video tx writer closed")
            }
        })
    }

    fn set_video_sample_handler(&self, cb: VideoSampleCallback) {
        *self.callbacks.video_handler.write() = Some(cb);
    }

    fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            *self.ws_tx.write() = None;
            *self.dc_tx.write() = None;
            *self.video_tx.write() = None;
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
        !self.closed.load(Ordering::Acquire)
            && (self.pub_ready.load(Ordering::Acquire) || self.sub_ready.load(Ordering::Acquire))
    }

    fn subscriber_can_send(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.sub_ready.load(Ordering::Acquire)
    }

    fn reconnect(&self, _reason: &str) {
        self.callbacks.fire_reconnect();
    }
}

impl Drop for GoolomSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        *self.ws_tx.write() = None;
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

    fn test_session() -> GoolomSession {
        let mut cfg = EngineConfig {
            url: "wss://example.invalid/ws".to_owned(),
            token: "peer-1".to_owned(),
            ..Default::default()
        };
        cfg.extra.insert("roomID".to_owned(), "room-1".to_owned());
        GoolomSession::new(cfg).expect("goolom session")
    }

    #[tokio::test]
    async fn goolom_dc_and_video_preserve_strict_fifo_order() {
        let session = test_session();

        // 1. DataChannel rapid burst (>12 KiB total, 12,260 B chunks) with inverse delay.
        const CHUNK_SIZE: usize = 12_260;
        const TOTAL_CHUNKS: usize = 12;
        let dc_out = Arc::new(Mutex::new(Vec::<u32>::new()));
        let dc_cb = Arc::clone(&dc_out);
        let (dc_tx, dc_h) = spawn_fifo_writer(
            Arc::clone(&session.closed),
            TX_QUEUE_CAPACITY,
            move |pkt: Bytes| {
                let dc_cb = Arc::clone(&dc_cb);
                async move {
                    let seq = u32::from_be_bytes(pkt[..4].try_into().expect("seq"));
                    let delay_ms = (TOTAL_CHUNKS as u64).saturating_sub(u64::from(seq));
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    assert_eq!(pkt.len(), CHUNK_SIZE);
                    dc_cb.lock().push(seq);
                    Ok(())
                }
            },
        );
        *session.dc_tx.write() = Some(dc_tx);
        session.tasks.lock().push(dc_h);

        // 2. Video track: empty RTP-clock advance (&[], dur) paired with data sample (&data, 0).
        const VIDEO_PAIRS: usize = 10;
        let vid_out = Arc::new(Mutex::new(Vec::<(bool, u32, Duration)>::new()));
        let vid_cb = Arc::clone(&vid_out);
        let (vid_tx, vid_h) = spawn_fifo_writer(
            Arc::clone(&session.closed),
            TX_QUEUE_CAPACITY,
            move |sample: Sample| {
                let vid_cb = Arc::clone(&vid_cb);
                async move {
                    // Empty RTP clock advance sleeps longer than data samples; unserialized spawn
                    // would deliver data before its own clock advance.
                    let delay_ms = if sample.data.is_empty() { 4 } else { 0 };
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let seq = if sample.data.is_empty() {
                        0
                    } else {
                        u32::from_be_bytes(sample.data[..4].try_into().expect("seq"))
                    };
                    vid_cb
                        .lock()
                        .push((sample.data.is_empty(), seq, sample.duration));
                    Ok(())
                }
            },
        );
        *session.video_tx.write() = Some(vid_tx);
        session.tasks.lock().push(vid_h);

        for seq in 0..TOTAL_CHUNKS {
            let mut buf = vec![0xAAu8; CHUNK_SIZE];
            buf[..4].copy_from_slice(&(seq as u32).to_be_bytes());
            session.send(&buf).expect("goolom send");
        }
        for seq in 0..VIDEO_PAIRS {
            let adv = Duration::from_millis(16 + seq as u64);
            session
                .write_video_sample("video/VP8", &[], adv)
                .expect("clock advance");
            let mut payload = vec![0x55u8; 4096];
            payload[..4].copy_from_slice(&(seq as u32).to_be_bytes());
            session
                .write_video_sample("video/VP8", &payload, Duration::ZERO)
                .expect("video payload");
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while dc_out.lock().len() < TOTAL_CHUNKS || vid_out.lock().len() < VIDEO_PAIRS * 2 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for goolom FIFO writers"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let expected_dc: Vec<u32> = (0..TOTAL_CHUNKS as u32).collect();
        assert_eq!(*dc_out.lock(), expected_dc, "goolom DC FIFO violated");

        let got_vid = vid_out.lock().clone();
        for seq in 0..VIDEO_PAIRS {
            assert_eq!(
                got_vid[seq * 2],
                (true, 0, Duration::from_millis(16 + seq as u64)),
                "RTP clock advance must precede its video sample"
            );
            assert_eq!(
                got_vid[seq * 2 + 1],
                (false, seq as u32, Duration::ZERO),
                "video payload out of FIFO order"
            );
        }

        session.close().expect("close");
        assert_eq!(
            session.send(b"closed").unwrap_err().kind(),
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
