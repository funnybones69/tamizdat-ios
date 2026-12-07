//! VP8 video-frame carrier with KCP stream plane, isolated control plane, lossy datagrams,
//! 90fps interframe pacing, and wall-clock RTP timestamping (commit `e5ee5c2`).
//!
//! Wire layout (`EPOCH_HDR_LEN = 36`):
//!   `[0..20]  VP8 keepalive keyframe (data samples set bit 0 -> interframe 0x31)`
//!   `[20..24] binding token (FNV-1a u32 BE)`
//!   `[24..28] src epoch (u32 BE; high bit 0x80000000 = control plane)`
//!   `[28..32] dst epoch (u32 BE; 0 = broadcast)`
//!   `[32..36] CRC32-IEEE(token || src || dst)`
//!   `[36..]   raw KCP packet, or "OLKB" batch, or "OLUD" datagram, or "OLUB" datagram batch`

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use tokio::sync::{mpsc, Notify};

use crate::olc::engine::EngineSession;
use crate::olc::transport::common::{
    batch_kcp_frames, binding_token, split_batched_kcp, KcpDataCallback, KcpLane, RateLimiter,
    KCP_PACED_SND_WND, KCP_SND_WND,
};
use crate::olc::transport::{
    normalize_fps, DataCallback, Features, PeerDataCallback, Transport, TransportConfig,
    TransportOptions,
};

pub const VP8_KEEPALIVE: [u8; 20] = [
    0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x10, 0x00, 0x10, 0x00, 0x00, 0x47, 0x08, 0x85, 0x85, 0x88,
    0x99, 0x84, 0x88, 0xfc,
];

pub const TOKEN_OFF: usize = 20;
pub const SRC_OFF: usize = 24;
pub const DST_OFF: usize = 28;
pub const CRC_OFF: usize = 32;
pub const EPOCH_HDR_LEN: usize = 36;
pub const CONTROL_EPOCH_FLAG: u32 = 0x8000_0000;
pub const VP8_CLOCK_RATE: u64 = 90_000;
pub const KCP_MTU: usize = 1000;
pub const DEFAULT_FPS: u32 = 240;
pub const DEFAULT_BATCH_SIZE: usize = 64;
pub const DEFAULT_MAX_PAYLOAD_SIZE: usize = 60 * 1024;
/// Caps one published VP8 interframe sample at 11_500 B (~10 RTP packets, 11 KCP segments at
/// `KCP_MTU = 1000`: 40 + 11 * 1006 = 11_106 B <= 11_500 B). Live Telemost Goolom SFU
/// measurements confirmed 100% delivery / 0 gaps up to 12_000 B (11 RTP packets), and existing
/// Rust/iOS (`MAX_ASSEMBLED_FRAME_SIZE = 64 KiB`) and Go (`240 KiB`) peers accept it directly.
pub const MAX_SAMPLE_BYTES: usize = 11_500;
/// Stalled-no-RX fallback interval before injecting an active-stream recovery keyframe.
const STALL_NO_RX_MS: u64 = 15_000;
/// Minimum interval between on-demand RTCP PLI / stall recovery keyframes so SFU resync
/// stalls (~250ms per keyframe) never cascade.
const KEYFRAME_MIN_COOLDOWN_MS: u64 = 500;
/// Active-stream fallback keyframe cadence when remote RX has been silent for `STALL_NO_RX_MS`.
const STALL_RECOVERY_KEY_MS: u64 = 5_000;
/// Idle bare-keyframe cadence while waiting for first remote peer RX (cold track attach).
const COLD_IDLE_KEY_MS: u64 = 500;
/// Idle bare-keyframe cadence once peer is active (exceeds Yandex Goolom SFU's 5s post-burst
/// BWE padding window so a 36B keepalive never replaces the 1142B padded tail flush early).
const WARM_IDLE_KEY_MS: u64 = 6_000;
/// Padded trailing interframe flush size: `[36B 0x31 hdr] + "OLKB" + 0x0000 + 1100 zero bytes`
/// = 1,142 B (~1 full RTP packet). Keeps Goolom SFU's byte-budget post-burst replay padding at
/// ~1,200 pps instead of ~25,000 pps (20x lower UDP PPS) while both current Rust and legacy
/// iOS 0.4.444 / Go `splitBatchedKCP` ignore `OLKB` + `size == 0` with zero KCP input.
pub const PADDED_TAIL_FLUSH_LEN: usize = EPOCH_HDR_LEN + 4 + 2 + 1_100;
/// Only shrink KCP `snd_wnd` to `KCP_PACED_SND_WND` (512) for low-bitrate explicit pacing;
/// high-throughput rate caps (`>= 1.5 MB/s`, e.g. `VKS_RATE_LIMIT_BPS=2000000`) keep full
/// `KCP_SND_WND` (1024) so higher-BDP paths saturate 10+ Mbps cleanly.
const PACED_SND_WND_RATE_THRESHOLD_BPS: usize = 1_500_000;
/// Max samples emitted in a single wakeup tick to absorb OS timer jitter (Windows ~10-15ms quanta
/// and shared 1-vCPU Linux scheduling jitter) without creating large UDP bursts.
const MAX_CATCHUP_SAMPLES_PER_TICK: usize = 2;

fn env_usize(name: &str) -> Option<usize> {
    std::env::var(name).ok()?.trim().parse().ok()
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.trim().parse().ok()
}

fn resolved_sample_cap() -> usize {
    match env_usize("VKS_VP8_SAMPLE") {
        Some(n) if n > 0 => n.clamp(1_150, DEFAULT_MAX_PAYLOAD_SIZE),
        _ => MAX_SAMPLE_BYTES,
    }
}

/// Optional mid-stream forced keyframe period (`VKS_VP8_KEYMS`).
/// Defaults to `0` (disabled during active healthy flow) because Yandex Goolom SFU drops
/// ~250ms of frames after each mid-stream bare keyframe; keyframes are sent on startup,
/// idle >= 500ms, incoming RTCP PLI/FIR, or prolonged RX stall (>= 15s).
fn resolved_key_ms() -> u64 {
    env_u64("VKS_VP8_KEYMS").unwrap_or(0)
}

#[cfg(target_os = "ios")]
const DATA_OUT_QUEUE_CAP: usize = 256;
#[cfg(not(target_os = "ios"))]
const DATA_OUT_QUEUE_CAP: usize = 1024;
#[cfg(target_os = "ios")]
const CTRL_OUT_QUEUE_CAP: usize = 64;
#[cfg(not(target_os = "ios"))]
const CTRL_OUT_QUEUE_CAP: usize = 512;
#[cfg(target_os = "ios")]
const DGRAM_OUT_QUEUE_CAP: usize = 128;
#[cfg(not(target_os = "ios"))]
const DGRAM_OUT_QUEUE_CAP: usize = 1024;

pub const KCP_BATCH_MAGIC: [u8; 4] = *b"OLKB";
pub const DATAGRAM_MAGIC: [u8; 4] = *b"OLUD";
pub const DATAGRAM_BATCH_MAGIC: [u8; 4] = *b"OLUB";

#[derive(Debug, Clone)]
pub struct Options {
    pub fps: u32,
    pub batch_size: usize,
    pub auto_confirm_targeted: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            fps: DEFAULT_FPS,
            batch_size: DEFAULT_BATCH_SIZE,
            auto_confirm_targeted: false,
        }
    }
}

/// Wall-clock 90 kHz RTP clock tracker implementing commit `e5ee5c2`:
/// tracks integer ticks from a fixed origin so rounding never drifts,
/// and guarantees `adv >= 1` for every sample after the first.
#[derive(Debug, Default)]
pub struct RtpClock {
    origin: Option<Instant>,
    ticks: u64,
}

impl RtpClock {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns how many 90 kHz RTP ticks to advance via an empty `SkipSamples` write
    /// BEFORE emitting the actual data sample (which itself gets `Duration::ZERO`).
    pub fn advance(&mut self, now: Instant) -> u64 {
        let Some(origin) = self.origin else {
            self.origin = Some(now);
            return 0;
        };
        let elapsed_secs = now.saturating_duration_since(origin).as_secs_f64();
        let target = (elapsed_secs * VP8_CLOCK_RATE as f64) as u64;
        let adv = if target > self.ticks {
            target - self.ticks
        } else {
            1
        };
        self.ticks += adv;
        adv
    }

    pub fn ticks(&self) -> u64 {
        self.ticks
    }

    pub fn ticks_to_duration(ticks: u64) -> Duration {
        Duration::from_secs_f64(ticks as f64 / VP8_CLOCK_RATE as f64)
    }
}

pub fn epoch_crc(token: u32, src: u32, dst: u32) -> u32 {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&token.to_be_bytes());
    buf[4..8].copy_from_slice(&src.to_be_bytes());
    buf[8..12].copy_from_slice(&dst.to_be_bytes());
    crc32fast::hash(&buf)
}

pub fn build_epoch_header(token: u32, src: u32, dst: u32) -> [u8; EPOCH_HDR_LEN] {
    let mut hdr = [0u8; EPOCH_HDR_LEN];
    hdr[..20].copy_from_slice(&VP8_KEEPALIVE);
    hdr[TOKEN_OFF..SRC_OFF].copy_from_slice(&token.to_be_bytes());
    hdr[SRC_OFF..DST_OFF].copy_from_slice(&src.to_be_bytes());
    hdr[DST_OFF..CRC_OFF].copy_from_slice(&dst.to_be_bytes());
    hdr[CRC_OFF..EPOCH_HDR_LEN].copy_from_slice(&epoch_crc(token, src, dst).to_be_bytes());
    hdr
}

pub fn parse_epoch_header(frame: &[u8]) -> Option<(u32, u32, u32)> {
    if frame.len() < EPOCH_HDR_LEN {
        return None;
    }
    let token = u32::from_be_bytes(frame[TOKEN_OFF..SRC_OFF].try_into().expect("4"));
    let src = u32::from_be_bytes(frame[SRC_OFF..DST_OFF].try_into().expect("4"));
    let dst = u32::from_be_bytes(frame[DST_OFF..CRC_OFF].try_into().expect("4"));
    let got_crc = u32::from_be_bytes(frame[CRC_OFF..EPOCH_HDR_LEN].try_into().expect("4"));
    if got_crc == epoch_crc(token, src, dst) {
        Some((token, src, dst))
    } else {
        None
    }
}

/// Marks a VP8 sample carrying payload bytes as an interframe (frame-tag bit 0 set),
/// while bare keepalives (`len == EPOCH_HDR_LEN`) retain the keyframe bit (`0x30`).
pub fn mark_interframe_if_data(sample: &mut [u8]) {
    if sample.len() > EPOCH_HDR_LEN {
        sample[0] |= 0x01;
    }
}

/// Builds a 1,142-byte (~1 full RTP packet) trailing VP8 interframe flush:
/// `[36B 0x31 epoch hdr] + "OLKB" + 0x0000 + 1100 zero bytes`.
///
/// - Pushes the immediately preceding real frame out of Yandex Goolom SFU's 1-frame pipeline.
/// - Because Goolom SFU replays the most recent RTP packet to satisfy its 5s post-burst BWE
///   byte budget, a 1,142 B packet cuts replay PPS by ~20x compared to a 36 B bare frame.
/// - 100% compatible with current Rust, deployed iOS 0.4.444, and Go `vp8channel/wire.go`:
///   `split_batched_kcp` sees `OLKB`, reads `size == 0`, and returns immediately with 0 KCP input.
pub fn build_padded_tail_flush(token: u32, src: u32) -> Vec<u8> {
    let mut out = vec![0u8; PADDED_TAIL_FLUSH_LEN];
    let hdr = build_epoch_header(token, src, 0);
    out[..EPOCH_HDR_LEN].copy_from_slice(&hdr);
    out[0] |= 0x01; // VP8 interframe (0x31)
    out[EPOCH_HDR_LEN..EPOCH_HDR_LEN + 4].copy_from_slice(&KCP_BATCH_MAGIC);
    // out[EPOCH_HDR_LEN + 4..EPOCH_HDR_LEN + 6] = [0x00, 0x00] (size == 0 -> immediate no-op return)
    out
}

pub fn random_epoch() -> u32 {
    let mut b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut b);
    let e = u32::from_be_bytes(b) & !CONTROL_EPOCH_FLAG;
    if e == 0 {
        1
    } else {
        e
    }
}

pub fn format_peer_id(epoch: u32) -> String {
    format!("{:08x}", epoch & !CONTROL_EPOCH_FLAG)
}

pub fn parse_peer_id(peer_id: &str) -> anyhow::Result<u32> {
    let v = u32::from_str_radix(peer_id.trim(), 16)?;
    if v == 0 || (v & CONTROL_EPOCH_FLAG) != 0 {
        anyhow::bail!("invalid vp8 peer id {peer_id:?}");
    }
    Ok(v)
}

pub fn encode_datagram_frame(token: u32, src: u32, dst: u32, data: &[u8]) -> Vec<u8> {
    let hdr = build_epoch_header(token, src, dst);
    let mut out = Vec::with_capacity(EPOCH_HDR_LEN + 4 + data.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&DATAGRAM_MAGIC);
    out.extend_from_slice(data);
    out
}

pub fn split_datagram_payload(payload: &[u8]) -> Option<&[u8]> {
    if payload.len() >= 4 && payload[..4] == DATAGRAM_MAGIC {
        Some(&payload[4..])
    } else {
        None
    }
}

pub fn split_datagram_batch(payload: &[u8]) -> Option<Vec<&[u8]>> {
    if payload.len() < 4 || payload[..4] != DATAGRAM_BATCH_MAGIC {
        return None;
    }
    let mut rest = &payload[4..];
    let mut out = Vec::new();
    while !rest.is_empty() {
        if rest.len() < 2 {
            return None;
        }
        let sz = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        rest = &rest[2..];
        if sz == 0 || rest.len() < sz {
            return None;
        }
        out.push(&rest[..sz]);
        rest = &rest[sz..];
    }
    Some(out)
}

type SampleSink = Arc<dyn Fn(&[u8], Duration) -> bool + Send + Sync>;

struct PeerEntry {
    data: Arc<KcpLane>,
    control: Arc<KcpLane>,
}

/// Full VP8 KCP carrier transport (supports WebRTC video track or injected loopback sample sink).
pub struct Vp8Transport {
    session: Arc<dyn EngineSession>,
    token: u32,
    local_epoch: AtomicU32,
    peer_epoch: AtomicU32,
    peer_confirmed: AtomicBool,
    server_mode: bool,
    auto_confirm_targeted: bool,
    fps: u32,
    batch_size: usize,
    sample_cap: usize,
    key_ms: u64,
    snd_wnd: u16,
    trace_samples: bool,
    created_at: Instant,
    last_rx_ms: AtomicU64,
    pli_requested: AtomicBool,

    on_peer_data: Option<PeerDataCallback>,
    on_control_data: RwLock<Option<DataCallback>>,
    on_control_peer_data: RwLock<Option<PeerDataCallback>>,
    on_datagram: Option<DataCallback>,
    on_peer_datagram: Option<PeerDataCallback>,

    data_out_tx: mpsc::Sender<Vec<u8>>,
    ctrl_out_tx: mpsc::Sender<Vec<u8>>,
    dgram_out_tx: mpsc::Sender<Vec<u8>>,

    data_lane: Arc<KcpLane>,
    ctrl_lane: Arc<KcpLane>,
    peers: Mutex<HashMap<u32, PeerEntry>>,
    peer_ready: Notify,

    limiter: RateLimiter,
    rtp_clock: Mutex<RtpClock>,
    sample_sink: RwLock<Option<SampleSink>>,
    closed: AtomicBool,
    writer_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

pub async fn new_transport(cfg: TransportConfig) -> anyhow::Result<Arc<dyn Transport>> {
    let opts = match &cfg.options {
        TransportOptions::Vp8(o) => o.clone(),
        _ => Options::default(),
    };
    let fps = normalize_fps(
        env_usize("VKS_VP8_FPS")
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0)
            .unwrap_or(opts.fps),
        DEFAULT_FPS,
    );
    let batch_size = if opts.batch_size == 0 {
        DEFAULT_BATCH_SIZE
    } else {
        opts.batch_size
    };
    let sample_cap = resolved_sample_cap();
    let key_ms = resolved_key_ms();

    // Pass None for OnData/OnPeerData to the engine when using video track,
    // so media-plane transports don't confuse unused datachannel close events.
    let mut engine_cfg = cfg.clone();
    engine_cfg.on_data = None;
    engine_cfg.on_peer_data = None;
    let session = engine_cfg.open_engine().await?;

    let rate_limit = env_usize("VKS_RATE_LIMIT_BPS").unwrap_or_else(|| session.publish_rate_limit());
    let snd_wnd = if rate_limit > 0 && rate_limit < PACED_SND_WND_RATE_THRESHOLD_BPS {
        KCP_PACED_SND_WND
    } else {
        KCP_SND_WND
    };
    let token = binding_token(&cfg.channel_id, &cfg.room_url);
    let local_epoch = random_epoch();
    let server_mode = cfg.on_peer_data.is_some();

    let (data_out_tx, data_out_rx) = mpsc::channel::<Vec<u8>>(DATA_OUT_QUEUE_CAP);
    let (ctrl_out_tx, ctrl_out_rx) = mpsc::channel::<Vec<u8>>(CTRL_OUT_QUEUE_CAP);
    let (dgram_out_tx, dgram_out_rx) = mpsc::channel::<Vec<u8>>(DGRAM_OUT_QUEUE_CAP);

    let on_data_cb = cfg.on_data.clone();
    let data_cb: KcpDataCallback = Arc::new(move |msg| {
        if let Some(cb) = &on_data_cb {
            cb(msg);
        }
    });

    let data_hdr = build_epoch_header(token, local_epoch, 0).to_vec();
    let ctrl_hdr = build_epoch_header(token, local_epoch | CONTROL_EPOCH_FLAG, 0).to_vec();

    // Control callback slot is shared via a deferred weak reference after Arc creation.
    let ctrl_slot: Arc<RwLock<Option<DataCallback>>> = Arc::new(RwLock::new(None));
    let ctrl_slot_cb = Arc::clone(&ctrl_slot);
    let ctrl_cb: KcpDataCallback = Arc::new(move |msg| {
        if let Some(cb) = ctrl_slot_cb.read().as_ref() {
            cb(msg);
        }
    });

    let data_lane = Arc::new(KcpLane::start(
        data_out_tx.clone(),
        data_cb,
        data_hdr,
        KCP_MTU,
        snd_wnd,
    ));
    let ctrl_lane = Arc::new(KcpLane::start(
        ctrl_out_tx.clone(),
        ctrl_cb,
        ctrl_hdr,
        KCP_MTU,
        KCP_PACED_SND_WND,
    ));

    let tr = Arc::new(Vp8Transport {
        session: Arc::clone(&session),
        token,
        local_epoch: AtomicU32::new(local_epoch),
        peer_epoch: AtomicU32::new(0),
        peer_confirmed: AtomicBool::new(false),
        server_mode,
        auto_confirm_targeted: opts.auto_confirm_targeted,
        fps,
        batch_size,
        sample_cap,
        key_ms,
        snd_wnd,
        trace_samples: std::env::var_os("VKS_SAMPLE_TRACE").is_some(),
        created_at: Instant::now(),
        last_rx_ms: AtomicU64::new(0),
        pli_requested: AtomicBool::new(false),
        on_peer_data: cfg.on_peer_data,
        on_control_data: RwLock::new(None),
        on_control_peer_data: RwLock::new(None),
        on_datagram: cfg.on_datagram,
        on_peer_datagram: cfg.on_peer_datagram,
        data_out_tx,
        ctrl_out_tx,
        dgram_out_tx,
        data_lane,
        ctrl_lane,
        peers: Mutex::new(HashMap::new()),
        peer_ready: Notify::new(),
        limiter: RateLimiter::new(rate_limit),
        rtp_clock: Mutex::new(RtpClock::new()),
        sample_sink: RwLock::new(None),
        closed: AtomicBool::new(false),
        writer_task: Mutex::new(None),
    });

    // Bridge ctrl_slot to tr.on_control_data updates by mirroring in set_control_on_data.
    {
        let tr_weak = Arc::downgrade(&tr);
        *ctrl_slot.write() = Some(Arc::new(move |msg| {
            if let Some(t) = tr_weak.upgrade() {
                if let Some(cb) = t.on_control_data.read().as_ref() {
                    cb(msg);
                }
            }
        }));
    }

    // Wire engine raw video sample callback (used by both WebRTC VP8 track depacketizer and loopback engine).
    let tr_rx = Arc::downgrade(&tr);
    session.set_video_sample_handler(Arc::new(move |sample: &[u8]| {
        if let Some(t) = tr_rx.upgrade() {
            t.handle_incoming_sample(sample);
        }
    }));

    // Wire RTCP PLI/FIR callback so SFU keyframe requests trigger an on-demand keyframe.
    let tr_pli = Arc::downgrade(&tr);
    session.set_pli_callback(Arc::new(move || {
        if let Some(t) = tr_pli.upgrade() {
            t.pli_requested.store(true, Ordering::Release);
        }
    }));

    // Launch paced writer loop with priority: startup/PLI keyframe -> control -> datagram -> bulk data.
    tr.spawn_writer(data_out_rx, ctrl_out_rx, dgram_out_rx);

    Ok(tr)
}

impl Vp8Transport {
    /// Allows unit tests to inject a deterministic sample observer without a live WebRTC track.
    pub fn set_sample_sink(&self, sink: SampleSink) {
        *self.sample_sink.write() = Some(sink);
    }

    /// Writes one VP8 sample with wall-clock RTP timestamp advance (commit `e5ee5c2`).
    pub fn write_sample(&self, mut data: Vec<u8>) -> bool {
        mark_interframe_if_data(&mut data);
        let sink = self.sample_sink.read().clone();
        let adv = self.rtp_clock.lock().advance(Instant::now());
        let adv_dur = if adv > 0 {
            RtpClock::ticks_to_duration(adv)
        } else {
            Duration::ZERO
        };
        let ok = if let Some(sink) = sink {
            if adv > 0 {
                // Move RTP clock first with an empty sample (SkipSamples: advances timestamp, no packet).
                let _ = sink(&[], adv_dur);
            }
            sink(&data, Duration::ZERO)
        } else {
            if self.trace_samples {
                eprintln!(
                    "[VP8 TX ep={:08x} t={}ms] len={} b0={:#04x} adv={:?}",
                    self.local_epoch.load(Ordering::Relaxed),
                    self.created_at.elapsed().as_millis(),
                    data.len(),
                    data.first().copied().unwrap_or(0),
                    adv_dur
                );
            }
            self.session
                .write_video_sample_paced("video/VP8", &data, adv_dur)
                .is_ok()
        };
        if ok {
            self.limiter.charge(data.len());
        }
        ok
    }

    fn spawn_writer(
        self: &Arc<Self>,
        mut data_rx: mpsc::Receiver<Vec<u8>>,
        mut ctrl_rx: mpsc::Receiver<Vec<u8>>,
        mut dgram_rx: mpsc::Receiver<Vec<u8>>,
    ) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let this = Arc::clone(self);
        let frame_interval = Duration::from_secs_f64(1.0 / this.fps as f64);

        let handle = tokio::spawn(async move {
            let mut iv = tokio::time::interval(frame_interval);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut sent_startup_ka = false;
            let mut last_ka_at: Option<Instant> = None;
            let mut last_activity_at = Instant::now();
            let mut last_bulk_tick = Instant::now();
            let mut pending_ctrl: VecDeque<Vec<u8>> = VecDeque::new();
            let mut pending_dgram: VecDeque<Vec<u8>> = VecDeque::new();
            let mut pending_data: VecDeque<Vec<u8>> = VecDeque::new();
            // Dedicated slot for an already-assembled sample whose write returned backpressure,
            // so it is flushed verbatim on retry and never re-entered into `batch_kcp_frames`
            // (which would otherwise double-wrap `OLKB`).
            let mut pending_sample: Option<Vec<u8>> = None;
            // Yandex Goolom SFU buffers the most recent VP8 frame until a subsequent frame
            // arrives on the same SSRC; emit one bare 36-byte interframe (`0x31`) on the next
            // quiet tick after a burst so interactive/tail frames flush in ~1 frame instead of
            // waiting for `WARM_IDLE_KEY_MS`.
            let mut need_tail_flush = false;

            loop {
                iv.tick().await;
                if this.closed.load(Ordering::Acquire) {
                    break;
                }
                if !this.session.can_send() {
                    continue;
                }

                let now = Instant::now();
                let since_last_ka_ms = last_ka_at
                    .map(|t| now.saturating_duration_since(t).as_millis() as u64)
                    .unwrap_or(u64::MAX);

                // Priority 0: send bare VP8 keyframe ONLY on:
                //   (a) startup (so SFU latches the track immediately),
                //   (b) explicit RTCP PLI/FIR from SFU (rate-limited by cooldown),
                //   (c) explicit VKS_VP8_KEYMS > 0 override, OR
                //   (d) prolonged RX stall (>= 15s without any incoming sample from peer).
                // Never inject unsolicited periodic keyframes during healthy active flow:
                // Yandex Goolom SFU drops ~250ms of frames after each mid-stream keyframe.
                let pli = this.pli_requested.swap(false, Ordering::AcqRel);
                let elapsed_ms = now
                    .saturating_duration_since(this.created_at)
                    .as_millis() as u64;
                let last_rx = this.last_rx_ms.load(Ordering::Acquire);
                let rx_stalled = elapsed_ms >= STALL_NO_RX_MS
                    && elapsed_ms.saturating_sub(last_rx) >= STALL_NO_RX_MS;

                let need_ka = !sent_startup_ka
                    || (pli && since_last_ka_ms >= KEYFRAME_MIN_COOLDOWN_MS)
                    || (this.key_ms > 0 && since_last_ka_ms >= this.key_ms)
                    || (rx_stalled && since_last_ka_ms >= STALL_RECOVERY_KEY_MS);

                if need_ka {
                    let hdr =
                        build_epoch_header(this.token, this.local_epoch.load(Ordering::Relaxed), 0);
                    if this.write_sample(hdr.to_vec()) {
                        sent_startup_ka = true;
                        last_ka_at = Some(now);
                        last_activity_at = now;
                        need_tail_flush = false;
                    }
                }

                let mut sent_payload = false;

                // Priority 1: drain queued control frames (re-queue head on WouldBlock / backpressure).
                while let Ok(frame) = ctrl_rx.try_recv() {
                    pending_ctrl.push_back(frame);
                }
                while let Some(frame) = pending_ctrl.pop_front() {
                    if !this.write_sample(frame.clone()) {
                        pending_ctrl.push_front(frame);
                        break;
                    }
                    sent_payload = true;
                    last_activity_at = now;
                }

                // Priority 2: drain queued lossy datagrams (bounded retry on backpressure).
                while let Ok(dg) = dgram_rx.try_recv() {
                    if pending_dgram.len() >= 128 {
                        pending_dgram.pop_front();
                    }
                    pending_dgram.push_back(dg);
                }
                while let Some(dg) = pending_dgram.pop_front() {
                    if !this.write_sample(dg.clone()) {
                        pending_dgram.push_front(dg);
                        break;
                    }
                    sent_payload = true;
                    last_activity_at = now;
                }

                // Priority 3: drain batched bulk KCP data frames in strict FIFO order under rate limiter.
                // Compensate coarse OS timer quanta (e.g. 15.6ms on Windows vs 4.16ms target interval)
                // by allowing up to `MAX_CATCHUP_SAMPLES_PER_TICK` samples proportional to elapsed time.
                let dt_ns = now.saturating_duration_since(last_bulk_tick).as_nanos();
                let budget = ((dt_ns / frame_interval.as_nanos().max(1)) as usize)
                    .clamp(1, MAX_CATCHUP_SAMPLES_PER_TICK);
                last_bulk_tick = now;

                for _ in 0..budget {
                    if let Some(sample) = pending_sample.take() {
                        if !this.limiter.ready(sample.len()) {
                            pending_sample = Some(sample);
                            break;
                        }
                        if !this.write_sample(sample.clone()) {
                            pending_sample = Some(sample);
                            break;
                        }
                        sent_payload = true;
                        last_activity_at = now;
                        continue;
                    }

                    let first = pending_data
                        .pop_front()
                        .or_else(|| data_rx.try_recv().ok());
                    let Some(first) = first else {
                        break;
                    };

                    if !this.limiter.ready(first.len()) {
                        pending_data.push_front(first);
                        break;
                    }

                    let mut extra = Vec::new();
                    while extra.len() + 1 < this.batch_size {
                        if let Some(f) = pending_data.pop_front() {
                            extra.push(f);
                        } else if let Ok(f) = data_rx.try_recv() {
                            extra.push(f);
                        } else {
                            break;
                        }
                    }
                    let (sample, leftover) = batch_kcp_frames(
                        EPOCH_HDR_LEN,
                        &KCP_BATCH_MAGIC,
                        first,
                        &mut extra,
                        this.batch_size,
                        this.sample_cap,
                    );
                    // Preserve strict FIFO ordering for any unconsumed frames (leftover first, then extra)
                    // so future ticks batch them under `self.limiter` instead of sending them out of order.
                    for rem in extra.into_iter().rev() {
                        pending_data.push_front(rem);
                    }
                    if let Some(lo) = leftover {
                        pending_data.push_front(lo);
                    }
                    if !this.write_sample(sample.clone()) {
                        pending_sample = Some(sample);
                        break;
                    }
                    sent_payload = true;
                    last_activity_at = now;
                }

                if sent_payload {
                    need_tail_flush = true;
                } else if need_tail_flush
                    && pending_sample.is_none()
                    && pending_data.is_empty()
                    && pending_ctrl.is_empty()
                    && pending_dgram.is_empty()
                {
                    let flush = build_padded_tail_flush(
                        this.token,
                        this.local_epoch.load(Ordering::Relaxed),
                    );
                    if this.write_sample(flush) {
                        need_tail_flush = false;
                        last_activity_at = now;
                    }
                } else if pending_sample.is_none() && pending_data.is_empty() {
                    let idle_ms = now
                        .saturating_duration_since(last_activity_at)
                        .as_millis() as u64;
                    let target_idle_ms = if last_rx == 0 {
                        COLD_IDLE_KEY_MS
                    } else {
                        WARM_IDLE_KEY_MS
                    };
                    if idle_ms >= target_idle_ms {
                        let hdr = build_epoch_header(
                            this.token,
                            this.local_epoch.load(Ordering::Relaxed),
                            0,
                        );
                        if this.write_sample(hdr.to_vec()) {
                            sent_startup_ka = true;
                            last_ka_at = Some(now);
                            last_activity_at = now;
                        }
                    }
                }
            }
        });
        *self.writer_task.lock() = Some(handle);
    }

    fn get_or_create_peer(&self, peer_epoch: u32) -> PeerEntry {
        let mut peers = self.peers.lock();
        if let Some(existing) = peers.get(&peer_epoch) {
            return PeerEntry {
                data: Arc::clone(&existing.data),
                control: Arc::clone(&existing.control),
            };
        }
        let pid = format_peer_id(peer_epoch);
        let pid_d = pid.clone();
        let on_peer_data = self.on_peer_data.clone();
        let data_cb: KcpDataCallback = Arc::new(move |msg| {
            if let Some(cb) = &on_peer_data {
                cb(&pid_d, msg);
            }
        });

        let pid_c = pid;
        let on_ctrl_peer = self.on_control_peer_data.read().clone();
        let ctrl_cb: KcpDataCallback = Arc::new(move |msg| {
            if let Some(cb) = &on_ctrl_peer {
                cb(&pid_c, msg);
            }
        });

        let local = self.local_epoch.load(Ordering::Relaxed);
        let data_hdr = build_epoch_header(self.token, local, peer_epoch).to_vec();
        let ctrl_hdr = build_epoch_header(
            self.token,
            local | CONTROL_EPOCH_FLAG,
            peer_epoch | CONTROL_EPOCH_FLAG,
        )
        .to_vec();

        let data = Arc::new(KcpLane::start(
            self.data_out_tx.clone(),
            data_cb,
            data_hdr,
            KCP_MTU,
            self.snd_wnd,
        ));
        let control = Arc::new(KcpLane::start(
            self.ctrl_out_tx.clone(),
            ctrl_cb,
            ctrl_hdr,
            KCP_MTU,
            KCP_PACED_SND_WND,
        ));
        peers.insert(
            peer_epoch,
            PeerEntry {
                data: Arc::clone(&data),
                control: Arc::clone(&control),
            },
        );
        PeerEntry { data, control }
    }

    /// Processes one reassembled VP8 sample received from a remote peer.
    pub fn handle_incoming_sample(&self, sample: &[u8]) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let Some((token, src, dst)) = parse_epoch_header(sample) else {
            return;
        };
        if token != self.token || src == 0 {
            return;
        }
        let is_ctrl = (src & CONTROL_EPOCH_FLAG) != 0;
        let base_src = src & !CONTROL_EPOCH_FLAG;
        let local = self.local_epoch.load(Ordering::Relaxed);
        if base_src == local {
            return; // self-echo
        }
        let base_dst = dst & !CONTROL_EPOCH_FLAG;
        if dst != 0 && base_dst != local {
            return; // addressed to another participant
        }

        if self.trace_samples {
            eprintln!(
                "[VP8 RX me={:08x} t={}ms] from={:08x} dst={:08x} len={} b0={:#04x}",
                local,
                self.created_at.elapsed().as_millis(),
                base_src,
                base_dst,
                sample.len(),
                sample.first().copied().unwrap_or(0)
            );
        }
        // Stamp last remote RX timestamp (non-zero) for stall-recovery & warm idle keepalive.
        self.last_rx_ms.store(
            (self.created_at.elapsed().as_millis() as u64).max(1),
            Ordering::Release,
        );

        let payload = &sample[EPOCH_HDR_LEN..];
        if payload.is_empty() {
            return; // keepalive keyframe
        }

        // Lossy datagram lanes
        if !is_ctrl {
            if let Some(dg) = split_datagram_payload(payload) {
                self.dispatch_datagram(base_src, dg);
                return;
            }
            if let Some(pkts) = split_datagram_batch(payload) {
                for pkt in pkts {
                    if let Some(dg) = split_datagram_payload(pkt) {
                        self.dispatch_datagram(base_src, dg);
                    }
                }
                return;
            }
        }

        if self.server_mode {
            let entry = self.get_or_create_peer(base_src);
            let lane = if is_ctrl { &entry.control } else { &entry.data };
            split_batched_kcp(&KCP_BATCH_MAGIC, payload, |pkt| lane.deliver(pkt));
            return;
        }

        // Client mode
        if self.auto_confirm_targeted
            && self.peer_epoch.load(Ordering::Acquire) == 0
            && base_dst != local
        {
            return;
        }
        let cur_peer = self.peer_epoch.load(Ordering::Acquire);
        if cur_peer == 0 {
            self.peer_epoch.store(base_src, Ordering::Release);
            self.peer_confirmed.store(true, Ordering::Release);
            let local_ep = self.local_epoch.load(Ordering::Relaxed);
            self.data_lane
                .set_header(build_epoch_header(self.token, local_ep, base_src).to_vec());
            self.ctrl_lane.set_header(
                build_epoch_header(
                    self.token,
                    local_ep | CONTROL_EPOCH_FLAG,
                    base_src | CONTROL_EPOCH_FLAG,
                )
                .to_vec(),
            );
            self.peer_ready.notify_waiters();
        } else if cur_peer != base_src {
            if self.peer_confirmed.load(Ordering::Acquire) && base_dst != local {
                return;
            }
            self.peer_epoch.store(base_src, Ordering::Release);
            let local_ep = self.local_epoch.load(Ordering::Relaxed);
            // Remote peer restarted with a fresh epoch (and sn=0): reset KCP state machines
            // so incoming packets are accepted immediately instead of stalling on stale rcv_nxt.
            self.data_lane
                .reset(build_epoch_header(self.token, local_ep, base_src).to_vec());
            self.ctrl_lane.reset(
                build_epoch_header(
                    self.token,
                    local_ep | CONTROL_EPOCH_FLAG,
                    base_src | CONTROL_EPOCH_FLAG,
                )
                .to_vec(),
            );
        }

        let lane = if is_ctrl {
            &self.ctrl_lane
        } else {
            &self.data_lane
        };
        split_batched_kcp(&KCP_BATCH_MAGIC, payload, |pkt| lane.deliver(pkt));
    }

    fn dispatch_datagram(&self, base_src: u32, payload: &[u8]) {
        if self.server_mode {
            if let Some(cb) = &self.on_peer_datagram {
                cb(&format_peer_id(base_src), payload);
            }
            return;
        }
        if !self.peer_confirmed.load(Ordering::Acquire)
            || base_src != self.peer_epoch.load(Ordering::Acquire)
        {
            return;
        }
        if let Some(cb) = &self.on_datagram {
            cb(payload);
        }
    }
}

#[async_trait]
impl Transport for Vp8Transport {
    async fn connect(&self) -> anyhow::Result<()> {
        self.session.connect().await
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vp8channel closed",
            ));
        }
        self.data_lane.send(data)
    }

    fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Some(h) = self.writer_task.lock().take() {
                h.abort();
            }
            self.data_lane.close();
            self.ctrl_lane.close();
            for p in self.peers.lock().values() {
                p.data.close();
                p.control.close();
            }
            self.peers.lock().clear();
            *self.on_control_data.write() = None;
            *self.on_control_peer_data.write() = None;
            *self.sample_sink.write() = None;
            let _ = self.session.close();
        }
        Ok(())
    }

    fn set_reconnect_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        self.session.set_reconnect_callback(cb);
    }

    fn set_should_reconnect(&self, f: Arc<dyn Fn() -> bool + Send + Sync>) {
        self.session.set_should_reconnect(f);
    }

    fn set_ended_callback(&self, cb: Arc<dyn Fn(String) + Send + Sync>) {
        self.session.set_ended_callback(cb);
    }

    async fn watch_connection(&self) {
        self.session.watch_connection().await;
    }

    fn can_send(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.session.can_send()
    }

    fn features(&self) -> Features {
        Features {
            max_payload_size: DEFAULT_MAX_PAYLOAD_SIZE,
            datagram: true,
        }
    }

    fn reconnect(&self, reason: &str) {
        self.session.reconnect(reason);
    }

    fn supports_peer_routing(&self) -> bool {
        self.server_mode
    }

    fn send_to(&self, peer_id: &str, data: &[u8]) -> io::Result<()> {
        if peer_id.is_empty() || !self.server_mode {
            return self.send(data);
        }
        let ep = parse_peer_id(peer_id)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let entry = self.get_or_create_peer(ep);
        entry.data.send(data)
    }

    fn has_control_plane(&self) -> bool {
        true
    }

    fn control_send(&self, data: &[u8]) -> io::Result<()> {
        self.ctrl_lane.send(data)
    }

    fn set_control_on_data(&self, cb: DataCallback) {
        *self.on_control_data.write() = Some(cb);
    }

    fn control_can_send(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.session.subscriber_can_send()
    }

    fn has_peer_control_plane(&self) -> bool {
        self.server_mode
    }

    fn control_send_to(&self, peer_id: &str, data: &[u8]) -> io::Result<()> {
        let ep = parse_peer_id(peer_id)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let entry = self.get_or_create_peer(ep);
        entry.control.send(data)
    }

    fn set_control_on_peer_data(&self, cb: PeerDataCallback) {
        *self.on_control_peer_data.write() = Some(cb);
    }

    fn control_peer_can_send(&self, _peer_id: &str) -> bool {
        self.control_can_send()
    }

    fn send_datagram(&self, data: &[u8]) -> io::Result<()> {
        let dst = self.peer_epoch.load(Ordering::Acquire);
        let frame = encode_datagram_frame(
            self.token,
            self.local_epoch.load(Ordering::Relaxed),
            dst,
            data,
        );
        self.dgram_out_tx.try_send(frame).map_err(|_| {
            io::Error::new(io::ErrorKind::WouldBlock, "vp8channel datagram queue full")
        })
    }

    fn send_datagram_to(&self, peer_id: &str, data: &[u8]) -> io::Result<()> {
        let dst = parse_peer_id(peer_id)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let frame = encode_datagram_frame(
            self.token,
            self.local_epoch.load(Ordering::Relaxed),
            dst,
            data,
        );
        self.dgram_out_tx.try_send(frame).map_err(|_| {
            io::Error::new(io::ErrorKind::WouldBlock, "vp8channel datagram queue full")
        })
    }

    fn datagram_can_send(&self) -> bool {
        self.can_send()
    }

    fn local_peer_id(&self) -> String {
        format_peer_id(self.local_epoch.load(Ordering::Relaxed))
    }

    fn confirm_peer(&self, peer_id: &str) -> anyhow::Result<()> {
        let ep = parse_peer_id(peer_id)?;
        self.peer_epoch.store(ep, Ordering::Release);
        self.peer_confirmed.store(true, Ordering::Release);
        let local_ep = self.local_epoch.load(Ordering::Relaxed);
        self.data_lane
            .set_header(build_epoch_header(self.token, local_ep, ep).to_vec());
        self.ctrl_lane.set_header(
            build_epoch_header(
                self.token,
                local_ep | CONTROL_EPOCH_FLAG,
                ep | CONTROL_EPOCH_FLAG,
            )
            .to_vec(),
        );
        self.peer_ready.notify_waiters();
        Ok(())
    }

    fn reset_peer(&self) {
        self.peer_epoch.store(0, Ordering::Release);
        self.peer_confirmed.store(false, Ordering::Release);
        let local_ep = self.local_epoch.load(Ordering::Relaxed);
        self.data_lane
            .reset(build_epoch_header(self.token, local_ep, 0).to_vec());
        self.ctrl_lane.reset(
            build_epoch_header(self.token, local_ep | CONTROL_EPOCH_FLAG, 0).to_vec(),
        );
    }

    async fn wait_for_peer(&self, timeout: Duration) -> anyhow::Result<()> {
        if self.peer_epoch.load(Ordering::Acquire) != 0 {
            return Ok(());
        }
        tokio::time::timeout(timeout, self.peer_ready.notified())
            .await
            .map_err(|_| anyhow::anyhow!("vp8channel: wait_for_peer timeout"))?;
        Ok(())
    }
}
