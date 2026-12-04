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
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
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
pub const DEFAULT_FPS: u32 = 90;
pub const DEFAULT_BATCH_SIZE: usize = 64;
pub const DEFAULT_MAX_PAYLOAD_SIZE: usize = 60 * 1024;
pub const MAX_SAMPLE_BYTES: usize = 4_600;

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
    snd_wnd: u16,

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
    let fps = normalize_fps(opts.fps, DEFAULT_FPS);
    let batch_size = if opts.batch_size == 0 {
        DEFAULT_BATCH_SIZE
    } else {
        opts.batch_size
    };

    // Pass None for OnData/OnPeerData to the engine when using video track,
    // so media-plane transports don't confuse unused datachannel close events.
    let mut engine_cfg = cfg.clone();
    engine_cfg.on_data = None;
    engine_cfg.on_peer_data = None;
    let session = engine_cfg.open_engine().await?;

    let rate_limit = session.publish_rate_limit();
    let snd_wnd = if rate_limit > 0 {
        KCP_PACED_SND_WND
    } else {
        KCP_SND_WND
    };
    let token = binding_token(&cfg.channel_id, &cfg.room_url);
    let local_epoch = random_epoch();
    let server_mode = cfg.on_peer_data.is_some();

    let (data_out_tx, data_out_rx) = mpsc::channel::<Vec<u8>>(4096);
    let (ctrl_out_tx, ctrl_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (dgram_out_tx, dgram_out_rx) = mpsc::channel::<Vec<u8>>(4096);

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
        snd_wnd,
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

    // Install engine video sample writer sink.
    let sess_tx = Arc::clone(&session);
    *tr.sample_sink.write() = Some(Arc::new(move |sample: &[u8], dur: Duration| {
        sess_tx.write_video_sample("video/VP8", sample, dur).is_ok()
    }));

    // Launch paced writer loop (90fps default) with priority: keepalive -> control -> datagram -> bulk data.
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
        let Some(sink) = sink else {
            return false;
        };
        let adv = self.rtp_clock.lock().advance(Instant::now());
        if adv > 0 {
            // Move RTP clock first with an empty sample (SkipSamples: advances timestamp, no packet).
            let _ = sink(&[], RtpClock::ticks_to_duration(adv));
        }
        let ok = sink(&data, Duration::ZERO);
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
        let keepalive_every =
            (Duration::from_millis(500).as_nanos() / frame_interval.as_nanos()).max(1) as usize;
        let force_ka_every =
            (Duration::from_secs(5).as_nanos() / frame_interval.as_nanos()).max(1) as usize;

        let handle = tokio::spawn(async move {
            let mut iv = tokio::time::interval(frame_interval);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut ticks_since_ka = 0usize;
            let mut idle_ticks = 0usize;
            let mut pending_ctrl: VecDeque<Vec<u8>> = VecDeque::new();
            let mut pending_dgram: VecDeque<Vec<u8>> = VecDeque::new();
            let mut pending_data: VecDeque<Vec<u8>> = VecDeque::new();

            loop {
                iv.tick().await;
                if this.closed.load(Ordering::Acquire) {
                    break;
                }
                if !this.session.can_send() {
                    continue;
                }

                // Priority 0: periodic clean VP8 keyframe so SFU decoder stays alive.
                ticks_since_ka += 1;
                if ticks_since_ka >= force_ka_every {
                    ticks_since_ka = 0;
                    let hdr =
                        build_epoch_header(this.token, this.local_epoch.load(Ordering::Relaxed), 0);
                    let _ = this.write_sample(hdr.to_vec());
                }

                // Priority 1: drain queued control frames (re-queue head on WouldBlock / backpressure).
                while let Ok(frame) = ctrl_rx.try_recv() {
                    pending_ctrl.push_back(frame);
                }
                while let Some(frame) = pending_ctrl.pop_front() {
                    idle_ticks = 0;
                    if !this.write_sample(frame.clone()) {
                        pending_ctrl.push_front(frame);
                        break;
                    }
                }

                // Priority 2: drain queued lossy datagrams (bounded retry on backpressure).
                while let Ok(dg) = dgram_rx.try_recv() {
                    if pending_dgram.len() >= 128 {
                        pending_dgram.pop_front();
                    }
                    pending_dgram.push_back(dg);
                }
                while let Some(dg) = pending_dgram.pop_front() {
                    idle_ticks = 0;
                    if !this.write_sample(dg.clone()) {
                        pending_dgram.push_front(dg);
                        break;
                    }
                }

                // Priority 3: drain batched bulk KCP data frames in strict FIFO order under rate limiter.
                let first = pending_data
                    .pop_front()
                    .or_else(|| data_rx.try_recv().ok());
                let Some(first) = first else {
                    idle_ticks += 1;
                    if idle_ticks >= keepalive_every {
                        idle_ticks = 0;
                        let hdr = build_epoch_header(
                            this.token,
                            this.local_epoch.load(Ordering::Relaxed),
                            0,
                        );
                        let _ = this.write_sample(hdr.to_vec());
                    }
                    continue;
                };

                if !this.limiter.ready(first.len()) {
                    pending_data.push_front(first);
                    continue;
                }
                idle_ticks = 0;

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
                    MAX_SAMPLE_BYTES,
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
                    pending_data.push_front(sample);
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
