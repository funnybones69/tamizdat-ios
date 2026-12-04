//! H.264 SEI steganography + KCP carrier (`internal/vks/olc/core/transport/seichannel`).
//!
//! Includes commit `b4eb6d5` (`auto_confirm_targeted`: client ignores broadcast frames until
//! the server addresses this client's local epoch) and `SFUSilent` relaxed smux keepalive.
//!
//! SEI payload layout (`EPOCH_HDR_LEN = 16`):
//!   `[0..4]   binding token (FNV-1a u32 BE)`
//!   `[4..8]   src epoch (u32 BE)`
//!   `[8..12]  dst epoch (u32 BE; 0 = broadcast)`
//!   `[12..16] CRC32-IEEE(token || src || dst)`
//!   `[16..]   raw KCP packet or "OLSB" length-prefixed KCP batch`

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use tokio::sync::{mpsc, Notify};

use crate::olc::engine::EngineSession;
use crate::olc::transport::common::{
    batch_kcp_frames, binding_token, split_batched_kcp, KcpDataCallback, KcpLane, KCP_SND_WND,
};
use crate::olc::transport::{
    normalize_fps, Features, PeerDataCallback, Transport, TransportConfig, TransportOptions,
};

pub const EPOCH_HDR_LEN: usize = 16;
pub const CONTROL_EPOCH_FLAG: u32 = 0x8000_0000;
pub const KCP_BATCH_MAGIC: [u8; 4] = *b"OLSB";
pub const KCP_MTU: usize = 1400;
pub const DEFAULT_FPS: u32 = 30;
pub const DEFAULT_BATCH_SIZE: usize = 64;
pub const DEFAULT_MAX_PAYLOAD_SIZE: usize = 60 * 1024;
pub const MAX_SEI_SAMPLE_BYTES: usize = 24 * 1024;

pub const VIDEO_SEI_UUID: [u8; 16] = [
    0x5d, 0xc0, 0x3b, 0xa8, 0x45, 0x0f, 0x4b, 0x55, 0x9a, 0x77, 0x1f, 0x91, 0x6c, 0x5b, 0x07, 0x39,
];

const BASE_SPS: &[u8] = &[
    0x67, 0x42, 0xc0, 0x0a, 0xdd, 0xec, 0x04, 0x40, 0x00, 0x00, 0x03, 0x00, 0x40, 0x00, 0x00, 0x03,
    0x00, 0xa3, 0xc4, 0x89, 0xe0,
];
const BASE_PPS: &[u8] = &[0x68, 0xce, 0x0f, 0xc8];
const BASE_IDR: &[u8] = &[0x65, 0x88, 0x84, 0x3a, 0x26, 0x28, 0x00, 0x09, 0x02, 0xe0];

#[derive(Debug, Clone)]
pub struct Options {
    pub fps: u32,
    pub batch_size: usize,
    pub fragment_size: usize,
    pub ack_timeout_ms: u32,
    /// Commit `b4eb6d5`: prevents a client from binding to another participant's
    /// broadcast before the server's targeted discovery answer arrives.
    pub auto_confirm_targeted: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            fps: DEFAULT_FPS,
            batch_size: DEFAULT_BATCH_SIZE,
            fragment_size: 0,
            ack_timeout_ms: 0,
            auto_confirm_targeted: false,
        }
    }
}

// ---------------------------------------------------------------------------
// H.264 Annex-B Access Unit + SEI RBSP Escaping (exact parity with h264.go)
// ---------------------------------------------------------------------------

pub fn build_video_access_unit(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        BASE_SPS.len() + BASE_PPS.len() + BASE_IDR.len() + payload.len() + payload.len() / 2 + 64,
    );
    append_start_code(&mut out, BASE_SPS);
    append_start_code(&mut out, BASE_PPS);
    if !payload.is_empty() {
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x06]);
        append_escaped_sei_rbsp(&mut out, payload);
    }
    append_start_code(&mut out, BASE_IDR);
    out
}

fn append_start_code(dst: &mut Vec<u8>, nal: &[u8]) {
    dst.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    dst.extend_from_slice(nal);
}

fn append_escaped_sei_rbsp(dst: &mut Vec<u8>, payload: &[u8]) {
    let mut zeros = 0usize;
    append_escaped_sei_value(dst, 5, &mut zeros); // user_data_unregistered
    append_escaped_sei_value(dst, VIDEO_SEI_UUID.len() + payload.len(), &mut zeros);
    for &b in &VIDEO_SEI_UUID {
        append_escaped_byte(dst, b, &mut zeros);
    }
    for &b in payload {
        append_escaped_byte(dst, b, &mut zeros);
    }
    append_escaped_byte(dst, 0x80, &mut zeros); // rbsp_trailing_bits
}

fn append_escaped_sei_value(dst: &mut Vec<u8>, mut value: usize, zeros: &mut usize) {
    while value >= 0xff {
        append_escaped_byte(dst, 0xff, zeros);
        value -= 0xff;
    }
    append_escaped_byte(dst, value as u8, zeros);
}

fn append_escaped_byte(dst: &mut Vec<u8>, value: u8, zeros: &mut usize) {
    if *zeros >= 2 && value <= 0x03 {
        dst.push(0x03);
        *zeros = 0;
    }
    dst.push(value);
    if value == 0 {
        *zeros += 1;
    } else {
        *zeros = 0;
    }
}

pub fn extract_video_payloads(access_unit: &[u8]) -> Vec<Vec<u8>> {
    let mut payloads = Vec::new();
    let mut pos = 0;
    while let Some((nal, next)) = next_annex_b_nal(access_unit, pos) {
        pos = next;
        if nal.len() < 2 || (nal[0] & 0x1f) != 6 {
            continue;
        }
        if let Ok(found) = extract_transport_sei(&nal[1..]) {
            payloads.extend(found);
        }
    }
    payloads
}

fn next_annex_b_nal(data: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let (start, prefix_len) = find_start_code(data, pos)?;
    let nal_start = start + prefix_len;
    let next = find_start_code(data, nal_start)
        .map(|(i, _)| i)
        .unwrap_or(data.len());
    Some((&data[nal_start..next], next))
}

fn find_start_code(data: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut i = start;
    while i + 2 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                return Some((i, 3));
            }
            if i + 3 < data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                return Some((i, 4));
            }
        }
        i += 1;
    }
    None
}

fn unescape_rbsp(rbsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rbsp.len());
    let mut zeros = 0usize;
    for &b in rbsp {
        if zeros >= 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        out.push(b);
        if b == 0 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    out
}

fn consume_sei_value(data: &[u8], mut pos: usize) -> Result<(usize, usize), ()> {
    let mut val = 0usize;
    loop {
        if pos >= data.len() {
            return Err(());
        }
        let b = data[pos];
        pos += 1;
        val += b as usize;
        if b != 0xff {
            return Ok((val, pos));
        }
    }
}

fn extract_transport_sei(rbsp: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    let data = unescape_rbsp(rbsp);
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        if data[pos] == 0x80 && pos + 1 == data.len() {
            break;
        }
        let (payload_type, next) = consume_sei_value(&data, pos)?;
        pos = next;
        let (payload_size, next) = consume_sei_value(&data, pos)?;
        pos = next;
        if pos + payload_size > data.len() {
            return Err(());
        }
        let payload = &data[pos..pos + payload_size];
        pos += payload_size;
        if payload_type == 5
            && payload.len() >= VIDEO_SEI_UUID.len()
            && payload[..VIDEO_SEI_UUID.len()] == VIDEO_SEI_UUID
        {
            out.push(payload[VIDEO_SEI_UUID.len()..].to_vec());
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// SEI epoch framing (wire.go)
// ---------------------------------------------------------------------------

pub fn epoch_crc(token: u32, src: u32, dst: u32) -> u32 {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&token.to_be_bytes());
    buf[4..8].copy_from_slice(&src.to_be_bytes());
    buf[8..12].copy_from_slice(&dst.to_be_bytes());
    crc32fast::hash(&buf)
}

pub fn build_epoch_header(token: u32, src: u32, dst: u32) -> [u8; EPOCH_HDR_LEN] {
    let mut hdr = [0u8; EPOCH_HDR_LEN];
    hdr[0..4].copy_from_slice(&token.to_be_bytes());
    hdr[4..8].copy_from_slice(&src.to_be_bytes());
    hdr[8..12].copy_from_slice(&dst.to_be_bytes());
    hdr[12..16].copy_from_slice(&epoch_crc(token, src, dst).to_be_bytes());
    hdr
}

pub fn parse_epoch_header(payload: &[u8]) -> Option<(u32, u32, u32)> {
    if payload.len() < EPOCH_HDR_LEN {
        return None;
    }
    let token = u32::from_be_bytes(payload[0..4].try_into().expect("4"));
    let src = u32::from_be_bytes(payload[4..8].try_into().expect("4"));
    let dst = u32::from_be_bytes(payload[8..12].try_into().expect("4"));
    let got_crc = u32::from_be_bytes(payload[12..16].try_into().expect("4"));
    if got_crc == epoch_crc(token, src, dst) {
        Some((token, src, dst))
    } else {
        None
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
        anyhow::bail!("invalid sei peer id {peer_id:?}");
    }
    Ok(v)
}

type SampleSink = Arc<dyn Fn(&[u8], Duration) -> bool + Send + Sync>;

/// H.264 SEI + KCP carrier transport (MTS Link odin SFU).
pub struct SeiTransport {
    session: Arc<dyn EngineSession>,
    token: u32,
    local_epoch: AtomicU32,
    peer_epoch: AtomicU32,
    peer_confirmed: AtomicBool,
    server_mode: bool,
    auto_confirm_targeted: bool,
    fps: u32,
    batch_size: usize,

    on_peer_data: Option<PeerDataCallback>,
    out_tx: mpsc::Sender<Vec<u8>>,
    data_lane: Arc<KcpLane>,
    peers: Mutex<HashMap<u32, Arc<KcpLane>>>,
    peer_ready: Notify,
    sample_sink: RwLock<Option<SampleSink>>,
    closed: AtomicBool,
    writer_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

pub async fn new_transport(cfg: TransportConfig) -> anyhow::Result<Arc<dyn Transport>> {
    let opts = match &cfg.options {
        TransportOptions::Sei(o) => o.clone(),
        _ => Options::default(),
    };
    let fps = normalize_fps(opts.fps, DEFAULT_FPS);
    let batch_size = if opts.batch_size == 0 {
        DEFAULT_BATCH_SIZE
    } else {
        opts.batch_size
    };

    let mut engine_cfg = cfg.clone();
    engine_cfg.on_data = None;
    engine_cfg.on_peer_data = None;
    let session = engine_cfg.open_engine().await?;

    let token = binding_token(&cfg.channel_id, &cfg.room_url);
    let local_epoch = random_epoch();
    let server_mode = cfg.on_peer_data.is_some();
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(4096);

    let on_data_cb = cfg.on_data.clone();
    let data_cb: KcpDataCallback = Arc::new(move |msg| {
        if let Some(cb) = &on_data_cb {
            cb(msg);
        }
    });
    let init_hdr = build_epoch_header(token, local_epoch, 0).to_vec();
    let data_lane = Arc::new(KcpLane::start(
        out_tx.clone(),
        data_cb,
        init_hdr,
        KCP_MTU,
        KCP_SND_WND,
    ));

    let tr = Arc::new(SeiTransport {
        session: Arc::clone(&session),
        token,
        local_epoch: AtomicU32::new(local_epoch),
        peer_epoch: AtomicU32::new(0),
        peer_confirmed: AtomicBool::new(false),
        server_mode,
        auto_confirm_targeted: opts.auto_confirm_targeted,
        fps,
        batch_size,
        on_peer_data: cfg.on_peer_data,
        out_tx,
        data_lane,
        peers: Mutex::new(HashMap::new()),
        peer_ready: Notify::new(),
        sample_sink: RwLock::new(None),
        closed: AtomicBool::new(false),
        writer_task: Mutex::new(None),
    });

    let tr_rx = Arc::downgrade(&tr);
    session.set_video_sample_handler(Arc::new(move |au: &[u8]| {
        if let Some(t) = tr_rx.upgrade() {
            t.handle_incoming_access_unit(au);
        }
    }));

    let sess_tx = Arc::clone(&session);
    *tr.sample_sink.write() = Some(Arc::new(move |au: &[u8], dur: Duration| {
        sess_tx.write_video_sample("video/H264", au, dur).is_ok()
    }));

    tr.spawn_writer(out_rx);
    Ok(tr)
}

impl SeiTransport {
    pub fn set_sample_sink(&self, sink: SampleSink) {
        *self.sample_sink.write() = Some(sink);
    }

    pub fn local_epoch(&self) -> u32 {
        self.local_epoch.load(Ordering::Relaxed)
    }

    pub fn peer_epoch(&self) -> u32 {
        self.peer_epoch.load(Ordering::Acquire)
    }

    fn write_sei_payload(&self, sei_payload: &[u8], dur: Duration) -> bool {
        let au = build_video_access_unit(sei_payload);
        if let Some(sink) = self.sample_sink.read().clone() {
            sink(&au, dur)
        } else {
            false
        }
    }

    fn spawn_writer(self: &Arc<Self>, mut out_rx: mpsc::Receiver<Vec<u8>>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let this = Arc::clone(self);
        let interval = Duration::from_secs_f64(1.0 / this.fps as f64);
        let ka_every =
            (Duration::from_millis(500).as_nanos() / interval.as_nanos()).max(1) as usize;
        let handle = tokio::spawn(async move {
            let mut iv = tokio::time::interval(interval);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut idle_ticks = 0usize;
            let mut pending: Option<Vec<u8>> = None;

            loop {
                iv.tick().await;
                if this.closed.load(Ordering::Acquire) {
                    break;
                }
                if !this.session.can_send() {
                    continue;
                }
                let first = pending.take().or_else(|| out_rx.try_recv().ok());
                let Some(first) = first else {
                    idle_ticks += 1;
                    if idle_ticks >= ka_every {
                        idle_ticks = 0;
                        let hdr = build_epoch_header(this.token, this.local_epoch(), 0);
                        let _ = this.write_sei_payload(&hdr, interval);
                    }
                    continue;
                };
                idle_ticks = 0;
                let mut extra = Vec::new();
                while extra.len() + 1 < this.batch_size {
                    match out_rx.try_recv() {
                        Ok(f) => extra.push(f),
                        Err(_) => break,
                    }
                }
                let (sample, leftover) = batch_kcp_frames(
                    EPOCH_HDR_LEN,
                    &KCP_BATCH_MAGIC,
                    first,
                    &mut extra,
                    this.batch_size,
                    MAX_SEI_SAMPLE_BYTES,
                );
                if let Some(lo) = leftover {
                    pending = Some(lo);
                }
                let _ = this.write_sei_payload(&sample, interval);
                for rem in extra {
                    let _ = this.write_sei_payload(&rem, interval);
                }
            }
        });
        *self.writer_task.lock() = Some(handle);
    }

    fn get_or_create_peer(&self, peer_epoch: u32) -> Arc<KcpLane> {
        let mut peers = self.peers.lock();
        if let Some(lane) = peers.get(&peer_epoch) {
            return Arc::clone(lane);
        }
        let pid = format_peer_id(peer_epoch);
        let on_peer_data = self.on_peer_data.clone();
        let cb: KcpDataCallback = Arc::new(move |msg| {
            if let Some(f) = &on_peer_data {
                f(&pid, msg);
            }
        });
        let hdr = build_epoch_header(self.token, self.local_epoch(), peer_epoch).to_vec();
        let lane = Arc::new(KcpLane::start(
            self.out_tx.clone(),
            cb,
            hdr,
            KCP_MTU,
            KCP_SND_WND,
        ));
        peers.insert(peer_epoch, Arc::clone(&lane));
        lane
    }

    pub fn handle_incoming_access_unit(&self, au: &[u8]) {
        for sei_payload in extract_video_payloads(au) {
            self.handle_incoming_payload(&sei_payload);
        }
    }

    /// Handles one extracted SEI payload; directly testable for commit `b4eb6d5` targeted discovery.
    pub fn handle_incoming_payload(&self, payload: &[u8]) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let Some((token, src, dst)) = parse_epoch_header(payload) else {
            return;
        };
        if token != self.token || src == 0 {
            return;
        }
        let local = self.local_epoch();
        if src == local {
            return;
        }
        if dst != 0 && dst != local {
            return;
        }
        let kcp_body = &payload[EPOCH_HDR_LEN..];
        if kcp_body.is_empty() {
            return;
        }

        if self.server_mode {
            let lane = self.get_or_create_peer(src);
            split_batched_kcp(&KCP_BATCH_MAGIC, kcp_body, |pkt| lane.deliver(pkt));
            return;
        }

        // Commit b4eb6d5: when auto_confirm_targeted is enabled, ignore broadcast frames
        // until the first targeted frame (dst == local) binds this client's peer epoch.
        if self.auto_confirm_targeted
            && self.peer_epoch.load(Ordering::Acquire) == 0
            && dst != local
        {
            return;
        }

        let cur = self.peer_epoch.load(Ordering::Acquire);
        if cur == 0 {
            self.peer_epoch.store(src, Ordering::Release);
            self.peer_confirmed.store(true, Ordering::Release);
            self.data_lane
                .set_header(build_epoch_header(self.token, local, src).to_vec());
            self.peer_ready.notify_waiters();
        } else if cur != src {
            if self.peer_confirmed.load(Ordering::Acquire) && dst != local {
                return;
            }
            self.peer_epoch.store(src, Ordering::Release);
            self.data_lane
                .set_header(build_epoch_header(self.token, local, src).to_vec());
        }

        split_batched_kcp(&KCP_BATCH_MAGIC, kcp_body, |pkt| {
            self.data_lane.deliver(pkt)
        });
    }
}

#[async_trait]
impl Transport for SeiTransport {
    async fn connect(&self) -> anyhow::Result<()> {
        self.session.connect().await
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "seichannel closed",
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
            for lane in self.peers.lock().values() {
                lane.close();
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
            datagram: false,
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
        let lane = self.get_or_create_peer(ep);
        lane.send(data)
    }

    fn local_peer_id(&self) -> String {
        format_peer_id(self.local_epoch())
    }

    fn confirm_peer(&self, peer_id: &str) -> anyhow::Result<()> {
        let ep = parse_peer_id(peer_id)?;
        self.peer_epoch.store(ep, Ordering::Release);
        self.peer_confirmed.store(true, Ordering::Release);
        self.data_lane
            .set_header(build_epoch_header(self.token, self.local_epoch(), ep).to_vec());
        self.peer_ready.notify_waiters();
        Ok(())
    }

    fn reset_peer(&self) {
        self.peer_epoch.store(0, Ordering::Release);
        self.peer_confirmed.store(false, Ordering::Release);
        self.data_lane
            .set_header(build_epoch_header(self.token, self.local_epoch(), 0).to_vec());
    }

    /// MTS odin SFU is silent to a lone sender — smux uses the 120s relaxed keepalive window.
    fn relaxed_keepalive(&self) -> bool {
        true
    }

    async fn wait_for_peer(&self, timeout: Duration) -> anyhow::Result<()> {
        if self.peer_epoch.load(Ordering::Acquire) != 0 {
            return Ok(());
        }
        tokio::time::timeout(timeout, self.peer_ready.notified())
            .await
            .map_err(|_| anyhow::anyhow!("seichannel: wait_for_peer timeout"))?;
        Ok(())
    }
}
