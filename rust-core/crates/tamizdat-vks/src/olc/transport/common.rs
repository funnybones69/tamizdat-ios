//! Shared carrier primitives: FNV-1a binding token, `OLVC` v5 framing, token-bucket
//! rate limiter, traffic shaper, and shared `KcpPlane` (used by `vp8channel` and `seichannel`).

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kcp::Kcp;
use parking_lot::Mutex;
use thiserror::Error;
use tokio::sync::mpsc;

use crate::olc::transport::{Features, TrafficConfig};

// ---------------------------------------------------------------------------
// FNV-1a 32-bit BindingToken (exact parity with transport/common/binding.go)
// ---------------------------------------------------------------------------

/// Derives a non-zero 32-bit FNV-1a token from `channel_id` (or `room_url` if empty).
pub fn binding_token(channel_id: &str, room_url: &str) -> u32 {
    let source = if channel_id.is_empty() {
        room_url
    } else {
        channel_id
    };
    let mut hash: u32 = 2_166_136_261;
    for &b in source.as_bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16_777_619);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

// ---------------------------------------------------------------------------
// OLVC v5 ack-based video frame wire codec (transport/common/frame.go)
// ---------------------------------------------------------------------------

pub const FRAME_MAGIC: u32 = 0x4f4c_5643; // "OLVC"
pub const FRAME_VERSION: u8 = 5;
pub const FRAME_TYPE_DATA: u8 = 1;
pub const FRAME_TYPE_ACK: u8 = 2;
pub const FRAME_TYPE_HELLO: u8 = 3;

pub const ROLE_ANY: u8 = 0;
pub const ROLE_SERVER: u8 = 1;
pub const ROLE_CLIENT: u8 = 2;

const FRAME_HELLO_LEN: usize = 11;
const FRAME_ACK_LEN: usize = 21;
const FRAME_DATA_HDR_LEN: usize = 31;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OlvcFrameError {
    #[error("frame too short")]
    TooShort,
    #[error("unexpected frame magic")]
    BadMagic,
    #[error("unexpected frame version: {0}")]
    BadVersion(u8),
    #[error("unexpected frame type: {0}")]
    BadType(u8),
    #[error("fragment crc mismatch")]
    BadFragCrc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OlvcFrame {
    pub frame_type: u8,
    pub role: u8,
    pub binding: u32,
    pub seq: u32,
    pub crc: u32,
    pub total_len: u32,
    pub frag_idx: u16,
    pub frag_total: u16,
    pub frag_crc: u32,
    pub payload: Vec<u8>,
}

impl OlvcFrame {
    pub fn accepted_by(&self, remote_role: u8, binding: u32) -> bool {
        let role_ok = self.role == ROLE_ANY || self.role == remote_role;
        let binding_ok = self.binding == 0 || self.binding == binding;
        role_ok && binding_ok
    }
}

pub fn local_role(device_id: &str) -> u8 {
    if device_id.is_empty() {
        ROLE_SERVER
    } else {
        ROLE_CLIENT
    }
}

pub fn remote_role(device_id: &str) -> u8 {
    if device_id.is_empty() {
        ROLE_CLIENT
    } else {
        ROLE_SERVER
    }
}

fn write_olvc_prefix(out: &mut Vec<u8>, typ: u8, role: u8, binding: u32) {
    out.extend_from_slice(&FRAME_MAGIC.to_be_bytes());
    out.push(FRAME_VERSION);
    out.push(typ);
    out.push(role);
    out.extend_from_slice(&binding.to_be_bytes());
}

/// Metadata for encoding an OLVC v5 data fragment.
#[derive(Debug, Clone, Copy)]
pub struct OlvcDataHeader {
    pub role: u8,
    pub binding: u32,
    pub seq: u32,
    pub crc: u32,
    pub total_len: u32,
    pub frag_idx: u16,
    pub frag_total: u16,
}

pub fn encode_data(hdr: &OlvcDataHeader, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_DATA_HDR_LEN + payload.len());
    write_olvc_prefix(&mut out, FRAME_TYPE_DATA, hdr.role, hdr.binding);
    out.extend_from_slice(&hdr.seq.to_be_bytes());
    out.extend_from_slice(&hdr.crc.to_be_bytes());
    out.extend_from_slice(&hdr.total_len.to_be_bytes());
    out.extend_from_slice(&hdr.frag_idx.to_be_bytes());
    out.extend_from_slice(&hdr.frag_total.to_be_bytes());
    out.extend_from_slice(&crc32fast::hash(payload).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn encode_ack(role: u8, binding: u32, seq: u32, crc: u32, frag_idx: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_ACK_LEN);
    write_olvc_prefix(&mut out, FRAME_TYPE_ACK, role, binding);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(&frag_idx.to_be_bytes());
    out
}

pub fn encode_hello(role: u8, binding: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_HELLO_LEN);
    write_olvc_prefix(&mut out, FRAME_TYPE_HELLO, role, binding);
    out
}

pub fn decode_frame(data: &[u8]) -> Result<OlvcFrame, OlvcFrameError> {
    if data.len() < 6 {
        return Err(OlvcFrameError::TooShort);
    }
    let magic = u32::from_be_bytes(data[0..4].try_into().expect("4"));
    if magic != FRAME_MAGIC {
        return Err(OlvcFrameError::BadMagic);
    }
    if data[4] != FRAME_VERSION {
        return Err(OlvcFrameError::BadVersion(data[4]));
    }
    let typ = data[5];
    if data.len() < FRAME_HELLO_LEN {
        return Err(OlvcFrameError::TooShort);
    }
    let role = data[6];
    let binding = u32::from_be_bytes(data[7..11].try_into().expect("4"));
    match typ {
        FRAME_TYPE_HELLO => Ok(OlvcFrame {
            frame_type: typ,
            role,
            binding,
            seq: 0,
            crc: 0,
            total_len: 0,
            frag_idx: 0,
            frag_total: 0,
            frag_crc: 0,
            payload: Vec::new(),
        }),
        FRAME_TYPE_ACK => {
            if data.len() < FRAME_ACK_LEN {
                return Err(OlvcFrameError::TooShort);
            }
            Ok(OlvcFrame {
                frame_type: typ,
                role,
                binding,
                seq: u32::from_be_bytes(data[11..15].try_into().expect("4")),
                crc: u32::from_be_bytes(data[15..19].try_into().expect("4")),
                total_len: 0,
                frag_idx: u16::from_be_bytes([data[19], data[20]]),
                frag_total: 0,
                frag_crc: 0,
                payload: Vec::new(),
            })
        }
        FRAME_TYPE_DATA => {
            if data.len() < FRAME_DATA_HDR_LEN {
                return Err(OlvcFrameError::TooShort);
            }
            let payload = data[FRAME_DATA_HDR_LEN..].to_vec();
            let frag_crc = u32::from_be_bytes(data[27..31].try_into().expect("4"));
            if crc32fast::hash(&payload) != frag_crc {
                return Err(OlvcFrameError::BadFragCrc);
            }
            Ok(OlvcFrame {
                frame_type: typ,
                role,
                binding,
                seq: u32::from_be_bytes(data[11..15].try_into().expect("4")),
                crc: u32::from_be_bytes(data[15..19].try_into().expect("4")),
                total_len: u32::from_be_bytes(data[19..23].try_into().expect("4")),
                frag_idx: u16::from_be_bytes([data[23], data[24]]),
                frag_total: u16::from_be_bytes([data[25], data[26]]),
                frag_crc,
                payload,
            })
        }
        other => Err(OlvcFrameError::BadType(other)),
    }
}

// ---------------------------------------------------------------------------
// TokenBucket publish rate limiter (transport/common/ratelimit.go)
// ---------------------------------------------------------------------------

pub struct RateLimiter {
    rate_bps: f64,
    burst: f64,
    state: Mutex<(f64, Instant)>,
}

impl RateLimiter {
    pub fn new(bytes_per_sec: usize) -> Self {
        let rate = bytes_per_sec as f64;
        let burst = (rate * 0.25).max(16_384.0);
        Self {
            rate_bps: rate,
            burst,
            state: Mutex::new((burst, Instant::now())),
        }
    }

    pub fn ready(&self, bytes: usize) -> bool {
        if self.rate_bps <= 0.0 {
            return true;
        }
        let mut st = self.state.lock();
        let now = Instant::now();
        let dt = now.duration_since(st.1).as_secs_f64();
        st.0 = (st.0 + dt * self.rate_bps).min(self.burst);
        st.1 = now;
        st.0 >= bytes as f64
    }

    pub fn charge(&self, bytes: usize) {
        if self.rate_bps <= 0.0 {
            return;
        }
        let mut st = self.state.lock();
        let now = Instant::now();
        let dt = now.duration_since(st.1).as_secs_f64();
        st.0 = (st.0 + dt * self.rate_bps).min(self.burst) - bytes as f64;
        st.1 = now;
    }
}

// ---------------------------------------------------------------------------
// TrafficShaper (transport/traffic.go)
// ---------------------------------------------------------------------------

pub struct TrafficShaper {
    max_payload: usize,
    min_delay: Duration,
    last_send: Mutex<Option<Instant>>,
}

impl TrafficShaper {
    pub fn new(cfg: &TrafficConfig, base: Features) -> Self {
        let max_payload =
            if cfg.max_payload_size > 0 && cfg.max_payload_size < base.max_payload_size {
                cfg.max_payload_size
            } else {
                base.max_payload_size
            };
        Self {
            max_payload,
            min_delay: cfg.min_delay,
            last_send: Mutex::new(None),
        }
    }

    pub fn features(&self, mut base: Features) -> Features {
        if self.max_payload > 0
            && (base.max_payload_size == 0 || self.max_payload < base.max_payload_size)
        {
            base.max_payload_size = self.max_payload;
        }
        base
    }

    /// Validates payload length and reserves the next pacing slot without holding the mutex
    /// across any sleep, returning the required delay before sending.
    pub fn pace_delay(&self, len: usize) -> io::Result<Duration> {
        if self.max_payload > 0 && len > self.max_payload {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("traffic payload too large: {len} > {}", self.max_payload),
            ));
        }
        if self.min_delay.is_zero() {
            return Ok(Duration::ZERO);
        }
        let mut last = self.last_send.lock();
        let now = Instant::now();
        let delay = match *last {
            Some(prev) => {
                let target = prev + self.min_delay;
                target.saturating_duration_since(now)
            }
            None => Duration::ZERO,
        };
        *last = Some(now + delay);
        Ok(delay)
    }

    pub fn check_and_pace(&self, len: usize) -> io::Result<()> {
        let delay = self.pace_delay(len)?;
        if !delay.is_zero() {
            match tokio::runtime::Handle::try_current() {
                Err(_) => std::thread::sleep(delay),
                Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                    tokio::task::block_in_place(|| std::thread::sleep(delay));
                }
                Ok(_) => {
                    // Never block a single-threaded Tokio reactor worker; callers in async
                    // contexts should prefer `check_and_pace_async`.
                    tracing::debug!(
                        "traffic shaper: skipping blocking sleep ({delay:?}) on current_thread runtime"
                    );
                }
            }
        }
        Ok(())
    }

    pub async fn check_and_pace_async(&self, len: usize) -> io::Result<()> {
        let delay = self.pace_delay(len)?;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CRC32C (Castagnoli, poly 0x82F63B78) for Go vp8channel wire parity
// ---------------------------------------------------------------------------

pub const WIRE_CRC_LEN: usize = 4;

const fn build_crc32c_table() -> [u32; 256] {
    const POLY: u32 = 0x82F6_3B78;
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Computes Castagnoli CRC32C (RFC 3720 / Go `crc32.Castagnoli`, polynomial `0x82F63B78`).
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = CRC32C_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

// ---------------------------------------------------------------------------
// Shared KCP stream-framed session (shared by vp8channel & seichannel)
// ---------------------------------------------------------------------------

pub const KCP_CONV_ID: u32 = 0xC0FF_EE01;
pub const KCP_LEN_PREFIX: usize = 4;
pub const KCP_MAX_MESSAGE: usize = 8 * 1024 * 1024;
#[cfg(target_os = "ios")]
pub const KCP_RCV_WND: u16 = 512;
#[cfg(not(target_os = "ios"))]
pub const KCP_RCV_WND: u16 = 2048;
#[cfg(target_os = "ios")]
pub const KCP_SND_WND: u16 = 512;
#[cfg(not(target_os = "ios"))]
pub const KCP_SND_WND: u16 = 1024;
#[cfg(target_os = "ios")]
pub const KCP_PACED_SND_WND: u16 = 256;
#[cfg(not(target_os = "ios"))]
pub const KCP_PACED_SND_WND: u16 = 512;

/// Output sink passed into `kcp::Kcp::new_stream` that stamps the carrier's current epoch header
/// and a trailing 4-byte big-endian CRC32C(kcp_pkt) onto every emitted KCP packet (matching Go
/// `vp8channel/kcpconn.go`).
struct KcpHeaderOutput {
    header: Arc<Mutex<Vec<u8>>>,
    out_tx: mpsc::Sender<Vec<u8>>,
}

impl io::Write for KcpHeaderOutput {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let hdr = self.header.lock().clone();
        let crc = crc32c(buf);
        let mut frame = Vec::with_capacity(hdr.len() + buf.len() + WIRE_CRC_LEN);
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(buf);
        frame.extend_from_slice(&crc.to_be_bytes());
        let _ = self.out_tx.try_send(frame);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct KcpInner {
    kcp: Kcp<KcpHeaderOutput>,
    origin: Instant,
    rx_stream: Vec<u8>,
}

impl KcpInner {
    fn now_ms(&self) -> u32 {
        self.origin.elapsed().as_millis() as u32
    }
}

pub type KcpDataCallback = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Shared reliable KCP lane with 4-byte big-endian message framing, matching both
/// `vp8channel/kcp.go` and `seichannel/kcp.go` (`conv=0xC0FFEE01`, `nodelay(1,5,2,1)`).
pub struct KcpLane {
    header: Arc<Mutex<Vec<u8>>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    mtu: usize,
    snd_wnd: u16,
    inner: Arc<Mutex<KcpInner>>,
    on_data: KcpDataCallback,
    closed: Arc<AtomicBool>,
    tick_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl KcpLane {
    fn make_kcp(
        header: Arc<Mutex<Vec<u8>>>,
        out_tx: mpsc::Sender<Vec<u8>>,
        mtu: usize,
        snd_wnd: u16,
    ) -> Kcp<KcpHeaderOutput> {
        let output = KcpHeaderOutput { header, out_tx };
        let mut k = Kcp::new_stream(KCP_CONV_ID, output);
        k.set_nodelay(true, 5, 2, true);
        k.set_wndsize(snd_wnd.max(64), KCP_RCV_WND);
        let _ = k.set_mtu(mtu.clamp(256, 1450));
        k
    }

    pub fn start(
        out_tx: mpsc::Sender<Vec<u8>>,
        on_data: KcpDataCallback,
        initial_header: Vec<u8>,
        mtu: usize,
        snd_wnd: u16,
    ) -> Self {
        let header = Arc::new(Mutex::new(initial_header));
        let k = Self::make_kcp(Arc::clone(&header), out_tx.clone(), mtu, snd_wnd);

        let inner = Arc::new(Mutex::new(KcpInner {
            kcp: k,
            origin: Instant::now(),
            rx_stream: Vec::with_capacity(64 * 1024),
        }));
        let closed = Arc::new(AtomicBool::new(false));

        let tick_inner = Arc::clone(&inner);
        let tick_closed = Arc::clone(&closed);
        let tick_handle = if tokio::runtime::Handle::try_current().is_ok() {
            Some(tokio::spawn(async move {
                let mut iv = tokio::time::interval(Duration::from_millis(5));
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    iv.tick().await;
                    if tick_closed.load(Ordering::Acquire) {
                        break;
                    }
                    let mut guard = tick_inner.lock();
                    let ms = guard.now_ms();
                    let _ = guard.kcp.update(ms);
                }
            }))
        } else {
            None
        };

        Self {
            header,
            out_tx,
            mtu,
            snd_wnd,
            inner,
            on_data,
            closed,
            tick_handle: Mutex::new(tick_handle),
        }
    }

    pub fn set_header(&self, hdr: Vec<u8>) {
        *self.header.lock() = hdr;
    }

    /// Resets the KCP state machine (sequence numbers, windows, and partial reassembly buffer)
    /// and updates the outgoing epoch header so a restarted peer beginning at `sn=0` is accepted
    /// immediately without stalling on stale KCP state.
    pub fn reset(&self, hdr: Vec<u8>) {
        *self.header.lock() = hdr;
        let fresh = Self::make_kcp(
            Arc::clone(&self.header),
            self.out_tx.clone(),
            self.mtu,
            self.snd_wnd,
        );
        let mut guard = self.inner.lock();
        guard.kcp = fresh;
        guard.origin = Instant::now();
        guard.rx_stream.clear();
    }

    pub fn send(&self, msg: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "kcp lane closed"));
        }
        if msg.len() > KCP_MAX_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "kcp message exceeds maximum size",
            ));
        }
        let mut framed = Vec::with_capacity(KCP_LEN_PREFIX + msg.len());
        framed.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        framed.extend_from_slice(msg);

        let max_wait = usize::from(self.snd_wnd.max(64));
        let min_free = (self.out_tx.max_capacity() / 8).max(1);
        if self.out_tx.capacity() < min_free {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "kcp output queue full",
            ));
        }

        let mut guard = self.inner.lock();
        if guard.kcp.wait_snd() >= max_wait {
            let ms = guard.now_ms();
            let _ = guard.kcp.update(ms);
            let _ = guard.kcp.flush();
            if guard.kcp.wait_snd() >= max_wait {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "kcp send window full",
                ));
            }
        }
        guard
            .kcp
            .send(&framed)
            .map_err(|e| io::Error::other(format!("kcp send: {e}")))?;
        let ms = guard.now_ms();
        let _ = guard.kcp.update(ms);
        let _ = guard.kcp.flush();
        Ok(())
    }

    /// Feeds one raw KCP wire packet (`[kcp_pkt][crc32c_be]`) received from the carrier,
    /// verifies & strips the 4-byte Castagnoli CRC32C trailer, and dispatches every complete
    /// length-prefixed application message to `on_data`.
    pub fn deliver(&self, raw_kcp: &[u8]) {
        if self.closed.load(Ordering::Acquire) || raw_kcp.is_empty() {
            return;
        }
        if raw_kcp.len() < WIRE_CRC_LEN {
            tracing::debug!(
                "kcp lane: dropping short packet ({} bytes < {WIRE_CRC_LEN})",
                raw_kcp.len()
            );
            return;
        }
        let body = &raw_kcp[..raw_kcp.len() - WIRE_CRC_LEN];
        let want_crc = u32::from_be_bytes(
            raw_kcp[raw_kcp.len() - WIRE_CRC_LEN..]
                .try_into()
                .expect("4"),
        );
        let got_crc = crc32c(body);
        if got_crc != want_crc {
            tracing::debug!(
                "kcp lane: dropping corrupt packet (len={} got={got_crc:#010x} want={want_crc:#010x})",
                body.len()
            );
            return;
        }
        let messages = {
            let mut guard = self.inner.lock();
            if guard.kcp.input(body).is_err() {
                return;
            }
            let ms = guard.now_ms();
            let _ = guard.kcp.update(ms);
            let _ = guard.kcp.flush();

            let mut scratch = [0u8; 65_536];
            while let Ok(n) = guard.kcp.recv(&mut scratch) {
                if n == 0 {
                    break;
                }
                guard.rx_stream.extend_from_slice(&scratch[..n]);
            }

            let mut out = Vec::new();
            loop {
                if guard.rx_stream.len() < KCP_LEN_PREFIX {
                    break;
                }
                let size = u32::from_be_bytes(guard.rx_stream[..4].try_into().expect("4")) as usize;
                if size == 0 {
                    guard.rx_stream.drain(..4);
                    continue;
                }
                if size > KCP_MAX_MESSAGE {
                    guard.rx_stream.clear();
                    break;
                }
                if guard.rx_stream.len() < KCP_LEN_PREFIX + size {
                    break;
                }
                let payload = guard.rx_stream[KCP_LEN_PREFIX..KCP_LEN_PREFIX + size].to_vec();
                guard.rx_stream.drain(..KCP_LEN_PREFIX + size);
                out.push(payload);
            }
            out
        };

        for msg in messages {
            (self.on_data)(&msg);
        }
    }

    pub fn flush(&self) {
        if !self.closed.load(Ordering::Acquire) {
            let mut guard = self.inner.lock();
            let ms = guard.now_ms();
            let _ = guard.kcp.update(ms);
            let _ = guard.kcp.flush();
        }
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Some(h) = self.tick_handle.lock().take() {
                h.abort();
            }
            // Immediately release KCP reassembly & retransmit buffers even if an external
            // `Arc<KcpLane>` reference lingers briefly during teardown.
            let (dummy_tx, _) = mpsc::channel(1);
            let empty_kcp = Kcp::new_stream(
                KCP_CONV_ID,
                KcpHeaderOutput {
                    header: Arc::new(Mutex::new(Vec::new())),
                    out_tx: dummy_tx,
                },
            );
            let mut guard = self.inner.lock();
            guard.kcp = empty_kcp;
            guard.rx_stream.clear();
            guard.rx_stream.shrink_to_fit();
        }
    }
}

impl Drop for KcpLane {
    fn drop(&mut self) {
        self.close();
    }
}

/// Splits either a single KCP packet or a `magic + (u16 BE len + pkt)*` batch payload.
pub fn split_batched_kcp(magic: &[u8; 4], payload: &[u8], mut deliver: impl FnMut(&[u8])) {
    if payload.len() < 4 || &payload[..4] != magic {
        deliver(payload);
        return;
    }
    let mut rest = &payload[4..];
    while !rest.is_empty() {
        if rest.len() < 2 {
            return;
        }
        let size = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        rest = &rest[2..];
        if size == 0 || rest.len() < size {
            return;
        }
        deliver(&rest[..size]);
        rest = &rest[size..];
    }
}

/// Packs multiple KCP packets sharing the same epoch header into `hdr + magic + (u16 BE len + pkt)*`.
pub fn batch_kcp_frames(
    hdr_len: usize,
    magic: &[u8; 4],
    first: Vec<u8>,
    rest: &mut Vec<Vec<u8>>,
    max_batch: usize,
    max_sample_bytes: usize,
) -> (Vec<u8>, Option<Vec<u8>>) {
    if first.len() <= hdr_len
        || max_batch <= 1
        || rest.is_empty()
        || first[hdr_len..].starts_with(magic)
    {
        return (first, None);
    }
    let mut sample = Vec::with_capacity(max_sample_bytes.min(8192));
    sample.extend_from_slice(&first[..hdr_len]);
    sample.extend_from_slice(magic);
    let p0 = &first[hdr_len..];
    sample.extend_from_slice(&(p0.len() as u16).to_be_bytes());
    sample.extend_from_slice(p0);

    let mut count = 1usize;
    while count < max_batch && !rest.is_empty() {
        let next = rest.remove(0);
        if next.len() <= hdr_len || next[..hdr_len] != first[..hdr_len] {
            return (if count == 1 { first } else { sample }, Some(next));
        }
        let p = &next[hdr_len..];
        if sample.len() + 2 + p.len() > max_sample_bytes {
            return (if count == 1 { first } else { sample }, Some(next));
        }
        sample.extend_from_slice(&(p.len() as u16).to_be_bytes());
        sample.extend_from_slice(p);
        count += 1;
    }
    (if count == 1 { first } else { sample }, None)
}
