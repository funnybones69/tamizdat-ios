//! Visual video-cell carrier using `OLVC` v5 framing and ACK/reassembly
//! (`internal/vks/olc/core/transport/videochannel`).

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;

use crate::olc::engine::EngineSession;
use crate::olc::transport::common::{
    binding_token, decode_frame, encode_ack, encode_data, encode_hello, local_role, remote_role,
    OlvcDataHeader, FRAME_TYPE_ACK, FRAME_TYPE_DATA, FRAME_TYPE_HELLO,
};
use crate::olc::transport::{
    normalize_fps, DataCallback, Features, Transport, TransportConfig, TransportOptions,
};

pub const DEFAULT_WIDTH: usize = 640;
pub const DEFAULT_HEIGHT: usize = 360;
pub const DEFAULT_CELL_SIZE: usize = 8;
pub const DEFAULT_FPS: u32 = 15;
pub const DEFAULT_FRAGMENT_SIZE: usize = 900;
pub const DEFAULT_ACK_TIMEOUT_MS: u64 = 400;
pub const DEFAULT_MAX_RETRIES: usize = 10;

#[derive(Debug, Clone)]
pub struct Options {
    pub width: usize,
    pub height: usize,
    pub cell_size: usize,
    pub fps: u32,
    pub codec: String,
    pub fragment_size: usize,
    pub ack_timeout_ms: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            width: DEFAULT_WIDTH,
            height: DEFAULT_HEIGHT,
            cell_size: DEFAULT_CELL_SIZE,
            fps: DEFAULT_FPS,
            codec: "vp8".to_owned(),
            fragment_size: DEFAULT_FRAGMENT_SIZE,
            ack_timeout_ms: DEFAULT_ACK_TIMEOUT_MS,
        }
    }
}

/// Maps a codec name ("vp8"/"vp9"/"h264") to its WebRTC MIME type.
pub fn mime_for_codec(codec: &str) -> &'static str {
    match codec.to_ascii_lowercase().as_str() {
        "h264" | "video/h264" => "video/H264",
        "vp9" | "video/vp9" => "video/VP9",
        _ => "video/VP8",
    }
}

/// Encodes payload bytes into a grayscale visual grid (2-byte BE length + payload + CRC32)
/// with 1 bit per `cell_size x cell_size` block (thresholded at luma 16/240).
pub fn encode_visual_grid(
    width: usize,
    height: usize,
    cell: usize,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let cols = width / cell;
    let rows = height / cell;
    let cap_bytes = (cols * rows) / 8;
    let total = 2 + payload.len() + 4;
    if total > cap_bytes {
        return None;
    }
    let mut bits_src = Vec::with_capacity(total);
    bits_src.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    bits_src.extend_from_slice(payload);
    bits_src.extend_from_slice(&crc32fast::hash(payload).to_be_bytes());

    let mut img = vec![16u8; width * height];
    for (byte_idx, &b) in bits_src.iter().enumerate() {
        for bit in 0..8 {
            let cell_idx = byte_idx * 8 + bit;
            let val = if ((b >> (7 - bit)) & 1) != 0 {
                240u8
            } else {
                16u8
            };
            let cx = cell_idx % cols;
            let cy = cell_idx / cols;
            for dy in 0..cell {
                let row_off = (cy * cell + dy) * width + cx * cell;
                for dx in 0..cell {
                    img[row_off + dx] = val;
                }
            }
        }
    }
    Some(img)
}

/// Decodes a grayscale visual grid back to the payload if CRC32 matches.
pub fn decode_visual_grid(width: usize, height: usize, cell: usize, img: &[u8]) -> Option<Vec<u8>> {
    if img.len() < width * height || cell == 0 {
        return None;
    }
    let cols = width / cell;
    let rows = height / cell;
    let cap_bytes = (cols * rows) / 8;
    if cap_bytes < 6 {
        return None;
    }

    let read_byte = |byte_idx: usize| -> u8 {
        let mut v = 0u8;
        for bit in 0..8 {
            let cell_idx = byte_idx * 8 + bit;
            let cx = cell_idx % cols;
            let cy = cell_idx / cols;
            let mut sum: u32 = 0;
            for dy in 0..cell {
                let row_off = (cy * cell + dy) * width + cx * cell;
                for dx in 0..cell {
                    sum += u32::from(img[row_off + dx]);
                }
            }
            let avg = sum / (cell * cell) as u32;
            if avg >= 128 {
                v |= 1 << (7 - bit);
            }
        }
        v
    };

    let len = u16::from_be_bytes([read_byte(0), read_byte(1)]) as usize;
    if 2 + len + 4 > cap_bytes {
        return None;
    }
    let mut payload = Vec::with_capacity(len);
    for i in 0..len {
        payload.push(read_byte(2 + i));
    }
    let mut crc_bytes = [0u8; 4];
    for (i, slot) in crc_bytes.iter_mut().enumerate() {
        *slot = read_byte(2 + len + i);
    }
    let want_crc = u32::from_be_bytes(crc_bytes);
    if crc32fast::hash(&payload) == want_crc {
        Some(payload)
    } else {
        None
    }
}

struct Reassembly {
    total_len: usize,
    crc: u32,
    frag_total: u16,
    frags: HashMap<u16, Vec<u8>>,
    created: Instant,
}

pub struct VideoChannelTransport {
    session: Arc<dyn EngineSession>,
    token: u32,
    local_role: u8,
    remote_role: u8,
    mime: &'static str,
    frag_size: usize,
    frame_dur: Duration,
    seq: AtomicU32,
    on_data: Option<DataCallback>,
    reassembly: Mutex<HashMap<u32, Reassembly>>,
    acked: Mutex<HashMap<(u32, u16), bool>>,
    closed: AtomicBool,
}

pub async fn new_transport(cfg: TransportConfig) -> anyhow::Result<Arc<dyn Transport>> {
    let opts = match &cfg.options {
        TransportOptions::Video(o) => o.clone(),
        _ => Options::default(),
    };
    let fps = normalize_fps(opts.fps, DEFAULT_FPS);
    let mut engine_cfg = cfg.clone();
    engine_cfg.on_data = None;
    engine_cfg.on_peer_data = None;
    let session = engine_cfg.open_engine().await?;

    let tr = Arc::new(VideoChannelTransport {
        session: Arc::clone(&session),
        token: binding_token(&cfg.channel_id, &cfg.room_url),
        local_role: local_role(&cfg.device_id),
        remote_role: remote_role(&cfg.device_id),
        mime: mime_for_codec(&opts.codec),
        frag_size: if opts.fragment_size == 0 {
            DEFAULT_FRAGMENT_SIZE
        } else {
            opts.fragment_size
        },
        frame_dur: Duration::from_secs_f64(1.0 / fps as f64),
        seq: AtomicU32::new(1),
        on_data: cfg.on_data,
        reassembly: Mutex::new(HashMap::new()),
        acked: Mutex::new(HashMap::new()),
        closed: AtomicBool::new(false),
    });

    let tr_rx = Arc::downgrade(&tr);
    session.set_video_sample_handler(Arc::new(move |sample: &[u8]| {
        if let Some(t) = tr_rx.upgrade() {
            t.handle_incoming_frame(sample);
        }
    }));

    Ok(tr)
}

impl VideoChannelTransport {
    pub fn handle_incoming_frame(&self, raw: &[u8]) {
        let Ok(frame) = decode_frame(raw) else {
            return;
        };
        if !frame.accepted_by(self.remote_role, self.token) {
            return;
        }
        match frame.frame_type {
            FRAME_TYPE_HELLO => {}
            FRAME_TYPE_ACK => {
                self.acked.lock().insert((frame.seq, frame.frag_idx), true);
            }
            FRAME_TYPE_DATA => {
                // Send ACK for this fragment.
                let ack = encode_ack(
                    self.local_role,
                    self.token,
                    frame.seq,
                    frame.crc,
                    frame.frag_idx,
                );
                let _ = self
                    .session
                    .write_video_sample(self.mime, &ack, self.frame_dur);

                let assembled = {
                    let mut map = self.reassembly.lock();
                    map.retain(|_, r| r.created.elapsed() < Duration::from_secs(30));
                    let entry = map.entry(frame.seq).or_insert_with(|| Reassembly {
                        total_len: frame.total_len as usize,
                        crc: frame.crc,
                        frag_total: frame.frag_total,
                        frags: HashMap::new(),
                        created: Instant::now(),
                    });
                    entry.frags.insert(frame.frag_idx, frame.payload);
                    if entry.frags.len() >= entry.frag_total as usize {
                        let mut full = Vec::with_capacity(entry.total_len);
                        let mut ok = true;
                        for i in 0..entry.frag_total {
                            if let Some(chunk) = entry.frags.get(&i) {
                                full.extend_from_slice(chunk);
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        let crc = entry.crc;
                        map.remove(&frame.seq);
                        if ok && crc32fast::hash(&full) == crc {
                            Some(full)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let (Some(msg), Some(cb)) = (assembled, &self.on_data) {
                    cb(&msg);
                }
            }
            _ => {}
        }
    }

    pub fn send_hello(&self) -> io::Result<()> {
        let frame = encode_hello(self.local_role, self.token);
        self.session
            .write_video_sample(self.mime, &frame, self.frame_dur)
    }
}

#[async_trait]
impl Transport for VideoChannelTransport {
    async fn connect(&self) -> anyhow::Result<()> {
        self.session.connect().await
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "videochannel closed",
            ));
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let msg_crc = crc32fast::hash(data);
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(self.frag_size).collect()
        };
        let total = chunks.len() as u16;
        for (idx, chunk) in chunks.iter().enumerate() {
            let frame = encode_data(
                &OlvcDataHeader {
                    role: self.local_role,
                    binding: self.token,
                    seq,
                    crc: msg_crc,
                    total_len: data.len() as u32,
                    frag_idx: idx as u16,
                    frag_total: total,
                },
                chunk,
            );
            self.session
                .write_video_sample(self.mime, &frame, self.frame_dur)?;
        }
        Ok(())
    }

    fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        self.session.close()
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
            max_payload_size: 16 * 1024,
            datagram: false,
        }
    }

    fn reconnect(&self, reason: &str) {
        self.session.reconnect(reason);
    }
}
