//! Pure-Rust wire-compatible implementation of `xtaci/smux` v1 and v2.
//!
//! Wire header (8 bytes, little-endian length & sid):
//!   `[0]    version (1 or 2)`
//!   `[1]    cmd (0=SYN, 1=FIN, 2=PSH, 3=NOP, 4=UPD)`
//!   `[2..4] length (u16 LE)`
//!   `[4..8] stream id (u32 LE)`
//!
//! `UPD` frame payload (v2, 8 bytes):
//!   `[0..4] consumed (u32 LE)`
//!   `[4..8] window (u32 LE)`
//!
//! Stream ID parity matches Go `xtaci/smux`:
//!   - Client allocates odd IDs starting at 1 (1, 3, 5, ...).
//!   - Server allocates even IDs starting at 2 (2, 4, 6, ...).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Notify};

use crate::olc::crypto::WIRE_OVERHEAD;

pub const SMUX_HEADER_SIZE: usize = 8;
pub const SMUX_WIRE_OVERHEAD: usize = WIRE_OVERHEAD + SMUX_HEADER_SIZE;
pub const MIN_SMUX_WIRE_PAYLOAD: usize = SMUX_WIRE_OVERHEAD + 1;

pub const DEFAULT_MAX_FRAME_SIZE: usize = 32 * 1024;
pub const DEFAULT_MAX_RECEIVE_BUFFER: usize = 32 * 1024 * 1024;
pub const DEFAULT_MAX_STREAM_BUFFER: usize = 4 * 1024 * 1024;
pub const LOW_MEMORY_MAX_RECEIVE_BUFFER: usize = 1024 * 1024;
pub const LOW_MEMORY_MAX_STREAM_BUFFER: usize = 256 * 1024;

pub const CMD_SYN: u8 = 0;
pub const CMD_FIN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_NOP: u8 = 3;
pub const CMD_UPD: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Client,
    Server,
}

#[derive(Debug, Clone)]
pub struct SmuxConfig {
    pub version: u8,
    pub keepalive_disabled: bool,
    pub keepalive_interval: Duration,
    pub keepalive_timeout: Duration,
    pub max_frame_size: usize,
    pub max_receive_buffer: usize,
    pub max_stream_buffer: usize,
}

impl Default for SmuxConfig {
    fn default() -> Self {
        Self {
            version: 2,
            keepalive_disabled: false,
            keepalive_interval: Duration::from_secs(10),
            keepalive_timeout: Duration::from_secs(30),
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_receive_buffer: DEFAULT_MAX_RECEIVE_BUFFER,
            max_stream_buffer: DEFAULT_MAX_STREAM_BUFFER,
        }
    }
}

impl SmuxConfig {
    /// Standard tuned smux v2 config matching Go `runtime.SmuxConfig(maxWirePayload)`.
    pub fn tuned(max_wire_payload: usize) -> Self {
        let mut cfg = Self::default();
        cfg.clamp_max_frame_size(max_wire_payload);
        cfg
    }

    /// Relaxed 120s keepalive config matching Go `runtime.SmuxConfigLong`.
    pub fn long(max_wire_payload: usize) -> Self {
        let mut cfg = Self::tuned(max_wire_payload);
        cfg.keepalive_timeout = Duration::from_secs(120);
        cfg
    }

    /// Low-memory smux v2 config (`1 MiB` total recv / `256 KiB` stream buffer)
    /// sized to stay well within the iOS 50 MiB NetworkExtension jetsam cap.
    pub fn low_memory() -> Self {
        Self {
            max_receive_buffer: LOW_MEMORY_MAX_RECEIVE_BUFFER,
            max_stream_buffer: LOW_MEMORY_MAX_STREAM_BUFFER,
            ..Self::default()
        }
    }

    /// Low-memory smux v2 config with `max_frame_size` clamped to `max_wire_payload`.
    pub fn low_memory_tuned(max_wire_payload: usize) -> Self {
        let mut cfg = Self::low_memory();
        cfg.clamp_max_frame_size(max_wire_payload);
        cfg
    }

    /// Low-memory smux v2 config with relaxed 120s keepalive timeout.
    pub fn low_memory_long(max_wire_payload: usize) -> Self {
        let mut cfg = Self::low_memory_tuned(max_wire_payload);
        cfg.keepalive_timeout = Duration::from_secs(120);
        cfg
    }

    /// Lean control-plane smux config matching Go `runtime.ControlSmuxConfig`.
    pub fn control(max_wire_payload: usize) -> Self {
        let mut cfg = Self {
            version: 2,
            keepalive_disabled: true,
            keepalive_interval: Duration::from_secs(10),
            keepalive_timeout: Duration::from_secs(30),
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_receive_buffer: 256 * 1024,
            max_stream_buffer: 32 * 1024,
        };
        cfg.clamp_max_frame_size(max_wire_payload);
        cfg
    }

    fn clamp_max_frame_size(&mut self, max_wire_payload: usize) {
        if max_wire_payload >= MIN_SMUX_WIRE_PAYLOAD {
            let capped = max_wire_payload - SMUX_WIRE_OVERHEAD;
            if capped < self.max_frame_size {
                self.max_frame_size = capped.max(1);
            }
        }
    }
}

/// Raw smux wire frame (8-byte header + optional payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmuxFrame {
    pub ver: u8,
    pub cmd: u8,
    pub sid: u32,
    pub data: Vec<u8>,
}

impl SmuxFrame {
    pub fn encode(&self) -> Vec<u8> {
        let len = u16::try_from(self.data.len()).unwrap_or(u16::MAX);
        let mut out = Vec::with_capacity(SMUX_HEADER_SIZE + self.data.len());
        out.push(self.ver);
        out.push(self.cmd);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.sid.to_le_bytes());
        out.extend_from_slice(&self.data[..len as usize]);
        out
    }

    pub fn decode_header(hdr: &[u8; SMUX_HEADER_SIZE]) -> io::Result<(u8, u8, u16, u32)> {
        let ver = hdr[0];
        if ver != 1 && ver != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("smux: unsupported version {ver}"),
            ));
        }
        let cmd = hdr[1];
        let length = u16::from_le_bytes([hdr[2], hdr[3]]);
        let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        Ok((ver, cmd, length, sid))
    }

    pub fn encode_upd(ver: u8, sid: u32, consumed: u32, window: u32) -> Self {
        let mut data = Vec::with_capacity(8);
        data.extend_from_slice(&consumed.to_le_bytes());
        data.extend_from_slice(&window.to_le_bytes());
        Self {
            ver,
            cmd: CMD_UPD,
            sid,
            data,
        }
    }

    pub fn decode_upd(data: &[u8]) -> Option<(u32, u32)> {
        if data.len() < 8 {
            return None;
        }
        let consumed = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let window = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        Some((consumed, window))
    }
}

struct StreamBuf {
    queue: VecDeque<Bytes>,
    buffered: usize,
    peer_fin: bool,
    local_closed: bool,
    waker: Option<Waker>,
    write_waker: Option<Waker>,
    read_consumed: u32,
    last_upd_sent: u32,
    num_written: u32,
    peer_consumed: u32,
    peer_window: u32,
}

impl StreamBuf {
    fn new(initial_peer_window: u32) -> Self {
        Self {
            queue: VecDeque::new(),
            buffered: 0,
            peer_fin: false,
            local_closed: false,
            waker: None,
            write_waker: None,
            read_consumed: 0,
            last_upd_sent: 0,
            num_written: 0,
            peer_consumed: 0,
            peer_window: initial_peer_window.max(1),
        }
    }

    fn wake_read(&mut self) {
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }

    fn wake_write(&mut self) {
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }

    fn wake_all(&mut self) {
        self.wake_read();
        self.wake_write();
    }

    fn send_window_available(&self) -> usize {
        let inflight = self.num_written.wrapping_sub(self.peer_consumed);
        self.peer_window.saturating_sub(inflight) as usize
    }
}

struct StreamState {
    id: u32,
    buf: Mutex<StreamBuf>,
}

struct SessionInner {
    cfg: SmuxConfig,
    next_sid: AtomicU32,
    closed: AtomicBool,
    total_buffered: AtomicUsize,
    streams: Mutex<HashMap<u32, Arc<StreamState>>>,
    write_tx: mpsc::Sender<SmuxFrame>,
    ctrl_tx: mpsc::UnboundedSender<SmuxFrame>,
    accept_tx: mpsc::Sender<Arc<StreamState>>,
    closed_notify: Notify,
}

impl SessionInner {
    fn mark_closed(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let streams = self.streams.lock();
            for st in streams.values() {
                let mut b = st.buf.lock();
                b.peer_fin = true;
                b.wake_all();
            }
            self.closed_notify.notify_waiters();
        }
    }
}

/// Multiplexed `smux` v1/v2 session.
pub struct SmuxSession {
    inner: Arc<SessionInner>,
    accept_rx: tokio::sync::Mutex<mpsc::Receiver<Arc<StreamState>>>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl SmuxSession {
    pub fn client<RW>(rw: RW, cfg: SmuxConfig) -> Self
    where
        RW: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new(rw, SessionRole::Client, cfg)
    }

    pub fn server<RW>(rw: RW, cfg: SmuxConfig) -> Self
    where
        RW: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new(rw, SessionRole::Server, cfg)
    }

    pub fn new<RW>(rw: RW, role: SessionRole, cfg: SmuxConfig) -> Self
    where
        RW: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let initial_sid = match role {
            SessionRole::Client => 1,
            SessionRole::Server => 2,
        };
        let (write_tx, mut write_rx) = mpsc::channel::<SmuxFrame>(512);
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<SmuxFrame>();
        let (accept_tx, accept_rx) = mpsc::channel::<Arc<StreamState>>(256);

        let inner = Arc::new(SessionInner {
            cfg: cfg.clone(),
            next_sid: AtomicU32::new(initial_sid),
            closed: AtomicBool::new(false),
            total_buffered: AtomicUsize::new(0),
            streams: Mutex::new(HashMap::new()),
            write_tx,
            ctrl_tx,
            accept_tx,
            closed_notify: Notify::new(),
        });

        let (mut reader, mut writer) = tokio::io::split(rw);
        let last_rx = Arc::new(Mutex::new(Instant::now()));

        // Writer loop: prioritizes control frames (UPD/FIN/NOP) over data and exits promptly on close.
        let inner_w = Arc::clone(&inner);
        let write_handle = tokio::spawn(async move {
            loop {
                if inner_w.closed.load(Ordering::Acquire) {
                    break;
                }
                let frame = tokio::select! {
                    biased;
                    _ = inner_w.closed_notify.notified() => break,
                    ctrl = ctrl_rx.recv() => match ctrl {
                        Some(f) => f,
                        None => break,
                    },
                    data = write_rx.recv() => match data {
                        Some(f) => f,
                        None => break,
                    },
                };
                let encoded = frame.encode();
                let write_res = tokio::select! {
                    _ = inner_w.closed_notify.notified() => break,
                    r = writer.write_all(&encoded) => r,
                };
                if write_res.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
            inner_w.mark_closed();
        });

        // Reader loop: exits promptly on close/keepalive timeout, never blocks on accept_tx or stream buffers.
        let inner_r = Arc::clone(&inner);
        let last_rx_r = Arc::clone(&last_rx);
        let read_handle = tokio::spawn(async move {
            let mut hdr = [0u8; SMUX_HEADER_SIZE];
            loop {
                if inner_r.closed.load(Ordering::Acquire) {
                    break;
                }
                let hdr_res = tokio::select! {
                    biased;
                    _ = inner_r.closed_notify.notified() => break,
                    r = reader.read_exact(&mut hdr) => r,
                };
                if hdr_res.is_err() {
                    break;
                }
                let (_ver, cmd, len, sid) = match SmuxFrame::decode_header(&hdr) {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let mut data = vec![0u8; len as usize];
                if len > 0 {
                    let body_res = tokio::select! {
                        biased;
                        _ = inner_r.closed_notify.notified() => break,
                        r = reader.read_exact(&mut data) => r,
                    };
                    if body_res.is_err() {
                        break;
                    }
                }
                *last_rx_r.lock() = Instant::now();

                match cmd {
                    CMD_SYN => {
                        let init_win = inner_r.cfg.max_stream_buffer as u32;
                        let st = Arc::new(StreamState {
                            id: sid,
                            buf: Mutex::new(StreamBuf::new(init_win)),
                        });
                        let inserted = {
                            let mut map = inner_r.streams.lock();
                            if let std::collections::hash_map::Entry::Vacant(e) = map.entry(sid) {
                                e.insert(Arc::clone(&st));
                                true
                            } else {
                                false
                            }
                        };
                        if inserted {
                            match inner_r.accept_tx.try_send(st) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    // Never block the session reader on a slow acceptor; reject this stream cleanly.
                                    inner_r.streams.lock().remove(&sid);
                                    let _ = inner_r.ctrl_tx.send(SmuxFrame {
                                        ver: inner_r.cfg.version,
                                        cmd: CMD_FIN,
                                        sid,
                                        data: Vec::new(),
                                    });
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                    }
                    CMD_FIN => {
                        let st = inner_r.streams.lock().get(&sid).cloned();
                        if let Some(st) = st {
                            let mut b = st.buf.lock();
                            b.peer_fin = true;
                            b.wake_all();
                        }
                    }
                    CMD_PSH => {
                        let st = inner_r.streams.lock().get(&sid).cloned();
                        if let Some(st) = st {
                            let max_stream = inner_r.cfg.max_stream_buffer.max(1);
                            let max_total = inner_r.cfg.max_receive_buffer.max(max_stream);
                            let mut overflow = false;
                            {
                                let mut b = st.buf.lock();
                                if !b.local_closed && !data.is_empty() {
                                    let cur_total = inner_r.total_buffered.load(Ordering::Relaxed);
                                    if b.buffered.saturating_add(data.len()) > max_stream
                                        || cur_total.saturating_add(data.len()) > max_total
                                    {
                                        // Peer exceeded flow-control buffer bounds: close offending stream instead of OOMing.
                                        b.peer_fin = true;
                                        b.wake_all();
                                        overflow = true;
                                    } else {
                                        b.buffered += data.len();
                                        inner_r
                                            .total_buffered
                                            .fetch_add(data.len(), Ordering::Relaxed);
                                        b.queue.push_back(Bytes::from(data));
                                        b.wake_read();
                                    }
                                }
                            }
                            if overflow {
                                let _ = inner_r.ctrl_tx.send(SmuxFrame {
                                    ver: inner_r.cfg.version,
                                    cmd: CMD_FIN,
                                    sid,
                                    data: Vec::new(),
                                });
                            }
                        }
                    }
                    CMD_NOP => {}
                    CMD_UPD => {
                        if let Some((consumed, window)) = SmuxFrame::decode_upd(&data) {
                            let st = inner_r.streams.lock().get(&sid).cloned();
                            if let Some(st) = st {
                                let mut b = st.buf.lock();
                                b.peer_consumed = consumed;
                                b.peer_window = window;
                                b.wake_write();
                            }
                        }
                    }
                    _ => break,
                }
            }
            inner_r.mark_closed();
        });

        let mut tasks = vec![write_handle, read_handle];

        if !cfg.keepalive_disabled {
            let inner_k = Arc::clone(&inner);
            let last_rx_k = Arc::clone(&last_rx);
            let interval = cfg.keepalive_interval.max(Duration::from_millis(25));
            let timeout = cfg.keepalive_timeout.max(interval);
            let ver = cfg.version;
            let ka_handle = tokio::spawn(async move {
                let mut tick = tokio::time::interval(interval);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = inner_k.closed_notify.notified() => break,
                        _ = tick.tick() => {
                            if inner_k.closed.load(Ordering::Acquire) {
                                break;
                            }
                            if last_rx_k.lock().elapsed() >= timeout {
                                inner_k.mark_closed();
                                break;
                            }
                            let nop = SmuxFrame { ver, cmd: CMD_NOP, sid: 0, data: Vec::new() };
                            if inner_k.ctrl_tx.send(nop).is_err() && inner_k.closed.load(Ordering::Acquire) {
                                break;
                            }
                        }
                    }
                }
            });
            tasks.push(ka_handle);
        }

        Self {
            inner,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            tasks: Mutex::new(tasks),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    pub async fn open_stream(&self) -> io::Result<SmuxStream> {
        if self.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux session closed",
            ));
        }
        let sid = self.inner.next_sid.fetch_add(2, Ordering::AcqRel);
        let st = Arc::new(StreamState {
            id: sid,
            buf: Mutex::new(StreamBuf::new(self.inner.cfg.max_stream_buffer as u32)),
        });
        self.inner.streams.lock().insert(sid, Arc::clone(&st));
        let syn = SmuxFrame {
            ver: self.inner.cfg.version,
            cmd: CMD_SYN,
            sid,
            data: Vec::new(),
        };
        self.inner
            .write_tx
            .send(syn)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "smux write loop closed"))?;
        Ok(SmuxStream::new(Arc::clone(&self.inner), st))
    }

    pub async fn accept_stream(&self) -> io::Result<SmuxStream> {
        let mut rx = self.accept_rx.lock().await;
        match rx.recv().await {
            Some(st) => Ok(SmuxStream::new(Arc::clone(&self.inner), st)),
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "smux session closed",
            )),
        }
    }

    pub fn close(&self) {
        self.inner.mark_closed();
        let mut tasks = self.tasks.lock();
        for h in tasks.drain(..) {
            h.abort();
        }
    }
}

impl Drop for SmuxSession {
    fn drop(&mut self) {
        self.close();
    }
}

type SmuxWriteFut = Pin<
    Box<
        dyn std::future::Future<Output = Result<(), mpsc::error::SendError<SmuxFrame>>>
            + Send
            + Sync,
    >,
>;

/// One bidirectional stream inside a [`SmuxSession`].
pub struct SmuxStream {
    session: Arc<SessionInner>,
    state: Arc<StreamState>,
    write_fut: Option<SmuxWriteFut>,
    write_in_flight: usize,
    fin_sent: bool,
}

impl SmuxStream {
    fn new(session: Arc<SessionInner>, state: Arc<StreamState>) -> Self {
        Self {
            session,
            state,
            write_fut: None,
            write_in_flight: 0,
            fin_sent: false,
        }
    }

    pub fn id(&self) -> u32 {
        self.state.id
    }

    pub fn send_fin(&mut self) {
        if !self.fin_sent {
            self.fin_sent = true;
            let _ = self.session.ctrl_tx.send(SmuxFrame {
                ver: self.session.cfg.version,
                cmd: CMD_FIN,
                sid: self.state.id,
                data: Vec::new(),
            });
        }
    }
}

impl Drop for SmuxStream {
    fn drop(&mut self) {
        self.send_fin();
        {
            let mut b = self.state.buf.lock();
            b.local_closed = true;
            b.queue.clear();
            let dropped = b.buffered;
            b.buffered = 0;
            if dropped > 0 {
                self.session
                    .total_buffered
                    .fetch_sub(dropped, Ordering::Relaxed);
            }
            b.wake_all();
        }
        self.session.streams.lock().remove(&self.state.id);
    }
}

impl AsyncRead for SmuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut st = this.state.buf.lock();
        if let Some(mut chunk) = st.queue.pop_front() {
            let take = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..take]);
            if take < chunk.len() {
                let rem = chunk.split_off(take);
                st.queue.push_front(rem);
            }
            st.buffered = st.buffered.saturating_sub(take);
            this.session
                .total_buffered
                .fetch_sub(take, Ordering::Relaxed);
            st.read_consumed = st.read_consumed.wrapping_add(take as u32);

            // Emit v2 UPD window advertisement reliably over the priority control channel.
            if this.session.cfg.version == 2 {
                let delta = st.read_consumed.wrapping_sub(st.last_upd_sent);
                let max_win = this.session.cfg.max_stream_buffer.max(1);
                let threshold = (max_win / 2).max(1).min(max_win) as u32;
                if delta >= threshold {
                    let upd =
                        SmuxFrame::encode_upd(2, this.state.id, st.read_consumed, max_win as u32);
                    if this.session.ctrl_tx.send(upd).is_ok() {
                        st.last_upd_sent = st.read_consumed;
                    }
                }
            }
            return Poll::Ready(Ok(()));
        }

        if st.peer_fin || this.session.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        st.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for SmuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.session.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux session closed",
            )));
        }
        if let Some(fut) = this.write_fut.as_mut() {
            return match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => {
                    this.write_fut = None;
                    let n = this.write_in_flight;
                    this.write_in_flight = 0;
                    if this.session.cfg.version == 2 {
                        let mut st = this.state.buf.lock();
                        st.num_written = st.num_written.wrapping_add(n as u32);
                    }
                    Poll::Ready(Ok(n))
                }
                Poll::Ready(Err(_)) => {
                    this.write_fut = None;
                    this.write_in_flight = 0;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux write channel closed",
                    )))
                }
            };
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let max_chunk = this.session.cfg.max_frame_size.clamp(1, u16::MAX as usize);
        let mut n = buf.len().min(max_chunk);

        // Enforce smux v2 per-stream peer receive window backpressure.
        if this.session.cfg.version == 2 {
            let mut st = this.state.buf.lock();
            if st.peer_fin || this.session.closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "smux stream closed",
                )));
            }
            let avail = st.send_window_available();
            if avail == 0 {
                st.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            n = n.min(avail);
        }

        let frame = SmuxFrame {
            ver: this.session.cfg.version,
            cmd: CMD_PSH,
            sid: this.state.id,
            data: buf[..n].to_vec(),
        };

        // Fast-path try_send to avoid boxing a future when channel has capacity.
        match this.session.write_tx.try_send(frame) {
            Ok(()) => {
                if this.session.cfg.version == 2 {
                    let mut st = this.state.buf.lock();
                    st.num_written = st.num_written.wrapping_add(n as u32);
                }
                Poll::Ready(Ok(n))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux write channel closed",
            ))),
            Err(mpsc::error::TrySendError::Full(frame)) => {
                let tx = this.session.write_tx.clone();
                let mut fut = Box::pin(async move { tx.send(frame).await });
                match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        this.write_fut = Some(fut);
                        this.write_in_flight = n;
                        Poll::Pending
                    }
                    Poll::Ready(Ok(())) => {
                        if this.session.cfg.version == 2 {
                            let mut st = this.state.buf.lock();
                            st.num_written = st.num_written.wrapping_add(n as u32);
                        }
                        Poll::Ready(Ok(n))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux write channel closed",
                    ))),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(fut) = this.write_fut.as_mut() {
            return match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => {
                    this.write_fut = None;
                    let n = this.write_in_flight;
                    this.write_in_flight = 0;
                    if this.session.cfg.version == 2 {
                        let mut st = this.state.buf.lock();
                        st.num_written = st.num_written.wrapping_add(n as u32);
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(_)) => {
                    this.write_fut = None;
                    this.write_in_flight = 0;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux write channel closed",
                    )))
                }
            };
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if Pin::new(&mut *this).poll_flush(cx)?.is_pending() {
            return Poll::Pending;
        }
        this.send_fin();
        Poll::Ready(Ok(()))
    }
}
