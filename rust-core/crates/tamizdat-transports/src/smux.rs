//! Wire-compatible `xtaci/smux` v1/v2 stream multiplexer for Go ↔ Rust interop.
//!
//! Frame layout (8-byte header, little-endian `length` and `sid`, exact match
//! with `github.com/xtaci/smux`):
//! ```text
//! +------+------+---------------+-----------------------+
//! | ver  | cmd  |  length (LE)  |       sid (LE)        |
//! | 1 B  | 1 B  |     2 B       |         4 B           |
//! +------+------+---------------+-----------------------+
//! | payload (length bytes) ...                          |
//! +-----------------------------------------------------+
//! ```

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use tamizdat_core::traits::AsyncStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::futures::OwnedNotified;
use tokio::sync::{mpsc, Notify};

pub const HEADER_SIZE: usize = 8;
pub const VERSION_V1: u8 = 1;
pub const VERSION_V2: u8 = 2;

pub const CMD_SYN: u8 = 0;
pub const CMD_FIN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_NOP: u8 = 3;
/// Version 2 flow-control update: payload is `consumed:u32 LE || window:u32 LE`.
pub const CMD_UPD: u8 = 4;

pub const UPD_HEADER_SIZE: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmuxFrame {
    pub version: u8,
    pub cmd: u8,
    pub sid: u32,
    pub data: Bytes,
}

impl SmuxFrame {
    pub fn encode(&self) -> io::Result<Bytes> {
        if self.data.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("smux frame payload too large: {}", self.data.len()),
            ));
        }
        let mut buf = BytesMut::with_capacity(HEADER_SIZE + self.data.len());
        buf.put_u8(self.version);
        buf.put_u8(self.cmd);
        buf.put_u16_le(self.data.len() as u16);
        buf.put_u32_le(self.sid);
        buf.extend_from_slice(&self.data);
        Ok(buf.freeze())
    }

    pub fn decode_header(hdr: [u8; HEADER_SIZE]) -> io::Result<(u8, u8, u16, u32)> {
        let ver = hdr[0];
        if ver != VERSION_V1 && ver != VERSION_V2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("smux: unsupported protocol version {ver}"),
            ));
        }
        let cmd = hdr[1];
        let len = u16::from_le_bytes([hdr[2], hdr[3]]);
        let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        Ok((ver, cmd, len, sid))
    }

    pub fn encode_upd(version: u8, sid: u32, consumed: u32, window: u32) -> Bytes {
        let mut payload = BytesMut::with_capacity(UPD_HEADER_SIZE);
        payload.put_u32_le(consumed);
        payload.put_u32_le(window);
        Self {
            version,
            cmd: CMD_UPD,
            sid,
            data: payload.freeze(),
        }
        .encode()
        .expect("8 bytes fits u16")
    }

    pub fn decode_upd(data: &[u8]) -> io::Result<(u32, u32)> {
        if data.len() < UPD_HEADER_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "smux: truncated CMD_UPD payload",
            ));
        }
        let consumed = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let window = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        Ok((consumed, window))
    }
}

#[derive(Debug, Clone)]
pub struct SmuxConfig {
    pub version: u8,
    pub keepalive_interval: Duration,
    pub keepalive_timeout: Duration,
    pub max_frame_size: usize,
    pub max_stream_buffer: usize,
}

impl Default for SmuxConfig {
    fn default() -> Self {
        Self {
            version: VERSION_V1,
            keepalive_interval: Duration::from_secs(10),
            keepalive_timeout: Duration::from_secs(30),
            max_frame_size: 32_768,
            max_stream_buffer: 1 << 20,
        }
    }
}

struct RecvQueue {
    chunks: VecDeque<Bytes>,
    buffered_bytes: usize,
    closed: bool,
}

struct StreamRecv {
    queue: Mutex<RecvQueue>,
    notify: Arc<Notify>,
    limit: usize,
}

impl StreamRecv {
    fn new(limit: usize) -> Self {
        Self {
            queue: Mutex::new(RecvQueue {
                chunks: VecDeque::new(),
                buffered_bytes: 0,
                closed: false,
            }),
            notify: Arc::new(Notify::new()),
            limit,
        }
    }

    /// Push non-empty data without ever blocking. Returns `false` if the stream
    /// is closed or exceeds its byte budget.
    fn try_push(&self, data: Bytes) -> bool {
        if data.is_empty() {
            return true;
        }
        let mut q = self.queue.lock();
        if q.closed {
            return false;
        }
        if q.buffered_bytes.saturating_add(data.len()) > self.limit {
            q.closed = true;
            drop(q);
            self.notify.notify_waiters();
            return false;
        }
        q.buffered_bytes += data.len();
        q.chunks.push_back(data);
        drop(q);
        self.notify.notify_waiters();
        true
    }

    fn close(&self) {
        self.queue.lock().closed = true;
        self.notify.notify_waiters();
    }
}

struct StreamHandle {
    recv: Arc<StreamRecv>,
    peer_window: Arc<AtomicU32>,
    peer_consumed: Arc<AtomicU32>,
    win_notify: Arc<Notify>,
    remote_closed: Arc<AtomicBool>,
}

struct SessionShared {
    version: u8,
    max_frame_size: usize,
    max_stream_buffer: u32,
    write_tx: mpsc::Sender<Bytes>,
    ctrl_tx: mpsc::UnboundedSender<Bytes>,
    streams: Mutex<HashMap<u32, StreamHandle>>,
    next_sid: AtomicU32,
    closed: AtomicBool,
    close_notify: Notify,
}

impl SessionShared {
    fn remove_stream(&self, sid: u32) {
        if let Some(h) = self.streams.lock().remove(&sid) {
            h.recv.close();
            h.win_notify.notify_waiters();
        }
    }

    fn send_ctrl(&self, frame: Bytes) {
        let _ = self.ctrl_tx.send(frame);
    }

    fn close_all(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut map = self.streams.lock();
        for (_, h) in map.drain() {
            h.remote_closed.store(true, Ordering::Release);
            h.recv.close();
            h.win_notify.notify_waiters();
        }
        self.close_notify.notify_waiters();
    }
}

pub struct SmuxSession {
    shared: Arc<SessionShared>,
    accept_rx: tokio::sync::Mutex<mpsc::Receiver<SmuxStream>>,
}

impl SmuxSession {
    pub fn client<S: AsyncStream + 'static>(conn: S, cfg: SmuxConfig) -> Arc<Self> {
        Self::new(conn, cfg, false)
    }

    pub fn server<S: AsyncStream + 'static>(conn: S, cfg: SmuxConfig) -> Arc<Self> {
        Self::new(conn, cfg, true)
    }

    fn new<S: AsyncStream + 'static>(conn: S, cfg: SmuxConfig, is_server: bool) -> Arc<Self> {
        let version = if cfg.version == VERSION_V2 {
            VERSION_V2
        } else {
            VERSION_V1
        };
        let max_frame_size = cfg.max_frame_size.clamp(256, u16::MAX as usize);
        let max_stream_buffer = cfg.max_stream_buffer.max(4096).min(u32::MAX as usize) as u32;
        let keepalive_timeout = cfg.keepalive_timeout;
        let (write_tx, mut write_rx) = mpsc::channel::<Bytes>(512);
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Bytes>();
        let (accept_tx, accept_rx) = mpsc::channel::<SmuxStream>(128);

        let shared = Arc::new(SessionShared {
            version,
            max_frame_size,
            max_stream_buffer,
            write_tx,
            ctrl_tx,
            streams: Mutex::new(HashMap::new()),
            next_sid: AtomicU32::new(if is_server { 2 } else { 1 }),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
        });

        let (mut reader, mut writer) = tokio::io::split(conn);

        // Writer task (prioritizes control frames like CMD_UPD / CMD_FIN / CMD_NOP).
        let shared_w = Arc::clone(&shared);
        tokio::spawn(async move {
            loop {
                let closed_fut = shared_w.close_notify.notified();
                tokio::pin!(closed_fut);
                closed_fut.as_mut().enable();
                if shared_w.closed.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = closed_fut => break,
                    maybe_ctrl = ctrl_rx.recv() => {
                        let Some(frame) = maybe_ctrl else { break };
                        if writer.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                    maybe_frame = write_rx.recv() => {
                        let Some(frame) = maybe_frame else { break };
                        if writer.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = writer.shutdown().await;
            shared_w.close_all();
        });

        // Keepalive task.
        if !cfg.keepalive_interval.is_zero() {
            let shared_ka = Arc::clone(&shared);
            let interval_dur = cfg.keepalive_interval;
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval_dur);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = shared_ka.close_notify.notified() => return,
                        _ = ticker.tick() => {
                            if shared_ka.closed.load(Ordering::Acquire) {
                                return;
                            }
                            if let Ok(nop) = (SmuxFrame {
                                version: shared_ka.version,
                                cmd: CMD_NOP,
                                sid: 0,
                                data: Bytes::new(),
                            }).encode() {
                                if shared_ka.ctrl_tx.send(nop).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            });
        }

        // Reader task.
        let shared_r = Arc::clone(&shared);
        tokio::spawn(async move {
            let mut hdr = [0u8; HEADER_SIZE];
            loop {
                let closed_fut = shared_r.close_notify.notified();
                tokio::pin!(closed_fut);
                closed_fut.as_mut().enable();
                if shared_r.closed.load(Ordering::Acquire) {
                    break;
                }
                let read_hdr = tokio::select! {
                    _ = closed_fut => break,
                    res = read_exact_with_timeout(&mut reader, &mut hdr, keepalive_timeout) => res,
                };
                if read_hdr.is_err() {
                    break;
                }
                let Ok((ver, cmd, len, sid)) = SmuxFrame::decode_header(hdr) else {
                    break;
                };
                let mut payload = vec![0u8; usize::from(len)];
                if len > 0 {
                    let closed_body = shared_r.close_notify.notified();
                    tokio::pin!(closed_body);
                    closed_body.as_mut().enable();
                    if shared_r.closed.load(Ordering::Acquire) {
                        break;
                    }
                    let read_body = tokio::select! {
                        _ = closed_body => break,
                        res = read_exact_with_timeout(&mut reader, &mut payload, keepalive_timeout) => res,
                    };
                    if read_body.is_err() {
                        break;
                    }
                }
                let data = Bytes::from(payload);

                match cmd {
                    CMD_NOP => {}
                    CMD_SYN => {
                        let stream = register_incoming_stream(&shared_r, ver, sid);
                        if let Some(st) = stream {
                            if accept_tx.try_send(st).is_err() {
                                shared_r.remove_stream(sid);
                                if let Ok(fin) = (SmuxFrame {
                                    version: shared_r.version,
                                    cmd: CMD_FIN,
                                    sid,
                                    data: Bytes::new(),
                                })
                                .encode()
                                {
                                    shared_r.send_ctrl(fin);
                                }
                            }
                        }
                    }
                    CMD_FIN => {
                        let removed = shared_r.streams.lock().remove(&sid);
                        if let Some(h) = removed {
                            h.remote_closed.store(true, Ordering::Release);
                            h.recv.close();
                            h.win_notify.notify_waiters();
                        }
                    }
                    CMD_PSH => {
                        if data.is_empty() {
                            continue;
                        }
                        let recv = shared_r
                            .streams
                            .lock()
                            .get(&sid)
                            .map(|h| Arc::clone(&h.recv));
                        if let Some(recv) = recv {
                            // Never block the session reader on a single stalled stream.
                            if !recv.try_push(data) {
                                if let Some(h) = shared_r.streams.lock().remove(&sid) {
                                    h.remote_closed.store(true, Ordering::Release);
                                    h.recv.close();
                                    h.win_notify.notify_waiters();
                                }
                                if let Ok(fin) = (SmuxFrame {
                                    version: shared_r.version,
                                    cmd: CMD_FIN,
                                    sid,
                                    data: Bytes::new(),
                                })
                                .encode()
                                {
                                    shared_r.send_ctrl(fin);
                                }
                            }
                        }
                    }
                    CMD_UPD => {
                        if let Ok((consumed, window)) = SmuxFrame::decode_upd(&data) {
                            if let Some(h) = shared_r.streams.lock().get(&sid) {
                                h.peer_consumed.store(consumed, Ordering::Release);
                                h.peer_window.store(window, Ordering::Release);
                                h.win_notify.notify_waiters();
                            }
                        }
                    }
                    _ => break,
                }
            }
            shared_r.close_all();
        });

        Arc::new(Self {
            shared,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
        })
    }

    pub async fn open_stream(&self) -> io::Result<SmuxStream> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux session closed",
            ));
        }
        let sid = self.shared.next_sid.fetch_add(2, Ordering::Relaxed);
        let recv_limit =
            (self.shared.max_stream_buffer as usize).saturating_add(self.shared.max_frame_size);
        let recv = Arc::new(StreamRecv::new(recv_limit));
        let peer_window = Arc::new(AtomicU32::new(self.shared.max_stream_buffer));
        let peer_consumed = Arc::new(AtomicU32::new(0));
        let win_notify = Arc::new(Notify::new());
        let remote_closed = Arc::new(AtomicBool::new(false));

        self.shared.streams.lock().insert(
            sid,
            StreamHandle {
                recv: Arc::clone(&recv),
                peer_window: Arc::clone(&peer_window),
                peer_consumed: Arc::clone(&peer_consumed),
                win_notify: Arc::clone(&win_notify),
                remote_closed: Arc::clone(&remote_closed),
            },
        );

        let syn = SmuxFrame {
            version: self.shared.version,
            cmd: CMD_SYN,
            sid,
            data: Bytes::new(),
        }
        .encode()?;
        if self.shared.write_tx.send(syn).await.is_err() {
            self.shared.remove_stream(sid);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux session closed",
            ));
        }

        Ok(SmuxStream::new(
            Arc::clone(&self.shared),
            sid,
            recv,
            peer_window,
            peer_consumed,
            win_notify,
            remote_closed,
        ))
    }

    pub async fn accept_stream(&self) -> io::Result<SmuxStream> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "smux session closed"))
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.shared.close_all();
    }
}

async fn read_exact_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    timeout: Duration,
) -> io::Result<usize> {
    if timeout.is_zero() {
        reader.read_exact(buf).await
    } else {
        tokio::time::timeout(timeout, reader.read_exact(buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "smux keepalive timeout"))?
    }
}

fn register_incoming_stream(shared: &Arc<SessionShared>, _ver: u8, sid: u32) -> Option<SmuxStream> {
    let mut map = shared.streams.lock();
    if map.contains_key(&sid) || shared.closed.load(Ordering::Acquire) {
        return None;
    }
    let recv_limit = (shared.max_stream_buffer as usize).saturating_add(shared.max_frame_size);
    let recv = Arc::new(StreamRecv::new(recv_limit));
    let peer_window = Arc::new(AtomicU32::new(shared.max_stream_buffer));
    let peer_consumed = Arc::new(AtomicU32::new(0));
    let win_notify = Arc::new(Notify::new());
    let remote_closed = Arc::new(AtomicBool::new(false));
    map.insert(
        sid,
        StreamHandle {
            recv: Arc::clone(&recv),
            peer_window: Arc::clone(&peer_window),
            peer_consumed: Arc::clone(&peer_consumed),
            win_notify: Arc::clone(&win_notify),
            remote_closed: Arc::clone(&remote_closed),
        },
    );
    Some(SmuxStream::new(
        Arc::clone(shared),
        sid,
        recv,
        peer_window,
        peer_consumed,
        win_notify,
        remote_closed,
    ))
}

type WriteSendFut =
    Pin<Box<dyn Future<Output = Result<(), mpsc::error::SendError<Bytes>>> + Send + Sync>>;

pub struct SmuxStream {
    shared: Arc<SessionShared>,
    sid: u32,
    recv: Arc<StreamRecv>,
    pending_read: Option<Pin<Box<OwnedNotified>>>,
    consumed: u32,
    unreported_consumed: u32,
    peer_window: Arc<AtomicU32>,
    peer_consumed: Arc<AtomicU32>,
    win_notify: Arc<Notify>,
    pending_win: Option<Pin<Box<OwnedNotified>>>,
    remote_closed: Arc<AtomicBool>,
    local_closed: AtomicBool,
    written: u32,
    pending_send: Option<(WriteSendFut, usize)>,
}

impl SmuxStream {
    fn new(
        shared: Arc<SessionShared>,
        sid: u32,
        recv: Arc<StreamRecv>,
        peer_window: Arc<AtomicU32>,
        peer_consumed: Arc<AtomicU32>,
        win_notify: Arc<Notify>,
        remote_closed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            shared,
            sid,
            recv,
            pending_read: None,
            consumed: 0,
            unreported_consumed: 0,
            peer_window,
            peer_consumed,
            win_notify,
            pending_win: None,
            remote_closed,
            local_closed: AtomicBool::new(false),
            written: 0,
            pending_send: None,
        }
    }

    pub fn id(&self) -> u32 {
        self.sid
    }

    fn send_fin_best_effort(&self) {
        if self.local_closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.shared.remove_stream(self.sid);
        if let Ok(fin) = (SmuxFrame {
            version: self.shared.version,
            cmd: CMD_FIN,
            sid: self.sid,
            data: Bytes::new(),
        })
        .encode()
        {
            // Enqueue via data channel so CMD_FIN never overtakes queued CMD_PSH frames.
            if self.shared.write_tx.try_send(fin.clone()).is_err() {
                self.shared.send_ctrl(fin);
            }
        }
    }

    fn record_consumed(&mut self, n: usize) {
        let delta = n as u32;
        self.consumed = self.consumed.wrapping_add(delta);
        self.unreported_consumed = self.unreported_consumed.saturating_add(delta);
        if self.shared.version < VERSION_V2 {
            return;
        }
        let threshold = (self.shared.max_stream_buffer / 2).max(1);
        if self.unreported_consumed >= threshold {
            self.unreported_consumed = 0;
            let upd = SmuxFrame::encode_upd(
                self.shared.version,
                self.sid,
                self.consumed,
                self.shared.max_stream_buffer,
            );
            self.shared.send_ctrl(upd);
        }
    }
}

impl Drop for SmuxStream {
    fn drop(&mut self) {
        self.send_fin_best_effort();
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

        loop {
            let mut copied = 0usize;
            let is_closed = {
                let mut q = this.recv.queue.lock();
                while let Some(front) = q.chunks.front_mut() {
                    if front.is_empty() {
                        q.chunks.pop_front();
                        continue;
                    }
                    let take = front.len().min(buf.remaining());
                    buf.put_slice(&front[..take]);
                    let _ = front.split_to(take);
                    let exhausted = front.is_empty();
                    if exhausted {
                        q.chunks.pop_front();
                    }
                    q.buffered_bytes = q.buffered_bytes.saturating_sub(take);
                    copied += take;
                    break;
                }
                q.closed
            };

            if copied > 0 {
                this.pending_read = None;
                this.record_consumed(copied);
                return Poll::Ready(Ok(()));
            }

            if is_closed
                || this.remote_closed.load(Ordering::Acquire)
                || this.shared.closed.load(Ordering::Acquire)
            {
                this.pending_read = None;
                return Poll::Ready(Ok(()));
            }

            let notify_arc = &this.recv.notify;
            let notified = this
                .pending_read
                .get_or_insert_with(|| Box::pin(Arc::clone(notify_arc).notified_owned()));
            match notified.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    this.pending_read = None;
                    continue;
                }
                Poll::Pending => {
                    // Re-check queue after waker registration to close notify race.
                    let ready_now = {
                        let q = this.recv.queue.lock();
                        !q.chunks.is_empty() || q.closed
                    };
                    if ready_now
                        || this.remote_closed.load(Ordering::Acquire)
                        || this.shared.closed.load(Ordering::Acquire)
                    {
                        this.pending_read = None;
                        continue;
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for SmuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.local_closed.load(Ordering::Acquire) || this.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux stream closed",
            )));
        }

        if let Some((fut, len)) = &mut this.pending_send {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let n = *len;
                    this.pending_send = None;
                    this.written = this.written.wrapping_add(n as u32);
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(_)) => {
                    this.pending_send = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux session closed",
                    )));
                }
            }
        }

        // For v2, enforce peer receive window backpressure via win_notify.
        let mut max_send = this.shared.max_frame_size.min(data.len());
        if this.shared.version >= VERSION_V2 {
            loop {
                if this.local_closed.load(Ordering::Acquire)
                    || this.remote_closed.load(Ordering::Acquire)
                    || this.shared.closed.load(Ordering::Acquire)
                {
                    this.pending_win = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux stream closed",
                    )));
                }
                let in_flight = this
                    .written
                    .wrapping_sub(this.peer_consumed.load(Ordering::Acquire));
                let win = this.peer_window.load(Ordering::Acquire);
                if win > in_flight {
                    this.pending_win = None;
                    max_send = max_send.min((win - in_flight) as usize).max(1);
                    break;
                }
                let win_arc = &this.win_notify;
                let notified = this
                    .pending_win
                    .get_or_insert_with(|| Box::pin(Arc::clone(win_arc).notified_owned()));
                match notified.as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        this.pending_win = None;
                        continue;
                    }
                    Poll::Pending => {
                        let in_flight_now = this
                            .written
                            .wrapping_sub(this.peer_consumed.load(Ordering::Acquire));
                        let win_now = this.peer_window.load(Ordering::Acquire);
                        if win_now > in_flight_now
                            || this.remote_closed.load(Ordering::Acquire)
                            || this.shared.closed.load(Ordering::Acquire)
                        {
                            this.pending_win = None;
                            continue;
                        }
                        return Poll::Pending;
                    }
                }
            }
        }

        let payload = Bytes::copy_from_slice(&data[..max_send]);
        let encoded = match (SmuxFrame {
            version: this.shared.version,
            cmd: CMD_PSH,
            sid: this.sid,
            data: payload,
        })
        .encode()
        {
            Ok(b) => b,
            Err(e) => return Poll::Ready(Err(e)),
        };

        match this.shared.write_tx.try_send(encoded) {
            Ok(()) => {
                this.written = this.written.wrapping_add(max_send as u32);
                Poll::Ready(Ok(max_send))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux session closed",
            ))),
            Err(mpsc::error::TrySendError::Full(encoded)) => {
                let tx = this.shared.write_tx.clone();
                let mut fut: WriteSendFut = Box::pin(async move { tx.send(encoded).await });
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => {
                        this.written = this.written.wrapping_add(max_send as u32);
                        Poll::Ready(Ok(max_send))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux session closed",
                    ))),
                    Poll::Pending => {
                        this.pending_send = Some((fut, max_send));
                        Poll::Pending
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some((fut, len)) = &mut self.pending_send {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let n = *len;
                    self.pending_send = None;
                    self.written = self.written.wrapping_add(n as u32);
                }
                Poll::Ready(Err(_)) => {
                    self.pending_send = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux session closed",
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some((fut, len)) = &mut self.pending_send {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let n = *len;
                    self.pending_send = None;
                    self.written = self.written.wrapping_add(n as u32);
                }
                Poll::Ready(Err(_)) => {
                    self.pending_send = None;
                }
            }
        }
        self.send_fin_best_effort();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_wire_layout_matches_xtaci_smux() {
        let frame = SmuxFrame {
            version: VERSION_V1,
            cmd: CMD_PSH,
            sid: 0x0102_0304,
            data: Bytes::from_static(b"hello"),
        };
        let wire = frame.encode().unwrap();
        // ver=1, cmd=2, len=5 (LE: 05 00), sid=0x01020304 (LE: 04 03 02 01)
        assert_eq!(
            &wire[..],
            &[1, 2, 5, 0, 0x04, 0x03, 0x02, 0x01, b'h', b'e', b'l', b'l', b'o']
        );
        let (ver, cmd, len, sid) =
            SmuxFrame::decode_header(wire[..HEADER_SIZE].try_into().unwrap()).unwrap();
        assert_eq!((ver, cmd, len, sid), (VERSION_V1, CMD_PSH, 5, 0x0102_0304));

        let upd = SmuxFrame::encode_upd(VERSION_V2, 3, 4096, 65536);
        assert_eq!(upd[0], VERSION_V2);
        assert_eq!(upd[1], CMD_UPD);
        assert_eq!(u16::from_le_bytes([upd[2], upd[3]]), 8);
        assert_eq!(SmuxFrame::decode_upd(&upd[8..]).unwrap(), (4096, 65536));
    }

    #[tokio::test]
    async fn smux_v1_and_v2_multiplex_echo() {
        for version in [VERSION_V1, VERSION_V2] {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let cfg = SmuxConfig {
                version,
                keepalive_interval: Duration::from_millis(200),
                ..Default::default()
            };
            let client = SmuxSession::client(a, cfg.clone());
            let server = SmuxSession::server(b, cfg);

            let srv = Arc::clone(&server);
            let accept_task = tokio::spawn(async move {
                while let Ok(mut st) = srv.accept_stream().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        loop {
                            let n = match st.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            if st.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });

            let mut tasks = Vec::new();
            for i in 0..8usize {
                let c = Arc::clone(&client);
                tasks.push(tokio::spawn(async move {
                    let mut st = c.open_stream().await.unwrap();
                    assert_eq!(st.id() % 2, 1, "client stream ids must be odd");
                    let payload = vec![(i as u8).wrapping_mul(31).wrapping_add(7); 8192];
                    st.write_all(&payload).await.unwrap();
                    let mut got = vec![0u8; payload.len()];
                    st.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, payload);
                    st.shutdown().await.unwrap();
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
            client.close();
            server.close();
            let _ = accept_task.await;
        }
    }

    #[tokio::test]
    async fn smux_v2_flow_control_and_hol_isolation() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let cfg = SmuxConfig {
            version: VERSION_V2,
            keepalive_interval: Duration::ZERO,
            keepalive_timeout: Duration::from_secs(5),
            max_frame_size: 1024,
            max_stream_buffer: 4096,
        };
        let client = SmuxSession::client(a, cfg.clone());
        let server = SmuxSession::server(b, cfg);

        let mut s_stalled = client.open_stream().await.unwrap();
        let mut srv_stalled = server.accept_stream().await.unwrap();

        let mut s_fast = client.open_stream().await.unwrap();
        let mut srv_fast = server.accept_stream().await.unwrap();

        // Fill s_stalled beyond its 4 KiB window; write must pause until reader drains,
        // without blocking s_fast on the same session!
        let big = vec![0xABu8; 16 * 1024];
        let writer = tokio::spawn(async move {
            s_stalled.write_all(&big).await.unwrap();
            s_stalled.shutdown().await.unwrap();
        });

        // Give writer time to hit peer_window exhaustion on s_stalled.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !writer.is_finished(),
            "v2 writer must pause when peer receive window is exhausted"
        );

        // s_fast MUST still exchange data freely while s_stalled is paused.
        s_fast.write_all(b"fast-lane").await.unwrap();
        let mut fbuf = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(2), srv_fast.read_exact(&mut fbuf))
            .await
            .expect("fast stream blocked by stalled stream (HOL)")
            .unwrap();
        assert_eq!(&fbuf, b"fast-lane");

        // Now drain srv_stalled in small reads (300B each) to verify CMD_UPD fires
        // even across partial read_buf drains and unblocks writer to completion.
        let mut drained = Vec::new();
        let mut small = [0u8; 300];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(2), srv_stalled.read(&mut small))
                .await
                .expect("stalled drain timeout")
                .unwrap();
            if n == 0 {
                break;
            }
            drained.extend_from_slice(&small[..n]);
        }
        writer.await.unwrap();
        assert_eq!(drained.len(), 16 * 1024);

        client.close();
        server.close();
    }

    #[tokio::test]
    async fn smux_zero_len_psh_not_eof_and_keepalive_timeout() {
        let (mut raw_peer, srv_side) = tokio::io::duplex(16 * 1024);
        let server = SmuxSession::server(
            srv_side,
            SmuxConfig {
                version: VERSION_V1,
                keepalive_interval: Duration::ZERO,
                keepalive_timeout: Duration::from_millis(250),
                ..Default::default()
            },
        );

        // Inject SYN(1), empty PSH(1), then real PSH(1) "ok".
        let syn = SmuxFrame {
            version: VERSION_V1,
            cmd: CMD_SYN,
            sid: 1,
            data: Bytes::new(),
        }
        .encode()
        .unwrap();
        let empty_psh = SmuxFrame {
            version: VERSION_V1,
            cmd: CMD_PSH,
            sid: 1,
            data: Bytes::new(),
        }
        .encode()
        .unwrap();
        let real_psh = SmuxFrame {
            version: VERSION_V1,
            cmd: CMD_PSH,
            sid: 1,
            data: Bytes::from_static(b"ok"),
        }
        .encode()
        .unwrap();
        raw_peer.write_all(&syn).await.unwrap();
        raw_peer.write_all(&empty_psh).await.unwrap();
        raw_peer.write_all(&real_psh).await.unwrap();

        let mut st = server.accept_stream().await.unwrap();
        let mut buf = [0u8; 2];
        st.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        // Leave peer idle beyond keepalive_timeout -> session must close itself.
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(
            server.is_closed(),
            "keepalive_timeout must close idle session"
        );
    }
}
