//! Encrypted byte-stream adapter over an OLC [`Transport`](crate::olc::transport::Transport).
//!
//! Exact wire parity with `internal/vks/olc/core/muxconn/conn.go`:
//!   - AAD `"olcrtc/muxconn/v2/data"` for data plane
//!   - AAD `"olcrtc/muxconn/v2/control"` for isolated control plane
//!   - Bounded inbound queue (`INBOUND_QUEUE = 128`)
//!   - Write readiness wait (`WRITE_READY_TIMEOUT = 30s`)

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::olc::crypto::KeySet;
use crate::olc::transport::Transport;

pub const DATA_RECORD_AAD: &[u8] = b"olcrtc/muxconn/v2/data";
pub const CONTROL_RECORD_AAD: &[u8] = b"olcrtc/muxconn/v2/control";
pub const INBOUND_QUEUE: usize = 128;
pub const WRITE_READY_TIMEOUT: Duration = Duration::from_secs(30);
const DECRYPT_LOG_INTERVAL_NS: i64 = 30_000_000_000;

type SendFn = Arc<dyn Fn(&[u8]) -> io::Result<()> + Send + Sync>;
type CanSendFn = Arc<dyn Fn() -> bool + Send + Sync>;

struct ReadQueue {
    frames: VecDeque<Vec<u8>>,
    leftover: Vec<u8>,
    leftover_off: usize,
    waker: Option<Waker>,
}

impl ReadQueue {
    fn new() -> Self {
        Self {
            frames: VecDeque::with_capacity(INBOUND_QUEUE),
            leftover: Vec::new(),
            leftover_off: 0,
            waker: None,
        }
    }

    fn wake(&mut self) {
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }
}

struct MuxConnInner {
    send: SendFn,
    can_send: CanSendFn,
    keys: Arc<KeySet>,
    aad: &'static [u8],
    queue: Mutex<ReadQueue>,
    closed: AtomicBool,
    decrypt_fails: AtomicU64,
    decrypt_logged: AtomicU64,
    decrypt_log_at: AtomicI64,
    write_timeout: Duration,
}

impl MuxConnInner {
    fn push(&self, ciphertext: &[u8]) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let pt = match self.keys.open(ciphertext, self.aad) {
            Ok(p) => p,
            Err(e) => {
                self.note_decrypt_failure(ciphertext.len(), &e);
                return;
            }
        };
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let mut q = self.queue.lock();
        if q.frames.len() >= INBOUND_QUEUE {
            // Drop oldest only if completely wedged to avoid stalling transport callbacks.
            q.frames.pop_front();
        }
        q.frames.push_back(pt);
        q.wake();
    }

    fn note_decrypt_failure(&self, size: usize, err: &dyn std::fmt::Display) {
        let total = self.decrypt_fails.fetch_add(1, Ordering::Relaxed) + 1;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        if total == 1 {
            self.decrypt_log_at.store(now, Ordering::Relaxed);
            self.decrypt_logged.store(total, Ordering::Relaxed);
            tracing::warn!("muxconn: decrypt failed len={size}: {err}");
            return;
        }
        let last = self.decrypt_log_at.load(Ordering::Relaxed);
        if now - last < DECRYPT_LOG_INTERVAL_NS {
            return;
        }
        if self
            .decrypt_log_at
            .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let prev = self.decrypt_logged.swap(total, Ordering::Relaxed);
            let dropped = total.saturating_sub(prev);
            tracing::warn!(
                "muxconn: decrypt failed for {dropped} more frames in last 30s, latest len={size}: {err}"
            );
        }
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let mut q = self.queue.lock();
            q.wake();
        }
    }
}

/// Handle used by transport callbacks to feed received encrypted frames into a [`MuxConn`].
#[derive(Clone)]
pub struct MuxConnPusher {
    inner: Arc<MuxConnInner>,
}

impl MuxConnPusher {
    pub fn push(&self, ciphertext: &[u8]) {
        self.inner.push(ciphertext);
    }

    pub fn close(&self) {
        self.inner.close();
    }
}

/// Encrypted `AsyncRead + AsyncWrite` connection over an OLC [`Transport`].
pub struct MuxConn {
    inner: Arc<MuxConnInner>,
    write_wait: Option<Pin<Box<tokio::time::Sleep>>>,
    write_started: Option<Instant>,
}

impl MuxConn {
    pub fn new(tr: Arc<dyn Transport>, keys: Arc<KeySet>) -> (Self, MuxConnPusher) {
        let tr_send = Arc::clone(&tr);
        let tr_can = tr;
        Self::with_fns(
            Arc::new(move |data| tr_send.send(data)),
            Arc::new(move || tr_can.can_send()),
            keys,
            DATA_RECORD_AAD,
            WRITE_READY_TIMEOUT,
        )
    }

    pub fn new_control(tr: Arc<dyn Transport>, keys: Arc<KeySet>) -> Option<(Self, MuxConnPusher)> {
        if !tr.has_control_plane() {
            return None;
        }
        let tr_send = Arc::clone(&tr);
        let tr_can = Arc::clone(&tr);
        let (conn, pusher) = Self::with_fns(
            Arc::new(move |data| tr_send.control_send(data)),
            Arc::new(move || tr_can.control_can_send()),
            keys,
            CONTROL_RECORD_AAD,
            WRITE_READY_TIMEOUT,
        );
        let p_cb = pusher.clone();
        tr.set_control_on_data(Arc::new(move |data| p_cb.push(data)));
        Some((conn, pusher))
    }

    pub fn new_peer(
        tr: Arc<dyn Transport>,
        keys: Arc<KeySet>,
        peer_id: String,
    ) -> (Self, MuxConnPusher) {
        let tr_send = Arc::clone(&tr);
        let tr_can = tr;
        Self::with_fns(
            Arc::new(move |data| tr_send.send_to(&peer_id, data)),
            Arc::new(move || tr_can.can_send()),
            keys,
            DATA_RECORD_AAD,
            WRITE_READY_TIMEOUT,
        )
    }

    pub fn new_peer_control_unbound(
        tr: Arc<dyn Transport>,
        keys: Arc<KeySet>,
        peer_id: String,
    ) -> Option<(Self, MuxConnPusher)> {
        if !tr.has_peer_control_plane() {
            return None;
        }
        let tr_send = Arc::clone(&tr);
        let tr_can = Arc::clone(&tr);
        let pid_send = peer_id.clone();
        let pid_can = peer_id;
        Some(Self::with_fns(
            Arc::new(move |data| tr_send.control_send_to(&pid_send, data)),
            Arc::new(move || tr_can.control_peer_can_send(&pid_can)),
            keys,
            CONTROL_RECORD_AAD,
            WRITE_READY_TIMEOUT,
        ))
    }

    pub fn with_fns(
        send: SendFn,
        can_send: CanSendFn,
        keys: Arc<KeySet>,
        aad: &'static [u8],
        write_timeout: Duration,
    ) -> (Self, MuxConnPusher) {
        let inner = Arc::new(MuxConnInner {
            send,
            can_send,
            keys,
            aad,
            queue: Mutex::new(ReadQueue::new()),
            closed: AtomicBool::new(false),
            decrypt_fails: AtomicU64::new(0),
            decrypt_logged: AtomicU64::new(0),
            decrypt_log_at: AtomicI64::new(0),
            write_timeout,
        });
        let pusher = MuxConnPusher {
            inner: Arc::clone(&inner),
        };
        let conn = Self {
            inner,
            write_wait: None,
            write_started: None,
        };
        (conn, pusher)
    }

    pub fn pusher(&self) -> MuxConnPusher {
        MuxConnPusher {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn close(&self) {
        self.inner.close();
    }
}

impl Drop for MuxConn {
    fn drop(&mut self) {
        self.close();
    }
}

impl AsyncRead for MuxConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut q = this.inner.queue.lock();

        let mut copied = 0usize;
        while buf.remaining() > 0 {
            if q.leftover_off < q.leftover.len() {
                let avail = q.leftover.len() - q.leftover_off;
                let take = avail.min(buf.remaining());
                buf.put_slice(&q.leftover[q.leftover_off..q.leftover_off + take]);
                q.leftover_off += take;
                copied += take;
                if q.leftover_off >= q.leftover.len() {
                    q.leftover.clear();
                    q.leftover_off = 0;
                }
                continue;
            }
            if let Some(frame) = q.frames.pop_front() {
                q.leftover = frame;
                q.leftover_off = 0;
            } else {
                break;
            }
        }

        if copied > 0 {
            return Poll::Ready(Ok(()));
        }
        if this.inner.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        q.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for MuxConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.inner.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "muxconn: closed",
            )));
        }

        while !(this.inner.can_send)() {
            if this.inner.closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "muxconn: closed",
                )));
            }
            let started = *this.write_started.get_or_insert_with(Instant::now);
            if started.elapsed() >= this.inner.write_timeout {
                this.write_started = None;
                this.write_wait = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "muxconn: write timeout waiting for transport",
                )));
            }
            let sleep = this
                .write_wait
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(5))));
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.write_wait = None;
        }

        this.write_started = None;
        this.write_wait = None;

        let sealed = this
            .inner
            .keys
            .seal(buf, this.inner.aad)
            .map_err(|e| io::Error::other(format!("encrypt: {e}")))?;
        match (this.inner.send)(&sealed) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let sleep = this
                    .write_wait
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(2))));
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                this.write_wait = None;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(io::Error::other(format!("send: {e}")))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}
