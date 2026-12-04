//! Bounded in-memory bidirectional async pipe (256-slot channels), porting
//! Go `internal/transport/fragpoc/buffered_pipe.go`.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

pub const PIPE_BUFFER_SLOTS: usize = 256;

struct PipeState {
    closed: AtomicBool,
}

pub struct BufferedPipeConn {
    state: Arc<PipeState>,
    rx: mpsc::Receiver<Bytes>,
    tx: Option<mpsc::Sender<Bytes>>,
    read_buf: Bytes,
    pending_write: Option<tokio_util_send::PendingSend>,
}

/// Minimal non-blocking / pollable bounded `mpsc::Sender` helper without extra crates.
mod tokio_util_send {
    use bytes::Bytes;
    use tokio::sync::mpsc;

    pub struct PendingSend {
        pub fut: PinBoxFuture,
        pub len: usize,
    }

    pub type PinBoxFuture = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(), mpsc::error::SendError<Bytes>>>
                + Send
                + Sync,
        >,
    >;
}

/// Create a connected pair of bounded async byte streams (`client_end`, `server_end`).
pub fn buffered_pipe() -> (BufferedPipeConn, BufferedPipeConn) {
    let state = Arc::new(PipeState {
        closed: AtomicBool::new(false),
    });
    let (a_tx, b_rx) = mpsc::channel(PIPE_BUFFER_SLOTS);
    let (b_tx, a_rx) = mpsc::channel(PIPE_BUFFER_SLOTS);
    let a = BufferedPipeConn {
        state: Arc::clone(&state),
        rx: a_rx,
        tx: Some(a_tx),
        read_buf: Bytes::new(),
        pending_write: None,
    };
    let b = BufferedPipeConn {
        state,
        rx: b_rx,
        tx: Some(b_tx),
        read_buf: Bytes::new(),
        pending_write: None,
    };
    (a, b)
}

impl BufferedPipeConn {
    pub fn close_now(&mut self) {
        self.state.closed.store(true, Ordering::Release);
        self.tx = None;
        self.rx.close();
    }
}

impl Drop for BufferedPipeConn {
    fn drop(&mut self) {
        self.tx = None;
    }
}

impl AsyncRead for BufferedPipeConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..n]);
            let _ = self.read_buf.split_to(n);
            return Poll::Ready(Ok(()));
        }

        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk.slice(n..);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => {
                if self.state.closed.load(Ordering::Acquire) {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl AsyncWrite for BufferedPipeConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.state.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "buffered pipe closed",
            )));
        }

        if let Some(pending) = &mut self.pending_write {
            match pending.fut.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => {
                    let n = pending.len;
                    self.pending_write = None;
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(_)) => {
                    self.pending_write = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "buffered pipe closed",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        let Some(tx) = self.tx.as_ref() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "buffered pipe closed",
            )));
        };

        let chunk = Bytes::copy_from_slice(data);
        match tx.try_send(chunk) {
            Ok(()) => Poll::Ready(Ok(data.len())),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "buffered pipe closed",
            ))),
            Err(mpsc::error::TrySendError::Full(chunk)) => {
                let tx_clone = tx.clone();
                let len = chunk.len();
                let mut fut: tokio_util_send::PinBoxFuture =
                    Box::pin(async move { tx_clone.send(chunk).await });
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(len)),
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "buffered pipe closed",
                    ))),
                    Poll::Pending => {
                        self.pending_write = Some(tokio_util_send::PendingSend { fut, len });
                        Poll::Pending
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(pending) = &mut self.pending_write {
            match pending.fut.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => {
                    self.pending_write = None;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(_)) => {
                    self.pending_write = None;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "buffered pipe closed",
                    )))
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx = None;
        Poll::Ready(Ok(()))
    }
}
