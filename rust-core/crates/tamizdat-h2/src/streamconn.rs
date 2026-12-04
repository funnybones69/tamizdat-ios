//! `AsyncRead` + `AsyncWrite` stream adapter over an HTTP/2 CONNECT stream
//! with flow-control reservation and half-close `close_write` drain
//! (port of Go `streamconn.go` + `h2transport.go`).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Default graceful drain timeout after half-closing the write side (`CloseWrite`).
pub const CLOSE_WRITE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Bidirectional byte stream backed by an `h2` (`RecvStream`, `SendStream`) pair.
///
/// Implements [`AsyncRead`], [`AsyncWrite`], and [`tamizdat_core::AsyncStream`],
/// releasing receive flow-control capacity as bytes are consumed and reserving
/// send capacity before emitting `DATA` frames.
pub struct H2StreamConn {
    recv: RecvStream,
    send: SendStream<Bytes>,
    read_buf: Bytes,
    write_closed: bool,
}

impl H2StreamConn {
    pub fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            read_buf: Bytes::new(),
            write_closed: false,
        }
    }

    /// Half-close the write side (`END_STREAM`) while leaving the read side open.
    pub fn close_write(&mut self) -> io::Result<()> {
        if self.write_closed {
            return Ok(());
        }
        self.write_closed = true;
        self.send
            .send_data(Bytes::new(), true)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    /// Half-close the write side and drain remaining incoming bytes up to
    /// `drain_timeout` (default [`CLOSE_WRITE_DRAIN_TIMEOUT`] = 5s) before
    /// letting the stream drop.
    pub async fn close_write_and_drain(&mut self, drain_timeout: Duration) -> io::Result<()> {
        self.close_write()?;
        let _ = tokio::time::timeout(drain_timeout, async {
            while let Some(chunk) = self.recv.data().await {
                let Ok(bytes) = chunk else {
                    break;
                };
                if !bytes.is_empty() {
                    let _ = self.recv.flow_control().release_capacity(bytes.len());
                }
            }
        })
        .await;
        Ok(())
    }

    pub fn into_parts(self) -> (RecvStream, SendStream<Bytes>) {
        (self.recv, self.send)
    }
}

impl AsyncRead for H2StreamConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_buf.is_empty() {
                let n = buf.remaining().min(this.read_buf.len());
                buf.put_slice(&this.read_buf[..n]);
                this.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            match this.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let _ = this.recv.flow_control().release_capacity(chunk.len());
                    this.read_buf = chunk;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2StreamConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H2 stream write side closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.send.reserve_capacity(buf.len());
        match this.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(buf.len());
                this.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H2 send stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().close_write())
    }
}
