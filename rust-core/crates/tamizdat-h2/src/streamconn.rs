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
    recv: Option<RecvStream>,
    send: Option<SendStream<Bytes>>,
    read_buf: Bytes,
    write_closed: bool,
}

impl H2StreamConn {
    pub fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        Self {
            recv: Some(recv),
            send: Some(send),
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
        if let Some(send) = self.send.as_mut() {
            send.send_data(Bytes::new(), true)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
        }
        Ok(())
    }

    /// Half-close the write side and drain remaining incoming bytes up to
    /// `drain_timeout` (default [`CLOSE_WRITE_DRAIN_TIMEOUT`] = 5s) before
    /// letting the stream drop.
    pub async fn close_write_and_drain(&mut self, drain_timeout: Duration) -> io::Result<()> {
        self.close_write()?;
        if let Some(recv) = self.recv.as_mut() {
            let _ = tokio::time::timeout(drain_timeout, async {
                while let Some(chunk) = recv.data().await {
                    let Ok(bytes) = chunk else {
                        break;
                    };
                    if !bytes.is_empty() {
                        let _ = recv.flow_control().release_capacity(bytes.len());
                    }
                }
            })
            .await;
        }
        Ok(())
    }

    pub fn into_parts(mut self) -> (RecvStream, SendStream<Bytes>) {
        self.write_closed = true;
        (
            self.recv.take().expect("H2StreamConn recv already taken"),
            self.send.take().expect("H2StreamConn send already taken"),
        )
    }
}

impl Drop for H2StreamConn {
    fn drop(&mut self) {
        if !self.write_closed {
            self.write_closed = true;
            if let Some(send) = self.send.as_mut() {
                let _ = send.send_data(Bytes::new(), true);
            }
        }
        // Dropping an open `RecvStream` before the peer sends END_STREAM causes
        // `h2` to emit `RST_STREAM(CANCEL)`, aborting any in-flight bytes we
        // just flushed. Drain it asynchronously up to `CLOSE_WRITE_DRAIN_TIMEOUT`.
        if let Some(mut recv) = self.recv.take() {
            if !recv.is_end_stream() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = tokio::time::timeout(CLOSE_WRITE_DRAIN_TIMEOUT, async {
                            while let Some(chunk) = recv.data().await {
                                let Ok(bytes) = chunk else {
                                    break;
                                };
                                if !bytes.is_empty() {
                                    let _ = recv.flow_control().release_capacity(bytes.len());
                                }
                            }
                        })
                        .await;
                    });
                }
            }
        }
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
            let Some(recv) = this.recv.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            match recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let _ = recv.flow_control().release_capacity(chunk.len());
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
        let Some(send) = this.send.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H2 send stream closed",
            )));
        };
        send.reserve_capacity(buf.len());
        match send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(buf.len());
                send.send_data(Bytes::copy_from_slice(&buf[..n]), false)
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn drop_sends_graceful_end_stream_without_close_write() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (got_tx, got_rx) = tokio::sync::oneshot::channel();

        let srv = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
            let mut got_tx = Some(got_tx);
            let mut handlers = Vec::new();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                let tx = got_tx.take();
                handlers.push(tokio::spawn(async move {
                    let _send = respond
                        .send_response(crate::server::connect_ok_response(), false)
                        .unwrap();
                    let mut recv = req.into_body();
                    let mut got = Vec::new();
                    while let Some(chunk) = recv.data().await {
                        let bytes = chunk.expect("expected clean END_STREAM on drop, got RST_STREAM");
                        let _ = recv.flow_control().release_capacity(bytes.len());
                        got.extend_from_slice(&bytes);
                    }
                    if let Some(tx) = tx {
                        let _ = tx.send(got);
                    }
                }));
            }
            for h in handlers {
                let _ = h.await;
            }
        });

        let client = crate::client::H2Client::connect(client_io).await.unwrap();
        let connected = client
            .open_connect("proxy:443", crate::ConnectRequest::tcp("dst:443"))
            .await
            .unwrap();
        let mut conn = connected.into_stream_conn();
        conn.write_all(b"graceful-drop").await.unwrap();
        // Drop directly without calling close_write() or shutdown().
        drop(conn);

        let received = tokio::time::timeout(Duration::from_secs(2), got_rx)
            .await
            .expect("server read timed out waiting for END_STREAM")
            .unwrap();
        assert_eq!(received, b"graceful-drop");
        client.close();
        let _ = srv.await;
    }
}
