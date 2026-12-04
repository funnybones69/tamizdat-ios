//! Geneva-inspired ClientHello TCP fragmentation — port of Go `fragmenter.go`.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::geneva::{GenevaBandit, Strategy};
use super::sni::find_sni_split_point;
use super::{random_duration, random_int};

/// Minimum ClientHello payload length required before applying fragmentation
/// (Go `fragmenter.go` MED-8 gate).
pub const MIN_FRAGMENT_LEN: usize = 51;

/// Configuration for ClientHello first-write segmentation.
#[derive(Debug, Clone)]
pub struct FragmenterConfig {
    pub enabled: bool,
    pub min_delay: Duration,
    pub max_delay: Duration,
    pub strategy: Option<Strategy>,
}

impl Default for FragmenterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(20),
            strategy: None,
        }
    }
}

/// Plan the TCP write segments for an initial ClientHello payload.
///
/// When `strategy` is `Some(s)`, delegates directly to [`Strategy::split`].
/// Otherwise mirrors Go's legacy 2-or-3-segment SNI split (SNI boundary plus
/// an optional second random split in the tail).
pub fn plan_client_hello_segments(data: &[u8], strategy: Option<Strategy>) -> Vec<&[u8]> {
    if data.len() < 40 {
        return vec![data];
    }
    if let Some(s) = strategy {
        return s.split(data);
    }
    let split_point = match find_sni_split_point(data) {
        Some(sp) if sp > 0 && sp < data.len() => sp,
        _ => random_int(20, (data.len() / 2).max(21)),
    };
    if split_point + 10 < data.len() {
        let second = random_int(split_point + 1, data.len());
        vec![
            &data[..split_point],
            &data[split_point..second],
            &data[second..],
        ]
    } else {
        vec![&data[..split_point], &data[split_point..]]
    }
}

/// Write a ClientHello record across fragmented writes with randomized
/// inter-segment delays (`min_delay..max_delay`), returning total bytes written.
pub async fn write_fragmented_client_hello<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    cfg: &FragmenterConfig,
) -> io::Result<usize> {
    if !cfg.enabled || data.len() < MIN_FRAGMENT_LEN {
        writer.write_all(data).await?;
        writer.flush().await?;
        return Ok(data.len());
    }
    let segs = plan_client_hello_segments(data, cfg.strategy);
    let mut total = 0usize;
    for (idx, seg) in segs.into_iter().enumerate() {
        if idx > 0 && cfg.max_delay > Duration::ZERO {
            tokio::time::sleep(random_duration(cfg.min_delay, cfg.max_delay)).await;
        }
        writer.write_all(seg).await?;
        writer.flush().await?;
        total += seg.len();
    }
    Ok(total)
}

/// Async stream wrapper mirroring Go `Fragmenter`: intercepts the first
/// `poll_write` (TLS ClientHello) and emits pre-planned segments with no extra
/// copies after fragmentation completes. Also retains bandit context for
/// [`ClientHelloFragmenter::report_outcome`].
pub struct ClientHelloFragmenter<S> {
    inner: S,
    cfg: FragmenterConfig,
    first_write: bool,
    pending_segments: Vec<Vec<u8>>,
    delay: Option<Pin<Box<tokio::time::Sleep>>>,
    bandit: Option<(Arc<GenevaBandit>, String, Strategy)>,
}

impl<S> ClientHelloFragmenter<S> {
    pub fn new(inner: S, enabled: bool) -> Self {
        Self {
            inner,
            cfg: FragmenterConfig {
                enabled,
                ..FragmenterConfig::default()
            },
            first_write: true,
            pending_segments: Vec::new(),
            delay: None,
            bandit: None,
        }
    }

    pub fn with_bandit(
        inner: S,
        enabled: bool,
        bandit: Arc<GenevaBandit>,
        server_addr: impl Into<String>,
        explicit_strategy: Option<Strategy>,
    ) -> Self {
        let server_addr = server_addr.into();
        let strategy = explicit_strategy.unwrap_or_else(|| bandit.pick(&server_addr));
        Self {
            inner,
            cfg: FragmenterConfig {
                enabled,
                strategy: Some(strategy),
                ..FragmenterConfig::default()
            },
            first_write: true,
            pending_segments: Vec::new(),
            delay: None,
            bandit: Some((bandit, server_addr, strategy)),
        }
    }

    pub fn strategy(&self) -> Option<Strategy> {
        self.cfg.strategy
    }

    pub fn report_outcome(&self, won: bool) {
        if let Some((bandit, server, strategy)) = &self.bandit {
            bandit.report_outcome(server, *strategy, won);
        }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientHelloFragmenter<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Drain any remaining ClientHello segments before blocking on reads:
        // TLS engines (e.g. tokio-rustls) issue poll_write(ClientHello) and
        // immediately transition to poll_read(ServerHello) without poll_flush.
        if poll_drain_pending(this, cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientHelloFragmenter<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.first_write {
            this.first_write = false;
            if this.cfg.enabled && buf.len() >= MIN_FRAGMENT_LEN {
                let segs = plan_client_hello_segments(buf, this.cfg.strategy);
                if segs.len() > 1 {
                    let first = segs[0];
                    match Pin::new(&mut this.inner).poll_write(cx, first) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "write zero on initial ClientHello segment",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            if n < first.len() {
                                this.pending_segments.push(first[n..].to_vec());
                            }
                            for seg in &segs[1..] {
                                this.pending_segments.push((*seg).to_vec());
                            }
                            if this.cfg.max_delay > Duration::ZERO {
                                let d = random_duration(this.cfg.min_delay, this.cfg.max_delay);
                                this.delay = Some(Box::pin(tokio::time::sleep(d)));
                            }
                            return Poll::Ready(Ok(buf.len()));
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {
                            this.first_write = true;
                            return Poll::Pending;
                        }
                    }
                }
            }
        }

        if poll_drain_pending(this, cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if poll_drain_pending(this, cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if poll_drain_pending(this, cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn poll_drain_pending<S: AsyncWrite + Unpin>(
    this: &mut ClientHelloFragmenter<S>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while !this.pending_segments.is_empty() {
        if let Some(sleep) = this.delay.as_mut() {
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.delay = None;
        }
        let seg = &this.pending_segments[0];
        match Pin::new(&mut this.inner).poll_write(cx, seg) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero during ClientHello fragmentation",
                )));
            }
            Poll::Ready(Ok(n)) => {
                if n >= this.pending_segments[0].len() {
                    this.pending_segments.remove(0);
                    if !this.pending_segments.is_empty() && this.cfg.max_delay > Duration::ZERO {
                        let d = random_duration(this.cfg.min_delay, this.cfg.max_delay);
                        this.delay = Some(Box::pin(tokio::time::sleep(d)));
                    }
                } else {
                    this.pending_segments[0].drain(..n);
                }
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Ready(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn plan_segments_preserves_full_payload() {
        let payload: Vec<u8> = (0..120).map(|i| i as u8).collect();
        for strategy in [None, Some(Strategy::Midpoint), Some(Strategy::FirstByte)] {
            let segs = plan_client_hello_segments(&payload, strategy);
            assert!(segs.len() >= 2);
            let joined: Vec<u8> = segs.into_iter().flatten().copied().collect();
            assert_eq!(joined, payload);
        }
    }

    #[tokio::test]
    async fn async_fragmenter_delivers_all_bytes_and_reports_bandit() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let bandit = Arc::new(GenevaBandit::greedy());
        let mut frag = ClientHelloFragmenter::with_bandit(
            client_io,
            true,
            bandit.clone(),
            "srv:443",
            Some(Strategy::HeaderThenBody),
        );
        frag.cfg.min_delay = Duration::ZERO;
        frag.cfg.max_delay = Duration::ZERO;

        let payload: Vec<u8> = (0u8..80).collect();
        frag.write_all(&payload).await.unwrap();
        frag.flush().await.unwrap();
        frag.report_outcome(true);
        drop(frag);

        let mut got = Vec::new();
        server_io.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, payload);
        assert_eq!(bandit.pick("srv:443"), Strategy::HeaderThenBody);
    }

    #[tokio::test]
    async fn poll_read_drains_pending_segments_without_explicit_flush() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let mut frag = ClientHelloFragmenter::new(client_io, true);
        frag.cfg.strategy = Some(Strategy::HeaderThenBody);
        frag.cfg.min_delay = Duration::from_millis(1);
        frag.cfg.max_delay = Duration::from_millis(3);

        let payload: Vec<u8> = (0u8..80).collect();
        let expected = payload.clone();
        let srv = tokio::spawn(async move {
            let mut got = vec![0u8; expected.len()];
            server_io.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected);
            server_io.write_all(b"server-hello").await.unwrap();
        });

        // Write ClientHello WITHOUT calling flush(), then immediately read ServerHello.
        frag.write_all(&payload).await.unwrap();
        let mut reply = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(2), frag.read_exact(&mut reply))
            .await
            .expect("poll_read must drain remaining ClientHello segments instead of deadlocking")
            .unwrap();
        assert_eq!(&reply, b"server-hello");
        srv.await.unwrap();
    }
}
