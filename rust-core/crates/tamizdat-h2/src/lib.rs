//! HTTP/2 extended-CONNECT tunnel, stream adapter, and UDP capsule framing
//! primitives.
//!
//! Wire contract matching Go `h2transport.go`, `streamconn.go`,
//! `udp_packetconn.go`, and `server.go`:
//! * Flow-control tuning: 16 MiB connection window, 4 MiB stream window, 1 MiB max frame.
//! * TCP: `CONNECT`, `:authority = destination` (optional `Samizdat-Protocol: tcp/1`).
//! * UDP: `CONNECT`, `:authority = destination`, `Samizdat-Protocol: udp/1`;
//!   body frames are `uint16 BE length || payload`.
//! * Config bundle: `GET` / `HEAD` / `CONNECT` with `:authority = tamizdat-config.invalid:443`
//!   (supports `304 Not Modified` and `402 Payment Required` on data-plane CONNECT).
//! * Reserved in-tunnel interceptors (e.g. `vks-creds.tamizdat.invalid:80`).

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
pub use tamizdat_core::protocol::{
    CONFIG_AUTHORITY, MAX_SAFE_UDP_PAYLOAD, MAX_UDP_DATAGRAM, PROTOCOL_CONFIG, PROTOCOL_HEADER,
    PROTOCOL_TCP, PROTOCOL_UDP, VKS_CREDS_AUTHORITY,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub mod client;
pub mod server;
pub mod streamconn;

pub use streamconn::{H2StreamConn, CLOSE_WRITE_DRAIN_TIMEOUT};

pub const CONNECT_METHOD: &str = "CONNECT";
/// Connection-level HTTP/2 initial receive window (16 MiB, Go OPT-1).
pub const INITIAL_CONN_WINDOW_SIZE: u32 = 16 << 20;
/// Per-stream HTTP/2 initial receive window (4 MiB, Go OPT-1).
pub const INITIAL_STREAM_WINDOW_SIZE: u32 = 4 << 20;
/// Maximum HTTP/2 DATA frame payload size (1 MiB, Go OPT-1).
pub const MAX_FRAME_SIZE: u32 = 1 << 20;
/// Default read-idle interval before issuing an HTTP/2 PING keepalive (matches Go `h2transport.go`).
pub const DEFAULT_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Default maximum wait for an HTTP/2 PONG reply before declaring the connection dead.
pub const DEFAULT_PING_TIMEOUT: Duration = Duration::from_secs(30);
/// Default grace timeout when waiting for in-flight server stream tasks on connection close.
pub const DEFAULT_SERVER_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum H2TunnelError {
    #[error("CONNECT authority is empty")]
    InvalidAuthority,
    #[error("unsupported Samizdat-Protocol value: {0}")]
    UnsupportedProtocol(String),
    #[error("UDP datagram too large: {0} bytes (limit {MAX_SAFE_UDP_PAYLOAD})")]
    DatagramTooLarge(usize),
    #[error("service suspended for this account (HTTP 402)")]
    PaymentRequired,
    #[error("HTTP/2 CONNECT returned status {0}")]
    ConnectRejected(u16),
    #[error("HTTP/2 stream closed before CONNECT completed")]
    StreamClosed,
    #[error("HTTP/2 connection received GOAWAY: {0}")]
    GoAway(String),
    #[error("HTTP/2 connection closed: {0}")]
    ConnectionClosed(String),
    #[error("HTTP/2 stream error: {0}")]
    Stream(String),
    #[error("HTTP status {0}")]
    HttpStatus(u16),
}

impl H2TunnelError {
    /// Returns `true` if this error indicates the underlying HTTP/2 connection
    /// can no longer accept new streams (GOAWAY, transport I/O death, stream ID
    /// overflow, ping timeout, or closed driver).
    pub fn is_outer_dead(&self) -> bool {
        match self {
            Self::StreamClosed | Self::GoAway(_) | Self::ConnectionClosed(_) => true,
            Self::Stream(msg) => is_outer_dead_message(msg),
            _ => false,
        }
    }

    /// Returns `true` if this error represents an HTTP/2 GOAWAY frame.
    pub fn is_go_away(&self) -> bool {
        matches!(self, Self::GoAway(_))
    }
}

/// Classify a structured `h2::Error` into an [`H2TunnelError`], preserving
/// connection-level death (`GOAWAY`, underlying I/O failure, protocol/library
/// connection errors, stream-ID overflow) distinct from single-stream resets.
pub fn map_h2_error(err: h2::Error) -> H2TunnelError {
    if err.is_go_away() {
        return H2TunnelError::GoAway(err.to_string());
    }
    if let Some(io_err) = err.get_io() {
        let _ = io_err.kind();
        return H2TunnelError::ConnectionClosed(err.to_string());
    }
    if err.is_reset() {
        return H2TunnelError::Stream(err.to_string());
    }
    let msg = err.to_string();
    if err.is_library() || is_outer_dead_message(&msg) {
        return H2TunnelError::ConnectionClosed(msg);
    }
    H2TunnelError::Stream(msg)
}

/// Substring classifier for `h2 0.4` / `std::io::Error` connection-death messages.
pub fn is_outer_dead_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("connection error")
        || lower.contains("unexpected end of file")
        || lower.contains("timed out")
        || lower.contains("connection aborted")
        || lower.contains("stream id overflowed")
        || lower.contains("goaway")
        || lower.contains("closed")
        || lower.contains("eof")
        || lower.contains("broken pipe")
        || lower.contains("connection reset")
}

/// Transparent `AsyncRead + AsyncWrite` wrapper recording monotonic read
/// activity timestamps for read-idle HTTP/2 PING keepalive loops.
pub(crate) struct ActivityTrackIo<T> {
    inner: T,
    epoch: Instant,
    last_read_ms: Arc<AtomicU64>,
}

impl<T> ActivityTrackIo<T> {
    pub(crate) fn new(inner: T) -> (Self, Instant, Arc<AtomicU64>) {
        let epoch = Instant::now();
        let last_read_ms = Arc::new(AtomicU64::new(0));
        let tracker = Self {
            inner,
            epoch,
            last_read_ms: Arc::clone(&last_read_ms),
        };
        (tracker, epoch, last_read_ms)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityTrackIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            let ms = Instant::now()
                .saturating_duration_since(this.epoch)
                .as_millis() as u64;
            this.last_read_ms.store(ms, Ordering::Relaxed);
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityTrackIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Shared read-idle HTTP/2 PING/PONG keepalive loop. Resolves only when a PING
/// fails or times out (indicating a dead peer/half-open socket).
pub(crate) async fn run_read_idle_keepalive(
    mut ping_pong: h2::PingPong,
    epoch: Instant,
    last_read_ms: Arc<AtomicU64>,
    read_idle_timeout: Duration,
    ping_timeout: Duration,
) {
    let idle_ms = read_idle_timeout.as_millis().max(1) as u64;
    let effective_ping_timeout = if ping_timeout.is_zero() {
        DEFAULT_PING_TIMEOUT
    } else {
        ping_timeout
    };

    loop {
        let now_ms = Instant::now().saturating_duration_since(epoch).as_millis() as u64;
        let last_ms = last_read_ms.load(Ordering::Relaxed);
        let elapsed_ms = now_ms.saturating_sub(last_ms);
        if elapsed_ms < idle_ms {
            let wait_ms = (idle_ms - elapsed_ms).max(1);
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            continue;
        }

        match tokio::time::timeout(effective_ping_timeout, ping_pong.ping(h2::Ping::opaque())).await
        {
            Ok(Ok(_pong)) => {
                let ack_ms = Instant::now().saturating_duration_since(epoch).as_millis() as u64;
                last_read_ms.store(ack_ms, Ordering::Relaxed);
            }
            Ok(Err(_)) | Err(_) => return,
        }
    }
}

/// Request metadata shared by TCP and UDP CONNECT streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRequest {
    /// HTTP/2 `:authority` (destination `host:port`).
    pub authority: String,
    /// `None` (or `Some("tcp/1")`) for TCP, `Some("udp/1")` for UDP.
    pub protocol: Option<&'static str>,
}

impl ConnectRequest {
    pub fn tcp(authority: impl Into<String>) -> Self {
        Self {
            authority: authority.into(),
            protocol: None,
        }
    }

    pub fn udp(authority: impl Into<String>) -> Self {
        Self {
            authority: authority.into(),
            protocol: Some(PROTOCOL_UDP),
        }
    }

    pub fn is_udp(&self) -> bool {
        self.protocol == Some(PROTOCOL_UDP)
    }

    pub fn validate(&self) -> Result<(), H2TunnelError> {
        if self.authority.trim().is_empty() {
            return Err(H2TunnelError::InvalidAuthority);
        }
        if let Some(protocol) = self.protocol {
            if protocol != PROTOCOL_TCP && protocol != PROTOCOL_UDP {
                return Err(H2TunnelError::UnsupportedProtocol(protocol.to_owned()));
            }
        }
        Ok(())
    }
}

/// Encode one UDP datagram capsule (`uint16 BE length || payload`).
pub fn encode_udp_frame(payload: &[u8]) -> Result<Bytes, H2TunnelError> {
    if payload.len() > MAX_SAFE_UDP_PAYLOAD {
        return Err(H2TunnelError::DatagramTooLarge(payload.len()));
    }
    let mut out = BytesMut::with_capacity(2 + payload.len());
    out.put_u16(payload.len() as u16);
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

/// Encode multiple UDP datagram capsules into a single contiguous buffer.
pub fn encode_udp_frames<'a>(
    payloads: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Bytes, H2TunnelError> {
    let mut out = BytesMut::new();
    for payload in payloads {
        let frame = encode_udp_frame(payload)?;
        out.extend_from_slice(&frame);
    }
    Ok(out.freeze())
}

/// Incremental decoder for UDP capsule framing (`uint16 BE length || payload`).
#[derive(Debug, Default, Clone)]
pub struct UdpFrameDecoder {
    buf: BytesMut,
    expected: Option<usize>,
}

impl UdpFrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed raw H2 DATA bytes and return all complete datagrams.
    pub fn push(&mut self, input: &[u8]) -> Result<Vec<Bytes>, H2TunnelError> {
        self.buf.extend_from_slice(input);
        let mut out = Vec::new();
        loop {
            let expected = match self.expected {
                Some(n) => n,
                None => {
                    if self.buf.len() < 2 {
                        break;
                    }
                    let n = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
                    self.buf.advance(2);
                    self.expected = Some(n);
                    n
                }
            };
            if self.buf.len() < expected {
                break;
            }
            let frame = self.buf.split_to(expected).freeze();
            self.expected = None;
            out.push(frame);
        }
        Ok(out)
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    pub fn pending_payload_len(&self) -> Option<usize> {
        self.expected
    }
}

/// Thin validated ownership wrapper for an established tunnel stream.
pub struct H2Tunnel<S> {
    pub stream: S,
    pub request: ConnectRequest,
}

impl<S> H2Tunnel<S> {
    pub fn new(stream: S, request: ConnectRequest) -> Result<Self, H2TunnelError> {
        request.validate()?;
        Ok(Self { stream, request })
    }

    pub fn is_udp(&self) -> bool {
        self.request.is_udp()
    }
}

impl<S: fmt::Debug> fmt::Debug for H2Tunnel<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H2Tunnel")
            .field("stream", &self.stream)
            .field("request", &self.request)
            .finish()
    }
}

/// Validate an HTTP/2 CONNECT response status (200 OK; 402 maps to `PaymentRequired`).
pub fn check_connect_status(status: u16) -> Result<(), H2TunnelError> {
    match status {
        200 => Ok(()),
        402 => Err(H2TunnelError::PaymentRequired),
        other => Err(H2TunnelError::ConnectRejected(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::Arc;
    use tamizdat_core::{AsyncStream, InTunnelInterceptor};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct MockVksCredsInterceptor;

    #[async_trait]
    impl InTunnelInterceptor for MockVksCredsInterceptor {
        fn matches_authority(&self, authority: &str) -> bool {
            authority.eq_ignore_ascii_case(VKS_CREDS_AUTHORITY)
        }

        async fn serve(&self, mut stream: Box<dyn AsyncStream>) -> std::io::Result<()> {
            let mut req = [0u8; 64];
            let n = stream.read(&mut req).await?;
            assert!(std::str::from_utf8(&req[..n])
                .unwrap()
                .starts_with("POST /creds/mts"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    #[test]
    fn connect_metadata_and_validation() {
        let tcp = ConnectRequest::tcp("example.org:443");
        assert!(!tcp.is_udp());
        assert!(tcp.validate().is_ok());

        let udp = ConnectRequest::udp("1.2.3.4:53");
        assert!(udp.is_udp());
        assert!(udp.validate().is_ok());

        assert_eq!(
            ConnectRequest::tcp(" ").validate(),
            Err(H2TunnelError::InvalidAuthority)
        );
        assert_eq!(
            check_connect_status(402),
            Err(H2TunnelError::PaymentRequired)
        );
    }

    #[test]
    fn udp_framing_roundtrip_and_split_boundaries() {
        let frame = encode_udp_frame(b"hello").unwrap();
        assert_eq!(&frame[..], b"\x00\x05hello");

        let mut d = UdpFrameDecoder::new();
        assert!(d.push(&frame[..1]).unwrap().is_empty());
        assert!(d.push(&frame[1..3]).unwrap().is_empty());
        assert_eq!(d.pending_payload_len(), Some(5));
        assert_eq!(
            d.push(&frame[3..]).unwrap(),
            vec![Bytes::from_static(b"hello")]
        );
        assert_eq!(d.buffered_len(), 0);

        let multi = encode_udp_frames([b"a".as_slice(), b"bc".as_slice(), b"".as_slice()]).unwrap();
        assert_eq!(
            d.push(&multi).unwrap(),
            vec![
                Bytes::from_static(b"a"),
                Bytes::from_static(b"bc"),
                Bytes::new()
            ]
        );
    }

    #[test]
    fn oversized_datagram_rejected() {
        assert_eq!(
            encode_udp_frame(&vec![0; MAX_SAFE_UDP_PAYLOAD + 1]),
            Err(H2TunnelError::DatagramTooLarge(MAX_SAFE_UDP_PAYLOAD + 1))
        );
    }

    #[tokio::test]
    async fn duplex_tcp_udp_config_304_402_and_interceptor() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let interceptor: Arc<dyn InTunnelInterceptor> = Arc::new(MockVksCredsInterceptor);

        let srv = tokio::spawn({
            let interceptor = interceptor.clone();
            async move {
                server::serve(server_io, move |req, mut respond| {
                    let interceptor = interceptor.clone();
                    async move {
                        match server::classify_request(&req)? {
                            server::ServerRequest::Tcp { authority }
                                if interceptor.matches_authority(&authority) =>
                            {
                                server::serve_intercepted_connect(
                                    interceptor.as_ref(),
                                    req,
                                    respond,
                                )
                                .await?;
                            }
                            server::ServerRequest::Tcp { authority }
                                if authority == "blocked.example:443" =>
                            {
                                server::send_data_plane_blocked(respond)?;
                            }
                            server::ServerRequest::Tcp { authority } => {
                                assert_eq!(authority, "echo.internal:443");
                                let send = respond
                                    .send_response(server::connect_ok_response(), false)
                                    .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                let mut conn = H2StreamConn::new(req.into_body(), send);
                                let mut buf = Vec::new();
                                conn.read_to_end(&mut buf).await.unwrap();
                                conn.write_all(&buf).await.unwrap();
                                conn.close_write().unwrap();
                            }
                            server::ServerRequest::Udp { authority } => {
                                assert_eq!(authority, "8.8.8.8:53");
                                let mut send = respond
                                    .send_response(server::connect_ok_response(), false)
                                    .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                let mut recv = req.into_body();
                                let mut dec = UdpFrameDecoder::new();
                                if let Some(chunk) = recv.data().await {
                                    let bytes =
                                        chunk.map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                    assert_eq!(
                                        dec.push(&bytes)?,
                                        vec![Bytes::from_static(b"ping")]
                                    );
                                    send.send_data(encode_udp_frame(b"pong")?, true)
                                        .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                }
                            }
                            server::ServerRequest::ConfigBundle { .. } => {
                                let inm = req
                                    .headers()
                                    .get("if-none-match")
                                    .and_then(|v| v.to_str().ok());
                                if inm == Some("\"v1-etag\"") {
                                    respond
                                        .send_response(
                                            server::not_modified_response(Some("\"v1-etag\"")),
                                            true,
                                        )
                                        .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                } else {
                                    let mut send = respond
                                        .send_response(
                                            server::config_bundle_response(
                                                Some("\"v1-etag\""),
                                                Some(3600),
                                            ),
                                            false,
                                        )
                                        .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                    send.send_data(Bytes::from_static(br#"{"version":1}"#), true)
                                        .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                }
                            }
                        }
                        Ok(())
                    }
                })
                .await
            }
        });

        let h2_client = client::H2Client::connect(client_io).await.unwrap();

        // 1. TCP CONNECT with half-close (`H2StreamConn::close_write`).
        let tcp = h2_client
            .open_connect("proxy:443", ConnectRequest::tcp("echo.internal:443"))
            .await
            .unwrap();
        let mut tcp_conn = tcp.into_stream_conn();
        tcp_conn.write_all(b"hello-h2").await.unwrap();
        tcp_conn.close_write().unwrap();
        let mut echoed = Vec::new();
        tcp_conn.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"hello-h2");
        drop(tcp_conn);

        // 2. UDP CONNECT roundtrip.
        let mut udp = h2_client
            .open_connect("proxy:443", ConnectRequest::udp("8.8.8.8:53"))
            .await
            .unwrap();
        udp.send_udp_datagram(b"ping").unwrap();
        udp.send_data(Bytes::new(), true).unwrap();
        let raw = udp.recv.data().await.unwrap().unwrap();
        let mut dec = UdpFrameDecoder::new();
        assert_eq!(dec.push(&raw).unwrap(), vec![Bytes::from_static(b"pong")]);
        drop(udp);

        // 3. Config bundle 200 + 304 Not Modified.
        let first = h2_client
            .fetch_config_bundle_parsed(false, None)
            .await
            .unwrap();
        assert_eq!(
            first,
            client::ConfigBundleFetch::Ok {
                body: Bytes::from_static(br#"{"version":1}"#),
                etag: Some("\"v1-etag\"".into()),
                cache_control: Some("max-age=3600".into()),
            }
        );
        let second = h2_client
            .fetch_config_bundle_parsed(false, Some("\"v1-etag\""))
            .await
            .unwrap();
        assert_eq!(
            second,
            client::ConfigBundleFetch::NotModified {
                etag: Some("\"v1-etag\"".into()),
            }
        );

        // 4. DataPlaneBlocked -> HTTP 402.
        let err = h2_client
            .open_connect("proxy:443", ConnectRequest::tcp("blocked.example:443"))
            .await
            .err()
            .unwrap();
        assert_eq!(err, H2TunnelError::PaymentRequired);

        // 5. Reserved in-tunnel interceptor (`vks-creds.tamizdat.invalid:80`).
        let intercepted = h2_client
            .open_connect("proxy:443", ConnectRequest::tcp(VKS_CREDS_AUTHORITY))
            .await
            .unwrap();
        let mut ic = intercepted.into_stream_conn();
        ic.write_all(b"POST /creds/mts HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        ic.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8(resp).unwrap().contains("{\"ok\":true}"));
        drop(ic);

        drop(h2_client);
        srv.await.unwrap().unwrap();
    }
}
