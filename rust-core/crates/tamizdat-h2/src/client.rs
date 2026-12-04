//! HTTP/2 extended-CONNECT client built on `h2` with tuned 16 MiB / 4 MiB / 1 MiB
//! flow-control windows matching Go `h2transport.go`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use h2::client::{Builder, SendRequest};
use h2::{RecvStream, SendStream};
use http::{Request, StatusCode, Uri};
use tamizdat_core::MAX_COVER_CONFIG_BUNDLE_BYTES;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use crate::{
    check_connect_status, map_h2_error, run_read_idle_keepalive, ActivityTrackIo, ConnectRequest,
    H2StreamConn, H2TunnelError, CONFIG_AUTHORITY, DEFAULT_PING_TIMEOUT,
    DEFAULT_READ_IDLE_TIMEOUT, INITIAL_CONN_WINDOW_SIZE, INITIAL_STREAM_WINDOW_SIZE,
    MAX_FRAME_SIZE, PROTOCOL_CONFIG, PROTOCOL_HEADER,
};

/// The two halves of an established extended-CONNECT stream.
pub struct ConnectedStream {
    pub send: SendStream<Bytes>,
    pub recv: RecvStream,
    pub request: ConnectRequest,
}

impl ConnectedStream {
    /// Send one payload chunk as an HTTP/2 DATA frame.
    pub fn send_data(&mut self, data: Bytes, end_stream: bool) -> Result<(), H2TunnelError> {
        self.send.send_data(data, end_stream).map_err(map_h2_error)
    }

    /// Send a UDP datagram encoded in canonical length-prefixed wire format.
    pub fn send_udp_datagram(&mut self, payload: &[u8]) -> Result<(), H2TunnelError> {
        let frame = crate::encode_udp_frame(payload)?;
        self.send_data(frame, false)
    }

    /// Convert into an `AsyncRead + AsyncWrite` stream with `close_write` half-close.
    pub fn into_stream_conn(self) -> H2StreamConn {
        H2StreamConn::new(self.recv, self.send)
    }
}

/// Parsed response to a `tamizdat-config.invalid:443` bundle fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigBundleFetch {
    Ok {
        body: Bytes,
        etag: Option<String>,
        cache_control: Option<String>,
    },
    NotModified {
        etag: Option<String>,
    },
}

/// Flow-control, framing, and keepalive settings for [`H2Client`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2ClientConfig {
    /// Connection-level HTTP/2 initial receive window size (bytes).
    pub initial_connection_window_size: u32,
    /// Per-stream HTTP/2 initial receive window size (bytes).
    pub initial_stream_window_size: u32,
    /// Maximum HTTP/2 DATA frame payload size (bytes).
    pub max_frame_size: u32,
    /// Idle read duration after which an HTTP/2 PING keepalive is sent (`None` disables).
    pub read_idle_timeout: Option<Duration>,
    /// Maximum time to wait for a PONG reply before declaring the connection dead.
    pub ping_timeout: Duration,
}

impl Default for H2ClientConfig {
    fn default() -> Self {
        Self {
            initial_connection_window_size: INITIAL_CONN_WINDOW_SIZE,
            initial_stream_window_size: INITIAL_STREAM_WINDOW_SIZE,
            max_frame_size: MAX_FRAME_SIZE,
            read_idle_timeout: Some(DEFAULT_READ_IDLE_TIMEOUT),
            ping_timeout: DEFAULT_PING_TIMEOUT,
        }
    }
}

impl H2ClientConfig {
    /// Mobile / iOS NetworkExtension low-memory profile matching iOS `vendor-x-net`:
    /// 1 MiB connection window, 256 KiB per-stream window, 16 KiB max frame size.
    pub const fn low_memory() -> Self {
        Self {
            initial_connection_window_size: 1 << 20,
            initial_stream_window_size: 256 << 10,
            max_frame_size: 16 << 10,
            read_idle_timeout: Some(DEFAULT_READ_IDLE_TIMEOUT),
            ping_timeout: DEFAULT_PING_TIMEOUT,
        }
    }
}

struct DriverStateGuard {
    closed: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
}

impl Drop for DriverStateGuard {
    fn drop(&mut self) {
        self.draining.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
    }
}

/// An HTTP/2 client session backed by a spawned connection driver.
#[derive(Clone)]
pub struct H2Client {
    sender: SendRequest<Bytes>,
    closed: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    shutdown_tx: Arc<watch::Sender<bool>>,
}

impl H2Client {
    /// Perform the HTTP/2 client handshake over `io` with tuned desktop
    /// flow-control windows (`16 MiB` / `4 MiB` / `1 MiB`) and spawn its
    /// connection driver.
    pub async fn connect<T>(io: T) -> Result<Self, H2TunnelError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_with_config(io, H2ClientConfig::default()).await
    }

    /// Perform the HTTP/2 client handshake over `io` using caller-specified
    /// flow-control windows and keepalive settings (e.g. [`H2ClientConfig::low_memory`] for iOS NE).
    pub async fn connect_with_config<T>(
        io: T,
        config: H2ClientConfig,
    ) -> Result<Self, H2TunnelError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tracked_io, epoch, last_read_ms) = ActivityTrackIo::new(io);
        let (sender, mut connection) = Builder::new()
            .initial_connection_window_size(config.initial_connection_window_size)
            .initial_window_size(config.initial_stream_window_size)
            .max_frame_size(config.max_frame_size)
            .enable_push(false)
            .handshake(tracked_io)
            .await
            .map_err(map_h2_error)?;

        let ping_pong = connection.ping_pong();
        let closed = Arc::new(AtomicBool::new(false));
        let draining = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let guard = DriverStateGuard {
            closed: Arc::clone(&closed),
            draining: Arc::clone(&draining),
        };
        let idle_timeout = config.read_idle_timeout.filter(|d| !d.is_zero());
        let ping_timeout = config.ping_timeout;

        tokio::spawn(async move {
            let _guard = guard;
            tokio::pin!(connection);

            match (idle_timeout, ping_pong) {
                (Some(idle), Some(pp)) => {
                    let keepalive =
                        run_read_idle_keepalive(pp, epoch, last_read_ms, idle, ping_timeout);
                    tokio::pin!(keepalive);

                    tokio::select! {
                        _ = &mut connection => {}
                        _ = &mut keepalive => {
                            // Ping timed out or failed: drop `connection` to tear down TLS/TCP.
                        }
                        _ = wait_shutdown(&mut shutdown_rx) => {
                            // Explicit close(): drop `connection` to close underlying socket.
                        }
                    }
                }
                _ => {
                    tokio::select! {
                        _ = &mut connection => {}
                        _ = wait_shutdown(&mut shutdown_rx) => {}
                    }
                }
            }
        });

        Ok(Self {
            sender,
            closed,
            draining,
            shutdown_tx: Arc::new(shutdown_tx),
        })
    }

    /// Returns `true` once the underlying `h2::Connection` driver has exited
    /// (EOF, reset, GOAWAY-on-idle, PING timeout, protocol error, or explicit [`Self::close`]).
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Returns `true` if the connection has received `GOAWAY` or is closed.
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire) || self.closed.load(Ordering::Acquire)
    }

    /// Mark the client connection as draining so no new streams are routed to it.
    pub fn mark_draining(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// Actively terminate the spawned `h2::Connection` driver and close the
    /// underlying TLS/TCP transport.
    pub fn close(&self) {
        self.draining.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
    }

    fn handle_h2_error(&self, err: h2::Error) -> H2TunnelError {
        if err.is_go_away() {
            self.draining.store(true, Ordering::Release);
        }
        let mapped = map_h2_error(err);
        if matches!(mapped, H2TunnelError::ConnectionClosed(_)) {
            self.draining.store(true, Ordering::Release);
            self.closed.store(true, Ordering::Release);
        }
        mapped
    }

    /// Open a TCP or UDP extended-CONNECT tunnel stream.
    pub async fn open_connect(
        &self,
        server_authority: &str,
        connect: ConnectRequest,
    ) -> Result<ConnectedStream, H2TunnelError> {
        connect.validate()?;
        if self.is_closed() {
            return Err(H2TunnelError::ConnectionClosed(
                "H2 client connection closed".into(),
            ));
        }
        let request = build_connect_request(server_authority, &connect)?;
        let mut ready = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(|e| self.handle_h2_error(e))?;
        let (response_future, send) = ready
            .send_request(request, false)
            .map_err(|e| self.handle_h2_error(e))?;
        let response = response_future
            .await
            .map_err(|e| self.handle_h2_error(e))?;
        check_connect_status(response.status().as_u16())?;
        Ok(ConnectedStream {
            send,
            recv: response.into_body(),
            request: connect,
        })
    }

    /// Issue a raw config-bundle request (`GET` or `HEAD`) against `CONFIG_AUTHORITY`.
    pub async fn fetch_config_bundle(
        &self,
        head_only: bool,
        if_none_match: Option<&str>,
    ) -> Result<http::Response<RecvStream>, H2TunnelError> {
        if self.is_closed() {
            return Err(H2TunnelError::ConnectionClosed(
                "H2 client connection closed".into(),
            ));
        }
        let request = build_config_bundle_request(head_only, if_none_match)?;
        let mut ready = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(|e| self.handle_h2_error(e))?;
        let (response_future, _send) = ready
            .send_request(request, true)
            .map_err(|e| self.handle_h2_error(e))?;
        response_future.await.map_err(|e| self.handle_h2_error(e))
    }

    /// Fetch and read a config bundle (`200 OK` or `304 Not Modified`), capping
    /// the body at `MAX_COVER_CONFIG_BUNDLE_BYTES`.
    pub async fn fetch_config_bundle_parsed(
        &self,
        head_only: bool,
        if_none_match: Option<&str>,
    ) -> Result<ConfigBundleFetch, H2TunnelError> {
        let resp = self.fetch_config_bundle(head_only, if_none_match).await?;
        let status = resp.status();
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let cache_control = resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        if status == StatusCode::NOT_MODIFIED {
            return Ok(ConfigBundleFetch::NotModified { etag });
        }
        if status != StatusCode::OK {
            return Err(H2TunnelError::HttpStatus(status.as_u16()));
        }
        if head_only {
            return Ok(ConfigBundleFetch::Ok {
                body: Bytes::new(),
                etag,
                cache_control,
            });
        }
        let mut recv = resp.into_body();
        let mut buf = BytesMut::new();
        while let Some(chunk) = recv.data().await {
            let chunk = chunk.map_err(|e| self.handle_h2_error(e))?;
            let _ = recv.flow_control().release_capacity(chunk.len());
            if buf.len() + chunk.len() > MAX_COVER_CONFIG_BUNDLE_BYTES {
                return Err(H2TunnelError::Stream(format!(
                    "config bundle exceeds {MAX_COVER_CONFIG_BUNDLE_BYTES} bytes"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(ConfigBundleFetch::Ok {
            body: buf.freeze(),
            etag,
            cache_control,
        })
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    // Sender dropped only when all H2Client clones are gone; let `connection`
    // complete its own graceful idle drain rather than aborting active streams.
    std::future::pending::<()>().await;
}

/// Build the HTTP/2 CONNECT request matching Go `h2transport.go`.
pub fn build_connect_request(
    server_authority: &str,
    connect: &ConnectRequest,
) -> Result<Request<()>, H2TunnelError> {
    connect.validate()?;
    if server_authority.trim().is_empty() {
        return Err(H2TunnelError::InvalidAuthority);
    }
    let uri: Uri = format!("https://{}/", connect.authority)
        .parse()
        .map_err(|e: http::uri::InvalidUri| H2TunnelError::Stream(e.to_string()))?;

    let mut builder = Request::builder().method("CONNECT").uri(uri);
    if let Some(protocol) = connect.protocol {
        builder = builder.header(PROTOCOL_HEADER, protocol);
    }
    builder
        .body(())
        .map_err(|e| H2TunnelError::Stream(e.to_string()))
}

/// Build a config-bundle `GET`/`HEAD` request targeting `CONFIG_AUTHORITY`.
pub fn build_config_bundle_request(
    head_only: bool,
    if_none_match: Option<&str>,
) -> Result<Request<()>, H2TunnelError> {
    let method = if head_only { "HEAD" } else { "GET" };
    let uri: Uri = format!("https://{CONFIG_AUTHORITY}/")
        .parse()
        .map_err(|e: http::uri::InvalidUri| H2TunnelError::Stream(e.to_string()))?;
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(PROTOCOL_HEADER, PROTOCOL_CONFIG);
    if let Some(etag) = if_none_match.filter(|s| !s.is_empty()) {
        builder = builder.header("if-none-match", etag);
    }
    builder
        .body(())
        .map_err(|e| H2TunnelError::Stream(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_and_udp_connect_requests_match_go() {
        let tcp =
            build_connect_request("proxy.example:443", &ConnectRequest::tcp("target:443")).unwrap();
        assert_eq!(tcp.method(), "CONNECT");
        assert_eq!(tcp.uri().authority().unwrap().as_str(), "target:443");
        assert!(tcp.headers().get(PROTOCOL_HEADER).is_none());

        let udp =
            build_connect_request("proxy.example:443", &ConnectRequest::udp("1.2.3.4:53")).unwrap();
        assert_eq!(udp.uri().authority().unwrap().as_str(), "1.2.3.4:53");
        assert_eq!(udp.headers().get(PROTOCOL_HEADER).unwrap(), "udp/1");

        let cfg = build_config_bundle_request(true, Some("\"abc\"")).unwrap();
        assert_eq!(cfg.method(), "HEAD");
        assert_eq!(cfg.uri().authority().unwrap().as_str(), CONFIG_AUTHORITY);
        assert_eq!(cfg.headers().get("if-none-match").unwrap(), "\"abc\"");
    }

    #[test]
    fn h2_client_config_desktop_and_low_memory_profiles() {
        let def = H2ClientConfig::default();
        assert_eq!(def.initial_connection_window_size, 16 << 20);
        assert_eq!(def.initial_stream_window_size, 4 << 20);
        assert_eq!(def.max_frame_size, 1 << 20);

        let low = H2ClientConfig::low_memory();
        assert_eq!(low.initial_connection_window_size, 1 << 20);
        assert_eq!(low.initial_stream_window_size, 256 << 10);
        assert_eq!(low.max_frame_size, 16 << 10);
    }

    #[tokio::test]
    async fn connect_with_low_memory_config_handshakes_cleanly() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let mut h2 = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok((_req, mut respond))) = h2.accept().await {
                let mut send = respond
                    .send_response(crate::server::connect_ok_response(), false)
                    .unwrap();
                send.send_data(Bytes::from_static(b"ok"), true).unwrap();
            }
        });

        let client = H2Client::connect_with_config(client_io, H2ClientConfig::low_memory())
            .await
            .unwrap();
        let mut stream = client
            .open_connect("proxy:443", ConnectRequest::tcp("dst:443"))
            .await
            .unwrap();
        let chunk = stream.recv.data().await.unwrap().unwrap();
        assert_eq!(&chunk[..], b"ok");
        drop(stream);
        drop(client);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn driver_exit_marks_closed_and_explicit_close_tears_down_io() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let mut h2 = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok((_req, _respond))) = h2.accept().await {}
        });

        let client = H2Client::connect_with_config(
            client_io,
            H2ClientConfig {
                read_idle_timeout: None,
                ..H2ClientConfig::default()
            },
        )
        .await
        .unwrap();
        assert!(!client.is_closed());
        assert!(!client.is_draining());

        client.close();
        assert!(client.is_closed());
        assert!(client.is_draining());

        // Server accept loop must observe EOF promptly because underlying IO was dropped.
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("server did not observe client close")
            .unwrap();

        let err = client
            .open_connect("proxy:443", ConnectRequest::tcp("dst:443"))
            .await
            .err()
            .unwrap();
        assert!(err.is_outer_dead());
    }

    #[tokio::test]
    async fn client_read_idle_ping_timeout_kills_half_open_connection() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (handshake_done_tx, handshake_done_rx) = tokio::sync::oneshot::channel();
        // Complete H2 handshake then park the server connection without polling it,
        // simulating a half-open TCP peer that never replies to PING frames.
        let _parked_srv = tokio::spawn(async move {
            let h2_srv = h2::server::handshake(server_io).await.unwrap();
            let _ = handshake_done_tx.send(());
            std::future::pending::<()>().await;
            drop(h2_srv);
        });

        let client = H2Client::connect_with_config(
            client_io,
            H2ClientConfig {
                read_idle_timeout: Some(Duration::from_millis(40)),
                ping_timeout: Duration::from_millis(60),
                ..H2ClientConfig::default()
            },
        )
        .await
        .unwrap();
        let _ = handshake_done_rx.await;

        tokio::time::timeout(Duration::from_secs(2), async {
            while !client.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("read-idle PING timeout did not mark H2Client closed");
    }
}
