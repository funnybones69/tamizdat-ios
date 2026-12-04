//! HTTP/2 extended-CONNECT server dispatcher — port of Go `serveH2` with tuned
//! 16 MiB / 4 MiB / 1 MiB windows, `config/1` (`304`/`200`), `402` DataPlaneBlocked,
//! and `InTunnelInterceptor` dispatch (`vks-creds.tamizdat.invalid:80`).

use std::future::Future;
use std::time::Duration;

use bytes::Bytes;
use h2::server::{Builder, SendResponse};
use h2::{RecvStream, SendStream};
use http::{Request, Response, StatusCode};
use tamizdat_core::protocol::MAX_STREAMS;
use tamizdat_core::InTunnelInterceptor;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;

use crate::{
    map_h2_error, run_read_idle_keepalive, ActivityTrackIo, H2StreamConn, H2TunnelError,
    CONFIG_AUTHORITY, DEFAULT_PING_TIMEOUT, DEFAULT_READ_IDLE_TIMEOUT,
    DEFAULT_SERVER_SHUTDOWN_GRACE, INITIAL_CONN_WINDOW_SIZE, INITIAL_STREAM_WINDOW_SIZE,
    MAX_FRAME_SIZE, PROTOCOL_HEADER, PROTOCOL_TCP, PROTOCOL_UDP,
};

/// Classified incoming HTTP/2 request matching Go `serveH2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerRequest {
    ConfigBundle { head_only: bool },
    Tcp { authority: String },
    Udp { authority: String },
}

/// Classify an incoming `h2` request without consuming its stream body.
pub fn classify_request(req: &Request<RecvStream>) -> Result<ServerRequest, H2TunnelError> {
    let authority = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .unwrap_or("");
    let protocol = req
        .headers()
        .get(PROTOCOL_HEADER)
        .and_then(|v| v.to_str().ok());
    classify_metadata(req.method().as_str(), authority, protocol)
}

/// Pure metadata classifier matching Go `serveH2` + `serveConfigBundle`.
pub fn classify_metadata(
    method: &str,
    authority: &str,
    protocol: Option<&str>,
) -> Result<ServerRequest, H2TunnelError> {
    if authority == CONFIG_AUTHORITY {
        return match method {
            "GET" | "CONNECT" => Ok(ServerRequest::ConfigBundle { head_only: false }),
            "HEAD" => Ok(ServerRequest::ConfigBundle { head_only: true }),
            _ => Err(H2TunnelError::HttpStatus(
                StatusCode::METHOD_NOT_ALLOWED.as_u16(),
            )),
        };
    }
    if method != "CONNECT" {
        return Err(H2TunnelError::HttpStatus(
            StatusCode::METHOD_NOT_ALLOWED.as_u16(),
        ));
    }
    if authority.is_empty() {
        return Err(H2TunnelError::HttpStatus(StatusCode::BAD_REQUEST.as_u16()));
    }
    match protocol {
        None | Some("") | Some(PROTOCOL_TCP) => Ok(ServerRequest::Tcp {
            authority: authority.to_owned(),
        }),
        Some(PROTOCOL_UDP) => Ok(ServerRequest::Udp {
            authority: authority.to_owned(),
        }),
        Some(_) => Err(H2TunnelError::HttpStatus(StatusCode::BAD_REQUEST.as_u16())),
    }
}

/// 200 OK response emitted before starting stream bridging.
pub fn connect_ok_response() -> Response<()> {
    Response::builder()
        .status(StatusCode::OK)
        .body(())
        .expect("valid response")
}

/// Error status response for a rejected stream request.
pub fn error_response(status: StatusCode) -> Response<()> {
    Response::builder()
        .status(status)
        .body(())
        .expect("valid response")
}

/// `200 OK` JSON response headers for `tamizdat-config.invalid:443`.
pub fn config_bundle_response(etag: Option<&str>, ttl_seconds: Option<i64>) -> Response<()> {
    let mut b = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json");
    if let Some(tag) = etag.filter(|s| !s.is_empty()) {
        b = b.header("etag", tag);
    }
    if let Some(ttl) = ttl_seconds.filter(|&t| t > 0) {
        b = b.header("cache-control", format!("max-age={ttl}"));
    }
    b.body(()).expect("valid response")
}

/// `304 Not Modified` response for `If-None-Match` hits on `config/1`.
pub fn not_modified_response(etag: Option<&str>) -> Response<()> {
    let mut b = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header("content-type", "application/json");
    if let Some(tag) = etag.filter(|s| !s.is_empty()) {
        b = b.header("etag", tag);
    }
    b.body(()).expect("valid response")
}

/// Send `402 Payment Required` for `DataPlaneBlocked` (over-quota/expired) users.
pub fn send_data_plane_blocked(mut respond: SendResponse<Bytes>) -> Result<(), H2TunnelError> {
    let resp = Response::builder()
        .status(StatusCode::PAYMENT_REQUIRED)
        .header("content-type", "text/plain; charset=utf-8")
        .body(())
        .expect("valid response");
    let mut send = respond
        .send_response(resp, false)
        .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
    send.send_data(
        Bytes::from_static(b"service suspended for this account\n"),
        true,
    )
    .map_err(|e| H2TunnelError::Stream(e.to_string()))
}

/// Accept a CONNECT stream with `200 OK` and hand it to an [`InTunnelInterceptor`]
/// (e.g. `vks-creds.tamizdat.invalid:80`).
pub async fn serve_intercepted_connect(
    interceptor: &dyn InTunnelInterceptor,
    req: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
) -> Result<(), H2TunnelError> {
    let send = respond
        .send_response(connect_ok_response(), false)
        .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
    let stream = Box::new(H2StreamConn::new(req.into_body(), send));
    interceptor
        .serve(stream)
        .await
        .map_err(|e| H2TunnelError::Stream(e.to_string()))
}

/// A successfully accepted server-side CONNECT stream.
pub struct AcceptedStream {
    pub recv: RecvStream,
    pub send: SendStream<Bytes>,
    pub request: ServerRequest,
}

/// Server-side HTTP/2 flow-control, keepalive, and teardown settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2ServerConfig {
    pub max_concurrent_streams: u32,
    pub initial_connection_window_size: u32,
    pub initial_stream_window_size: u32,
    pub max_frame_size: u32,
    /// Idle read duration before sending a server-to-client HTTP/2 PING (`None` disables).
    pub read_idle_timeout: Option<Duration>,
    /// Maximum wait for a client PONG reply before closing the connection.
    pub ping_timeout: Duration,
    /// Grace window to await in-flight stream handler tasks on connection close before aborting them.
    pub shutdown_grace_timeout: Duration,
}

impl Default for H2ServerConfig {
    fn default() -> Self {
        Self {
            max_concurrent_streams: MAX_STREAMS,
            initial_connection_window_size: INITIAL_CONN_WINDOW_SIZE,
            initial_stream_window_size: INITIAL_STREAM_WINDOW_SIZE,
            max_frame_size: MAX_FRAME_SIZE,
            read_idle_timeout: Some(DEFAULT_READ_IDLE_TIMEOUT),
            ping_timeout: DEFAULT_PING_TIMEOUT,
            shutdown_grace_timeout: DEFAULT_SERVER_SHUTDOWN_GRACE,
        }
    }
}

/// Perform one server HTTP/2 handshake with Go-matched flow-control windows and
/// default `MAX_STREAMS`, dispatching each stream in a bounded `JoinSet`.
pub async fn serve<T, F, Fut>(io: T, handler: F) -> Result<(), H2TunnelError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request<RecvStream>, SendResponse<Bytes>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<(), H2TunnelError>> + Send + 'static,
{
    serve_with_config(io, H2ServerConfig::default(), handler).await
}

/// Same as [`serve`] with an explicit `max_concurrent_streams` limit.
pub async fn serve_with_max_streams<T, F, Fut>(
    io: T,
    max_concurrent_streams: u32,
    handler: F,
) -> Result<(), H2TunnelError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request<RecvStream>, SendResponse<Bytes>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<(), H2TunnelError>> + Send + 'static,
{
    serve_with_config(
        io,
        H2ServerConfig {
            max_concurrent_streams,
            ..H2ServerConfig::default()
        },
        handler,
    )
    .await
}

/// Server HTTP/2 loop with configurable flow-control windows, read-idle PING
/// keepalive, and bounded stream-task teardown on connection close.
pub async fn serve_with_config<T, F, Fut>(
    io: T,
    config: H2ServerConfig,
    handler: F,
) -> Result<(), H2TunnelError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request<RecvStream>, SendResponse<Bytes>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<(), H2TunnelError>> + Send + 'static,
{
    let (tracked_io, epoch, last_read_ms) = ActivityTrackIo::new(io);
    let mut conn = Builder::new()
        .max_concurrent_streams(config.max_concurrent_streams.max(1))
        .initial_connection_window_size(config.initial_connection_window_size)
        .initial_window_size(config.initial_stream_window_size)
        .max_frame_size(config.max_frame_size)
        .handshake(tracked_io)
        .await
        .map_err(map_h2_error)?;

    let ping_pong = conn.ping_pong();
    let idle_timeout = config.read_idle_timeout.filter(|d| !d.is_zero());
    let mut tasks = JoinSet::new();
    let mut accept_err: Option<H2TunnelError> = None;
    let mut keepalive_timed_out = false;

    match (idle_timeout, ping_pong) {
        (Some(idle), Some(pp)) => {
            let keepalive =
                run_read_idle_keepalive(pp, epoch, last_read_ms, idle, config.ping_timeout);
            tokio::pin!(keepalive);

            loop {
                let next = tokio::select! {
                    res = conn.accept() => res,
                    _ = &mut keepalive => {
                        keepalive_timed_out = true;
                        conn.abrupt_shutdown(h2::Reason::NO_ERROR);
                        break;
                    }
                };
                let Some(next) = next else {
                    break;
                };
                while tasks.try_join_next().is_some() {}
                match next {
                    Ok((req, respond)) => {
                        let handler = handler.clone();
                        tasks.spawn(async move { handler(req, respond).await });
                    }
                    Err(e) => {
                        accept_err = Some(map_h2_error(e));
                        break;
                    }
                }
            }
        }
        _ => {
            while let Some(next) = conn.accept().await {
                while tasks.try_join_next().is_some() {}
                match next {
                    Ok((req, respond)) => {
                        let handler = handler.clone();
                        tasks.spawn(async move { handler(req, respond).await });
                    }
                    Err(e) => {
                        accept_err = Some(map_h2_error(e));
                        break;
                    }
                }
            }
        }
    }

    let grace = if config.shutdown_grace_timeout.is_zero() {
        DEFAULT_SERVER_SHUTDOWN_GRACE
    } else {
        config.shutdown_grace_timeout
    };

    if keepalive_timed_out || accept_err.is_some() {
        // Peer is dead or errored: drop the H2 connection immediately so all
        // in-flight stream handlers receive EOF/BrokenPipe and unwind promptly.
        drop(conn);
        if !tasks.is_empty()
            && tokio::time::timeout(grace, async {
                while tasks.join_next().await.is_some() {}
            })
            .await
            .is_err()
        {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        if keepalive_timed_out {
            return Err(H2TunnelError::ConnectionClosed(
                "HTTP/2 server keepalive PING timed out".into(),
            ));
        }
        return Err(accept_err.unwrap());
    }

    if !tasks.is_empty() {
        let drained = tokio::time::timeout(grace, async {
            let mut conn_closed = false;
            loop {
                if tasks.is_empty() {
                    break;
                }
                if conn_closed {
                    if tasks.join_next().await.is_none() {
                        break;
                    }
                } else {
                    tokio::select! {
                        item = tasks.join_next() => {
                            if item.is_none() {
                                break;
                            }
                        }
                        _ = std::future::poll_fn(|cx| conn.poll_closed(cx)) => {
                            conn_closed = true;
                        }
                    }
                }
            }
        })
        .await;
        if drained.is_err() {
            drop(conn);
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_classification_matches_go() {
        assert_eq!(
            classify_metadata("CONNECT", "target:443", None).unwrap(),
            ServerRequest::Tcp {
                authority: "target:443".into()
            }
        );
        assert_eq!(
            classify_metadata("CONNECT", "dns:53", Some("udp/1")).unwrap(),
            ServerRequest::Udp {
                authority: "dns:53".into()
            }
        );
        assert_eq!(
            classify_metadata("GET", CONFIG_AUTHORITY, Some("config/1")).unwrap(),
            ServerRequest::ConfigBundle { head_only: false }
        );
        assert_eq!(
            classify_metadata("HEAD", CONFIG_AUTHORITY, None).unwrap(),
            ServerRequest::ConfigBundle { head_only: true }
        );
        assert_eq!(
            classify_metadata("POST", CONFIG_AUTHORITY, None),
            Err(H2TunnelError::HttpStatus(405))
        );
        assert_eq!(
            classify_metadata("GET", "target:443", None),
            Err(H2TunnelError::HttpStatus(405))
        );
        assert_eq!(
            classify_metadata("CONNECT", "target:443", Some("sctp/1")),
            Err(H2TunnelError::HttpStatus(400))
        );
        assert_eq!(
            classify_metadata("CONNECT", "", None),
            Err(H2TunnelError::HttpStatus(400))
        );
    }

    #[tokio::test]
    async fn server_read_idle_ping_timeout_aborts_wedged_stream_tasks() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv_cfg = H2ServerConfig {
            read_idle_timeout: Some(Duration::from_millis(40)),
            ping_timeout: Duration::from_millis(60),
            shutdown_grace_timeout: Duration::from_millis(50),
            ..H2ServerConfig::default()
        };

        let srv = tokio::spawn(async move {
            serve_with_config(server_io, srv_cfg, |_req, mut respond| async move {
                let _send = respond
                    .send_response(connect_ok_response(), false)
                    .map_err(map_h2_error)?;
                // Intentionally wedge handler forever to test bounded shutdown_grace_timeout.
                std::future::pending::<()>().await;
                Ok(())
            })
            .await
        });

        let (sender, mut conn) = h2::client::handshake(client_io).await.unwrap();
        let req = crate::client::build_connect_request(
            "proxy:443",
            &crate::ConnectRequest::tcp("dst:443"),
        )
        .unwrap();
        let (resp_fut, _send) = sender.ready().await.unwrap().send_request(req, false).unwrap();
        // Drive client connection just until 200 OK is received, then stop polling
        // so server PING frames never receive a PONG.
        let _resp = tokio::select! {
            r = resp_fut => r.unwrap(),
            _ = &mut conn => panic!("client connection ended unexpectedly"),
        };

        let res = tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("server hung despite ping_timeout and shutdown_grace_timeout")
            .unwrap();
        assert!(matches!(res, Err(H2TunnelError::ConnectionClosed(_))));
        drop(conn);
    }
}
