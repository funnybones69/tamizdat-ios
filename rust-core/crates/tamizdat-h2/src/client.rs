//! HTTP/2 extended-CONNECT client built on `h2` with tuned 16 MiB / 4 MiB / 1 MiB
//! flow-control windows matching Go `h2transport.go`.

use bytes::{Bytes, BytesMut};
use h2::client::{Builder, SendRequest};
use h2::{RecvStream, SendStream};
use http::{Request, StatusCode, Uri};
use tamizdat_core::MAX_COVER_CONFIG_BUNDLE_BYTES;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    check_connect_status, ConnectRequest, H2StreamConn, H2TunnelError, CONFIG_AUTHORITY,
    INITIAL_CONN_WINDOW_SIZE, INITIAL_STREAM_WINDOW_SIZE, MAX_FRAME_SIZE, PROTOCOL_CONFIG,
    PROTOCOL_HEADER,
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
        self.send
            .send_data(data, end_stream)
            .map_err(|e| H2TunnelError::Stream(e.to_string()))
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

/// Flow-control and framing settings for [`H2Client`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2ClientConfig {
    /// Connection-level HTTP/2 initial receive window size (bytes).
    pub initial_connection_window_size: u32,
    /// Per-stream HTTP/2 initial receive window size (bytes).
    pub initial_stream_window_size: u32,
    /// Maximum HTTP/2 DATA frame payload size (bytes).
    pub max_frame_size: u32,
}

impl Default for H2ClientConfig {
    fn default() -> Self {
        Self {
            initial_connection_window_size: INITIAL_CONN_WINDOW_SIZE,
            initial_stream_window_size: INITIAL_STREAM_WINDOW_SIZE,
            max_frame_size: MAX_FRAME_SIZE,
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
        }
    }
}

/// An HTTP/2 client session backed by a spawned connection driver.
#[derive(Clone)]
pub struct H2Client {
    sender: SendRequest<Bytes>,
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
    /// flow-control windows (e.g. [`H2ClientConfig::low_memory`] for iOS NE).
    pub async fn connect_with_config<T>(
        io: T,
        config: H2ClientConfig,
    ) -> Result<Self, H2TunnelError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, connection) = Builder::new()
            .initial_connection_window_size(config.initial_connection_window_size)
            .initial_window_size(config.initial_stream_window_size)
            .max_frame_size(config.max_frame_size)
            .enable_push(false)
            .handshake(io)
            .await
            .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self { sender })
    }

    /// Open a TCP or UDP extended-CONNECT tunnel stream.
    pub async fn open_connect(
        &self,
        server_authority: &str,
        connect: ConnectRequest,
    ) -> Result<ConnectedStream, H2TunnelError> {
        connect.validate()?;
        let request = build_connect_request(server_authority, &connect)?;
        let mut ready = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
        let (response_future, send) = ready
            .send_request(request, false)
            .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
        let response = response_future
            .await
            .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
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
        let request = build_config_bundle_request(head_only, if_none_match)?;
        let mut ready = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
        let (response_future, _send) = ready
            .send_request(request, true)
            .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
        response_future
            .await
            .map_err(|e| H2TunnelError::Stream(e.to_string()))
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
            let chunk = chunk.map_err(|e| H2TunnelError::Stream(e.to_string()))?;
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
}
