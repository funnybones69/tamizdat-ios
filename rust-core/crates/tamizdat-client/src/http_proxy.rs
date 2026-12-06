//! Local HTTP proxy server supporting `CONNECT host:port` tunneling and
//! plain HTTP forward requests with optional Basic `Proxy-Authorization`.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use tamizdat_core::AsyncDialer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tracing::debug;

use crate::socks5::{constant_time_str_eq, proxy_copy_buf_size};

const HEADER_LIMIT: usize = 64 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Default)]
pub struct HttpProxyConfig {
    pub auth_user: String,
    pub auth_pass: String,
    pub debug: bool,
}

impl HttpProxyConfig {
    pub fn auth_configured(&self) -> bool {
        !self.auth_user.is_empty() || !self.auth_pass.is_empty()
    }
}

/// Serve HTTP `CONNECT` and plain forward proxy requests on `listener`.
pub async fn serve_http_proxy(
    listener: TcpListener,
    dialer: Arc<dyn AsyncDialer>,
    cfg: HttpProxyConfig,
) -> io::Result<()> {
    let cfg = Arc::new(cfg);
    loop {
        let (stream, peer) = listener.accept().await?;
        let dialer = Arc::clone(&dialer);
        let cfg = Arc::clone(&cfg);
        tokio::spawn(async move {
            if let Err(err) = handle_http_proxy_conn(stream, dialer, &cfg).await {
                if cfg.debug {
                    debug!(%peer, %err, "http proxy connection ended");
                }
            }
        });
    }
}

pub async fn handle_http_proxy_conn(
    mut client: TcpStream,
    dialer: Arc<dyn AsyncDialer>,
    cfg: &HttpProxyConfig,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let raw = timeout(HEADER_TIMEOUT, read_http_head(&mut client))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP header timeout"))??;
    if raw.is_empty() {
        return Ok(());
    }

    let head_end = find_crlf_crlf(&raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "incomplete HTTP headers"))?;
    let head_bytes = &raw[..head_end];
    let trailing = &raw[head_end + 4..];

    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP header"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    };

    let headers: Vec<(&str, &str)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();

    if cfg.auth_configured() && !verify_proxy_auth(&headers, cfg) {
        let _ = client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"tamizdat\"\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let dest = if target.contains(':') {
            target.to_string()
        } else {
            format!("{target}:443")
        };
        let mut tunnel = match timeout(DIAL_TIMEOUT, dialer.dial_tcp(&dest)).await {
            Ok(Ok(s)) => s,
            _ => {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !trailing.is_empty() {
            tunnel.write_all(trailing).await?;
        }
        let buf_size = proxy_copy_buf_size();
        let _ =
            tokio::io::copy_bidirectional_with_sizes(&mut client, &mut tunnel, buf_size, buf_size)
                .await;
        return Ok(());
    }

    // Plain HTTP forward request: rewrite absolute URI to origin-form path.
    let (dest, origin_path) = parse_forward_target(target, &headers)?;
    let mut tunnel = match timeout(DIAL_TIMEOUT, dialer.dial_tcp(&dest)).await {
        Ok(Ok(s)) => s,
        _ => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    let mut rebuilt = format!("{method} {origin_path} {version}\r\n");
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        rebuilt.push_str(k);
        rebuilt.push_str(": ");
        rebuilt.push_str(v);
        rebuilt.push_str("\r\n");
    }
    rebuilt.push_str("\r\n");
    tunnel.write_all(rebuilt.as_bytes()).await?;
    if !trailing.is_empty() {
        tunnel.write_all(trailing).await?;
    }
    let buf_size = proxy_copy_buf_size();
    let _ = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut tunnel, buf_size, buf_size)
        .await;
    Ok(())
}

fn verify_proxy_auth(headers: &[(&str, &str)], cfg: &HttpProxyConfig) -> bool {
    let Some(val) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, v)| *v)
    else {
        return false;
    };
    let Some(b64) = val
        .strip_prefix("Basic ")
        .or_else(|| val.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let expected = format!("{}:{}", cfg.auth_user, cfg.auth_pass);
    constant_time_str_eq(&decoded, expected.as_bytes())
}

fn parse_forward_target(target: &str, headers: &[(&str, &str)]) -> io::Result<(String, String)> {
    if let Some(rest) = target.strip_prefix("http://") {
        let (host_port, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let dest = if has_port(host_port) {
            host_port.to_string()
        } else {
            format!("{host_port}:80")
        };
        return Ok((dest, path.to_string()));
    }
    let host = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| *v)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Host header"))?;
    let dest = if has_port(host) {
        host.to_string()
    } else {
        format!("{host}:80")
    };
    Ok((dest, target.to_string()))
}

fn has_port(host_port: &str) -> bool {
    if let Some(rest) = host_port.strip_prefix('[') {
        rest.contains("]:")
    } else {
        host_port.contains(':')
    }
}

async fn read_http_head(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
        if find_crlf_crlf(&buf).is_some() {
            return Ok(buf);
        }
        if buf.len() > HEADER_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header too large",
            ));
        }
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use tamizdat_core::{AsyncPacketConn, AsyncStream};

    struct MockDialer;

    #[async_trait]
    impl AsyncDialer for MockDialer {
        async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
            let (client_end, mut peer_end) = tokio::io::duplex(4096);
            let addr = addr.to_string();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                if let Ok(n) = peer_end.read(&mut buf).await {
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nX-Dst: {addr}\r\n\r\n{}",
                        String::from_utf8_lossy(&buf[..n])
                    );
                    let _ = peer_end.write_all(reply.as_bytes()).await;
                    let _ = peer_end.shutdown().await;
                }
            });
            Ok(Box::new(client_end))
        }
        async fn dial_udp(&self, _addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no udp"))
        }
    }

    #[tokio::test]
    async fn http_connect_and_forward_proxy_with_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = HttpProxyConfig {
            auth_user: "u".into(),
            auth_pass: "p".into(),
            debug: false,
        };
        let srv = tokio::spawn(serve_http_proxy(listener, Arc::new(MockDialer), cfg));

        // Unauthenticated CONNECT -> 407.
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = Vec::new();
        s1.read_to_end(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1).starts_with("HTTP/1.1 407"));

        // Authenticated forward GET strips Proxy-Authorization and rewrites path.
        let token = base64::engine::general_purpose::STANDARD.encode("u:p");
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET http://example.org/hello HTTP/1.1\r\nHost: example.org\r\nProxy-Authorization: Basic {token}\r\n\r\n"
        );
        s2.write_all(req.as_bytes()).await.unwrap();
        let mut r2 = Vec::new();
        s2.read_to_end(&mut r2).await.unwrap();
        let text = String::from_utf8_lossy(&r2);
        assert!(text.contains("X-Dst: example.org:80"));
        assert!(text.contains("GET /hello HTTP/1.1"));
        assert!(!text.contains("Proxy-Authorization"));
        srv.abort();
    }
}
