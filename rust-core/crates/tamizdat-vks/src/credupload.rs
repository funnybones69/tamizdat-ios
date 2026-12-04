//! In-tunnel VKS credential upload endpoint (`vks-creds.tamizdat.invalid:80`)
//! implementing `tamizdat_core::traits::InTunnelInterceptor` (`internal/vks/credupload.go`).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tamizdat_core::traits::{AsyncStream, InTunnelInterceptor};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::credstore::{valid_cred_provider, CredStore};
use crate::telemost_rooms::{create_telemost_room, telemost_uid_from_cookie, TelemostPool};

pub const CREDS_UPLOAD_AUTHORITY: &str = "vks-creds.tamizdat.invalid:80";
pub const MAX_CREDS_UPLOAD_BYTES: usize = 16 * 1024;
pub const DEFAULT_TARGET_POOL_SIZE: usize = 5;

/// Checks whether a CONNECT authority targets `vks-creds.tamizdat.invalid` (any port).
pub fn is_creds_upload_target(addr: &str) -> bool {
    let trimmed = addr.trim();
    let host = if let Some(h) = trimmed.strip_prefix('[') {
        h.split(']').next().unwrap_or(trimmed)
    } else if let Some((h, _port)) = trimmed.rsplit_once(':') {
        h
    } else {
        trimmed
    };
    host.trim()
        .trim_end_matches('.')
        .eq_ignore_ascii_case("vks-creds.tamizdat.invalid")
}

/// HTTP/1.1 in-tunnel interceptor for `POST /creds/telemost` on `vks-creds.tamizdat.invalid:80`.
pub struct CredsUploadHandler {
    creds: Arc<CredStore>,
    pool: Option<Arc<TelemostPool>>,
    telemost_url_override: Option<String>,
    target_pool_size: usize,
}

impl CredsUploadHandler {
    pub fn new(creds: Arc<CredStore>, pool: Option<Arc<TelemostPool>>) -> Self {
        Self {
            creds,
            pool,
            telemost_url_override: None,
            target_pool_size: DEFAULT_TARGET_POOL_SIZE,
        }
    }

    /// Configures target reusable Telemost pool size replenished after a successful upload
    /// (typically `min(max_rooms, 5)` when `max_rooms > 0`).
    pub fn with_target_pool_size(mut self, target_pool_size: usize) -> Self {
        self.target_pool_size = target_pool_size;
        self
    }

    /// Configures offline validation URL override (used by tests).
    pub fn with_validation_url(mut self, telemost_url: Option<String>) -> Self {
        self.telemost_url_override = telemost_url;
        self
    }

    fn json_reply(ok: bool, err: &str) -> Response<Full<Bytes>> {
        let status = if ok {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        };
        let body = serde_json::json!({ "ok": ok, "error": err }).to_string();
        Response::builder()
            .status(status)
            .header("Content-Type", "application/json")
            .header("Connection", "close")
            .body(Full::new(Bytes::from(body)))
            .expect("valid response")
    }

    async fn handle_request(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        if req.method() != Method::POST {
            return Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header("Connection", "close")
                .body(Full::new(Bytes::from_static(b"method not allowed\n")))
                .expect("valid response");
        }
        let path = req.uri().path();
        let provider = path
            .strip_prefix("/creds/")
            .unwrap_or("")
            .trim_matches('/')
            .to_owned();
        if !valid_cred_provider(&provider) {
            return Self::json_reply(
                false,
                &format!("unknown provider {provider:?} (want telemost)"),
            );
        }

        let limited = Limited::new(req.into_body(), MAX_CREDS_UPLOAD_BYTES);
        let collected = match tokio::time::timeout(Duration::from_secs(15), limited.collect()).await
        {
            Ok(Ok(c)) => c.to_bytes(),
            Ok(Err(e)) => {
                if e.downcast_ref::<LengthLimitError>().is_some() {
                    let body = serde_json::json!({ "ok": false, "error": "body too large" })
                        .to_string()
                        + "\n";
                    return Response::builder()
                        .status(StatusCode::PAYLOAD_TOO_LARGE)
                        .header("Content-Type", "application/json")
                        .header("Connection", "close")
                        .body(Full::new(Bytes::from(body)))
                        .expect("valid response");
                }
                return Self::json_reply(false, &format!("read body: {e}"));
            }
            Err(_) => return Self::json_reply(false, "read body: timeout"),
        };
        let cookie_header = String::from_utf8_lossy(&collected).trim().to_owned();
        if cookie_header.is_empty() {
            return Self::json_reply(false, "empty cookie header");
        }
        tracing::info!(
            "vks creds upload: provider={provider} bytes={} — validating",
            cookie_header.len()
        );

        // Validate BEFORE replacing so dead cookies never overwrite working stored credentials.
        match provider.as_str() {
            "telemost" => {
                match tokio::time::timeout(
                    Duration::from_secs(25),
                    create_telemost_room(&cookie_header, self.telemost_url_override.as_deref()),
                )
                .await
                {
                    Ok(Ok(room_url)) => {
                        if let Some(pool) = &self.pool {
                            pool.add(&room_url);
                        }
                        if let Err(e) = self.creds.replace(&provider, &cookie_header) {
                            return Self::json_reply(false, &format!("store failed: {e}"));
                        }
                        tracing::info!(
                            "vks creds upload: telemost validated (room created, {} chars)",
                            room_url.len()
                        );
                        // Replenish remaining pool rooms asynchronously so the upload HTTP 200
                        // responds immediately instead of exceeding the client 30s timeout.
                        if let Some(pool) = self.pool.clone() {
                            let want = self.target_pool_size.min(DEFAULT_TARGET_POOL_SIZE);
                            if pool.size() < want {
                                let cookie_bg = cookie_header.clone();
                                let url_bg = self.telemost_url_override.clone();
                                tokio::spawn(async move {
                                    while pool.size() < want {
                                        match tokio::time::timeout(
                                            Duration::from_secs(15),
                                            create_telemost_room(&cookie_bg, url_bg.as_deref()),
                                        )
                                        .await
                                        {
                                            Ok(Ok(extra_url)) => {
                                                let before = pool.size();
                                                pool.add(&extra_url);
                                                if pool.size() == before {
                                                    break;
                                                }
                                            }
                                            Ok(Err(e)) => {
                                                tracing::warn!(
                                                    "vks creds upload: pool replenish stopped at {}/{want}: {e}",
                                                    pool.size()
                                                );
                                                break;
                                            }
                                            Err(_) => {
                                                tracing::warn!(
                                                    "vks creds upload: pool replenish timed out at {}/{want}",
                                                    pool.size()
                                                );
                                                break;
                                            }
                                        }
                                    }
                                });
                            }
                        }
                        Self::json_reply(true, "")
                    }
                    Ok(Err(e)) => {
                        tracing::warn!("vks creds upload: telemost validation failed: {e}");
                        let has_existing_valid = telemost_uid_from_cookie(
                            &self.creds.cookie_header("telemost"),
                        )
                        .is_some();
                        if !has_existing_valid {
                            self.creds.set_login_required("telemost", true);
                        }
                        Self::json_reply(
                            false,
                            &format!("telemost validation failed: {e}"),
                        )
                    }
                    Err(_) => {
                        let has_existing_valid = telemost_uid_from_cookie(
                            &self.creds.cookie_header("telemost"),
                        )
                        .is_some();
                        if !has_existing_valid {
                            self.creds.set_login_required("telemost", true);
                        }
                        Self::json_reply(false, "telemost validation failed: timeout")
                    }
                }
            }
            _ => Self::json_reply(false, "unsupported provider"),
        }
    }
}

#[async_trait]
impl InTunnelInterceptor for CredsUploadHandler {
    fn matches_authority(&self, authority: &str) -> bool {
        is_creds_upload_target(authority)
    }

    async fn serve(&self, stream: Box<dyn AsyncStream>) -> io::Result<()> {
        let handler = Arc::new(CredsUploadHandler {
            creds: Arc::clone(&self.creds),
            pool: self.pool.clone(),
            telemost_url_override: self.telemost_url_override.clone(),
            target_pool_size: self.target_pool_size,
        });
        let io = TokioIo::new(stream);
        let svc = service_fn(move |req| {
            let h = Arc::clone(&handler);
            async move { Ok::<_, std::convert::Infallible>(h.handle_request(req).await) }
        });
        let _ = http1::Builder::new()
            .keep_alive(false)
            .serve_connection(io, svc)
            .await;
        Ok(())
    }
}

/// Client-side helper: uploads a fresh `Cookie` header through a caller-supplied tunnel dialer
/// connected to [`CREDS_UPLOAD_AUTHORITY`].
pub async fn upload_provider_credentials<F>(
    dial: F,
    provider: &str,
    cookie_header: &str,
) -> anyhow::Result<()>
where
    F: FnOnce(String) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncStream>>> + Send>>,
{
    if !valid_cred_provider(provider) {
        anyhow::bail!("vks upload: unknown provider {provider:?} (want telemost)");
    }
    if cookie_header.trim().is_empty() {
        anyhow::bail!("vks upload: empty cookie header");
    }
    if cookie_header.len() > MAX_CREDS_UPLOAD_BYTES {
        anyhow::bail!(
            "vks upload: cookie header too large ({} > {MAX_CREDS_UPLOAD_BYTES} bytes)",
            cookie_header.len()
        );
    }

    let mut conn = dial(CREDS_UPLOAD_AUTHORITY.to_owned()).await?;
    let req_bytes = format!(
        "POST /creds/{provider} HTTP/1.1\r\nHost: {CREDS_UPLOAD_AUTHORITY}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cookie_header}",
        cookie_header.len()
    );
    conn.write_all(req_bytes.as_bytes()).await?;
    conn.flush().await?;

    let mut resp_buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(30), conn.read_to_end(&mut resp_buf)).await;
    let resp_str = String::from_utf8_lossy(&resp_buf);
    let (head, body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("vks upload: malformed HTTP response"))?;
    let status_line = head.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    #[derive(Deserialize)]
    struct Reply {
        #[serde(default)]
        ok: bool,
        #[serde(default)]
        error: String,
    }
    let parsed = serde_json::from_str::<Reply>(body.trim()).ok();
    if status_code != 200 {
        if let Some(r) = parsed {
            if !r.error.is_empty() {
                anyhow::bail!("vks upload: status {status_code}: {}", r.error);
            }
        }
        anyhow::bail!("vks upload: status {status_code}");
    }
    let reply = parsed.ok_or_else(|| anyhow::anyhow!("vks upload: invalid JSON response"))?;
    if !reply.ok {
        if !reply.error.is_empty() {
            anyhow::bail!("vks upload: server rejected: {}", reply.error);
        }
        anyhow::bail!("vks upload: server rejected the credentials");
    }
    Ok(())
}
