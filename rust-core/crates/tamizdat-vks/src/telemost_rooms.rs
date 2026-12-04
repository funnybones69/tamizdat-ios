//! Telemost room creation, room liveness probe, reusable `TelemostPool`, and
//! headless Yandex Passport session refresh (`GET passport.yandex.ru/auth/update`).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use parking_lot::Mutex;
use serde::Deserialize;
use thiserror::Error;
use uuid::Uuid;

use crate::credstore::{is_deleted_set_cookie, set_cookie_name, write_file_atomic_0600};
use crate::olc::auth::{TELEMOST_DEFAULT_API_URL, TELEMOST_ROOM_PREFIX};

pub const DEFAULT_TELEMOST_CONFERENCES_URL: &str =
    "https://cloud-api.yandex.ru/telemost_front/v2/telemost/conferences?next_gen_media_platform_allowed=true";
pub const DEFAULT_YANDEX_AUTH_UPDATE_URL: &str =
    "https://passport.yandex.ru/auth/update?retpath=https%3A%2F%2Ftelemost.yandex.ru%2F";

#[derive(Debug, Error)]
pub enum ProviderCredError {
    #[error("vks: provider login required: {0}")]
    LoginRequired(String),
    #[error("{0}")]
    Other(String),
}

/// Extracts the Yandex account UID from the `Session_id` cookie (`|<uid>.<suffix>` or `|<uid>`).
/// Matches commit `691b321` (numeric fields before `|` are NOT a UID).
pub fn telemost_uid_from_cookie(cookie_header: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        if k.trim() != "Session_id" {
            continue;
        }
        if let Some(idx) = v.find('|') {
            let after_pipe = &v[idx + 1..];
            let digits = after_pipe.split('.').next().unwrap_or("");
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return Some(digits.to_owned());
            }
        }
    }
    None
}

/// Evaluates a `GET passport.yandex.ru/auth/update` response (status, `Location`, `Set-Cookie`)
/// to decide whether Yandex rotated cookies headlessly or redirected to interactive login.
pub fn classify_yandex_refresh_response(
    status: u16,
    location: Option<&str>,
    set_cookies: Vec<String>,
) -> Result<Vec<String>, ProviderCredError> {
    if status == 401 || status == 403 {
        return Err(ProviderCredError::LoginRequired(format!(
            "yandex auth/update: status {status}"
        )));
    }
    let is_session_cookie = |sc: &str| {
        matches!(
            set_cookie_name(sc),
            Some("Session_id" | "sessionid2" | "sessar")
        )
    };
    let deleted_session_cookie = set_cookies
        .iter()
        .any(|sc| is_session_cookie(sc) && is_deleted_set_cookie(sc));
    let valid_cookies: Vec<String> = set_cookies
        .into_iter()
        .filter(|sc| !is_deleted_set_cookie(sc))
        .collect();
    let has_session_rotation = valid_cookies.iter().any(|sc| is_session_cookie(sc));
    if deleted_session_cookie && !has_session_rotation {
        return Err(ProviderCredError::LoginRequired(
            "yandex auth/update cleared session cookie (empty/deleted/expired)".to_owned(),
        ));
    }
    if (300..400).contains(&status) {
        let loc = location.unwrap_or("").trim();
        let loc_lower = loc.to_ascii_lowercase();
        let is_login_redirect = loc_lower.contains("passport.yandex.")
            && (loc_lower.contains("/auth")
                || loc_lower.contains("/login")
                || loc_lower.contains("/challenge")
                || loc_lower.contains("/registration"));
        if is_login_redirect && !has_session_rotation {
            return Err(ProviderCredError::LoginRequired(format!(
                "yandex auth/update redirected to login ({loc})"
            )));
        }
        if has_session_rotation || loc_lower.contains("telemost.yandex.") {
            return Ok(valid_cookies);
        }
        return Err(ProviderCredError::LoginRequired(format!(
            "yandex auth/update: status {status} without rotated cookies (location={loc:?})"
        )));
    }
    if status == 200 {
        if has_session_rotation {
            return Ok(valid_cookies);
        }
        return Err(ProviderCredError::LoginRequired(
            "yandex auth/update: 200 without rotated Session_id/sessionid2/sessar".to_owned(),
        ));
    }
    Err(ProviderCredError::Other(format!(
        "yandex auth/update: unexpected status {status}"
    )))
}

/// Refreshes Yandex session cookies headlessly via `GET https://passport.yandex.ru/auth/update`
/// with `redirect::Policy::none()` so rotated `Set-Cookie` headers (`Session_id`, `sessionid2`,
/// `sessar`) are captured directly from the `302` response.
pub async fn yandex_refresh_cookies(
    cookie_header: &str,
    url_override: Option<&str>,
) -> Result<Vec<String>, ProviderCredError> {
    if telemost_uid_from_cookie(cookie_header).is_none() {
        return Err(ProviderCredError::LoginRequired(
            "telemost: no Session_id uid in stored cookie header".to_owned(),
        ));
    }
    let endpoint = url_override.unwrap_or(DEFAULT_YANDEX_AUTH_UPDATE_URL);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| ProviderCredError::Other(e.to_string()))?;

    let resp = client
        .get(endpoint)
        .header("Cookie", cookie_header)
        .header("Referer", "https://telemost.yandex.ru/")
        .header(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36",
        )
        .send()
        .await
        .map_err(|e| ProviderCredError::Other(e.to_string()))?;

    let status = resp.status().as_u16();
    let location = resp
        .headers()
        .get(http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let set_cookies: Vec<String> = resp
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();

    classify_yandex_refresh_response(status, location.as_deref(), set_cookies)
}

/// Anonymously probes whether a Telemost conference room URL is still live (`200 OK` -> `true`,
/// `404`/`410` -> `false`). Requires no Yandex account cookies.
pub async fn probe_telemost_room(
    room_url: &str,
    api_base_override: Option<&str>,
) -> anyhow::Result<bool> {
    let trimmed = room_url.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let full_url = if trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else {
        format!("{TELEMOST_ROOM_PREFIX}{trimmed}")
    };
    let base = api_base_override.unwrap_or(TELEMOST_DEFAULT_API_URL);
    let escaped = url::form_urlencoded::byte_serialize(full_url.as_bytes()).collect::<String>();
    let mut endpoint = url::Url::parse(&format!("{base}/conferences/{escaped}/connection"))?;
    endpoint
        .query_pairs_mut()
        .append_pair("next_gen_media_platform_allowed", "true")
        .append_pair("display_name", "probe")
        .append_pair("waiting_room_supported", "true");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let resp = client
        .get(endpoint)
        .header("Origin", "https://telemost.yandex.ru")
        .header("Referer", "https://telemost.yandex.ru/")
        .header("Client-Instance-Id", Uuid::new_v4().to_string())
        .header("X-Telemost-Client-Version", "211.2.0")
        .send()
        .await?;

    let code = resp.status().as_u16();
    if code == 200 {
        Ok(true)
    } else if code == 404 || code == 410 {
        Ok(false)
    } else {
        anyhow::bail!("telemost probe {full_url}: status {code}")
    }
}

/// Creates a Telemost conference using Yandex account cookies and returns its room URL.
/// HTTP 401/403 returns `ProviderCredError::LoginRequired`.
pub async fn create_telemost_room(
    cookie_header: &str,
    url_override: Option<&str>,
) -> Result<String, ProviderCredError> {
    let Some(uid) = telemost_uid_from_cookie(cookie_header) else {
        return Err(ProviderCredError::LoginRequired(
            "telemost: no Session_id uid in the cookie header".to_owned(),
        ));
    };
    let endpoint = url_override.unwrap_or(DEFAULT_TELEMOST_CONFERENCES_URL);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| ProviderCredError::Other(e.to_string()))?;

    let resp = client
        .post(endpoint)
        .header("Content-Type", "application/json")
        .header("Cookie", cookie_header)
        .header("X-Uid", uid)
        .header("idempotency-key", Uuid::new_v4().to_string())
        .header("Client-Instance-Id", Uuid::new_v4().to_string())
        .header("X-Telemost-Client-Version", "211.2.0")
        .header("Origin", "https://telemost.yandex.ru")
        .header("Referer", "https://telemost.yandex.ru/")
        .header(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36",
        )
        .body("{}")
        .send()
        .await
        .map_err(|e| ProviderCredError::Other(e.to_string()))?;

    let status = resp.status();
    if status == http::StatusCode::UNAUTHORIZED || status == http::StatusCode::FORBIDDEN {
        return Err(ProviderCredError::LoginRequired(format!(
            "telemost create: status {}",
            status.as_u16()
        )));
    }
    if status != http::StatusCode::CREATED && status != http::StatusCode::OK {
        let body = resp.text().await.unwrap_or_default();
        return Err(ProviderCredError::Other(format!(
            "telemost create: status {} {}",
            status.as_u16(),
            body
        )));
    }
    #[derive(Deserialize)]
    struct Out {
        #[serde(default)]
        uri: String,
    }
    let out: Out = resp
        .json()
        .await
        .map_err(|e| ProviderCredError::Other(e.to_string()))?;
    if out.uri.is_empty() {
        return Err(ProviderCredError::Other(
            "telemost create: no uri in the response".to_owned(),
        ));
    }
    Ok(out.uri)
}

/// Reusable, persisted Telemost room pool (hands out idle rooms first; supports dead-room pruning).
pub struct TelemostPool {
    rooms: Mutex<Vec<String>>,
    path: Option<PathBuf>,
}

impl TelemostPool {
    pub fn new(path: Option<&Path>) -> Self {
        let mut loaded = Vec::new();
        let path_owned = path
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf);
        if let Some(p) = &path_owned {
            if let Ok(text) = fs::read_to_string(p) {
                for line in text.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() && !loaded.iter().any(|r| r == trimmed) {
                        loaded.push(trimmed.to_owned());
                    }
                }
                tracing::info!(
                    "vks telemost pool: loaded {} room(s) from {}",
                    loaded.len(),
                    p.display()
                );
            }
        }
        Self {
            rooms: Mutex::new(loaded),
            path: path_owned,
        }
    }

    pub fn rooms(&self) -> Vec<String> {
        self.rooms.lock().clone()
    }

    pub fn add(&self, room_url: &str) {
        let trimmed = room_url.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut g = self.rooms.lock();
        if g.iter().any(|r| r == trimmed) {
            return;
        }
        g.push(trimmed.to_owned());
        self.persist_locked(&g);
    }

    pub fn remove(&self, room_url: &str) -> bool {
        let trimmed = room_url.trim();
        let mut g = self.rooms.lock();
        let before = g.len();
        g.retain(|r| r != trimmed);
        if g.len() != before {
            self.persist_locked(&g);
            true
        } else {
            false
        }
    }

    fn persist_locked(&self, rooms: &[String]) {
        if let Some(p) = &self.path {
            let mut body = rooms.join("\n");
            if !body.is_empty() {
                body.push('\n');
            }
            if let Err(e) = write_file_atomic_0600(p, body.as_bytes()) {
                tracing::warn!("vks telemost pool: persist: {e}");
            }
        }
    }

    pub fn size(&self) -> usize {
        self.rooms.lock().len()
    }
}
