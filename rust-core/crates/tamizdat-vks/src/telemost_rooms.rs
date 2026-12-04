//! Telemost room creation, reusable `TelemostPool`, and MTS `GetLoginData` session validation
//! (`internal/vks/telemost_rooms.go` + commit `691b321`).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use parking_lot::Mutex;
use serde::Deserialize;
use thiserror::Error;
use uuid::Uuid;

use crate::credstore::{set_cookie_name, write_file_atomic_0600};

pub const DEFAULT_MTS_GET_LOGIN_DATA_URL: &str =
    "https://gw.mts-link.ru/accountUcaas/AccountUcaas.GetLoginData";
pub const DEFAULT_TELEMOST_CONFERENCES_URL: &str =
    "https://cloud-api.yandex.ru/telemost_front/v2/telemost/conferences?next_gen_media_platform_allowed=true";

#[derive(Debug, Error)]
pub enum ProviderCredError {
    #[error("vks: provider login required: {0}")]
    LoginRequired(String),
    #[error("{0}")]
    Other(String),
}

pub fn mts_login_headers(cookie_header: &str) -> [(&'static str, String); 9] {
    [
        ("Cookie", cookie_header.to_owned()),
        ("Referer", "https://my.mts-link.ru/".to_owned()),
        ("x-platform", "Web".to_owned()),
        ("x-user-id", "180602801".to_owned()),
        (
            "x-device-id",
            r#""9e89d185-39da-438d-9f3f-d2273aac5ef7""#.to_owned(),
        ),
        ("x-device", "Chrome 153.0.0.0".to_owned()),
        ("x-app-version", "3.9.206".to_owned()),
        ("x-os", "Windows 10.0".to_owned()),
        (
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36".to_owned(),
        ),
    ]
}

/// Validates an MTS Link account session via `AccountUcaas.GetLoginData` and returns any
/// `Set-Cookie` updates.
///
/// Commit `691b321` parity: accepts EITHER rotating `access`+`refresh` `Set-Cookie` headers
/// OR a non-rotating `200 OK` JSON response `{"type":"LoginData","value":{"userId":"<non-empty>"}}`.
pub async fn mts_get_login_data(
    cookie_header: &str,
    url_override: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    let endpoint = url_override.unwrap_or(DEFAULT_MTS_GET_LOGIN_DATA_URL);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let mut req = client
        .post(endpoint)
        .header("Content-Type", "application/json")
        .body("{}");
    for (k, v) in mts_login_headers(cookie_header) {
        req = req.header(k, v);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let set_cookies: Vec<String> = resp
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();
    let body = resp.bytes().await?;
    if status != http::StatusCode::OK {
        anyhow::bail!("GetLoginData: status {}", status.as_u16());
    }

    let mut got_access = false;
    let mut got_refresh = false;
    for sc in &set_cookies {
        if let Some(name) = set_cookie_name(sc) {
            if name == "access" {
                got_access = true;
            } else if name == "refresh" {
                got_refresh = true;
            }
        }
    }

    if !got_access || !got_refresh {
        #[derive(Deserialize)]
        struct LoginVal {
            #[serde(rename = "userId", default)]
            user_id: String,
        }
        #[derive(Deserialize)]
        struct LoginEnv {
            #[serde(rename = "type", default)]
            typ: String,
            #[serde(default)]
            value: Option<LoginVal>,
        }
        let parsed = serde_json::from_slice::<LoginEnv>(&body).ok();
        let valid_login = parsed
            .as_ref()
            .map(|l| {
                l.typ == "LoginData"
                    && l.value
                        .as_ref()
                        .map(|v| !v.user_id.is_empty())
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        if !valid_login {
            anyhow::bail!(
                "GetLoginData: 200 without authenticated LoginData or access/refresh rotation"
            );
        }
    }
    Ok(set_cookies)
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

/// Creates a Telemost conference using Yandex account cookies and returns its room URL.
/// HTTP 401/403 returns `ProviderCredError::LoginRequired`.
pub async fn create_telemost_room(
    cookie_header: &str,
    url_override: Option<&str>,
) -> Result<String, ProviderCredError> {
    let Some(uid) = telemost_uid_from_cookie(cookie_header) else {
        return Err(ProviderCredError::Other(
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

/// Reusable, persisted Telemost room pool (never deletes rooms; hands out idle rooms first).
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
        if let Some(p) = &self.path {
            let mut body = g.join("\n");
            body.push('\n');
            if let Err(e) = write_file_atomic_0600(p, body.as_bytes()) {
                tracing::warn!("vks telemost pool: persist: {e}");
            }
        }
    }

    pub fn size(&self) -> usize {
        self.rooms.lock().len()
    }
}
