//! OLC auth providers: Telemost (Yandex), WB Stream, SaluteJazz, MTS Link, and Jitsi.
//!
//! Exact endpoint, header, and payload parity with `internal/vks/olc/core/auth/**`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::olc::protect::{build_cookie_http_client, build_http_client, NetOptions};

#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    pub room_url: String,
    pub name: String,
    pub token: String,
    pub dns_server: String,
    pub proxy_addr: String,
    pub proxy_port: u16,
    /// Optional API base URL override for offline tests.
    pub api_base_override: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Credentials {
    pub url: String,
    pub token: String,
    pub extra: HashMap<String, String>,
}

#[async_trait]
pub trait AuthProvider: Send + Sync {
    fn engine(&self) -> &'static str;
    fn default_service_url(&self) -> &'static str;
    async fn issue(&self, cfg: &AuthConfig) -> anyhow::Result<Credentials>;
}

static AUTH_REGISTRY: OnceLock<RwLock<HashMap<String, Arc<dyn AuthProvider>>>> = OnceLock::new();

fn auth_registry() -> &'static RwLock<HashMap<String, Arc<dyn AuthProvider>>> {
    AUTH_REGISTRY.get_or_init(|| {
        let mut m: HashMap<String, Arc<dyn AuthProvider>> = HashMap::new();
        m.insert("telemost".to_owned(), Arc::new(TelemostAuth::default()));
        m.insert("wbstream".to_owned(), Arc::new(WbStreamAuth::default()));
        m.insert("jazz".to_owned(), Arc::new(JazzAuth::default()));
        m.insert("mts".to_owned(), Arc::new(MtsAuth::default()));
        m.insert("jitsi".to_owned(), Arc::new(JitsiAuth));
        RwLock::new(m)
    })
}

pub fn register_provider(name: impl Into<String>, provider: Arc<dyn AuthProvider>) {
    auth_registry().write().insert(name.into(), provider);
}

pub fn get_provider(name: &str) -> Option<Arc<dyn AuthProvider>> {
    auth_registry().read().get(name).cloned()
}

pub fn available_providers() -> Vec<String> {
    let mut names: Vec<String> = auth_registry().read().keys().cloned().collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// 1. Yandex Telemost (`olc/core/auth/telemost`)
// ---------------------------------------------------------------------------

pub const TELEMOST_DEFAULT_API_URL: &str = "https://cloud-api.yandex.ru/telemost_front/v2/telemost";
pub const TELEMOST_ROOM_PREFIX: &str = "https://telemost.yandex.ru/j/";

#[derive(Debug, Clone, Default)]
pub struct TelemostAuth {
    pub api_base: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TelemostConnInfo {
    #[serde(default)]
    room_id: String,
    #[serde(default)]
    peer_id: String,
    #[serde(default)]
    credentials: String,
    #[serde(default)]
    connection_type: String,
    #[serde(default)]
    waiting_room_connection_reason: String,
    #[serde(default)]
    client_configuration: TelemostClientCfg,
}

#[derive(Debug, Default, Deserialize)]
struct TelemostClientCfg {
    #[serde(default)]
    media_server_url: String,
}

#[async_trait]
impl AuthProvider for TelemostAuth {
    fn engine(&self) -> &'static str {
        "goolom"
    }

    fn default_service_url(&self) -> &'static str {
        "https://telemost.yandex.ru"
    }

    async fn issue(&self, cfg: &AuthConfig) -> anyhow::Result<Credentials> {
        if cfg.room_url.trim().is_empty() {
            anyhow::bail!("telemost: room ID required");
        }
        let room_url = if cfg.room_url.starts_with("https://") {
            cfg.room_url.clone()
        } else {
            format!("{TELEMOST_ROOM_PREFIX}{}", cfg.room_url)
        };
        let base = cfg
            .api_base_override
            .as_deref()
            .or(self.api_base.as_deref())
            .unwrap_or(TELEMOST_DEFAULT_API_URL);

        let escaped = url::form_urlencoded::byte_serialize(room_url.as_bytes()).collect::<String>();
        let mut endpoint = url::Url::parse(&format!("{base}/conferences/{escaped}/connection"))?;
        endpoint
            .query_pairs_mut()
            .append_pair("next_gen_media_platform_allowed", "true")
            .append_pair("display_name", &cfg.name)
            .append_pair("waiting_room_supported", "true");

        let client = build_http_client(&NetOptions {
            dns_server: cfg.dns_server.clone(),
            proxy_addr: cfg.proxy_addr.clone(),
            proxy_port: cfg.proxy_port,
            timeout: Some(Duration::from_secs(20)),
        });

        let resp = client
            .get(endpoint)
            .header(
                "User-Agent",
                "Mozilla/5.0 (X11; Linux x86_64; rv:149.0) Gecko/20100101 Firefox/149.0",
            )
            .header("Accept", "*/*")
            .header("Content-Type", "application/json")
            .header("Client-Instance-Id", Uuid::new_v4().to_string())
            .header("X-Telemost-Client-Version", "187.1.0")
            .header("Idempotency-Key", Uuid::new_v4().to_string())
            .header("Origin", "https://telemost.yandex.ru")
            .header("Referer", "https://telemost.yandex.ru/")
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            anyhow::bail!("telemost api: status {status}: {text}");
        }
        let info: TelemostConnInfo = resp.json().await?;
        if info.client_configuration.media_server_url.is_empty() {
            if !info.connection_type.is_empty()
                && !info.connection_type.eq_ignore_ascii_case("direct")
            {
                anyhow::bail!(
                    "telemost api: room {room_url} not admitted (connection_type={} reason={})",
                    info.connection_type,
                    info.waiting_room_connection_reason
                );
            }
            anyhow::bail!("telemost api: room {room_url}: empty media server URL");
        }
        let mut extra = HashMap::new();
        extra.insert("roomID".to_owned(), info.room_id);
        extra.insert("credentials".to_owned(), info.credentials);
        extra.insert("roomURL".to_owned(), room_url.clone());
        extra.insert("telemetryReferer".to_owned(), room_url);
        Ok(Credentials {
            url: info.client_configuration.media_server_url,
            token: info.peer_id,
            extra,
        })
    }
}

// ---------------------------------------------------------------------------
// 2. WB Stream (`olc/core/auth/wbstream`)
// ---------------------------------------------------------------------------

pub const WB_DEFAULT_API_URL: &str = "https://stream.wb.ru";
pub const WB_DEFAULT_WS_URL: &str = "wss://rtc-el-02.wb.ru";
const WB_USER_AGENT: &str = "Mozilla/5.0 (Linux x86_64)";

#[derive(Debug, Clone, Default)]
pub struct WbStreamAuth {
    pub api_base: Option<String>,
}

pub fn wb_room_id_from_spec(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(i) = s.find("://") {
        s = &s[i + 3..];
    }
    if let Some(i) = s.find(['?', '#']) {
        s = &s[..i];
    }
    s = s.trim_matches('/');
    if let Some(i) = s.rfind('/') {
        s = &s[i + 1..];
    }
    s.to_owned()
}

#[async_trait]
impl AuthProvider for WbStreamAuth {
    fn engine(&self) -> &'static str {
        "livekit"
    }

    fn default_service_url(&self) -> &'static str {
        WB_DEFAULT_API_URL
    }

    async fn issue(&self, cfg: &AuthConfig) -> anyhow::Result<Credentials> {
        if cfg.room_url.trim().is_empty() || cfg.room_url.trim() == "any" {
            anyhow::bail!("wbstream: room ID required");
        }
        let base = cfg
            .api_base_override
            .as_deref()
            .or(self.api_base.as_deref())
            .unwrap_or(WB_DEFAULT_API_URL);

        let client = build_http_client(&NetOptions {
            dns_server: cfg.dns_server.clone(),
            proxy_addr: cfg.proxy_addr.clone(),
            proxy_port: cfg.proxy_port,
            timeout: Some(Duration::from_secs(20)),
        });

        let access_token = if !cfg.token.is_empty() {
            cfg.token.clone()
        } else {
            #[derive(Deserialize)]
            struct GuestResp {
                #[serde(rename = "accessToken")]
                access_token: String,
            }
            let display_name = if cfg.name.trim().is_empty() {
                crate::names::display_name()
            } else {
                cfg.name.clone()
            };
            let body = serde_json::json!({
                "displayName": display_name,
                "device": {
                    "deviceName": "Linux",
                    "deviceType": "PARTICIPANT_DEVICE_TYPE_WEB_DESKTOP",
                }
            });
            let resp = client
                .post(format!("{base}/auth/api/v1/auth/user/guest-register"))
                .header("User-Agent", WB_USER_AGENT)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                let st = resp.status();
                let t = resp.text().await.unwrap_or_default();
                anyhow::bail!("wbstream guest register: status {st}: {t}");
            }
            let r: GuestResp = resp.json().await?;
            r.access_token
        };

        let room_id = wb_room_id_from_spec(&cfg.room_url);
        let join_resp = client
            .post(format!("{base}/api-room/api/v1/room/{room_id}/join"))
            .header("User-Agent", WB_USER_AGENT)
            .header("Authorization", format!("Bearer {access_token}"))
            .header("Content-Type", "application/json")
            .body("{}")
            .send()
            .await?;
        if !join_resp.status().is_success() {
            let st = join_resp.status();
            let t = join_resp.text().await.unwrap_or_default();
            anyhow::bail!("wbstream join room: status {st}: {t}");
        }

        let mut det_url = url::Url::parse(&format!(
            "{base}/api-room-manager/v2/room/{room_id}/connection-details"
        ))?;
        det_url
            .query_pairs_mut()
            .append_pair("deviceType", "PARTICIPANT_DEVICE_TYPE_WEB_DESKTOP")
            .append_pair("displayName", &cfg.name);

        let det_resp = client
            .get(det_url)
            .header("User-Agent", WB_USER_AGENT)
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .await?;
        if !det_resp.status().is_success() {
            let st = det_resp.status();
            let t = det_resp.text().await.unwrap_or_default();
            anyhow::bail!("wbstream get token: status {st}: {t}");
        }
        #[derive(Deserialize)]
        struct TokenResp {
            #[serde(rename = "roomToken")]
            room_token: String,
            #[serde(rename = "serverUrl", default)]
            server_url: String,
        }
        let tok: TokenResp = det_resp.json().await?;
        let ws_url = if tok.server_url.is_empty() {
            WB_DEFAULT_WS_URL.to_owned()
        } else {
            tok.server_url
        };
        let mut extra = HashMap::new();
        extra.insert("roomID".to_owned(), room_id);
        Ok(Credentials {
            url: ws_url,
            token: tok.room_token,
            extra,
        })
    }
}

// ---------------------------------------------------------------------------
// 3. SaluteJazz (`olc/core/auth/jazz`)
// ---------------------------------------------------------------------------

pub const JAZZ_API_BASE: &str = "https://bk.salutejazz.ru";

#[derive(Debug, Clone, Default)]
pub struct JazzAuth {
    pub api_base: Option<String>,
}

pub fn jazz_split_room(raw: &str) -> (String, String) {
    let raw = raw.trim();
    if raw.is_empty() {
        return (String::new(), String::new());
    }
    if raw.contains("salutejazz.ru") {
        let mut s = raw;
        if let Some(i) = s.find("/calls/") {
            s = &s[i + "/calls/".len()..];
        }
        let mut password = String::new();
        if let Some(i) = s.find("?psw=") {
            password = s[i + "?psw=".len()..].to_owned();
            s = &s[..i];
        }
        return (s.trim_matches('/').to_owned(), password);
    }
    if let Some((id, psw)) = raw.split_once(':') {
        return (id.to_owned(), psw.to_owned());
    }
    (raw.to_owned(), String::new())
}

impl JazzAuth {
    pub async fn create_room(&self, cfg: &AuthConfig) -> anyhow::Result<String> {
        let base = cfg
            .api_base_override
            .as_deref()
            .or(self.api_base.as_deref())
            .unwrap_or(JAZZ_API_BASE);
        let client = build_http_client(&NetOptions::default());
        let body = serde_json::json!({
            "title": if cfg.name.is_empty() { "meeting" } else { &cfg.name },
            "guestEnabled": true,
            "lobbyEnabled": false,
            "serverVideoRecordAutoStartEnabled": false,
            "sipEnabled": false,
            "moderatorEmails": [],
            "summarizationEnabled": false,
            "room3dEnabled": false,
            "room3dScene": "XRLobby",
        });
        let resp = client
            .post(format!("{base}/room/create-meeting"))
            .header("X-Jazz-ClientId", Uuid::new_v4().to_string())
            .header("X-Jazz-AuthType", "ANONYMOUS")
            .header("X-Client-AuthType", "ANONYMOUS")
            .json(&body)
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("jazz create-meeting: status {}", resp.status());
        }
        #[derive(Deserialize)]
        struct CreateResp {
            #[serde(rename = "roomId")]
            room_id: String,
            #[serde(default)]
            password: String,
        }
        let r: CreateResp = resp.json().await?;
        if r.room_id.is_empty() {
            anyhow::bail!("jazz create-meeting: empty roomId");
        }
        Ok(format!("{}:{}", r.room_id, r.password))
    }
}

#[async_trait]
impl AuthProvider for JazzAuth {
    fn engine(&self) -> &'static str {
        "jazz"
    }

    fn default_service_url(&self) -> &'static str {
        "https://salutejazz.ru"
    }

    async fn issue(&self, cfg: &AuthConfig) -> anyhow::Result<Credentials> {
        let (mut room_id, mut password) = jazz_split_room(&cfg.room_url);
        if room_id.is_empty() {
            let created = self.create_room(cfg).await?;
            let (id, psw) = jazz_split_room(&created);
            room_id = id;
            password = psw;
        }
        if room_id.is_empty() {
            anyhow::bail!("jazz: room ID required");
        }
        let base = cfg
            .api_base_override
            .as_deref()
            .or(self.api_base.as_deref())
            .unwrap_or(JAZZ_API_BASE);
        let client = build_http_client(&NetOptions::default());
        let body = serde_json::json!({
            "password": password,
            "jazzNextMigration": {
                "b2bBaseRoomSupport": true,
                "demoRoomBaseSupport": true,
                "demoRoomVersionSupport": 2,
                "mediaWithoutAutoSubscribeSupport": true,
                "webinarSpeakerSupport": true,
                "webinarViewerSupport": true,
                "sdkRoomSupport": true,
                "sberclassRoomSupport": true,
            }
        });
        let resp = client
            .post(format!("{base}/room/{room_id}/preconnect"))
            .header("X-Jazz-ClientId", Uuid::new_v4().to_string())
            .header("X-Jazz-AuthType", "ANONYMOUS")
            .header("X-Client-AuthType", "ANONYMOUS")
            .json(&body)
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("jazz preconnect: status {}", resp.status());
        }
        #[derive(Deserialize)]
        struct PreResp {
            #[serde(rename = "connectorUrl")]
            connector_url: String,
        }
        let r: PreResp = resp.json().await?;
        if r.connector_url.is_empty() {
            anyhow::bail!("jazz preconnect: empty connectorUrl");
        }
        let mut extra = HashMap::new();
        extra.insert("roomID".to_owned(), room_id);
        extra.insert("password".to_owned(), password);
        Ok(Credentials {
            url: r.connector_url,
            token: String::new(),
            extra,
        })
    }
}

// ---------------------------------------------------------------------------
// 4. MTS Link (`olc/core/auth/mts`)
// ---------------------------------------------------------------------------

pub const MTS_API_BASE: &str = "https://my.mts-link.ru/api";

#[derive(Debug, Clone, Default)]
pub struct MtsAuth {
    pub api_base: Option<String>,
}

pub fn mts_room_event_id(raw: &str) -> String {
    let mut s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    if let Some(i) = s.find("/j/") {
        s = &s[i + "/j/".len()..];
    }
    s = s.trim_matches('/');
    let last = s.rsplit('/').next().unwrap_or("");
    if let Some(i) = last.find(['?', '#']) {
        last[..i].to_owned()
    } else {
        last.to_owned()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MtsSavedSession {
    event_id: String,
    esid: String,
    name: String,
    user_id: String,
    cookie_header: String,
    saved_at_unix: u64,
}

fn mts_session_path(event_id: &str) -> PathBuf {
    if let Ok(p) = std::env::var("MTS_SESSION_FILE") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    std::env::temp_dir()
        .join("tamizdat")
        .join(format!("mts-{event_id}.json"))
}

fn json_id_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn collect_set_cookies(headers: &http::HeaderMap, existing: &mut HashMap<String, String>) {
    for val in headers.get_all(http::header::SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            if let Some(first) = s.split(';').next() {
                if let Some((k, v)) = first.split_once('=') {
                    let k = k.trim();
                    if !k.is_empty() {
                        existing.insert(k.to_owned(), v.trim().to_owned());
                    }
                }
            }
        }
    }
}

fn render_cookie_map(map: &HashMap<String, String>) -> String {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    keys.into_iter()
        .map(|k| format!("{k}={}", map[k]))
        .collect::<Vec<_>>()
        .join("; ")
}

#[async_trait]
impl AuthProvider for MtsAuth {
    fn engine(&self) -> &'static str {
        "mts"
    }

    fn default_service_url(&self) -> &'static str {
        "https://my.mts-link.ru"
    }

    async fn issue(&self, cfg: &AuthConfig) -> anyhow::Result<Credentials> {
        let event_id = mts_room_event_id(&cfg.room_url);
        if event_id.is_empty() {
            anyhow::bail!("mts: room event ID required");
        }
        let base = cfg
            .api_base_override
            .as_deref()
            .or(self.api_base.as_deref())
            .unwrap_or(MTS_API_BASE);
        let client = build_cookie_http_client(Duration::from_secs(20));
        let mut cookies_map: HashMap<String, String> = HashMap::new();
        let mut name = if cfg.name.trim().is_empty() {
            "Гость".to_owned()
        } else {
            cfg.name.clone()
        };

        if let Ok(raw) = std::fs::read_to_string(mts_session_path(&event_id)) {
            if let Ok(saved) = serde_json::from_str::<MtsSavedSession>(&raw) {
                if saved.event_id == event_id {
                    if !saved.name.is_empty() {
                        name = saved.name;
                    }
                    for part in saved.cookie_header.split(';') {
                        if let Some((k, v)) = part.trim().split_once('=') {
                            cookies_map.insert(k.trim().to_owned(), v.trim().to_owned());
                        }
                    }
                }
            }
        }

        // 1. Active session
        let ev_resp = client
            .get(format!("{base}/event/{event_id}"))
            .send()
            .await?;
        if !ev_resp.status().is_success() {
            anyhow::bail!("mts api error: event: status {}", ev_resp.status());
        }
        collect_set_cookies(ev_resp.headers(), &mut cookies_map);
        let ev_json: Value = ev_resp.json().await?;
        let sessions = ev_json
            .get("eventSessions")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("mts api error: no event sessions"))?;
        let esid = sessions
            .iter()
            .find(|s| {
                matches!(
                    s.get("status").and_then(Value::as_str),
                    Some("START" | "PUBLISHED" | "ACTIVE")
                )
            })
            .or_else(|| sessions.first())
            .and_then(|s| s.get("id"))
            .map(json_id_string)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("mts api error: no event session id"))?;

        // 2. Guest login
        let mut gl_req = client
            .post(format!("{base}/eventsessions/{esid}/guestlogin"))
            .header("Referer", "https://my.mts-link.ru/")
            .json(&serde_json::json!({ "nickname": name }));
        if !cookies_map.is_empty() {
            gl_req = gl_req.header("Cookie", render_cookie_map(&cookies_map));
        }
        let gl_resp = gl_req.send().await?;
        if !gl_resp.status().is_success() {
            let st = gl_resp.status();
            let b = gl_resp.text().await.unwrap_or_default();
            anyhow::bail!("mts api error: guestlogin: status {st} {b}");
        }
        collect_set_cookies(gl_resp.headers(), &mut cookies_map);
        let gl_json: Value = gl_resp.json().await?;
        let session_id = gl_json
            .pointer("/user/sessionId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if session_id.is_empty() {
            anyhow::bail!("mts api error: guestlogin: empty user sessionId");
        }

        let cookie_hdr = render_cookie_map(&cookies_map);
        let saved = MtsSavedSession {
            event_id: event_id.clone(),
            esid: esid.clone(),
            name: name.clone(),
            user_id: session_id.clone(),
            cookie_header: cookie_hdr.clone(),
            saved_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        };
        let sp = mts_session_path(&event_id);
        if let Some(parent) = sp.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&saved) {
            let _ = std::fs::write(&sp, bytes);
        }

        // 3. Connections numeric user ID
        let conn_resp = client
            .post(format!("{base}/eventsessions/{esid}/connections"))
            .header("Referer", "https://my.mts-link.ru/")
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("Cookie", &cookie_hdr)
            .body("{}")
            .send()
            .await?;
        if !conn_resp.status().is_success() {
            anyhow::bail!("mts api error: connections: status {}", conn_resp.status());
        }
        let conn_json: Value = conn_resp.json().await?;
        let numeric_uid = conn_json
            .pointer("/user/id")
            .map(json_id_string)
            .filter(|s| !s.is_empty() && s != "0")
            .ok_or_else(|| anyhow::anyhow!("mts api error: connections: empty user id"))?;

        // 4. Create conference
        let conf_resp = client
            .post(format!("{base}/eventsessions/{esid}/conferences"))
            .header("Referer", "https://my.mts-link.ru/")
            .header("Cookie", &cookie_hdr)
            .json(&serde_json::json!({ "hasAudio": true, "hasVideo": true }))
            .send()
            .await?;
        if !conf_resp.status().is_success() {
            let st = conf_resp.status();
            let b = conf_resp.text().await.unwrap_or_default();
            anyhow::bail!("mts api error: conferences: status {st} {b}");
        }
        let conf_json: Value = conf_resp.json().await?;
        let private_key = conf_json
            .get("privateKey")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if private_key.is_empty() {
            anyhow::bail!("mts api error: conferences: empty privateKey");
        }
        let public_key = conf_json
            .get("publicKey")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let rtc_url = conf_json
            .get("rtcUrl")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let participation = conf_json
            .get("participationId")
            .map(json_id_string)
            .unwrap_or_default();

        // 5. Join token
        let jt_resp = client
            .get(format!("{base}/eventsessions/{esid}/join-token"))
            .header("Referer", "https://my.mts-link.ru/")
            .header("Accept", "application/json")
            .header("Cookie", &cookie_hdr)
            .send()
            .await?;
        if !jt_resp.status().is_success() {
            anyhow::bail!("mts api error: join-token: status {}", jt_resp.status());
        }
        let jt_json: Value = jt_resp.json().await?;
        let join_token = jt_json
            .pointer("/data/joinToken")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if join_token.is_empty() {
            anyhow::bail!("mts api error: join-token: empty");
        }

        let mut extra = HashMap::new();
        extra.insert("eventSessionID".to_owned(), esid);
        extra.insert("userID".to_owned(), numeric_uid);
        extra.insert("sessionID".to_owned(), session_id);
        extra.insert("publishToken".to_owned(), private_key.clone());
        extra.insert("joinToken".to_owned(), join_token);
        extra.insert("publicKey".to_owned(), public_key);
        extra.insert("participation".to_owned(), participation);
        extra.insert("cookieHeader".to_owned(), cookie_hdr);

        Ok(Credentials {
            url: rtc_url,
            token: private_key,
            extra,
        })
    }
}

// ---------------------------------------------------------------------------
// 5. Jitsi (`olc/core/auth/jitsi`)
// ---------------------------------------------------------------------------

pub const JITSI_CREDENTIAL_KEY_ROOM: &str = "room";

#[derive(Debug, Clone, Default)]
pub struct JitsiAuth;

pub fn jitsi_parse_room_url(raw: &str) -> anyhow::Result<(String, String)> {
    let mut s = raw.trim();
    if s.is_empty() {
        anyhow::bail!("jitsi: room ID required");
    }
    if let Some(i) = s.find("://") {
        s = &s[i + 3..];
    }
    s = s.trim_start_matches('/');
    let Some(slash) = s.find('/') else {
        anyhow::bail!("jitsi: invalid room URL {raw:?} (expected host/room)");
    };
    let host = s[..slash].trim();
    let room = s[slash + 1..].trim_matches('/');
    if host.is_empty() || room.is_empty() {
        anyhow::bail!("jitsi: invalid room URL {raw:?} (expected host/room)");
    }
    Ok((host.to_owned(), room.to_owned()))
}

#[async_trait]
impl AuthProvider for JitsiAuth {
    fn engine(&self) -> &'static str {
        "jitsi"
    }

    fn default_service_url(&self) -> &'static str {
        "https://meet.handyweb.org"
    }

    async fn issue(&self, cfg: &AuthConfig) -> anyhow::Result<Credentials> {
        let (host, room) = jitsi_parse_room_url(&cfg.room_url)?;
        let mut extra = HashMap::new();
        extra.insert(JITSI_CREDENTIAL_KEY_ROOM.to_owned(), room);
        Ok(Credentials {
            url: host,
            token: String::new(),
            extra,
        })
    }
}
