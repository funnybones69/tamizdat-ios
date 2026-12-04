//! OLC auth provider: Yandex Telemost (`internal/vks/olc/core/auth/telemost`).

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::RwLock;
use serde::Deserialize;
use uuid::Uuid;

use crate::olc::protect::{build_http_client, NetOptions};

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
// Yandex Telemost (`olc/core/auth/telemost`)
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
