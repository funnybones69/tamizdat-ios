//! High-level VKS room client wrapper (`internal/vks/client.go`).

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;
use tokio::sync::watch;

use crate::olc::client::{run_with_ready, OlcClientConfig};
use crate::VksConfig;

#[derive(Clone, Default)]
pub struct ClientConfig {
    pub config: VksConfig,
    pub short_id_hex: String,
    pub listen_addr: String,
    pub device_id_path: String,
    pub wake_dns_server: String,
    pub wake_zone: String,
}

/// Joins the room as a client participant and serves SOCKS5 on `cfg.listen_addr`.
pub async fn run_client(
    cfg: ClientConfig,
    on_ready: Option<Arc<dyn Fn() + Send + Sync>>,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    if cfg.short_id_hex.trim().is_empty() {
        anyhow::bail!("vks: shortid required");
    }
    let mut claims = HashMap::new();
    claims.insert(
        "shortid".to_owned(),
        Value::String(cfg.short_id_hex.clone()),
    );

    let device_id = if !cfg.device_id_path.is_empty() {
        if let Ok(existing) = std::fs::read_to_string(&cfg.device_id_path) {
            let trimmed = existing.trim();
            if !trimmed.is_empty() {
                trimmed.to_owned()
            } else {
                let id = uuid::Uuid::new_v4().to_string();
                let _ = std::fs::write(&cfg.device_id_path, &id);
                id
            }
        } else {
            let id = uuid::Uuid::new_v4().to_string();
            let _ = std::fs::write(&cfg.device_id_path, &id);
            id
        }
    } else {
        uuid::Uuid::new_v4().to_string()
    };

    let olc_cfg = OlcClientConfig {
        transport: cfg.config.transport_name(),
        provider: cfg.config.provider.clone(),
        room_url: cfg.config.room_url.clone(),
        channel_id: cfg.config.channel_id.clone(),
        key_hex: cfg.config.key_hex.clone(),
        local_addr: cfg.listen_addr.clone(),
        name: cfg.config.resolved_name(),
        dns_server: cfg.config.dns_server.clone(),
        provider_token: cfg.config.provider_token.clone(),
        transport_options: cfg.config.transport_options(),
        device_id,
        claims: Some(claims),
        exit_on_reconnect_exhaustion: true,
        low_memory_smux: cfg.config.low_memory_smux,
        engine_override: cfg.config.engine_override.clone(),
        ..Default::default()
    };

    run_with_ready(olc_cfg, on_ready, shutdown).await
}
