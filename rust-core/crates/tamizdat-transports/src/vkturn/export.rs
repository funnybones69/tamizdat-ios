//! Public VK TURN client wrapper — 1:1 port of Go `vkturn_export.go`.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};

use super::client::{Client, ClientConfig};
use super::{parse_hashes, Credentials, VkTurnError, SHORT_ID_LEN};

#[derive(Clone, Default)]
pub struct VkTurnClientConfig {
    pub server_addr: String,
    pub short_id: [u8; SHORT_ID_LEN],
    pub vk_hashes: Vec<String>,
    pub vk_app_id: String,
    pub vk_app_secret: String,
    pub user_agent: String,
    pub device_id: String,
    pub sni: String,
    pub workers: usize,
    pub use_udp: bool,
    pub turn_host: String,
    pub turn_port: String,
    pub direct: bool,
    pub max_frame_payload: usize,
    pub connect_timeout: Duration,
    pub session_timeout: Duration,
    pub turn_user: String,
    pub turn_pass: String,
    pub turn_urls: Vec<String>,
    pub cred_cache_path: Option<PathBuf>,
    pub captcha_dir: Option<PathBuf>,
}

#[derive(Clone)]
pub struct VkTurnClient {
    inner: Arc<Client>,
}

impl VkTurnClient {
    pub fn new(config: VkTurnClientConfig) -> Result<Self, VkTurnError> {
        let credentials = if !config.turn_user.is_empty() && !config.turn_pass.is_empty() {
            Some(Credentials {
                user: config.turn_user,
                pass: config.turn_pass,
                turn_urls: config.turn_urls,
                lifetime: 0,
                fetched: SystemTime::now(),
            })
        } else {
            None
        };
        let cc = ClientConfig {
            server_addr: config.server_addr,
            short_id: config.short_id,
            vk_hashes: config.vk_hashes,
            vk_app_id: config.vk_app_id,
            vk_app_secret: config.vk_app_secret,
            user_agent: config.user_agent,
            device_id: config.device_id,
            sni: config.sni,
            workers: config.workers,
            use_udp: config.use_udp,
            turn_host: config.turn_host,
            turn_port: config.turn_port,
            direct: config.direct,
            credentials,
            max_frame_payload: config.max_frame_payload,
            connect_timeout: config.connect_timeout,
            session_timeout: config.session_timeout,
            cred_cache_path: config.cred_cache_path,
            captcha_dir: config.captcha_dir,
            acquire_override: None,
        };
        Ok(Self {
            inner: Client::new(cc)?,
        })
    }

    pub fn close(&self) {
        self.inner.close();
    }
}

#[async_trait]
impl AsyncDialer for VkTurnClient {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        let s = self.inner.dial_stream(addr).await?;
        Ok(Box::new(s))
    }

    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        let p = self.inner.dial_udp_packet(addr).await?;
        Ok(Box::new(p))
    }
}

pub fn parse_vkturn_hashes(raw: &str) -> Vec<String> {
    parse_hashes(raw)
}
