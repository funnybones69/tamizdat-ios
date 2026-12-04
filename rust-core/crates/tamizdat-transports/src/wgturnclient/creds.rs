//! Credential structures, cache TTL calculation, and VKCalls/RJS/manual/WV
//! acquisition helpers — 1:1 port of Go `internal/wgturnclient/creds.go`.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::vkcreds::{self, CaptchaSolver, Config as VkCredsConfig, FileCaptchaSolver};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnServer {
    pub host: String,
    pub port: u16,
    /// `"turn"` or `"turns"`.
    pub scheme: String,
    /// `"udp"` or `"tcp"`.
    pub transport: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Credentials {
    pub user: String,
    pub pass: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub turn_urls: Vec<String>,
    #[serde(default)]
    pub turn_servers: Vec<TurnServer>,
    #[serde(default)]
    pub lifetime: i64,
}

pub fn credential_reuse_duration(creds: Option<&Credentials>) -> Duration {
    let lifetime = creds.map(|c| c.lifetime).filter(|&l| l > 0).unwrap_or(600);
    let safety = if lifetime <= 60 {
        5
    } else if lifetime <= 240 {
        30
    } else {
        120
    };
    let secs = (lifetime - safety).max(5) as u64;
    Duration::from_secs(secs)
}

/// Captcha solver bridging WebView stdin/stdout (`CAPTCHA_SOLVE|...` / `CAPTCHA_RESULT|...`).
pub struct WebViewCaptchaSolver {
    rx: Arc<AsyncMutex<tokio::sync::mpsc::Receiver<String>>>,
}

impl WebViewCaptchaSolver {
    pub fn new(rx: Arc<AsyncMutex<tokio::sync::mpsc::Receiver<String>>>) -> Self {
        Self { rx }
    }
}

#[async_trait]
impl CaptchaSolver for WebViewCaptchaSolver {
    async fn solve_captcha(
        &self,
        redirect_uri: &str,
        session_token: &str,
    ) -> Result<String, String> {
        let mut rx = self.rx.lock().await;
        // Drain stale results.
        while rx.try_recv().is_ok() {}
        println!("CAPTCHA_SOLVE|{redirect_uri}|{session_token}");
        let _ = std::io::stdout().flush();

        match tokio::time::timeout(Duration::from_secs(300), rx.recv()).await {
            Ok(Some(res)) => {
                if let Some(err) = res.strip_prefix("error:") {
                    Err(format!("WV captcha error: {err}"))
                } else {
                    Ok(res)
                }
            }
            Ok(None) => Err("WV captcha channel closed".into()),
            Err(_) => Err("WV captcha timeout (5m)".into()),
        }
    }
}

/// Captcha solver that attempts automated RJS first and falls back to the
/// filesystem human-in-the-loop solver when `captcha_dir` is configured.
pub struct FallbackCaptchaSolver {
    primary: Arc<dyn CaptchaSolver>,
    fallback: FileCaptchaSolver,
}

impl FallbackCaptchaSolver {
    pub fn new(primary: Arc<dyn CaptchaSolver>, fallback: FileCaptchaSolver) -> Self {
        Self { primary, fallback }
    }
}

#[async_trait]
impl CaptchaSolver for FallbackCaptchaSolver {
    async fn solve_captcha(
        &self,
        redirect_uri: &str,
        session_token: &str,
    ) -> Result<String, String> {
        match self
            .primary
            .solve_captcha(redirect_uri, session_token)
            .await
        {
            Ok(tok) => Ok(tok),
            Err(_) => {
                tracing::info!(
                    "[captcha] headless RJS rejected; waiting for browser solve via local panel"
                );
                self.fallback
                    .solve_captcha(redirect_uri, session_token)
                    .await
            }
        }
    }
}

pub async fn fetch_legacy_vk_creds(
    app_id: &str,
    app_secret: &str,
    user_agent: &str,
    device_id: &str,
    hash: &str,
    retries: usize,
    solver: Option<Arc<dyn CaptchaSolver>>,
) -> Result<Credentials, String> {
    let cfg = VkCredsConfig {
        app_id: app_id.to_owned(),
        app_secret: app_secret.to_owned(),
        user_agent: user_agent.to_owned(),
        device_id: device_id.to_owned(),
        captcha_solver: solver,
        max_retries: retries.max(1),
        ..Default::default()
    };
    let vc = vkcreds::get_credentials(&cfg, hash)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Credentials {
        user: vc.user,
        pass: vc.pass,
        source: "legacy-rjs".into(),
        turn_urls: vc.turn_urls,
        turn_servers: Vec::new(),
        lifetime: vc.lifetime,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuse_duration_safety_margins() {
        let c = Credentials {
            lifetime: 600,
            ..Default::default()
        };
        assert_eq!(
            credential_reuse_duration(Some(&c)),
            Duration::from_secs(480)
        );
        let short = Credentials {
            lifetime: 120,
            ..Default::default()
        };
        assert_eq!(
            credential_reuse_duration(Some(&short)),
            Duration::from_secs(90)
        );
        let tiny = Credentials {
            lifetime: 30,
            ..Default::default()
        };
        assert_eq!(
            credential_reuse_duration(Some(&tiny)),
            Duration::from_secs(25)
        );
    }
}
