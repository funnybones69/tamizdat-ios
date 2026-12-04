//! Background VK TURN credential refresh manager implementing
//! `tamizdat_core::traits::TurnCredsProvider` — 1:1 port of Go
//! `internal/turncreds/manager.go`.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tamizdat_core::bundle::TurnCredsEntry;
use tamizdat_core::traits::TurnCredsProvider;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::{watch, Notify};

use crate::vkcreds::{self, Config as VkConfig, Credentials};

pub type FetchFuture = Pin<Box<dyn Future<Output = Result<Credentials, String>> + Send>>;
pub type FetchFn = Arc<dyn Fn(VkConfig, String) -> FetchFuture + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ManagerStatus {
    pub enabled: bool,
    pub has_creds: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub turn_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub lifetime_seconds: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fetched_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error_at: String,
    pub fetch_count: u64,
    pub error_count: u64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

struct ManagerState {
    creds: Option<Credentials>,
    fetched_at: Option<SystemTime>,
    expires_at: Option<SystemTime>,
    last_err: Option<String>,
    last_err_at: Option<SystemTime>,
    fetch_count: u64,
    error_count: u64,
    consecutive_errs: u64,
    cfg: Option<VkConfig>,
    hash: String,
}

pub struct Manager {
    state: RwLock<ManagerState>,
    enabled: AtomicBool,
    refresh_notify: Notify,
    stop_tx: RwLock<Option<watch::Sender<bool>>>,
    done_rx: RwLock<Option<tokio::sync::oneshot::Receiver<()>>>,
    fetcher: FetchFn,
}

impl Manager {
    pub fn new(cfg: Option<VkConfig>, hash: impl Into<String>, enabled: bool) -> Arc<Self> {
        let default_fetcher: FetchFn = Arc::new(|c, h| {
            Box::pin(async move {
                vkcreds::get_credentials(&c, &h)
                    .await
                    .map_err(|e| e.to_string())
            })
        });
        Self::new_with_fetcher(cfg, hash, enabled, default_fetcher)
    }

    pub fn new_with_fetcher(
        cfg: Option<VkConfig>,
        hash: impl Into<String>,
        enabled: bool,
        fetcher: FetchFn,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(ManagerState {
                creds: None,
                fetched_at: None,
                expires_at: None,
                last_err: None,
                last_err_at: None,
                fetch_count: 0,
                error_count: 0,
                consecutive_errs: 0,
                cfg,
                hash: hash.into(),
            }),
            enabled: AtomicBool::new(enabled),
            refresh_notify: Notify::new(),
            stop_tx: RwLock::new(None),
            done_rx: RwLock::new(None),
            fetcher,
        })
    }

    pub fn start(self: &Arc<Self>) {
        let (stop_tx, stop_rx) = watch::channel(false);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        *self.stop_tx.write() = Some(stop_tx);
        *self.done_rx.write() = Some(done_rx);

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            mgr.run_loop(stop_rx).await;
            let _ = done_tx.send(());
        });
    }

    pub async fn stop(&self) {
        if let Some(tx) = self.stop_tx.write().take() {
            let _ = tx.send(true);
        }
        let rx = self.done_rx.write().take();
        if let Some(rx) = rx {
            let _ = rx.await;
        }
    }

    pub fn reload(&self, cfg: Option<VkConfig>, hash: impl Into<String>, enabled: bool) {
        let hash = hash.into();
        let was_enabled = self.enabled.swap(enabled, Ordering::AcqRel);
        {
            let mut st = self.state.write();
            st.cfg = cfg;
            st.hash = hash;
            if !enabled && was_enabled {
                st.creds = None;
                st.last_err = None;
                tracing::info!("[turncreds] disabled by settings reload");
            }
        }
        if enabled {
            self.force_refresh();
        }
    }

    pub fn force_refresh(&self) {
        self.refresh_notify.notify_one();
    }

    pub fn status(&self) -> ManagerStatus {
        let st = self.state.read();
        let mut s = ManagerStatus {
            enabled: self.enabled.load(Ordering::Acquire),
            has_creds: st.creds.is_some(),
            fetch_count: st.fetch_count,
            error_count: st.error_count,
            ..Default::default()
        };
        if let Some(creds) = &st.creds {
            s.turn_urls = creds.turn_urls.clone();
            s.lifetime_seconds = creds.lifetime;
            s.username = if creds.user.len() > 8 {
                format!("{}...", &creds.user[..8])
            } else {
                creds.user.clone()
            };
            if let Some(t) = st.fetched_at {
                s.fetched_at = fmt_rfc3339(t);
            }
            if let Some(t) = st.expires_at {
                s.expires_at = fmt_rfc3339(t);
            }
        }
        if let Some(err) = &st.last_err {
            s.last_error = err.clone();
            if let Some(t) = st.last_err_at {
                s.last_error_at = fmt_rfc3339(t);
            }
        }
        s
    }

    async fn run_loop(self: Arc<Self>, mut stop_rx: watch::Receiver<bool>) {
        if self.enabled.load(Ordering::Acquire) {
            self.do_fetch().await;
        }
        loop {
            let next_refresh = self.compute_next_refresh();
            tokio::select! {
                _ = stop_rx.changed() => return,
                _ = self.refresh_notify.notified() => {}
                _ = tokio::time::sleep(next_refresh) => {}
            }
            if *stop_rx.borrow() {
                return;
            }
            if self.enabled.load(Ordering::Acquire) {
                self.do_fetch().await;
            }
        }
    }

    pub(crate) fn compute_next_refresh(&self) -> Duration {
        let st = self.state.read();
        if let (Some(creds), Some(fetched_at)) = (&st.creds, st.fetched_at) {
            if creds.lifetime > 0 {
                let full_life = Duration::from_secs(creds.lifetime as u64);
                let target = Duration::from_secs_f64(full_life.as_secs_f64() * 0.8);
                let elapsed = SystemTime::now()
                    .duration_since(fetched_at)
                    .unwrap_or_default();
                let rem = target.saturating_sub(elapsed);
                return rem.max(Duration::from_secs(30));
            }
        }
        if st.last_err.is_some() {
            let shift = st.consecutive_errs.min(4) as u32;
            let backoff = Duration::from_secs(30u64.saturating_mul(1u64 << shift));
            return backoff.min(Duration::from_secs(300));
        }
        Duration::from_secs(60)
    }

    pub async fn do_fetch(&self) {
        let (cfg, hash) = {
            let st = self.state.read();
            (st.cfg.clone(), st.hash.clone())
        };
        if hash.is_empty() {
            let mut st = self.state.write();
            st.last_err = Some("turn_vk_call_hash is empty".into());
            st.last_err_at = Some(SystemTime::now());
            return;
        }
        let Some(cfg) = cfg else {
            let mut st = self.state.write();
            st.last_err = Some("VK credentials not configured (app_id or app_secret empty)".into());
            st.last_err_at = Some(SystemTime::now());
            return;
        };
        if cfg.app_id.is_empty() || cfg.app_secret.is_empty() {
            let mut st = self.state.write();
            st.last_err = Some("VK credentials not configured (app_id or app_secret empty)".into());
            st.last_err_at = Some(SystemTime::now());
            return;
        }

        let res = tokio::time::timeout(Duration::from_secs(90), (self.fetcher)(cfg, hash)).await;
        let now = SystemTime::now();
        let mut st = self.state.write();
        st.fetch_count += 1;
        match res {
            Ok(Ok(creds)) => {
                st.consecutive_errs = 0;
                st.fetched_at = Some(now);
                st.expires_at = Some(if creds.lifetime > 0 {
                    now + Duration::from_secs(creds.lifetime as u64)
                } else {
                    now + Duration::from_secs(3600)
                });
                st.creds = Some(creds);
                st.last_err = None;
            }
            Ok(Err(err)) => {
                st.error_count += 1;
                st.consecutive_errs += 1;
                st.last_err = Some(err);
                st.last_err_at = Some(now);
            }
            Err(_) => {
                st.error_count += 1;
                st.consecutive_errs += 1;
                st.last_err = Some("credential fetch timed out (90s)".into());
                st.last_err_at = Some(now);
            }
        }
    }
}

impl TurnCredsProvider for Manager {
    fn current_turn_creds(&self) -> Option<TurnCredsEntry> {
        if !self.enabled.load(Ordering::Acquire) {
            return None;
        }
        let st = self.state.read();
        let creds = st.creds.as_ref()?;
        if let Some(exp) = st.expires_at {
            if SystemTime::now() > exp {
                return None;
            }
        }
        Some(TurnCredsEntry {
            username: creds.user.clone(),
            password: creds.pass.clone(),
            urls: creds.turn_urls.clone(),
            lifetime: creds.lifetime,
        })
    }
}

fn fmt_rfc3339(ts: SystemTime) -> String {
    OffsetDateTime::from(ts)
        .format(&Rfc3339)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn manager_fetches_serves_and_disables_on_reload() {
        let fetcher: FetchFn = Arc::new(|_cfg, _hash| {
            Box::pin(async {
                Ok(Credentials {
                    user: "turn-user-123456".into(),
                    pass: "turn-pass".into(),
                    turn_urls: vec!["193.203.43.11:19302".into()],
                    lifetime: 3600,
                })
            })
        });
        let cfg = VkConfig {
            app_id: "6287487".into(),
            app_secret: "secret".into(),
            ..Default::default()
        };

        let mgr = Manager::new_with_fetcher(Some(cfg.clone()), "hash-abc", true, fetcher);
        mgr.do_fetch().await;

        let entry = mgr.current_turn_creds().expect("creds available");
        assert_eq!(entry.username, "turn-user-123456");
        assert_eq!(entry.urls, vec!["193.203.43.11:19302"]);
        let status = mgr.status();
        assert!(status.has_creds);
        assert_eq!(status.username, "turn-use...");
        assert_eq!(status.fetch_count, 1);

        mgr.reload(Some(cfg), "hash-abc", false);
        assert!(mgr.current_turn_creds().is_none());
    }
}
