//! Multi-room VK TURN bonding runner & seamless worker-group rotation — 1:1
//! port of Go `internal/wgturnclient/runner.go` and `internal/wgturnclient/group.go`.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rand::Rng;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, Notify};

use crate::vkcreds::{self, CaptchaSolver, FileCaptchaSolver, RjsCaptchaSolver};

use super::creds::{
    credential_reuse_duration, fetch_legacy_vk_creds, Credentials, FallbackCaptchaSolver,
    WebViewCaptchaSolver,
};
use super::dispatcher::{Dispatcher, OnWorkerCountFn};
use super::multiroom::{build_worker_group_plans, RoomCredentialCacheEntry, WORKERS_PER_GROUP};
use super::session::{run_session, SessionParams};
use super::split_tunnel::modify_config_for_split_tunnel;
use super::stats::Stats;
use super::vkcalls::{get_vk_calls_creds, normalize_vk_call_hash, VkCallsEndpoints};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:9000";
pub const DEFAULT_WORKERS: usize = WORKERS_PER_GROUP;
pub const MAX_WORKERS: usize = 20;
pub const MAX_ROOMS: usize = 4;
pub const MAX_WORKERS_PER_ROOM: usize = 20;
pub const MAX_MULTI_ROOM_WORKERS: usize = MAX_ROOMS * MAX_WORKERS_PER_ROOM;
pub const DEFAULT_VK_APP_ID: &str = "6287487";
pub const DEFAULT_VK_APP_SECRET: &str = "QbYic1K3lEV5kTGiqlq2";
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0";
const DEFAULT_CYCLE_SECS: u64 = 36_000;

pub type OnStringFn = Arc<dyn Fn(String) + Send + Sync>;
pub type OnCredentialsFn = Arc<dyn Fn(Credentials) + Send + Sync>;

#[derive(Debug, Clone, Default)]
pub struct TurnParams {
    pub host: String,
    pub port: String,
    pub hashes: Vec<String>,
    pub secondary_hash: String,
    pub sni: String,
}

#[derive(Clone)]
pub struct Config {
    pub listen: String,
    pub peer_addr: String,
    pub workers: usize,
    pub workers_per_room: usize,
    pub use_udp: bool,
    pub use_tcp: bool,
    pub vk_hashes: Vec<String>,
    pub secondary_hash: String,
    pub device_id: String,
    pub conn_password: String,
    pub vk_app_id: String,
    pub vk_app_secret: String,
    pub user_agent: String,
    pub captcha_mode: String,
    pub captcha_dir: Option<PathBuf>,
    pub captcha_wait: Duration,
    pub credential_mode: String,
    pub no_dns: bool,
    pub preloaded_creds: Option<Credentials>,
    pub on_config: Option<OnStringFn>,
    pub on_quota: Option<OnStringFn>,
    pub on_worker_count: Option<OnWorkerCountFn>,
    pub on_credentials: Option<OnCredentialsFn>,
    pub turn_host: String,
    pub turn_port: String,
    pub sni: String,
    pub split_tunnel: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN.into(),
            peer_addr: String::new(),
            workers: DEFAULT_WORKERS,
            workers_per_room: 0,
            use_udp: false,
            use_tcp: false,
            vk_hashes: Vec::new(),
            secondary_hash: String::new(),
            device_id: "unknown".into(),
            conn_password: String::new(),
            vk_app_id: DEFAULT_VK_APP_ID.into(),
            vk_app_secret: DEFAULT_VK_APP_SECRET.into(),
            user_agent: DEFAULT_USER_AGENT.into(),
            captcha_mode: "rjs".into(),
            captcha_dir: None,
            captcha_wait: Duration::from_secs(15 * 60),
            credential_mode: "auto".into(),
            no_dns: false,
            preloaded_creds: None,
            on_config: None,
            on_quota: None,
            on_worker_count: None,
            on_credentials: None,
            turn_host: String::new(),
            turn_port: String::new(),
            sni: String::new(),
            split_tunnel: false,
        }
    }
}

struct WorkerGroupParams {
    stop_rx: watch::Receiver<bool>,
    group_id: usize,
    hash_index: usize,
    tp: Arc<TurnParams>,
    peer: SocketAddr,
    disp: Arc<Dispatcher>,
    local_port: String,
    broker: Arc<ConfigBroker>,
    worker_ids: Vec<usize>,
    stats: Arc<Stats>,
    wait_ready: Option<Arc<Notify>>,
    signal_ready: Option<Arc<Notify>>,
}

struct ConfigBroker {
    tx: mpsc::Sender<String>,
    sent: AtomicBool,
    in_flight: AtomicBool,
}

impl ConfigBroker {
    fn new(tx: mpsc::Sender<String>) -> Arc<Self> {
        Arc::new(Self {
            tx,
            sent: AtomicBool::new(false),
            in_flight: AtomicBool::new(false),
        })
    }

    fn claim(&self) -> bool {
        !self.sent.load(Ordering::Acquire)
            && self
                .in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    fn complete(&self, delivered: bool) {
        if delivered {
            self.sent.store(true, Ordering::Release);
        }
        self.in_flight.store(false, Ordering::Release);
    }

    fn is_sent(&self) -> bool {
        self.sent.load(Ordering::Acquire)
    }
}

pub struct Runner {
    cfg: Config,
    preloaded_creds: Mutex<Option<(Credentials, Instant)>>,
    room_creds: Mutex<HashMap<String, RoomCredentialCacheEntry>>,
    group_auth_lock: Arc<AsyncMutex<()>>,
    room_auth_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    captcha_tx: mpsc::Sender<String>,
    captcha_rx: Arc<AsyncMutex<mpsc::Receiver<String>>>,
    paused: AtomicBool,
    stop_tx: Mutex<Option<watch::Sender<bool>>>,
    http_client: reqwest::Client,
}

impl Runner {
    pub fn new(mut cfg: Config) -> Result<Arc<Self>, String> {
        cfg.listen = cfg.listen.trim().to_owned();
        if cfg.listen.is_empty() {
            cfg.listen = DEFAULT_LISTEN.into();
        }
        cfg.peer_addr = cfg.peer_addr.trim().to_owned();
        cfg.secondary_hash = cfg.secondary_hash.trim().to_owned();
        cfg.device_id = cfg.device_id.trim().to_owned();
        if cfg.device_id.is_empty() {
            cfg.device_id = "unknown".into();
        }
        cfg.vk_app_id = cfg.vk_app_id.trim().to_owned();
        if cfg.vk_app_id.is_empty() {
            cfg.vk_app_id = DEFAULT_VK_APP_ID.into();
        }
        cfg.vk_app_secret = cfg.vk_app_secret.trim().to_owned();
        if cfg.vk_app_secret.is_empty() {
            cfg.vk_app_secret = DEFAULT_VK_APP_SECRET.into();
        }
        cfg.captcha_mode = cfg.captcha_mode.trim().to_owned();
        if cfg.captcha_mode.is_empty() {
            cfg.captcha_mode = "rjs".into();
        }
        if cfg.captcha_wait.is_zero() {
            cfg.captcha_wait = Duration::from_secs(15 * 60);
        }
        cfg.credential_mode = cfg.credential_mode.trim().to_ascii_lowercase();
        if cfg.credential_mode.is_empty() {
            cfg.credential_mode = "auto".into();
        }
        if !matches!(
            cfg.credential_mode.as_str(),
            "auto" | "anonymous-only" | "rjs-only"
        ) {
            return Err("credential mode must be auto, anonymous-only, or rjs-only".into());
        }
        cfg.user_agent = cfg.user_agent.trim().to_owned();
        if cfg.user_agent.is_empty() {
            cfg.user_agent = DEFAULT_USER_AGENT.into();
        }
        if !cfg.use_tcp && !cfg.use_udp {
            cfg.use_tcp = true;
        }
        cfg.vk_hashes = normalize_vk_call_hashes(&cfg.vk_hashes);
        if cfg.vk_hashes.is_empty() && cfg.preloaded_creds.is_some() {
            cfg.vk_hashes = vec!["preloaded".into()];
        }
        if cfg.peer_addr.is_empty() || cfg.vk_hashes.is_empty() {
            return Err("PeerAddr and VKHashes are required".into());
        }
        if cfg.workers_per_room > 0 {
            if cfg.vk_hashes.len() > MAX_ROOMS {
                return Err(format!("multi-room supports at most {MAX_ROOMS} rooms"));
            }
            if cfg.workers_per_room > MAX_WORKERS_PER_ROOM {
                return Err(format!(
                    "workers per room must be between 1 and {MAX_WORKERS_PER_ROOM}"
                ));
            }
            if !cfg.secondary_hash.is_empty() {
                return Err("secondary hash is incompatible with multi-room mode".into());
            }
            if cfg.preloaded_creds.is_some() {
                return Err(
                    "single preloaded credential set is incompatible with multi-room mode".into(),
                );
            }
            cfg.workers = cfg.workers_per_room * cfg.vk_hashes.len();
            if cfg.workers > MAX_MULTI_ROOM_WORKERS {
                return Err(format!(
                    "multi-room worker total exceeds {MAX_MULTI_ROOM_WORKERS}"
                ));
            }
        } else {
            cfg.workers = normalize_worker_count(cfg.workers);
        }

        let preloaded = cfg.preloaded_creds.clone();
        let (captcha_tx, captcha_rx) = mpsc::channel(4);
        let r = Arc::new(Self {
            cfg,
            preloaded_creds: Mutex::new(None),
            room_creds: Mutex::new(HashMap::new()),
            group_auth_lock: Arc::new(AsyncMutex::new(())),
            room_auth_locks: Mutex::new(HashMap::new()),
            captcha_tx,
            captcha_rx: Arc::new(AsyncMutex::new(captcha_rx)),
            paused: AtomicBool::new(false),
            stop_tx: Mutex::new(None),
            http_client: vkcreds::new_chrome_http_client(),
        });
        if let Some(creds) = preloaded {
            r.update_preloaded_creds(creds);
        }
        Ok(r)
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn submit_captcha_result(&self, result: String) {
        let _ = self.captcha_tx.try_send(result);
    }

    pub fn update_preloaded_creds(&self, creds: Credentials) {
        let exp = Instant::now() + credential_reuse_duration(Some(&creds));
        *self.preloaded_creds.lock() = Some((creds, exp));
    }

    pub fn current_preloaded_creds(&self) -> Option<Credentials> {
        let mut guard = self.preloaded_creds.lock();
        let (creds, exp) = guard.as_ref()?;
        if Instant::now() >= *exp {
            *guard = None;
            return None;
        }
        Some(creds.clone())
    }

    pub fn update_room_creds(&self, hash: &str, creds: Credentials) {
        let exp = Instant::now() + credential_reuse_duration(Some(&creds));
        self.room_creds.lock().insert(
            hash.to_owned(),
            RoomCredentialCacheEntry {
                creds,
                expires_at: exp,
            },
        );
    }

    pub fn current_room_creds(&self, hash: &str) -> Option<Credentials> {
        let mut guard = self.room_creds.lock();
        let entry = guard.get(hash)?;
        if Instant::now() >= entry.expires_at {
            guard.remove(hash);
            return None;
        }
        Some(entry.creds.clone())
    }

    pub fn shutdown(&self) {
        if let Some(tx) = self.stop_tx.lock().take() {
            let _ = tx.send(true);
        }
    }

    pub async fn start(
        self: &Arc<Self>,
        mut external_stop: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let (run_stop_tx, run_stop_rx) = watch::channel(false);
        {
            let mut slot = self.stop_tx.lock();
            if slot.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "runner already started",
                ));
            }
            *slot = Some(run_stop_tx.clone());
        }

        // Propagate external cancellation into internal stop channel.
        let fwd_tx = run_stop_tx.clone();
        tokio::spawn(async move {
            let _ = external_stop.changed().await;
            let _ = fwd_tx.send(true);
        });

        let peer: SocketAddr = tokio::net::lookup_host(&self.cfg.peer_addr)
            .await?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "resolve PeerAddr failed"))?;

        let local_sock = Arc::new(UdpSocket::bind(&self.cfg.listen).await?);
        let local_port = local_sock.local_addr()?.port().to_string();

        let tp = Arc::new(TurnParams {
            host: self.cfg.turn_host.clone(),
            port: self.cfg.turn_port.clone(),
            hashes: self.cfg.vk_hashes.clone(),
            secondary_hash: self.cfg.secondary_hash.clone(),
            sni: self.cfg.sni.clone(),
        });

        let stats = Stats::new();
        let stats_task = tokio::spawn(Arc::clone(&stats).run_loop(run_stop_rx.clone()));

        let disp = Dispatcher::start(Arc::clone(&local_sock), Arc::clone(&stats));
        disp.set_on_worker_count(self.cfg.on_worker_count.clone());

        let (config_tx, mut config_rx) = mpsc::channel::<String>(1);
        let broker = ConfigBroker::new(config_tx);

        let on_config = self.cfg.on_config.clone();
        let split_tunnel = self.cfg.split_tunnel;
        let peer_ip = peer.ip();
        let mut cfg_stop = run_stop_rx.clone();
        let config_task = tokio::spawn(async move {
            tokio::select! {
                _ = cfg_stop.changed() => {}
                maybe_raw = config_rx.recv() => {
                    if let Some(raw) = maybe_raw {
                        if !raw.is_empty() {
                            let mut final_conf = ensure_config_mtu(&raw);
                            if split_tunnel {
                                final_conf = modify_config_for_split_tunnel(&final_conf, peer_ip);
                            }
                            if let Some(cb) = on_config {
                                cb(final_conf);
                            }
                        }
                    }
                }
            }
        });

        let plans = build_worker_group_plans(
            self.cfg.workers,
            self.cfg.vk_hashes.len(),
            self.cfg.workers_per_room,
        );
        let num_groups = plans.len();
        let mut worker_id_counter = 1usize;
        let mut room_wait_ready: Vec<Option<Arc<Notify>>> = vec![None; self.cfg.vk_hashes.len()];
        let mut group_tasks = Vec::with_capacity(num_groups);

        for (g, plan) in plans.iter().enumerate() {
            let my_wait = room_wait_ready[plan.hash_index].take();
            let my_signal = if g + 1 < num_groups && plans[g + 1].hash_index == plan.hash_index {
                let n = Arc::new(Notify::new());
                room_wait_ready[plan.hash_index] = Some(Arc::clone(&n));
                Some(n)
            } else {
                None
            };
            let ids: Vec<usize> = (0..plan.worker_count)
                .map(|_| {
                    let id = worker_id_counter;
                    worker_id_counter += 1;
                    id
                })
                .collect();

            let r = Arc::clone(self);
            let tp_g = Arc::clone(&tp);
            let disp_g = Arc::clone(&disp);
            let broker_g = Arc::clone(&broker);
            let stats_g = Arc::clone(&stats);
            let port_g = local_port.clone();
            let stop_g = run_stop_rx.clone();
            let hash_index = plan.hash_index;
            group_tasks.push(tokio::spawn(async move {
                r.worker_group(WorkerGroupParams {
                    stop_rx: stop_g,
                    group_id: g + 1,
                    hash_index,
                    tp: tp_g,
                    peer,
                    disp: disp_g,
                    local_port: port_g,
                    broker: broker_g,
                    worker_ids: ids,
                    stats: stats_g,
                    wait_ready: my_wait,
                    signal_ready: my_signal,
                })
                .await;
            }));
        }

        for t in group_tasks {
            let _ = t.await;
        }
        disp.shutdown();
        let _ = run_stop_tx.send(true);
        let _ = config_task.await;
        let _ = stats_task.await;
        *self.stop_tx.lock() = None;
        Ok(())
    }

    async fn worker_group(self: Arc<Self>, params: WorkerGroupParams) {
        let WorkerGroupParams {
            mut stop_rx,
            group_id,
            hash_index,
            tp,
            peer,
            disp,
            local_port,
            broker,
            worker_ids,
            stats,
            wait_ready,
            signal_ready,
        } = params;
        if let Some(wait) = wait_ready {
            tokio::select! {
                _ = wait.notified() => {}
                _ = stop_rx.changed() => return,
            }
        }

        let mut prev_batch_stop: Option<watch::Sender<bool>> = None;
        let mut signaled = false;

        loop {
            if *stop_rx.borrow() {
                break;
            }

            // Doze-mode pause.
            if self.is_paused() {
                if let Some(tx) = prev_batch_stop.take() {
                    let _ = tx.send(true);
                }
                while self.is_paused() {
                    tokio::select! {
                        _ = stop_rx.changed() => return,
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
            }

            let hash = tp.hashes[hash_index % tp.hashes.len()].clone();
            let creds = {
                let lock = self.credential_lock(&hash);
                let _guard = lock.lock().await;
                self.get_creds_with_fallback(&tp, &hash, &stats).await
            };

            let creds = match creds {
                Ok(c) => c,
                Err(err) => {
                    tracing::warn!(group_id, %err, "[group] credential fetch failed");
                    tokio::select! {
                        _ = stop_rx.changed() => return,
                        _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                    }
                }
            };

            let sleep_secs = if creds.lifetime > 120 {
                (creds.lifetime - 120) as u64
            } else {
                DEFAULT_CYCLE_SECS
            };
            let cycle_dur = Duration::from_secs(sleep_secs);

            // Seamless rotation: tear down previous batch only AFTER fresh creds arrive.
            if let Some(tx) = prev_batch_stop.take() {
                let _ = tx.send(true);
            }

            let (batch_stop_tx, batch_stop_rx) = watch::channel(false);
            let (refresh_tx, mut refresh_rx) = mpsc::channel::<()>(1);
            let (quota_tx, mut quota_rx) = mpsc::channel::<()>(1);
            let quota_workers = Arc::new(Mutex::new(HashSet::<usize>::new()));
            let not_found_workers = Arc::new(Mutex::new(HashSet::<usize>::new()));

            if !signaled {
                signaled = true;
                if let Some(sig) = signal_ready.clone() {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        sig.notify_waiters();
                    });
                }
            }

            for (i, &wid) in worker_ids.iter().enumerate() {
                let delay = Duration::from_millis(i as u64 * 500);
                let mut b_stop = batch_stop_rx.clone();
                let tp_w = Arc::clone(&tp);
                let disp_w = Arc::clone(&disp);
                let broker_w = Arc::clone(&broker);
                let stats_w = Arc::clone(&stats);
                let creds_w = creds.clone();
                let port_w = local_port.clone();
                let dev_id = self.cfg.device_id.clone();
                let pass = self.cfg.conn_password.clone();
                let use_udp = self.cfg.use_udp;
                let on_quota = self.cfg.on_quota.clone();
                let qw = Arc::clone(&quota_workers);
                let nfw = Arc::clone(&not_found_workers);
                let r_tx = refresh_tx.clone();
                let q_tx = quota_tx.clone();
                let w_total = worker_ids.len();

                tokio::spawn(async move {
                    if !delay.is_zero() {
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {}
                            _ = b_stop.changed() => return,
                        }
                    }
                    loop {
                        if *b_stop.borrow() {
                            return;
                        }
                        let get_conf = broker_w.claim();
                        let cfg_tx = if get_conf {
                            Some(broker_w.tx.clone())
                        } else {
                            None
                        };
                        let (delivered, res) = run_session(SessionParams {
                            stop_rx: b_stop.clone(),
                            tp: &tp_w,
                            peer,
                            dispatcher: &disp_w,
                            local_port: &port_w,
                            use_udp,
                            get_config: get_conf,
                            config_tx: cfg_tx,
                            session_id: wid,
                            creds: &creds_w,
                            device_id: &dev_id,
                            password: &pass,
                            stats: &stats_w,
                        })
                        .await;
                        if get_conf {
                            broker_w.complete(delivered);
                        }
                        if let Err(err_str) = res {
                            if *b_stop.borrow() {
                                return;
                            }
                            let lower = err_str.to_ascii_lowercase();
                            if err_str.contains("FATAL_AUTH") || lower.contains("hash is dead") {
                                return;
                            }
                            if lower.contains("quota") || lower.contains("486") {
                                let q_count = {
                                    let mut set = qw.lock();
                                    set.insert(wid);
                                    set.len()
                                };
                                let threshold = w_total.clamp(1, 5);
                                if q_count >= threshold && !broker_w.is_sent() {
                                    if let Some(ref cb) = on_quota {
                                        cb(err_str);
                                    }
                                    let _ = q_tx.try_send(());
                                }
                                return;
                            }
                            if lower.contains("stream closed") {
                                let _ = r_tx.try_send(());
                            } else if lower.contains("attribute not found")
                                || lower.contains("unauthorized")
                                || lower.contains("allocation mismatch")
                                || lower.contains("error 508")
                            {
                                let nf_count = {
                                    let mut set = nfw.lock();
                                    set.insert(wid);
                                    set.len()
                                };
                                if nf_count >= 8 {
                                    let _ = r_tx.try_send(());
                                }
                            }
                        }
                        let jitter_secs = rand::thread_rng().gen_range(5..=15);
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(jitter_secs)) => {}
                            _ = b_stop.changed() => return,
                        }
                    }
                });
            }

            prev_batch_stop = Some(batch_stop_tx);

            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(cycle_dur) => {}
                _ = refresh_rx.recv() => {}
                _ = quota_rx.recv() => {
                    if let Some(tx) = prev_batch_stop.take() {
                        let _ = tx.send(true);
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(10 * 60)) => {}
                        _ = stop_rx.changed() => break,
                    }
                }
            }
        }

        if let Some(tx) = prev_batch_stop.take() {
            let _ = tx.send(true);
        }
    }

    fn credential_lock(&self, hash: &str) -> Arc<AsyncMutex<()>> {
        if self.cfg.workers_per_room == 0 {
            return Arc::clone(&self.group_auth_lock);
        }
        let key = normalize_vk_call_hash(hash);
        let mut locks = self.room_auth_locks.lock();
        Arc::clone(
            locks
                .entry(key)
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    async fn get_creds_with_fallback(
        &self,
        tp: &TurnParams,
        hash: &str,
        stats: &Arc<Stats>,
    ) -> Result<Credentials, String> {
        if self.cfg.workers_per_room > 0 {
            if let Some(c) = self.current_room_creds(hash) {
                return Ok(c);
            }
        } else if let Some(c) = self.current_preloaded_creds() {
            return Ok(c);
        }

        match self.get_creds_for_hash(hash, 5, stats).await {
            Ok(creds) => {
                self.publish_fresh_credentials(hash, creds.clone());
                Ok(creds)
            }
            Err(err) => {
                if !tp.secondary_hash.is_empty() && hash != tp.secondary_hash {
                    let creds = self
                        .get_creds_for_hash(&tp.secondary_hash, 3, stats)
                        .await?;
                    self.publish_fresh_credentials(hash, creds.clone());
                    return Ok(creds);
                }
                Err(err)
            }
        }
    }

    fn publish_fresh_credentials(&self, hash: &str, creds: Credentials) {
        if self.cfg.workers_per_room > 0 {
            self.update_room_creds(hash, creds);
            return;
        }
        self.update_preloaded_creds(creds.clone());
        if let Some(ref cb) = self.cfg.on_credentials {
            cb(creds);
        }
    }

    async fn get_creds_for_hash(
        &self,
        hash: &str,
        legacy_retries: usize,
        stats: &Arc<Stats>,
    ) -> Result<Credentials, String> {
        let mode = self.cfg.credential_mode.as_str();
        if mode != "rjs-only" {
            let endpoints = VkCallsEndpoints::default();
            match get_vk_calls_creds(&self.http_client, &endpoints, hash).await {
                Ok(creds) => return Ok(creds),
                Err(_) if mode == "anonymous-only" => {
                    stats.creds_errors.fetch_add(1, Ordering::Relaxed);
                    return Err("anonymous VKCalls credential flow failed".into());
                }
                Err(_) => {}
            }
        }

        let solver = self.build_captcha_solver(hash);
        match fetch_legacy_vk_creds(
            &self.cfg.vk_app_id,
            &self.cfg.vk_app_secret,
            &self.cfg.user_agent,
            &self.cfg.device_id,
            hash,
            legacy_retries,
            solver,
        )
        .await
        {
            Ok(c) => Ok(c),
            Err(e) => {
                stats.creds_errors.fetch_add(1, Ordering::Relaxed);
                if e.to_ascii_lowercase().contains("hash is dead") {
                    Err("hash is dead: credential providers rejected room".into())
                } else {
                    Err("anonymous VKCalls and automatic captcha fallback failed".into())
                }
            }
        }
    }

    fn build_captcha_solver(&self, hash: &str) -> Option<Arc<dyn CaptchaSolver>> {
        match self.cfg.captcha_mode.as_str() {
            "wv" => Some(Arc::new(WebViewCaptchaSolver::new(Arc::clone(
                &self.captcha_rx,
            )))),
            "manual" => {
                self.cfg.captcha_dir.as_ref().map(|dir| {
                    Arc::new(FileCaptchaSolver::new(dir.clone())) as Arc<dyn CaptchaSolver>
                })
            }
            _ => {
                let profile = vkcreds::generate_bot_profile(&self.cfg.user_agent, hash, 1);
                let rjs: Arc<dyn CaptchaSolver> =
                    Arc::new(RjsCaptchaSolver::new(self.http_client.clone(), profile));
                if let Some(ref dir) = self.cfg.captcha_dir {
                    Some(Arc::new(FallbackCaptchaSolver::new(
                        rjs,
                        FileCaptchaSolver {
                            dir: dir.clone(),
                            poll_every: Duration::from_secs(2),
                            timeout: self.cfg.captcha_wait,
                        },
                    )))
                } else {
                    Some(rjs)
                }
            }
        }
    }
}

pub fn parse_hashes(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(normalize_vk_call_hash)
        .filter(|h| !h.is_empty())
        .collect()
}

pub fn normalize_vk_call_hashes(hashes: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(hashes.len());
    let mut seen = HashSet::new();
    for h in hashes {
        let norm = normalize_vk_call_hash(h);
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

fn normalize_worker_count(n: usize) -> usize {
    if n == 0 {
        DEFAULT_WORKERS
    } else {
        n.clamp(1, MAX_WORKERS)
    }
}

pub fn ensure_config_mtu(conf: &str) -> String {
    if conf.contains("MTU =") {
        return conf.to_owned();
    }
    let mut out = Vec::new();
    for line in conf.lines() {
        out.push(line);
        if line.trim() == "[Interface]" {
            out.push("MTU = 1280");
        }
    }
    out.join("\n")
}
