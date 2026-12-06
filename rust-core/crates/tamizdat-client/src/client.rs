//! High-level Tamizdat `Client` — 1:1 port of Go `client.go` + `samizdat.go`.
//!
//! Orchestrates `ConnPool`, `SessionIdCache`, `HandshakeLimiter`, `BundleCache`,
//! `CoverDriver`, `RttProbe`, SNI rotation (`pick_server_name_excluding`),
//! fingerprint selection, and implements `tamizdat_core::traits::AsyncDialer`.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use rand::RngCore;
use tamizdat_core::bundle::{
    ConfigBundle, FingerprintEntry, NotificationEntry, SniEntry, TurnCredsEntry, TurnProfileEntry,
};
use tamizdat_core::configurl;
use tamizdat_core::dpi::fingerprint::{
    is_apple_platform, pick_weighted_fingerprint, FingerprintId, FingerprintRotator,
};
use tamizdat_core::dpi::geneva::GenevaBandit;
use tamizdat_core::sni_pool::pick_weighted_sni;
use tamizdat_core::telemetry::global_telemetry;
use tamizdat_core::{AsyncDialer, AsyncPacketConn, AsyncStream, RttProbe, RttProbeStats};
use tamizdat_h2::client::{ConfigBundleFetch, H2ClientConfig};
#[cfg(feature = "full")]
use tamizdat_routing::outbounds::{RttSnapshot, TamizdatClient};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use crate::bundlecache::{host_key_from_addr, BundleCache, CacheKey};
use crate::connpool::{ConnPool, PoolConfig, PoolError, PoolVariant, TransportFactory};
use crate::cover_traffic::CoverDriver;
use crate::dial::{
    dial_authenticated_with_options, global_geneva_bandit, is_outer_dead_client_error, ClientError,
    DialOptions, H2Transport, PoolTransport, RawDialHook, ServerIdentity,
};
use crate::handshake_limiter::HandshakeLimiter;
use crate::sessionid_cache::SessionIdCache;

const BUNDLE_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const RTT_PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// Cancel-safe RAII guard holding a reserved `active_streams` slot on an
/// [`H2Transport`] until ownership transfers to a live stream wrapper (`disarm`)
/// or the dial future fails/is cancelled.
struct StreamSlotGuard {
    transport: Option<Arc<H2Transport>>,
}

impl StreamSlotGuard {
    fn new(transport: Arc<H2Transport>) -> Self {
        Self {
            transport: Some(transport),
        }
    }

    fn transport(&self) -> &Arc<H2Transport> {
        self.transport.as_ref().expect("StreamSlotGuard disarmed")
    }

    fn disarm(mut self) {
        self.transport = None;
    }
}

impl Drop for StreamSlotGuard {
    fn drop(&mut self) {
        if let Some(tr) = self.transport.take() {
            tr.release_stream_slot();
        }
    }
}

struct InFlightFlagGuard<'a>(&'a AtomicBool);

impl Drop for InFlightFlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Non-owning [`AsyncDialer`] wrapper breaking the `Client -> CoverDriver -> Client` Arc cycle.
struct WeakClientDialer(Weak<Client>);

#[async_trait]
impl AsyncDialer for WeakClientDialer {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        let Some(client) = self.0.upgrade() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "client dropped",
            ));
        };
        AsyncDialer::dial_tcp(client.as_ref(), addr).await
    }

    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        let Some(client) = self.0.upgrade() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "client dropped",
            ));
        };
        AsyncDialer::dial_udp(client.as_ref(), addr).await
    }
}

/// Callback invoked when the server pushes a one-shot user notification
/// (e.g. `quota_exhausted`, `expired`, `admin_broadcast`).
pub type NotificationHook = Arc<dyn Fn(NotificationEntry) + Send + Sync>;

/// Client configuration mirroring Go `ClientConfig` (`samizdat.go`).
#[derive(Clone)]
pub struct ClientConfig {
    pub server_addr: String,
    pub server_name: String,
    pub primary_sni: String,
    pub server_names: Vec<String>,
    pub bootstrap_sni: String,
    pub public_key: [u8; 32],
    pub master_short_id: [u8; 8],
    pub fingerprint: String,
    pub wire_version: u8,
    pub tcp_fragmentation: bool,
    pub record_fragmentation: bool,
    pub cover_traffic_enabled: bool,
    pub cover_traffic_targets: Vec<String>,
    pub bundle_enabled: bool,
    pub bundle_cache_dir: Option<PathBuf>,
    pub pool_variant: String,
    pub min_transports: usize,
    pub max_transports: usize,
    pub max_streams_per_conn: u32,
    pub bytes_per_transport_soft_cap: i64,
    pub rotation_overlap_allowance: i32,
    pub idle_timeout: Duration,
    pub connect_timeout: Duration,
    pub drain_timeout: Duration,
    pub disable_default_security: bool,
    pub enable_background_tasks: bool,
    pub raw_dialer: Option<RawDialHook>,
    pub on_notification: Option<NotificationHook>,
    /// HTTP/2 client flow-control window & max frame size configuration.
    /// Defaults to desktop tuning (`16 MiB` / `4 MiB` / `1 MiB`); mobile / iOS
    /// callers can select [`H2ClientConfig::low_memory`].
    pub h2_config: H2ClientConfig,
    /// Optional OS TCP keepalive idle interval (e.g. `Some(Duration::from_secs(300))`
    /// on iOS for cellular battery savings). `None` preserves OS default.
    pub tcp_keepalive: Option<Duration>,
    /// Enforce strict single-H2-connection mode (`min_transports = max_transports = 1`,
    /// zero rotation overlap, zero byte soft cap; ignores server pool resize > 1).
    pub strict_single_h2: bool,
    /// Disable the built-in background RTT probe (e.g. when the H2 client is parked
    /// alongside a whitelist/VKS transport on iOS).
    pub disable_rtt_probe: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_addr: String::new(),
            server_name: String::new(),
            primary_sni: String::new(),
            server_names: Vec::new(),
            bootstrap_sni: String::new(),
            public_key: [0u8; 32],
            master_short_id: [0u8; 8],
            fingerprint: "mix".into(),
            wire_version: 2,
            tcp_fragmentation: true,
            record_fragmentation: true,
            cover_traffic_enabled: true,
            cover_traffic_targets: Vec::new(),
            bundle_enabled: true,
            bundle_cache_dir: None,
            pool_variant: String::new(),
            min_transports: 0,
            max_transports: 0,
            max_streams_per_conn: 0,
            bytes_per_transport_soft_cap: 0,
            rotation_overlap_allowance: -1,
            idle_timeout: Duration::from_secs(5 * 60),
            connect_timeout: Duration::from_secs(15),
            drain_timeout: Duration::from_secs(10),
            disable_default_security: false,
            enable_background_tasks: true,
            raw_dialer: None,
            on_notification: None,
            h2_config: H2ClientConfig::default(),
            tcp_keepalive: None,
            strict_single_h2: false,
            disable_rtt_probe: false,
        }
    }
}

impl ClientConfig {
    /// Parse a `tamizdat://` or `samizdat://` URI into a [`ClientConfig`].
    pub fn from_url(raw: &str) -> Result<Self, ClientError> {
        let parsed = configurl::parse(raw).map_err(|e| ClientError::Config(e.to_string()))?;
        Self::from_parsed_url(&parsed)
    }

    /// Build a [`ClientConfig`] from an already-parsed [`configurl::Config`].
    pub fn from_parsed_url(parsed: &configurl::Config) -> Result<Self, ClientError> {
        let public_key: [u8; 32] = parsed
            .public_key
            .clone()
            .try_into()
            .map_err(|_| ClientError::Config("public_key must be 32 bytes".into()))?;
        Ok(Self {
            server_addr: parsed.server_addr.clone(),
            server_name: parsed.server_name.clone(),
            primary_sni: parsed.server_name.clone(),
            server_names: parsed.server_names.clone(),
            bootstrap_sni: parsed.bootstrap_sni.clone(),
            public_key,
            master_short_id: parsed.master_short_id,
            fingerprint: parsed.fingerprint.clone(),
            min_transports: parsed.min_transports as usize,
            max_transports: parsed.max_transports as usize,
            ..Self::default()
        })
    }

    /// Apply safe defaults matching Go `ClientConfig.applyDefaults`.
    pub fn apply_defaults(&mut self) {
        if self.primary_sni.is_empty() {
            if !self.server_name.is_empty() {
                self.primary_sni = self.server_name.clone();
            } else if let Some(first) = self.server_names.first() {
                self.primary_sni = first.clone();
            } else if !self.bootstrap_sni.is_empty() {
                self.primary_sni = self.bootstrap_sni.clone();
            }
        }
        if self.server_name.is_empty() {
            self.server_name = self.primary_sni.clone();
        }
        if self.bootstrap_sni.is_empty() {
            self.bootstrap_sni = self.primary_sni.clone();
        }
        if self.server_names.is_empty() && !self.primary_sni.is_empty() {
            self.server_names.push(self.primary_sni.clone());
        }
        if self.fingerprint.trim().is_empty() {
            self.fingerprint = "mix".into();
        }
        if self.idle_timeout.is_zero() {
            self.idle_timeout = Duration::from_secs(5 * 60);
        }
        if self.wire_version == 0 || self.wire_version > 2 {
            self.wire_version = 2;
        }
        if self.connect_timeout.is_zero() {
            self.connect_timeout = Duration::from_secs(15);
        }
        if self.drain_timeout.is_zero() {
            self.drain_timeout = Duration::from_secs(10);
        }
        if !self.disable_default_security {
            self.tcp_fragmentation = true;
            self.record_fragmentation = true;
            self.cover_traffic_enabled = true;
        }

        if self.strict_single_h2 {
            self.min_transports = 1;
            self.max_transports = 1;
            self.rotation_overlap_allowance = 0;
            self.bytes_per_transport_soft_cap = 0;
            self.pool_variant = "v1-strict".into();
            return;
        }

        if self.min_transports > 0 || self.max_transports > 0 {
            self.min_transports = self.min_transports.max(1);
            self.max_transports = self.max_transports.max(self.min_transports);
            return;
        }
        if !self.disable_default_security {
            if PoolVariant::parse(&self.pool_variant).is_none() {
                self.pool_variant = "v1".into();
            }
        } else if self.min_transports < 1 {
            self.min_transports = 1;
        }
        match PoolVariant::parse(&self.pool_variant) {
            Some(PoolVariant::V1) => {
                self.min_transports = 1;
                self.max_transports = 1;
                if self.rotation_overlap_allowance == 0 {
                    self.rotation_overlap_allowance = 1;
                }
            }
            Some(PoolVariant::V2) => {
                self.min_transports = 1;
                self.max_transports = 2;
            }
            Some(PoolVariant::V3) => {
                self.min_transports = 2;
                self.max_transports = 4;
            }
            None => {
                self.min_transports = self.min_transports.max(1);
                self.max_transports = self.max_transports.max(self.min_transports);
            }
        }
    }
}

struct SharedState {
    config: ClientConfig,
    session_id_cache: SessionIdCache,
    handshake_limiter: HandshakeLimiter,
    bandit: Arc<GenevaBandit>,
    fingerprint_chooser: FingerprintRotator,
    bundle_cache: BundleCache,
    bundle_etag: ArcSwap<Option<String>>,
    bundle_fetch_in_flight: AtomicBool,
    server_pushed_sni_pool: ArcSwap<Vec<SniEntry>>,
    server_pushed_fingerprint_pool: ArcSwap<Vec<FingerprintEntry>>,
    server_pushed_turn_creds: ArcSwap<Option<TurnCredsEntry>>,
    server_pushed_turn_profile: ArcSwap<Option<TurnProfileEntry>>,
    cover: Mutex<Option<CoverDriver>>,
    rtt_probe: Arc<RttProbe>,
    closed: AtomicBool,
}

impl SharedState {
    fn pick_server_name_excluding(&self, exclude: &[String]) -> String {
        let pushed = self.server_pushed_sni_pool.load();
        if !pushed.is_empty() {
            let primary = if !self.config.primary_sni.is_empty() {
                self.config.primary_sni.as_str()
            } else {
                self.config.server_name.as_str()
            };
            let mut entries = Vec::with_capacity(pushed.len() + 1);
            if !primary.is_empty() && !exclude.iter().any(|x| x == primary) {
                entries.push(SniEntry {
                    sni: primary.to_string(),
                    weight: 100,
                });
            }
            for e in pushed.iter() {
                if e.sni.is_empty() || exclude.iter().any(|x| x == &e.sni) {
                    continue;
                }
                if let Some(first) = entries
                    .first_mut()
                    .filter(|f| f.sni == primary && e.sni == primary)
                {
                    if e.weight > first.weight {
                        first.weight = e.weight;
                    }
                    continue;
                }
                entries.push(e.clone());
            }
            if let Some(picked) = pick_weighted_sni(&entries) {
                return picked.to_string();
            }
        }

        let pool = &self.config.server_names;
        if pool.is_empty() {
            return self.config.primary_sni.clone();
        }
        let filtered: Vec<&String> = pool
            .iter()
            .filter(|s| !exclude.iter().any(|x| x == *s))
            .collect();
        let candidates = if filtered.is_empty() {
            pool.iter().collect::<Vec<_>>()
        } else {
            filtered
        };
        if candidates.len() == 1 {
            return candidates[0].clone();
        }
        let mut idx = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut idx);
        let i = (u64::from_be_bytes(idx) as usize) % candidates.len();
        candidates[i].clone()
    }

    fn pick_fingerprint(&self) -> FingerprintId {
        let pushed = self.server_pushed_fingerprint_pool.load();
        if !pushed.is_empty() {
            if let Some(id) = pick_weighted_fingerprint(&pushed, is_apple_platform()) {
                return id;
            }
        }
        self.fingerprint_chooser.pick()
    }
}

/// Authenticated Tamizdat H2 client multiplexing TCP & UDP tunnels over a pool
/// of TLS 1.3 + HTTP/2 connections.
pub struct Client {
    shared: Arc<SharedState>,
    pool: Arc<ConnPool<H2Transport>>,
    stop_tx: watch::Sender<bool>,
}

impl Client {
    /// Construct and validate a new [`Client`], replaying any cached bundle and
    /// optionally starting background refresh, cover-traffic, and RTT probe loops.
    pub fn new(mut config: ClientConfig) -> Result<Arc<Self>, ClientError> {
        config.apply_defaults();
        if config.server_addr.is_empty() {
            return Err(ClientError::Config("server_addr is required".into()));
        }
        if config.primary_sni.is_empty() {
            return Err(ClientError::Config(
                "primary_sni / server_name is required".into(),
            ));
        }
        if config.master_short_id == [0u8; 8] {
            return Err(ClientError::Config("master_short_id is required".into()));
        }

        let bundle_cache = if config.bundle_enabled {
            BundleCache::new(config.bundle_cache_dir.clone())
        } else {
            BundleCache::new(None)
        };
        let fingerprint_chooser =
            FingerprintRotator::new(&config.fingerprint, &config.master_short_id);

        let shared = Arc::new(SharedState {
            config: config.clone(),
            session_id_cache: SessionIdCache::new(),
            handshake_limiter: HandshakeLimiter::new(),
            bandit: global_geneva_bandit().clone(),
            fingerprint_chooser,
            bundle_cache,
            bundle_etag: ArcSwap::from_pointee(None),
            bundle_fetch_in_flight: AtomicBool::new(false),
            server_pushed_sni_pool: ArcSwap::from_pointee(Vec::new()),
            server_pushed_fingerprint_pool: ArcSwap::from_pointee(Vec::new()),
            server_pushed_turn_creds: ArcSwap::from_pointee(None),
            server_pushed_turn_profile: ArcSwap::from_pointee(None),
            cover: Mutex::new(None),
            rtt_probe: Arc::new(RttProbe::new("1.1.1.1:80")),
            closed: AtomicBool::new(false),
        });

        let pool_slot: Arc<Mutex<Option<Arc<ConnPool<H2Transport>>>>> = Arc::new(Mutex::new(None));
        let shared_for_factory = Arc::clone(&shared);
        let pool_slot_for_factory = Arc::clone(&pool_slot);

        let factory: TransportFactory<H2Transport> = Arc::new(move || {
            let shared = Arc::clone(&shared_for_factory);
            let pool_slot = Arc::clone(&pool_slot_for_factory);
            Box::pin(async move {
                shared
                    .handshake_limiter
                    .wait_timeout(&shared.config.server_addr, shared.config.connect_timeout)
                    .await
                    .map_err(|e| e.to_string())?;

                let active_snis = pool_slot
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|p| p.active_snis())
                    .unwrap_or_default();
                let sni = shared.pick_server_name_excluding(&active_snis);
                let fp = shared.pick_fingerprint();

                let identity = ServerIdentity {
                    server_pub: shared.config.public_key,
                    short_id: shared.config.master_short_id,
                };
                let opts = DialOptions {
                    wire_version: shared.config.wire_version,
                    tcp_fragmentation: shared.config.tcp_fragmentation,
                    connect_timeout: shared.config.connect_timeout,
                    bandit: Some(Arc::clone(&shared.bandit)),
                    raw_dialer: shared.config.raw_dialer.clone(),
                    fingerprint: Some(fp),
                    tcp_keepalive: shared.config.tcp_keepalive,
                };
                let t0 = std::time::Instant::now();
                let stream = match dial_authenticated_with_options(
                    &shared.config.server_addr,
                    &sni,
                    &identity,
                    &opts,
                    &shared.session_id_cache,
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(
                            "h2 transport dial failed: server={} sni={} err={e}",
                            shared.config.server_addr,
                            sni
                        );
                        return Err(e.to_string());
                    }
                };

                let tr = match H2Transport::connect_over_with_config(
                    stream,
                    shared.config.server_addr.clone(),
                    sni.clone(),
                    shared.config.max_streams_per_conn,
                    shared.config.record_fragmentation,
                    shared.config.drain_timeout,
                    shared.config.h2_config,
                )
                .await
                {
                    Ok(tr) => tr,
                    Err(e) => {
                        tracing::warn!(
                            "h2 transport connect failed: server={} sni={} err={e}",
                            shared.config.server_addr,
                            sni
                        );
                        return Err(e.to_string());
                    }
                };
                tracing::info!(
                    "h2 transport connected: server={} sni={} fp={:?} rtt={}ms",
                    shared.config.server_addr,
                    sni,
                    fp,
                    t0.elapsed().as_millis()
                );

                if shared.config.bundle_enabled
                    && shared
                        .bundle_fetch_in_flight
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    let tr_clone = Arc::clone(&tr);
                    let shared_clone = Arc::clone(&shared);
                    let pool_opt = pool_slot.lock().unwrap().clone();
                    tokio::spawn(async move {
                        let _in_flight = InFlightFlagGuard(&shared_clone.bundle_fetch_in_flight);
                        if !tr_clone.reserve_stream_slot() {
                            return;
                        }
                        let _slot = StreamSlotGuard::new(Arc::clone(&tr_clone));
                        if let Err(err) = fetch_and_apply_bundle_inner(
                            &shared_clone,
                            pool_opt.as_ref(),
                            &tr_clone,
                        )
                        .await
                        {
                            tracing::debug!(error = %err, "initial cover-config bundle fetch failed");
                        }
                    });
                }

                Ok(tr)
            })
        });

        let pool = ConnPool::new(
            PoolConfig {
                idle_timeout: config.idle_timeout,
                min_transports: config.min_transports,
                max_transports: config.max_transports,
                bytes_soft_cap: config.bytes_per_transport_soft_cap,
                rotation_overlap_allowance: config.rotation_overlap_allowance,
                start_background_tasks: config.enable_background_tasks,
            },
            factory,
        );
        *pool_slot.lock().unwrap() = Some(Arc::clone(&pool));

        let (stop_tx, stop_rx) = watch::channel(false);
        let client = Arc::new(Self {
            shared,
            pool,
            stop_tx,
        });

        client.replay_cached_bundle();

        if config.enable_background_tasks {
            if config.cover_traffic_enabled {
                let dialer: Arc<dyn AsyncDialer> =
                    Arc::new(WeakClientDialer(Arc::downgrade(&client)));
                let driver = CoverDriver::start(dialer, config.cover_traffic_targets.clone());
                *client.shared.cover.lock().unwrap() = Some(driver);
            }
            if config.bundle_enabled {
                let c_weak = Arc::downgrade(&client);
                let mut rx = stop_rx.clone();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(BUNDLE_REFRESH_INTERVAL);
                    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
                    tick.tick().await;
                    loop {
                        tokio::select! {
                            _ = rx.changed() => { if *rx.borrow() { return; } }
                            _ = tick.tick() => {
                                let Some(c) = c_weak.upgrade() else { return; };
                                if c.shared.closed.load(Ordering::Acquire) {
                                    return;
                                }
                                if c.pool.transport_count() == 0 {
                                    continue;
                                }
                                if let Some(tr) = c.pool.get_existing_transport_no_touch() {
                                    let _slot = StreamSlotGuard::new(Arc::clone(&tr));
                                    let _ = fetch_and_apply_bundle_inner(
                                        &c.shared,
                                        Some(&c.pool),
                                        &tr,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                });
            }
            if !config.disable_rtt_probe {
                let c_weak = Arc::downgrade(&client);
                let mut rx = stop_rx;
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(RTT_PROBE_INTERVAL);
                    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
                    tick.tick().await;
                    loop {
                        tokio::select! {
                            _ = rx.changed() => { if *rx.borrow() { return; } }
                            _ = tick.tick() => {
                                let Some(c) = c_weak.upgrade() else { return; };
                                if c.shared.closed.load(Ordering::Acquire) {
                                    return;
                                }
                                let _ = c.shared.rtt_probe.probe_once(c.as_ref()).await;
                            }
                        }
                    }
                });
            }
        }

        Ok(client)
    }

    pub fn config(&self) -> &ClientConfig {
        &self.shared.config
    }

    pub fn pool(&self) -> &Arc<ConnPool<H2Transport>> {
        &self.pool
    }

    pub fn rtt_probe_snapshot(&self) -> RttProbeStats {
        if self.shared.config.disable_rtt_probe {
            return RttProbeStats::default();
        }
        self.shared.rtt_probe.snapshot()
    }

    pub fn server_pushed_turn_creds(&self) -> Option<TurnCredsEntry> {
        (**self.shared.server_pushed_turn_creds.load()).clone()
    }

    pub fn server_pushed_turn_profile(&self) -> Option<TurnProfileEntry> {
        (**self.shared.server_pushed_turn_profile.load()).clone()
    }

    /// Replay a persisted bundle from disk on startup (if present & valid).
    pub fn replay_cached_bundle(&self) {
        if !self.shared.bundle_cache.enabled() {
            return;
        }
        let key = CacheKey::new(
            host_key_from_addr(&self.shared.config.server_addr),
            self.shared.config.master_short_id,
        );
        let Ok(Some((body, etag))) = self.shared.bundle_cache.load(&key) else {
            return;
        };
        let Ok(bundle) = serde_json::from_slice::<ConfigBundle>(&body) else {
            return;
        };
        if bundle.validate(None).is_err() {
            return;
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if bundle
            .expires_at
            .is_some_and(|exp| exp > 0 && exp < now_secs)
        {
            if !etag.is_empty() {
                self.shared.bundle_etag.store(Arc::new(Some(etag)));
            }
            return;
        }
        apply_bundle_inner(&self.shared, Some(&self.pool), &bundle);
        if !etag.is_empty() {
            self.shared.bundle_etag.store(Arc::new(Some(etag)));
        }
    }

    /// Manually apply a parsed bundle (also exercised by unit tests).
    pub fn apply_bundle(&self, bundle: &ConfigBundle) {
        apply_bundle_inner(&self.shared, Some(&self.pool), bundle);
    }

    /// Explicitly fetch and apply the config bundle over an active transport.
    pub async fn fetch_and_apply_bundle(&self) -> Result<(), ClientError> {
        let tr = self
            .pool
            .get_transport()
            .await
            .map_err(|e| ClientError::Config(e.to_string()))?;
        let slot = StreamSlotGuard::new(tr);
        fetch_and_apply_bundle_inner(&self.shared, Some(&self.pool), slot.transport()).await
    }

    pub fn close(&self) {
        if self.shared.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.stop_tx.send(true);
        if let Some(driver) = self.shared.cover.lock().unwrap().take() {
            driver.stop();
        }
        self.pool.close();
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}

#[async_trait]
impl AsyncDialer for Client {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "client is closed",
            ));
        }
        let mut attempt = 0u8;
        loop {
            let tr = self.pool.get_transport().await.map_err(pool_err_to_io)?;
            let slot = StreamSlotGuard::new(tr);
            match slot.transport().open_tcp_stream(addr).await {
                Ok(stream) => {
                    slot.disarm();
                    return Ok(stream);
                }
                Err(e) => {
                    let stale = slot.transport().is_closed()
                        || slot.transport().is_draining()
                        || is_outer_dead_client_error(&e);
                    drop(slot);
                    if attempt == 0 && stale && !self.shared.closed.load(Ordering::Acquire) {
                        attempt = 1;
                        continue;
                    }
                    return Err(client_err_to_io(e));
                }
            }
        }
    }

    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "client is closed",
            ));
        }
        let mut attempt = 0u8;
        loop {
            let tr = self.pool.get_transport().await.map_err(pool_err_to_io)?;
            let slot = StreamSlotGuard::new(tr);
            match slot.transport().open_udp_tunnel(addr).await {
                Ok(pkt) => {
                    slot.disarm();
                    return Ok(pkt);
                }
                Err(e) => {
                    let stale = slot.transport().is_closed()
                        || slot.transport().is_draining()
                        || is_outer_dead_client_error(&e);
                    drop(slot);
                    if attempt == 0 && stale && !self.shared.closed.load(Ordering::Acquire) {
                        attempt = 1;
                        continue;
                    }
                    return Err(client_err_to_io(e));
                }
            }
        }
    }
}

#[cfg(feature = "full")]
#[async_trait]
impl TamizdatClient for Client {
    async fn dial_tcp(&self, target: &str) -> io::Result<Box<dyn AsyncStream>> {
        <Self as AsyncDialer>::dial_tcp(self, target).await
    }

    async fn dial_udp(&self, target: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        <Self as AsyncDialer>::dial_udp(self, target).await
    }

    async fn close(&self) -> io::Result<()> {
        Client::close(self);
        Ok(())
    }

    fn rtt_probe_snapshot(&self) -> RttSnapshot {
        let snap = self.rtt_probe_snapshot();
        RttSnapshot {
            p50_ms: snap.p50_ms,
            last_ms: snap.last_ms,
            count: snap.count,
            consec_fails: snap.consec_fails,
        }
    }
}

async fn fetch_and_apply_bundle_inner(
    shared: &SharedState,
    pool: Option<&Arc<ConnPool<H2Transport>>>,
    transport: &H2Transport,
) -> Result<(), ClientError> {
    if !shared.config.bundle_enabled {
        return Ok(());
    }
    let inm = (**shared.bundle_etag.load()).clone();
    let fetched = match tokio::time::timeout(
        Duration::from_secs(5),
        transport.fetch_config_bundle(inm.as_deref()),
    )
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            global_telemetry()
                .bundle_fetch_errors_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
        Err(_) => {
            global_telemetry()
                .bundle_fetch_errors_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(ClientError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "config bundle fetch timed out",
            )));
        }
    };

    match fetched {
        ConfigBundleFetch::NotModified { .. } => Ok(()),
        ConfigBundleFetch::Ok { body, etag, .. } => {
            if body.is_empty() {
                return Ok(());
            }
            let bundle: ConfigBundle = serde_json::from_slice(&body)
                .map_err(|e| ClientError::Config(format!("invalid bundle JSON: {e}")))?;
            bundle
                .validate(None)
                .map_err(|e| ClientError::Config(e.to_string()))?;

            global_telemetry()
                .bundle_received_total
                .fetch_add(1, Ordering::Relaxed);
            apply_bundle_inner(shared, pool, &bundle);
            global_telemetry()
                .bundle_applied_total
                .fetch_add(1, Ordering::Relaxed);

            if let Some(tag) = etag.as_deref().filter(|s| !s.is_empty()) {
                shared.bundle_etag.store(Arc::new(Some(tag.to_string())));
            }
            if shared.bundle_cache.enabled() {
                let key = CacheKey::new(
                    host_key_from_addr(&shared.config.server_addr),
                    shared.config.master_short_id,
                );
                let _ = shared
                    .bundle_cache
                    .save(&key, &body, etag.as_deref().unwrap_or(""));
            }
            Ok(())
        }
    }
}

fn apply_bundle_inner(
    shared: &SharedState,
    pool: Option<&Arc<ConnPool<H2Transport>>>,
    bundle: &ConfigBundle,
) {
    if let Some(pool) = pool {
        if !shared.config.strict_single_h2 {
            let min_t = bundle.min_transports.unwrap_or(0);
            let max_t = bundle.max_transports.unwrap_or(0);
            if min_t > 0 || max_t > 0 {
                let min = (min_t.max(1)) as usize;
                let max = (max_t.max(min as i64)) as usize;
                pool.resize(min, max);
            } else if let Some(variant) =
                bundle.pool_variant.as_deref().and_then(PoolVariant::parse)
            {
                let (min, max) = variant.bounds();
                pool.resize(min, max);
            }
        }
    }

    if let Some(snis) = &bundle.sni_pool {
        shared.server_pushed_sni_pool.store(Arc::new(snis.clone()));
    } else {
        shared.server_pushed_sni_pool.store(Arc::new(Vec::new()));
    }

    if let Some(fps) = &bundle.fingerprint_pool {
        let filtered: Vec<FingerprintEntry> = fps
            .iter()
            .filter(|e| FingerprintId::lookup(e.id.trim()).is_some())
            .cloned()
            .collect();
        shared
            .server_pushed_fingerprint_pool
            .store(Arc::new(filtered));
    } else {
        shared
            .server_pushed_fingerprint_pool
            .store(Arc::new(Vec::new()));
    }

    if let Some(cover) = shared.cover.lock().unwrap().as_ref() {
        if let Some(targets) = &bundle.cover_targets {
            cover.replace_targets(targets.clone());
        }
        let min_ms = bundle.cover_gap_min_ms.unwrap_or(0);
        let max_ms = bundle.cover_gap_max_ms.unwrap_or(0);
        if min_ms > 0 && max_ms >= min_ms {
            cover.replace_gap(
                Duration::from_millis(min_ms as u64),
                Duration::from_millis(max_ms as u64),
            );
        }
    }

    if let Some(creds) = &bundle.turn_creds {
        shared
            .server_pushed_turn_creds
            .store(Arc::new(Some(creds.clone())));
    }
    if let Some(profile) = &bundle.turn_profile {
        shared
            .server_pushed_turn_profile
            .store(Arc::new(Some(profile.clone())));
    }
    if let (Some(notif), Some(hook)) = (&bundle.notification, &shared.config.on_notification) {
        let entry = notif.clone();
        let hook = Arc::clone(hook);
        tokio::spawn(async move {
            (hook)(entry);
        });
    }
}

fn pool_err_to_io(e: PoolError) -> io::Error {
    match e {
        PoolError::Closed => io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()),
        PoolError::Backpressure(_) => io::Error::new(io::ErrorKind::WouldBlock, e.to_string()),
        PoolError::Dial(msg) => io::Error::other(msg),
    }
}

fn client_err_to_io(e: ClientError) -> io::Error {
    match e {
        ClientError::Io(io_err) => io_err,
        other => io::Error::other(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    fn test_tls_acceptor() -> TlsAcceptor {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["ok.ru".to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        TlsAcceptor::from(Arc::new(srv_cfg))
    }

    fn base_test_config(raw_dialer: RawDialHook) -> ClientConfig {
        ClientConfig {
            server_addr: "127.0.0.1:443".into(),
            primary_sni: "ok.ru".into(),
            server_name: "ok.ru".into(),
            public_key: [0x11; 32],
            master_short_id: [0x22; 8],
            disable_default_security: true,
            tcp_fragmentation: false,
            record_fragmentation: false,
            cover_traffic_enabled: false,
            bundle_enabled: false,
            enable_background_tasks: false,
            strict_single_h2: true,
            max_streams_per_conn: 1,
            raw_dialer: Some(raw_dialer),
            ..ClientConfig::default()
        }
    }

    #[tokio::test]
    async fn stream_slot_guard_releases_slot_on_cancelled_dial_tcp() {
        let acceptor = test_tls_acceptor();
        let raw_dialer: RawDialHook = Arc::new(move |_addr| {
            let acceptor = acceptor.clone();
            Box::pin(async move {
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let tls = acceptor.accept(server_io).await.unwrap();
                    let mut h2_srv = h2::server::handshake(tls).await.unwrap();
                    let mut req_idx = 0usize;
                    while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                        req_idx += 1;
                        if req_idx == 1 {
                            // Never reply to the first CONNECT so client times out and cancels.
                            tokio::spawn(async move {
                                let _hold = (req, respond);
                                std::future::pending::<()>().await;
                            });
                        } else {
                            tokio::spawn(async move {
                                let mut send = respond
                                    .send_response(tamizdat_h2::server::connect_ok_response(), false)
                                    .unwrap();
                                send.send_data(bytes::Bytes::from_static(b"ok"), true)
                                    .unwrap();
                            });
                        }
                    }
                });
                Ok(Box::new(client_io) as Box<dyn AsyncStream>)
            })
        });

        let client = Client::new(base_test_config(raw_dialer)).unwrap();

        // First dial cancels while waiting for CONNECT response; max_streams_per_conn = 1.
        assert!(tokio::time::timeout(
            Duration::from_millis(80),
            AsyncDialer::dial_tcp(client.as_ref(), "hang.test:443"),
        )
        .await
        .is_err());

        // If StreamSlotGuard leaked the slot, strict_single_h2 + max_streams_per_conn=1 would
        // permanently return WouldBlock / Backpressure(1). Instead, the second dial succeeds.
        let mut s = tokio::time::timeout(
            Duration::from_secs(2),
            AsyncDialer::dial_tcp(client.as_ref(), "ok.test:443"),
        )
        .await
        .expect("second dial timed out")
        .expect("slot leaked after cancelled dial_tcp");
        let mut out = [0u8; 2];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ok");
        client.close();
    }

    #[tokio::test]
    async fn dial_tcp_retries_once_on_stale_pooled_transport() {
        let acceptor = test_tls_acceptor();
        let conn_count = Arc::new(AtomicUsize::new(0));
        let kill_first_tx = Arc::new(Mutex::new(None::<tokio::sync::oneshot::Sender<()>>));
        let kill_slot = Arc::clone(&kill_first_tx);
        let counter = Arc::clone(&conn_count);

        let raw_dialer: RawDialHook = Arc::new(move |_addr| {
            let acceptor = acceptor.clone();
            let n = counter.fetch_add(1, Ordering::AcqRel) + 1;
            let kill_slot = Arc::clone(&kill_slot);
            Box::pin(async move {
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let tls = acceptor.accept(server_io).await.unwrap();
                    let mut h2_srv = h2::server::handshake(tls).await.unwrap();
                    if n == 1 {
                        let (tx, mut rx) = tokio::sync::oneshot::channel();
                        *kill_slot.lock().unwrap() = Some(tx);
                        loop {
                            tokio::select! {
                                _ = &mut rx => {
                                    // Simulate server restart / GOAWAY on idle connection #1.
                                    h2_srv.graceful_shutdown();
                                    let _ = std::future::poll_fn(|cx| h2_srv.poll_closed(cx)).await;
                                    return;
                                }
                                next = h2_srv.accept() => {
                                    let Some(Ok((req, mut respond))) = next else { return; };
                                    tokio::spawn(async move {
                                        let mut send = respond
                                            .send_response(
                                                tamizdat_h2::server::connect_ok_response(),
                                                false,
                                            )
                                            .unwrap();
                                        send.send_data(bytes::Bytes::from_static(b"c1"), true)
                                            .unwrap();
                                        let mut recv = req.into_body();
                                        while let Some(Ok(_)) = recv.data().await {}
                                    });
                                }
                            }
                        }
                    } else {
                        while let Some(Ok((_req, mut respond))) = h2_srv.accept().await {
                            tokio::spawn(async move {
                                let mut send = respond
                                    .send_response(
                                        tamizdat_h2::server::connect_ok_response(),
                                        false,
                                    )
                                    .unwrap();
                                send.send_data(bytes::Bytes::from_static(b"c2"), true)
                                    .unwrap();
                            });
                        }
                    }
                });
                Ok(Box::new(client_io) as Box<dyn AsyncStream>)
            })
        });

        let client = Client::new(base_test_config(raw_dialer)).unwrap();

        // Warm up connection #1.
        let mut s1 = AsyncDialer::dial_tcp(client.as_ref(), "first.test:443")
            .await
            .unwrap();
        let mut b1 = [0u8; 2];
        s1.read_exact(&mut b1).await.unwrap();
        assert_eq!(&b1, b"c1");
        s1.shutdown().await.unwrap();
        drop(s1);

        // Kill connection #1 from the server side while idle in the pool.
        let tx = kill_first_tx.lock().unwrap().take().unwrap();
        let _ = tx.send(());
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Next dial_tcp must recover transparently on connection #2 (either via
        // is_closed pruning or 1 retry on outer-dead error).
        let mut s2 = tokio::time::timeout(
            Duration::from_secs(2),
            AsyncDialer::dial_tcp(client.as_ref(), "second.test:443"),
        )
        .await
        .expect("dial_tcp retry timed out")
        .expect("dial_tcp failed instead of retrying on fresh transport");
        let mut b2 = [0u8; 2];
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"c2");
        assert_eq!(conn_count.load(Ordering::Acquire), 2);
        client.close();
    }
}
