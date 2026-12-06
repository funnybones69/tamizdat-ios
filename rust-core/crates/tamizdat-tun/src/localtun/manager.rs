//! Local router transparent TUN lifecycle manager, fake-IP crash recovery,
//! zero-downtime routing hot-reload, and exact `tamizdat_local_tun` expvar JSON.
//!
//! 1:1 port of Go `internal/localtun/manager.go`.

use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::Ipv4Net;
use parking_lot::{Mutex, RwLock};
use serde_json::{json, Map, Value};
use tamizdat_core::traits::{RoutingResolver, TrafficAccounting};
use tamizdat_fakeip::{FakeIpError, Table as FakeIpTable};

use super::client::{ExternalDnsDirectResolver, LocalTunClient, OutboundResolver, TagPlan};
use super::dns_forwarder::default_dns_upstreams;
use super::policy::{
    build_ingress_policy, distinct_tunnel_tags, enforce_china_dns_group_limit,
    snapshot_classifier_fingerprint, PolicySnapshot,
};
use super::selective::{CommandRunner, SelectiveRouteController, SystemCommandRunner};
use crate::tunengine::options::{Options as TunOptions, RequestProxyClient};
use crate::tunengine::{Engine as TunEngine, Session as TunSession};

pub const DEFAULT_TUN_NAME: &str = "taml0";
pub const DEFAULT_TUN_ADDRESS: &str = "198.18.0.1/24";
pub const DEFAULT_TUN_MTU: usize = 1280;
pub const LEGACY_FAKE_IP_STORE_PATH: &str = "/tmp/tamizdat-local-dns/fakeip.json";
pub const FAKE_IP_LEASE_TTL: Duration = Duration::from_secs(30 * 60);

static LIVE_STATUS: OnceLock<RwLock<Value>> = OnceLock::new();

fn live_status_cell() -> &'static RwLock<Value> {
    LIVE_STATUS.get_or_init(|| RwLock::new(json!({ "state": "disabled" })))
}

/// Exact JSON snapshot published under expvar key `tamizdat_local_tun`
/// (`PANEL_CONTRACT.md` §2.2). Defaults to `{"state": "disabled"}`.
pub fn current_local_tun_expvar_json() -> Value {
    live_status_cell().read().clone()
}

pub fn set_local_tun_expvar_json(status: Value) {
    *live_status_cell().write() = status;
}

pub(crate) fn is_safe_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Complete router local-TUN configuration matching Go `localtun.Config`.
#[derive(Clone)]
pub struct LocalTunConfig {
    pub user_id: String,
    pub user_name: String,
    pub enabled: bool,
    pub outbound_tag: String,
    pub fallback_tag: String,
    pub effective_fallback: String,
    pub policy: Option<Arc<PolicySnapshot>>,
    pub interface: String,
    pub tun_name: String,
    pub tun_address: String,
    pub mtu: usize,
    pub auto_route: bool,
    pub bypass_private: bool,
    pub block_quic: bool,
    pub sniff: bool,
    pub fail_closed: bool,
    pub dns_fallback_servers: Vec<String>,
    pub fake_ip: bool,
    pub fake_ip_range: Option<Ipv4Net>,
    pub fake_ip_bypass_domains: Vec<String>,
    pub fake_store_path: Option<PathBuf>,
    pub fake_dns_hijack: bool,
    pub fake_table: Option<Arc<FakeIpTable>>,
}

impl Default for LocalTunConfig {
    fn default() -> Self {
        Self {
            user_id: String::new(),
            user_name: String::new(),
            enabled: false,
            outbound_tag: String::new(),
            fallback_tag: "direct".to_string(),
            effective_fallback: String::new(),
            policy: None,
            interface: String::new(),
            tun_name: DEFAULT_TUN_NAME.to_string(),
            tun_address: DEFAULT_TUN_ADDRESS.to_string(),
            mtu: DEFAULT_TUN_MTU,
            auto_route: true,
            bypass_private: true,
            block_quic: true,
            sniff: true,
            fail_closed: false,
            dns_fallback_servers: Vec::new(),
            fake_ip: false,
            fake_ip_range: None,
            fake_ip_bypass_domains: Vec::new(),
            fake_store_path: None,
            fake_dns_hijack: true,
            fake_table: None,
        }
    }
}

impl LocalTunConfig {
    pub fn normalized(mut self) -> Self {
        self.user_id = self.user_id.trim().to_string();
        self.user_name = self.user_name.trim().to_string();
        self.outbound_tag = self.outbound_tag.trim().to_string();
        self.fallback_tag = self.fallback_tag.trim().to_string();
        if self.fallback_tag.is_empty() {
            self.fallback_tag = "direct".to_string();
        }
        self.interface = self.interface.trim().to_string();
        self.tun_name = self.tun_name.trim().to_string();
        self.tun_address = self.tun_address.trim().to_string();
        if self.tun_name.is_empty() {
            self.tun_name = DEFAULT_TUN_NAME.to_string();
        }
        if self.tun_address.is_empty() {
            self.tun_address = DEFAULT_TUN_ADDRESS.to_string();
        }
        if self.mtu == 0 {
            self.mtu = DEFAULT_TUN_MTU;
        }
        if self.dns_fallback_servers.is_empty() {
            self.dns_fallback_servers = default_dns_upstreams();
        }
        if self.fake_ip && self.fake_ip_range.is_none() {
            self.fake_ip_range =
                Some(Ipv4Net::new(Ipv4Addr::new(198, 19, 0, 0), 16).expect("valid"));
        }
        self
    }

    pub fn effective_fallback_tag(&self) -> &str {
        let eff = self.effective_fallback.trim();
        if !eff.is_empty() {
            return eff;
        }
        let fb = self.fallback_tag.trim();
        if !fb.is_empty() {
            return fb;
        }
        "direct"
    }

    fn same_ignoring_policy(&self, other: &Self) -> bool {
        self.user_id == other.user_id
            && self.user_name == other.user_name
            && self.enabled == other.enabled
            && self.outbound_tag == other.outbound_tag
            && self.fallback_tag == other.fallback_tag
            && self.effective_fallback == other.effective_fallback
            && self.interface == other.interface
            && self.tun_name == other.tun_name
            && self.tun_address == other.tun_address
            && self.mtu == other.mtu
            && self.auto_route == other.auto_route
            && self.bypass_private == other.bypass_private
            && self.block_quic == other.block_quic
            && self.sniff == other.sniff
            && self.fail_closed == other.fail_closed
            && self.dns_fallback_servers == other.dns_fallback_servers
            && self.fake_ip == other.fake_ip
            && self.fake_ip_range == other.fake_ip_range
            && self.fake_ip_bypass_domains == other.fake_ip_bypass_domains
            && self.fake_store_path == other.fake_store_path
            && self.fake_dns_hijack == other.fake_dns_hijack
    }
}

pub fn validate_config(c: &LocalTunConfig) -> Result<(), String> {
    if c.user_id.is_empty() || c.user_name.is_empty() {
        return Err("local TUN user id and name are required".to_string());
    }
    if !is_safe_interface_name(&c.tun_name) {
        return Err(format!("invalid local TUN name {:?}", c.tun_name));
    }
    if !(576..=9000).contains(&c.mtu) {
        return Err(format!("local TUN MTU {} is outside 576..9000", c.mtu));
    }
    if c.tun_address.parse::<Ipv4Net>().is_err() {
        return Err(format!(
            "local TUN address {:?} must be an IPv4 CIDR",
            c.tun_address
        ));
    }
    if c.auto_route {
        if !is_safe_interface_name(&c.interface) {
            return Err(format!("invalid local source interface {:?}", c.interface));
        }
        if c.interface == c.tun_name {
            return Err("local source interface must differ from TUN name".to_string());
        }
    }
    Ok(())
}

pub fn prepare_enabled_config(c: &mut LocalTunConfig) -> Result<(), String> {
    validate_config(c)?;
    let tags = distinct_tunnel_tags(c.policy.as_deref(), &c.user_name)?;
    let fallback = if c.fallback_tag.trim().is_empty() {
        "direct".to_string()
    } else {
        c.fallback_tag.trim().to_string()
    };
    if tags.len() > 1 {
        c.outbound_tag = tags[0].clone();
        c.effective_fallback = fallback;
        return Ok(());
    }
    let mut tunnel_tag = tags.into_iter().next().unwrap_or_default();
    if tunnel_tag.is_empty() {
        if fallback.is_empty() || fallback == "direct" || fallback == "block" {
            return Err(
                "local TUN has no tunnel outbound in applicable Routing rules or user fallback"
                    .to_string(),
            );
        }
        tunnel_tag = fallback.clone();
    }
    c.outbound_tag = tunnel_tag;
    c.effective_fallback = fallback;
    Ok(())
}

pub fn tag_plan_for_config(cfg: &LocalTunConfig, tags: &[String]) -> TagPlan {
    let user_fallback = if cfg.fallback_tag.trim().is_empty() {
        "direct".to_string()
    } else {
        cfg.fallback_tag.trim().to_string()
    };
    let effective = if cfg.effective_fallback.trim().is_empty() {
        user_fallback
    } else {
        cfg.effective_fallback.trim().to_string()
    };
    let multi_tunnel = tags.len() > 1;
    if multi_tunnel {
        return TagPlan {
            preselected_tag: String::new(),
            per_flow_fallback: tags[0].clone(),
            user_fallback: effective,
            multi_tunnel: true,
        };
    }
    let preselected_tag = if cfg.auto_route {
        if tags.len() == 1 {
            tags[0].clone()
        } else {
            cfg.outbound_tag.clone()
        }
    } else {
        String::new()
    };
    TagPlan {
        preselected_tag,
        per_flow_fallback: effective.clone(),
        user_fallback: effective,
        multi_tunnel: false,
    }
}

pub fn engine_options_for_config(cfg: &LocalTunConfig, debug: bool) -> TunOptions {
    TunOptions {
        name: cfg.tun_name.clone(),
        mtu: cfg.mtu,
        tcp_moderate_receive_buffer: true,
        dial_attempt_timeout: Duration::from_secs(10),
        dial_concurrency: 128,
        dial_active_concurrency: 2048,
        udp_idle_timeout: Duration::from_secs(4 * 60),
        drop_private_destinations: cfg.bypass_private,
        drop_quic: cfg.block_quic,
        debug,
        ..TunOptions::default()
    }
}

/// Classified outcome of restoring the durable fake-IP allocation table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeTableLoadOutcome {
    pub source: String, // "primary", "legacy", "backup", "empty-new"
    pub detail: String,
    pub corrupt: bool,
}

impl FakeTableLoadOutcome {
    pub fn plane_state(&self) -> String {
        match self.source.as_str() {
            "primary" => "ready".to_string(),
            "legacy" | "backup" => format!("degraded ({})", self.source),
            "empty-new" => "empty".to_string(),
            _ => "failed".to_string(),
        }
    }
}

/// Crash-safe fake-IP table recovery matching Go `loadOrCreateFakeTableWithLegacy`:
/// primary -> `.bak` (preserving corrupt primary as `.corrupt-<ts>`) -> refuse if
/// prior evidence exists with both snapshots missing -> legacy path -> fresh table.
pub fn load_or_create_fake_table_with_legacy(
    cfg: &LocalTunConfig,
    legacy_path: Option<&Path>,
) -> Result<(Arc<FakeIpTable>, FakeTableLoadOutcome), String> {
    let range = cfg
        .fake_ip_range
        .unwrap_or_else(|| Ipv4Net::new(Ipv4Addr::new(198, 19, 0, 0), 16).expect("valid"));
    let table = FakeIpTable::new(range.network(), range.prefix_len(), FAKE_IP_LEASE_TTL)
        .map_err(|e| e.to_string())?;
    let Some(path) = cfg.fake_store_path.as_deref() else {
        return Err("fake-IP router requires persistent store".to_string());
    };
    table.set_persistence(path);

    let primary_err = match table.load(path) {
        Ok(()) => {
            return Ok((
                Arc::new(table),
                FakeTableLoadOutcome {
                    source: "primary".to_string(),
                    detail: String::new(),
                    corrupt: false,
                },
            ));
        }
        Err(e) => e,
    };

    if !matches!(primary_err, FakeIpError::NotExist | FakeIpError::Corrupt(_)) {
        return Err(primary_err.to_string());
    }

    let backup = FakeIpTable::new(range.network(), range.prefix_len(), FAKE_IP_LEASE_TTL)
        .map_err(|e| e.to_string())?;
    let bak_path = append_path_suffix(path, ".bak");
    let bak_err = match backup.load(&bak_path) {
        Ok(()) => {
            let is_corrupt = matches!(primary_err, FakeIpError::Corrupt(_));
            if is_corrupt {
                preserve_evidence(path, SystemTime::now())?;
            }
            backup.set_persistence(path);
            backup.save(path).map_err(|e| e.to_string())?;
            return Ok((
                Arc::new(backup),
                FakeTableLoadOutcome {
                    source: "backup".to_string(),
                    detail: primary_err.to_string(),
                    corrupt: is_corrupt,
                },
            ));
        }
        Err(e) => e,
    };

    if !matches!(primary_err, FakeIpError::NotExist) || !matches!(bak_err, FakeIpError::NotExist) {
        return Err(format!(
            "fake-IP primary/backup recovery failed: {primary_err}; {bak_err}"
        ));
    }

    if has_prior_storage_evidence(path)? {
        return Err(
            "fake-IP snapshots absent but prior storage evidence exists; refusing fresh pool"
                .to_string(),
        );
    }

    if let Some(legacy) = legacy_path {
        if legacy != path {
            match table.load(legacy) {
                Ok(()) => {
                    table.save(path).map_err(|e| e.to_string())?;
                    return Ok((
                        Arc::new(table),
                        FakeTableLoadOutcome {
                            source: "legacy".to_string(),
                            detail: String::new(),
                            corrupt: false,
                        },
                    ));
                }
                Err(FakeIpError::NotExist) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    table.save(path).map_err(|e| e.to_string())?;
    Ok((
        Arc::new(table),
        FakeTableLoadOutcome {
            source: "empty-new".to_string(),
            detail: String::new(),
            corrupt: false,
        },
    ))
}

pub fn preserve_evidence(path: &Path, at: SystemTime) -> Result<PathBuf, String> {
    let nanos = at.duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let backup = append_path_suffix(path, &format!(".corrupt-{nanos}"));
    fs::rename(path, &backup).map_err(|e| format!("preserve corrupt fake-IP store: {e}"))?;
    Ok(backup)
}

fn has_prior_storage_evidence(path: &Path) -> Result<bool, String> {
    let Some(parent) = path.parent() else {
        return Ok(false);
    };
    let Some(base) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok(false);
    };
    let prefix = format!("{base}.");
    let entries = match fs::read_dir(parent) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.to_string()),
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name.starts_with(&prefix) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Build the exact `tamizdat_local_tun` expvar JSON map matching Go `statusFor` +
/// `applyFakePlaneStatus`.
pub fn build_status_json(
    cfg: &LocalTunConfig,
    state: &str,
    err_text: &str,
    started_at: i64,
    fake_plane_state: Option<&str>,
    dns_degraded: bool,
) -> Value {
    let mut map = Map::new();
    map.insert("user_id".into(), Value::from(cfg.user_id.clone()));
    map.insert("user_name".into(), Value::from(cfg.user_name.clone()));
    map.insert("state".into(), Value::from(state));
    map.insert("interface".into(), Value::from(cfg.interface.clone()));
    map.insert("tun_name".into(), Value::from(cfg.tun_name.clone()));
    map.insert("auto_route".into(), Value::from(cfg.auto_route));
    map.insert("fail_closed".into(), Value::from(cfg.fail_closed));
    map.insert("outbound_tag".into(), Value::from(cfg.outbound_tag.clone()));
    map.insert("fallback_tag".into(), Value::from(cfg.fallback_tag.clone()));
    map.insert("started_at".into(), Value::from(started_at));
    map.insert("error".into(), Value::from(clean_error(err_text)));
    if dns_degraded {
        map.insert("status".into(), Value::from("degraded (dns)"));
    }
    if cfg.fake_ip {
        if let Some(ps) = fake_plane_state {
            map.insert("fake_plane".into(), Value::from(ps));
        }
        if let Some(table) = &cfg.fake_table {
            let (used, cap) = table.size();
            map.insert("fake_pool_used".into(), Value::from(used));
            map.insert("fake_pool_capacity".into(), Value::from(cap));
            map.insert("fake_pending".into(), Value::from(table.pending()));
            let (last_at, last_err) = table.last_save();
            if let Some(save_err) = last_err {
                map.insert(
                    "fake_save_error".into(),
                    Value::from(clean_error(&save_err)),
                );
            } else if let Some(at) = last_at {
                let ns = at.duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as i64;
                map.insert("fake_last_save".into(), Value::from(ns));
            }
        }
    }
    Value::Object(map)
}

pub fn clean_error(msg: &str) -> String {
    let s = msg.replace(['\r', '\n'], " ");
    if s.chars().count() > 240 {
        s.chars().take(240).collect()
    } else {
        s
    }
}

struct ActiveGeneration {
    cfg: LocalTunConfig,
    fingerprint: String,
    routes: Arc<SelectiveRouteController>,
    client: Arc<LocalTunClient>,
    engine: Option<(TunEngine, TunSession)>,
}

/// Manages the host-wide router local TUN plane (at most one enabled local user).
pub struct LocalTunManager {
    registry: Arc<dyn OutboundResolver>,
    routing: Option<Arc<dyn RoutingResolver>>,
    accounting: Option<Arc<dyn TrafficAccounting>>,
    runner: Arc<dyn CommandRunner>,
    manage_host: bool,
    debug: bool,
    generation: AtomicU64,
    active: Mutex<Option<ActiveGeneration>>,
}

impl LocalTunManager {
    pub fn new(
        registry: Arc<dyn OutboundResolver>,
        routing: Option<Arc<dyn RoutingResolver>>,
        accounting: Option<Arc<dyn TrafficAccounting>>,
        debug: bool,
    ) -> Self {
        Self {
            registry,
            routing,
            accounting,
            runner: Arc::new(SystemCommandRunner),
            manage_host: true,
            debug,
            generation: AtomicU64::new(0),
            active: Mutex::new(None),
        }
    }

    pub fn with_runner(
        registry: Arc<dyn OutboundResolver>,
        routing: Option<Arc<dyn RoutingResolver>>,
        accounting: Option<Arc<dyn TrafficAccounting>>,
        runner: Arc<dyn CommandRunner>,
        debug: bool,
    ) -> Self {
        Self {
            registry,
            routing,
            accounting,
            runner,
            manage_host: false,
            debug,
            generation: AtomicU64::new(0),
            active: Mutex::new(None),
        }
    }

    /// Reconcile the enabled local TUN user configuration, validating policy
    /// BEFORE stopping an already running generation.
    pub async fn reconcile(&self, configs: Vec<LocalTunConfig>) -> Result<(), String> {
        let mut selected: Option<LocalTunConfig> = None;
        for raw in configs {
            let cfg = raw.normalized();
            if !cfg.enabled {
                continue;
            }
            if selected.is_some() {
                return Err("only one enabled local TUN user is supported".to_string());
            }
            selected = Some(cfg);
        }

        if let Some(cfg) = selected.as_mut() {
            prepare_enabled_config(cfg)?;
            if cfg.auto_route {
                let policy = build_ingress_policy(cfg.policy.as_deref(), &cfg.user_name)?;
                if !cfg.fake_ip {
                    enforce_china_dns_group_limit(&policy)?;
                }
            }
        }

        let new_fp = selected
            .as_ref()
            .map(|c| snapshot_classifier_fingerprint(c.policy.as_deref(), &c.user_name))
            .unwrap_or_default();

        // No-op when scalar config and classifier fingerprint match active generation.
        if let Some(sel) = &selected {
            let guard = self.active.lock();
            if let Some(active) = guard.as_ref() {
                if active.fingerprint == new_fp && active.cfg.same_ignoring_policy(sel) {
                    return Ok(());
                }
            }
        }

        // Tear down prior generation cleanly before starting the next.
        let prev = self.active.lock().take();
        if let Some(old) = prev {
            let cleanup_res = old.routes.cleanup().await;
            let _ = old.client.close().await;
            if let Some((engine, session)) = old.engine {
                let _ = session.stop().await;
                engine.close();
            }
            cleanup_res?;
        }

        let gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let Some(mut cfg) = selected else {
            self.publish(gen, json!({ "state": "disabled" }));
            return Ok(());
        };

        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.publish(gen, build_status_json(&cfg, "starting", "", 0, None, false));

        let fake_plane_state = if cfg.fake_ip {
            match load_or_create_fake_table_with_legacy(
                &cfg,
                Some(Path::new(LEGACY_FAKE_IP_STORE_PATH)),
            ) {
                Ok((table, outcome)) => {
                    cfg.fake_table = Some(table);
                    Some(outcome.plane_state())
                }
                Err(e) => {
                    let err = format!("fake-IP recovery failed; requested plane retained: {e}");
                    self.publish(
                        gen,
                        build_status_json(&cfg, "error", &err, started_at, None, false),
                    );
                    return Err(err);
                }
            }
        } else {
            None
        };

        let tags = distinct_tunnel_tags(cfg.policy.as_deref(), &cfg.user_name)?;
        let plan = tag_plan_for_config(&cfg, &tags);
        let client = Arc::new(LocalTunClient::new(
            Arc::clone(&self.registry),
            self.routing.clone(),
            self.accounting.clone(),
            cfg.user_id.clone(),
            cfg.user_name.clone(),
            &plan.per_flow_fallback,
            cfg.sniff,
        ));
        if cfg.fake_ip {
            client.set_fake_ip_table(cfg.fake_table.clone());
            client.set_direct_udp_resolver(Arc::new(ExternalDnsDirectResolver::new(
                cfg.dns_fallback_servers.clone(),
                cfg.fake_ip_range,
            )));
        }
        client.update_tag_plan(plan);

        let engine_pair = if self.manage_host {
            let opts = engine_options_for_config(&cfg, self.debug);
            let engine = TunEngine::new(&opts).map_err(|e| {
                let err = format!("init local TUN engine: {e}");
                self.publish(
                    gen,
                    build_status_json(
                        &cfg,
                        "error",
                        &err,
                        started_at,
                        fake_plane_state.as_deref(),
                        false,
                    ),
                );
                err
            })?;
            let session = engine
                .start(&opts, Arc::clone(&client) as Arc<dyn RequestProxyClient>)
                .map_err(|e| {
                    engine.close();
                    let err = format!("start local TUN engine: {e}");
                    self.publish(
                        gen,
                        build_status_json(
                            &cfg,
                            "error",
                            &err,
                            started_at,
                            fake_plane_state.as_deref(),
                            false,
                        ),
                    );
                    err
                })?;
            Some((engine, session))
        } else {
            None
        };

        let routes = Arc::new(SelectiveRouteController::new_with_host_dns(
            cfg.clone(),
            Arc::clone(&self.runner),
            self.manage_host,
        ));
        if self.debug {
            tracing::debug!(user = %cfg.user_name, tun = %cfg.tun_name, "setting up local TUN routes");
        }
        if let Err(err) = routes.setup().await {
            let _ = client.close().await;
            if let Some((engine, session)) = engine_pair {
                let _ = session.stop().await;
                engine.close();
            }
            self.publish(
                gen,
                build_status_json(
                    &cfg,
                    "error",
                    &err,
                    started_at,
                    fake_plane_state.as_deref(),
                    false,
                ),
            );
            return Err(err);
        }

        self.publish(
            gen,
            build_status_json(
                &cfg,
                "running",
                "",
                started_at,
                fake_plane_state.as_deref(),
                routes.dns_degraded(),
            ),
        );

        *self.active.lock() = Some(ActiveGeneration {
            cfg,
            fingerprint: new_fp,
            routes,
            client,
            engine: engine_pair,
        });
        Ok(())
    }

    /// Hot-apply a new routing snapshot: tag-only changes swap the client's
    /// [`TagPlan`] atomically; structural changes run `SelectiveRouteController::apply_policy`.
    pub async fn apply_routing(&self, snap: Arc<PolicySnapshot>) -> Result<(), String> {
        let (cfg, old_fp, routes, client) = {
            let guard = self.active.lock();
            let Some(active) = guard.as_ref() else {
                return Ok(());
            };
            (
                active.cfg.clone(),
                active.fingerprint.clone(),
                Arc::clone(&active.routes),
                Arc::clone(&active.client),
            )
        };

        let tags = distinct_tunnel_tags(Some(&snap), &cfg.user_name)
            .map_err(|e| format!("evaluate local TUN tunnel outbounds: {e}"))?;
        let new_fp = snapshot_classifier_fingerprint(Some(&snap), &cfg.user_name);
        let new_plan = tag_plan_for_config(&cfg, &tags);

        if new_fp == old_fp {
            client.update_tag_plan(new_plan);
            return Ok(());
        }

        let new_policy = build_ingress_policy(Some(&snap), &cfg.user_name)
            .map_err(|e| format!("build candidate policy: {e}"))?;
        if !cfg.fake_ip {
            enforce_china_dns_group_limit(&new_policy)
                .map_err(|e| format!("candidate policy rejected: {e}"))?;
        }

        routes.apply_policy(new_policy).await.map_err(|e| {
            format!("hot-reload routing failed (old policy preserved, connections intact): {e}")
        })?;
        client.update_tag_plan(new_plan);

        let mut guard = self.active.lock();
        if let Some(active) = guard.as_mut() {
            active.fingerprint = new_fp;
            active.cfg.policy = Some(snap);
        }
        Ok(())
    }

    pub fn live_client(&self) -> Option<Arc<LocalTunClient>> {
        self.active.lock().as_ref().map(|a| Arc::clone(&a.client))
    }

    pub async fn close(&self) -> Result<(), String> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let prev = self.active.lock().take();
        if let Some(old) = prev {
            let cleanup_res = old.routes.cleanup().await;
            let _ = old.client.close().await;
            if let Some((engine, session)) = old.engine {
                let _ = session.stop().await;
                engine.close();
            }
            cleanup_res?;
        }
        set_local_tun_expvar_json(json!({ "state": "disabled" }));
        Ok(())
    }

    fn publish(&self, generation: u64, status: Value) {
        if self.generation.load(Ordering::SeqCst) == generation {
            set_local_tun_expvar_json(status);
        }
    }
}
