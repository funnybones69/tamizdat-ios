//! SQLite `outbounds` schema/migrations, atomic live-reloading [`Registry`],
//! and refcounted [`TrackedDialer`] / [`LeasedDialer`] lifecycle management.
//!
//! Direct Rust port of Go `internal/outbounds/registry.go`.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use rusqlite::{params, Connection};
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};
use thiserror::Error;

use crate::outbounds::balancer::{parse_balancer_config, BalancerDialer};
use crate::outbounds::dialer::{
    BlackholeDialer, ClientFactory, DialerConfigKey, DirectDialer, OutboundDialer, Recorder,
    RttSnapshot, SocksDialer, TamizdatDialer,
};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS outbounds (
    tag TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    uri TEXT,
    note TEXT,
    bind_iface TEXT,
    h2_peak_streams INTEGER NOT NULL DEFAULT 0,
    h2_peak_tcp_streams INTEGER NOT NULL DEFAULT 0,
    h2_peak_udp_streams INTEGER NOT NULL DEFAULT 0,
    h2_peak_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS panel_sessions (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("sqlite error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Config(String),
}

/// Open the shared Tamizdat SQLite DB with WAL, `busy_timeout=5000`, and
/// `foreign_keys=ON` (`PANEL_CONTRACT.md` §1.1).
pub fn open_sqlite(path: impl AsRef<Path>) -> Result<Connection, RegistryError> {
    let path = path.as_ref();
    if path.as_os_str().is_empty() {
        return Err(RegistryError::Config("sqlite path is empty".into()));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && parent != Path::new(".") {
            std::fs::create_dir_all(parent)?;
        }
    }
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;",
    )?;
    Ok(conn)
}

/// Idempotently create the `outbounds` / `settings` / `schema_meta` /
/// `panel_sessions` tables, apply missing column migrations via `PRAGMA table_info`,
/// and seed the `'direct'` outbound and `'default_outbound_tag'` rows.
pub fn ensure_schema(conn: &Connection) -> Result<(), RegistryError> {
    conn.execute_batch("PRAGMA busy_timeout = 5000; BEGIN IMMEDIATE;")?;
    let res = ensure_schema_inner(conn);
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")?;
            Ok(())
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

fn ensure_schema_inner(conn: &Connection) -> Result<(), RegistryError> {
    conn.execute_batch(SCHEMA_SQL)?;

    let mut cols = HashSet::new();
    {
        let mut stmt = conn.prepare("PRAGMA table_info(outbounds)")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            cols.insert(name);
        }
    }

    let migrations: &[(&str, &str)] = &[
        (
            "bind_iface",
            "ALTER TABLE outbounds ADD COLUMN bind_iface TEXT",
        ),
        (
            "bytes_up",
            "ALTER TABLE outbounds ADD COLUMN bytes_up INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "bytes_down",
            "ALTER TABLE outbounds ADD COLUMN bytes_down INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "h2_peak_streams",
            "ALTER TABLE outbounds ADD COLUMN h2_peak_streams INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "h2_peak_tcp_streams",
            "ALTER TABLE outbounds ADD COLUMN h2_peak_tcp_streams INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "h2_peak_udp_streams",
            "ALTER TABLE outbounds ADD COLUMN h2_peak_udp_streams INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "h2_peak_at",
            "ALTER TABLE outbounds ADD COLUMN h2_peak_at INTEGER NOT NULL DEFAULT 0",
        ),
    ];
    for &(col, ddl) in migrations {
        if !cols.contains(col) {
            conn.execute(ddl, [])?;
        }
    }

    let now = unix_now();
    conn.execute(
        "INSERT OR IGNORE INTO outbounds(tag, kind, uri, note, created_at, updated_at)
         VALUES('direct', 'direct', NULL, 'Direct dial from server IP', ?1, ?2)",
        params![now, now],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO settings(key, value) VALUES('default_outbound_tag', 'direct')",
        [],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO schema_meta(key, value) VALUES('schema_version', '1')",
        [],
    )?;
    conn.execute("DELETE FROM settings WHERE key='schema_version'", [])?;
    Ok(())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ============================================================================
// TrackedDialer & LeasedDialer
// ============================================================================

struct TrackedState {
    active: usize,
    retired: bool,
    closed: bool,
}

/// Ref-counted generation wrapper around one [`OutboundDialer`].
///
/// Retired generations stay open until every in-flight [`LeasedDialer`] drops,
/// then asynchronously close their underlying dialer (e.g. closing an old
/// Tamizdat client transport pool after a SIGHUP credential change).
pub struct TrackedDialer {
    tag: String,
    dialer: Arc<dyn OutboundDialer>,
    state: Mutex<TrackedState>,
}

impl TrackedDialer {
    pub fn new(tag: impl Into<String>, dialer: Arc<dyn OutboundDialer>) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            dialer,
            state: Mutex::new(TrackedState {
                active: 0,
                retired: false,
                closed: false,
            }),
        })
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn kind(&self) -> &'static str {
        self.dialer.kind()
    }

    pub fn config_key(&self) -> DialerConfigKey {
        self.dialer.config_key()
    }

    pub fn rtt_probe_snapshot(&self) -> Option<RttSnapshot> {
        self.dialer.rtt_probe_snapshot()
    }

    pub fn acquire(self: &Arc<Self>, recorder: Option<Recorder>) -> LeasedDialer {
        {
            let mut guard = self.state.lock();
            guard.active += 1;
        }
        LeasedDialer {
            tracked: Arc::clone(self),
            recorder,
            released: AtomicBool::new(false),
        }
    }

    pub fn retire(&self) {
        let should_close = {
            let mut guard = self.state.lock();
            if guard.retired {
                return;
            }
            guard.retired = true;
            if guard.active > 0 || guard.closed {
                false
            } else {
                guard.closed = true;
                true
            }
        };
        if should_close {
            spawn_close(Arc::clone(&self.dialer));
        }
    }

    fn release(&self) {
        let should_close = {
            let mut guard = self.state.lock();
            if guard.active > 0 {
                guard.active -= 1;
            }
            if !guard.retired || guard.active > 0 || guard.closed {
                false
            } else {
                guard.closed = true;
                true
            }
        };
        if should_close {
            spawn_close(Arc::clone(&self.dialer));
        }
    }

    fn is_closed(&self) -> bool {
        self.state.lock().closed
    }
}

fn spawn_close(dialer: Arc<dyn OutboundDialer>) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let _ = dialer.close().await;
        });
    }
}

/// Active lease on an outbound dialer generation. Releases its refcount on drop
/// (or explicit [`close`](Self::close)).
pub struct LeasedDialer {
    tracked: Arc<TrackedDialer>,
    recorder: Option<Recorder>,
    released: AtomicBool,
}

impl LeasedDialer {
    pub fn tag(&self) -> &str {
        self.tracked.tag()
    }

    pub fn kind(&self) -> &'static str {
        self.tracked.kind()
    }

    pub fn recorder(&self) -> Option<&Recorder> {
        self.recorder.as_ref()
    }

    /// Record uploaded/downloaded bytes for this leased outbound tag if a recorder is wired.
    pub fn record_bytes(&self, up: i64, down: i64) {
        if let Some(rec) = &self.recorder {
            rec.add_outbound(self.tag(), up, down);
        }
    }

    pub async fn dial_tcp(&self, target: &str) -> io::Result<Box<dyn AsyncStream>> {
        if self.tracked.is_closed() {
            return Err(io::Error::other(format!(
                "outbound {:?} is closed",
                self.tracked.tag()
            )));
        }
        self.tracked.dialer.dial_tcp(target).await
    }

    pub async fn dial_udp(&self, target: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        if self.tracked.is_closed() {
            return Err(io::Error::other(format!(
                "outbound {:?} is closed",
                self.tracked.tag()
            )));
        }
        self.tracked.dialer.dial_udp(target).await
    }

    pub fn close(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.tracked.release();
        }
    }
}

impl Drop for LeasedDialer {
    fn drop(&mut self) {
        self.close();
    }
}

#[async_trait]
impl AsyncDialer for LeasedDialer {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        LeasedDialer::dial_tcp(self, addr).await
    }

    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        LeasedDialer::dial_udp(self, addr).await
    }
}

// ============================================================================
// Registry
// ============================================================================

struct RegistryInner {
    by_tag: HashMap<String, Arc<TrackedDialer>>,
    default_tag: String,
    recorder: Option<Recorder>,
}

/// Atomically-swapped registry of named outbound dialers backed by SQLite.
pub struct Registry {
    inner: RwLock<RegistryInner>,
    factory: Option<ClientFactory>,
}

impl Registry {
    /// Create a new registry seeded with `"direct"`.
    pub fn new(factory: Option<ClientFactory>) -> Self {
        let mut by_tag = HashMap::new();
        by_tag.insert(
            "direct".to_string(),
            TrackedDialer::new("direct", Arc::new(DirectDialer::default())),
        );
        Self {
            inner: RwLock::new(RegistryInner {
                by_tag,
                default_tag: "direct".to_string(),
                recorder: None,
            }),
            factory,
        }
    }

    /// Attach or clear a per-outbound [`TrafficAccounting`] recorder.
    pub fn set_recorder(&self, recorder: Option<Recorder>) {
        self.inner.write().recorder = recorder;
    }

    /// Register a custom dialer directly (useful for unit tests & synthetic setups).
    pub fn insert_custom(&self, tag: impl Into<String>, dialer: Arc<dyn OutboundDialer>) {
        let tag = tag.into();
        let tracked = TrackedDialer::new(tag.clone(), dialer);
        let old = self.inner.write().by_tag.insert(tag, tracked);
        if let Some(prev) = old {
            prev.retire();
        }
    }

    /// Reload all `outbounds` rows and `default_outbound_tag` from SQLite.
    ///
    /// Performs Go's 3-phase swap:
    /// 1. Build base candidate dialers (`direct`, `tamizdat`, `blackhole`, `socks`).
    /// 2. Reuse existing `Arc<TrackedDialer>` when its [`DialerConfigKey`] is unchanged.
    /// 3. Rebuild `balancer` dialers against the final installed base graph, then
    ///    atomically swap and retire replaced/removed dialers.
    pub fn reload(&self, conn: &Connection) -> Result<(), RegistryError> {
        ensure_schema(conn)?;

        struct OutboundRow {
            tag: String,
            kind: String,
            uri: Option<String>,
            bind_iface: String,
        }

        let mut loaded = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT tag, kind, uri, COALESCE(bind_iface, '') FROM outbounds ORDER BY tag",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let tag: String = row.get(0)?;
                let kind: String = row.get(1)?;
                let uri: Option<String> = row.get(2)?;
                let bind_iface: String = row.get(3)?;
                let tag = tag.trim().to_string();
                let kind = kind.trim().to_string();
                let bind_iface = bind_iface.trim().to_string();
                if tag.is_empty() {
                    return Err(RegistryError::Config("outbound with empty tag".into()));
                }
                loaded.push(OutboundRow {
                    tag,
                    kind,
                    uri,
                    bind_iface,
                });
            }
        }

        let mut candidate: HashMap<String, Arc<TrackedDialer>> = HashMap::new();
        let mut balancers: Vec<OutboundRow> = Vec::new();

        for row in loaded {
            let dialer: Arc<dyn OutboundDialer> = match row.kind.as_str() {
                "direct" => {
                    if row.tag != "direct" {
                        return Err(RegistryError::Config(format!(
                            "direct outbound must use tag 'direct', got {:?}",
                            row.tag
                        )));
                    }
                    Arc::new(DirectDialer::new(row.bind_iface))
                }
                "tamizdat" => {
                    let uri = row
                        .uri
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            RegistryError::Config(format!(
                                "tamizdat outbound {:?} missing uri",
                                row.tag
                            ))
                        })?;
                    let factory = self.factory.clone().ok_or_else(|| {
                        RegistryError::Config(format!(
                            "tamizdat outbound {:?}: tamizdat client factory is not configured",
                            row.tag
                        ))
                    })?;
                    let td = TamizdatDialer::new(uri, factory).map_err(|e| {
                        RegistryError::Config(format!("tamizdat outbound {:?}: {e}", row.tag))
                    })?;
                    Arc::new(td)
                }
                "blackhole" => Arc::new(BlackholeDialer),
                "socks" => {
                    let uri = row
                        .uri
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            RegistryError::Config(format!(
                                "socks outbound {:?} missing uri",
                                row.tag
                            ))
                        })?;
                    let sd = SocksDialer::from_uri(uri).map_err(|e| {
                        RegistryError::Config(format!("socks outbound {:?}: {e}", row.tag))
                    })?;
                    Arc::new(sd)
                }
                "balancer" => {
                    balancers.push(row);
                    continue;
                }
                other => {
                    return Err(RegistryError::Config(format!(
                        "outbound {:?} has unsupported kind {other:?}",
                        row.tag
                    )));
                }
            };
            candidate.insert(row.tag.clone(), TrackedDialer::new(row.tag, dialer));
        }

        // Phase 1: determine reusable base dialers from current generation.
        let reuse: HashMap<String, Arc<TrackedDialer>> = {
            let guard = self.inner.read();
            let mut r = HashMap::new();
            for (tag, new_td) in &candidate {
                if let Some(old_td) = guard.by_tag.get(tag) {
                    if old_td.config_key() == new_td.config_key() {
                        r.insert(tag.clone(), Arc::clone(old_td));
                    }
                }
            }
            r
        };

        // Phase 2: build final base dialer map.
        let mut next: HashMap<String, Arc<TrackedDialer>> = HashMap::with_capacity(candidate.len());
        for (tag, new_td) in &candidate {
            if let Some(reused) = reuse.get(tag) {
                next.insert(tag.clone(), Arc::clone(reused));
            } else {
                next.insert(tag.clone(), Arc::clone(new_td));
            }
        }

        // Phase 3: construct balancers against the final base graph, reusing an
        // existing `BalancerDialer` when its config_key AND all referenced member
        // `TrackedDialer` instances are unchanged (preserving live cooldowns,
        // high-RTT hysteresis, and round-robin counters across unrelated SIGHUPs).
        for row in balancers {
            let uri = row.uri.as_deref().unwrap_or("");
            let cfg = parse_balancer_config(uri).map_err(|e| {
                RegistryError::Config(format!("balancer outbound {:?}: {e}", row.tag))
            })?;
            let bd = BalancerDialer::new(row.tag.clone(), cfg, &next).map_err(|e| {
                RegistryError::Config(format!("balancer outbound {:?}: {e}", row.tag))
            })?;
            let all_members_reused = bd.member_tags().iter().all(|m| reuse.contains_key(m));
            let new_key = bd.config_key();
            let reused_balancer = if all_members_reused {
                let guard = self.inner.read();
                guard
                    .by_tag
                    .get(&row.tag)
                    .filter(|old_td| old_td.config_key() == new_key)
                    .cloned()
            } else {
                None
            };
            if let Some(old_td) = reused_balancer {
                next.insert(row.tag.clone(), old_td);
            } else {
                next.insert(row.tag.clone(), TrackedDialer::new(row.tag, Arc::new(bd)));
            }
        }

        if !next.contains_key("direct") {
            return Err(RegistryError::Config(
                "outbound registry missing required direct outbound".into(),
            ));
        }

        let default_tag: String = match conn.query_row(
            "SELECT value FROM settings WHERE key='default_outbound_tag'",
            [],
            |r| r.get::<_, String>(0),
        ) {
            Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
            Ok(_) | Err(rusqlite::Error::QueryReturnedNoRows) => "direct".to_string(),
            Err(e) => return Err(RegistryError::Sql(e)),
        };

        if !next.contains_key(&default_tag) {
            return Err(RegistryError::Config(format!(
                "default_outbound_tag {default_tag:?} does not reference an outbound"
            )));
        }

        let old = {
            let mut guard = self.inner.write();
            guard.default_tag = default_tag;
            std::mem::replace(&mut guard.by_tag, next.clone())
        };

        // Retire replaced or removed old dialers.
        for (tag, old_td) in &old {
            let kept_same = next
                .get(tag)
                .map(|new_td| Arc::ptr_eq(old_td, new_td))
                .unwrap_or(false);
            if !kept_same {
                old_td.retire();
            }
        }

        // Retire unused candidate dialers (when an old generation was reused).
        for (tag, cand_td) in &candidate {
            let installed_same = next
                .get(tag)
                .map(|new_td| Arc::ptr_eq(cand_td, new_td))
                .unwrap_or(false);
            if !installed_same {
                cand_td.retire();
            }
        }

        Ok(())
    }

    /// Resolve `tag` to a [`LeasedDialer`], falling back to `default_tag` and then `"direct"`.
    pub fn resolve(&self, tag: &str) -> (LeasedDialer, String) {
        let guard = self.inner.read();
        let rec = guard.recorder.clone();
        if guard.by_tag.is_empty() {
            let d = TrackedDialer::new("direct", Arc::new(DirectDialer::default()));
            return (d.acquire(rec), "direct".to_string());
        }
        let mut resolved = tag.trim().to_string();
        if resolved.is_empty() {
            resolved = guard.default_tag.clone();
        }
        if let Some(d) = guard.by_tag.get(&resolved) {
            return (d.acquire(rec), resolved);
        }
        if let Some(d) = guard.by_tag.get("direct") {
            return (d.acquire(rec), "direct".to_string());
        }
        let d = TrackedDialer::new("direct", Arc::new(DirectDialer::default()));
        (d.acquire(rec), "direct".to_string())
    }

    /// Resolve `tag` strictly; never falls back to default or `"direct"` (fail-closed).
    pub fn resolve_exact(&self, tag: &str) -> Result<(LeasedDialer, String), RegistryError> {
        let resolved = tag.trim().to_string();
        if resolved.is_empty() {
            return Err(RegistryError::Config("exact outbound tag is empty".into()));
        }
        let guard = self.inner.read();
        let Some(d) = guard.by_tag.get(&resolved) else {
            return Err(RegistryError::Config(format!(
                "outbound {resolved:?} is unavailable"
            )));
        };
        Ok((d.acquire(guard.recorder.clone()), resolved))
    }

    pub fn default_tag(&self) -> String {
        let guard = self.inner.read();
        if guard.default_tag.is_empty() {
            "direct".to_string()
        } else {
            guard.default_tag.clone()
        }
    }

    /// Deterministic snapshot of all registered outbound tags.
    pub fn tags(&self) -> Vec<String> {
        let guard = self.inner.read();
        let mut tags: Vec<String> = guard.by_tag.keys().cloned().collect();
        tags.sort();
        tags
    }

    /// Retire all registered dialers and clear the registry.
    pub fn close(&self) {
        let old = {
            let mut guard = self.inner.write();
            guard.default_tag = "direct".to_string();
            std::mem::take(&mut guard.by_tag)
        };
        for td in old.values() {
            td.retire();
        }
    }
}
