//! Dynamic FragPoC port-pool manager — 1:1 port of Go `fragpoc_dynports.go`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rand::Rng;
use tokio::net::TcpListener;
use tokio::sync::watch;

const FRAGPOC_SCALE_INTERVAL: Duration = Duration::from_secs(5);
const FRAGPOC_SESSIONS_PER_PORT: usize = 4;
const FRAGPOC_SCALE_DOWN_TICKS: usize = 6;
const FRAGPOC_RANDOM_LO: u16 = 40000;
const FRAGPOC_RANDOM_HI: u16 = 60000;
const FRAGPOC_LISTEN_ATTEMPTS: usize = 8;

pub type ServeListenerFn = Arc<dyn Fn(TcpListener, watch::Receiver<bool>) + Send + Sync>;
pub type SessionCountFn = Arc<dyn Fn() -> usize + Send + Sync>;

#[derive(Debug, Clone)]
pub struct FragPoCPortConfig {
    pub enabled: bool,
    /// Maximum number of additional dynamic listeners (base port excluded).
    pub max_ports: usize,
    /// `"list"` or `"random"`.
    pub mode: String,
    /// Candidate ports, already parsed/validated by the caller.
    pub pool: Vec<u16>,
    /// Bind host for dynamic listeners (e.g. `"127.0.0.1"` or `"0.0.0.0"`).
    pub bind_host: String,
    /// Base `-fragpoc-listen` port; never reused as a dynamic port.
    pub base_port: u16,
}

impl Default for FragPoCPortConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_ports: 0,
            mode: "random".to_string(),
            pool: Vec::new(),
            bind_host: "0.0.0.0".to_string(),
            base_port: 0,
        }
    }
}

struct ManagerState {
    listeners: HashMap<u16, watch::Sender<bool>>,
    open_order: Vec<u16>,
    low_ticks: usize,
}

pub struct FragPoCPortManager {
    cfg: FragPoCPortConfig,
    state: Mutex<ManagerState>,
    serve_fn: ServeListenerFn,
    session_count: SessionCountFn,
}

impl FragPoCPortManager {
    pub fn new(
        cfg: FragPoCPortConfig,
        serve_fn: ServeListenerFn,
        session_count: SessionCountFn,
    ) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            state: Mutex::new(ManagerState {
                listeners: HashMap::new(),
                open_order: Vec::new(),
                low_ticks: 0,
            }),
            serve_fn,
            session_count,
        })
    }

    pub fn start(self: &Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        if !self.cfg.enabled {
            return;
        }
        if self.cfg.mode == "list" && self.cfg.pool.is_empty() {
            tracing::info!("fragpoc dynamic ports enabled but inert: list mode has no pool");
            return;
        }
        let mgr = Arc::clone(self);
        if self.cfg.mode == "list" {
            let pool = self.cfg.pool.clone();
            tokio::spawn(async move {
                for p in pool {
                    mgr.open_fixed_port(p).await;
                }
                tracing::info!(
                    count = mgr.current_ports().len(),
                    "fragpoc list mode: opened fixed ports, kept open"
                );
                let _ = shutdown.changed().await;
                mgr.stop();
            });
            return;
        }

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(FRAGPOC_SCALE_INTERVAL);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        mgr.reconcile_once().await;
                    }
                    _ = shutdown.changed() => {
                        mgr.stop();
                        return;
                    }
                }
            }
        });
    }

    pub async fn open_fixed_port(&self, port: u16) {
        if port == 0 || port == self.cfg.base_port {
            return;
        }
        {
            let guard = self.state.lock();
            if guard.listeners.contains_key(&port) {
                return;
            }
        }
        let bind_addr = format_host_port(&self.cfg.bind_host, port);
        match TcpListener::bind(&bind_addr).await {
            Ok(ln) => {
                let (stop_tx, stop_rx) = watch::channel(false);
                {
                    let mut guard = self.state.lock();
                    if guard.listeners.contains_key(&port) {
                        return;
                    }
                    guard.listeners.insert(port, stop_tx);
                    guard.open_order.push(port);
                }
                (self.serve_fn)(ln, stop_rx);
            }
            Err(err) => {
                tracing::warn!(port, %err, "fragpoc list port bind failed");
            }
        }
    }

    pub async fn reconcile_once(&self) {
        let sessions = (self.session_count)();
        let desired = desired_dynamic_ports(sessions, self.cfg.max_ports);

        let (scale_up_by, scale_down_by) = {
            let mut guard = self.state.lock();
            let current = guard.listeners.len();
            if desired > current {
                guard.low_ticks = 0;
                (desired - current, 0)
            } else if desired < current {
                guard.low_ticks += 1;
                if guard.low_ticks >= FRAGPOC_SCALE_DOWN_TICKS {
                    guard.low_ticks = 0;
                    (0, current - desired)
                } else {
                    (0, 0)
                }
            } else {
                guard.low_ticks = 0;
                (0, 0)
            }
        };

        for _ in 0..scale_up_by {
            self.scale_up().await;
        }
        for _ in 0..scale_down_by {
            self.scale_down();
        }
    }

    async fn scale_up(&self) {
        let mut attempted = HashSet::new();
        let mut last_err = None;
        let mut attempts = 0usize;

        while attempts < FRAGPOC_LISTEN_ATTEMPTS {
            let candidate = {
                let guard = self.state.lock();
                self.scale_up_candidate_locked(&guard, &attempted)
            };
            let Some(port) = candidate else {
                break;
            };
            attempted.insert(port);
            attempts += 1;

            let bind_addr = format_host_port(&self.cfg.bind_host, port);
            match TcpListener::bind(&bind_addr).await {
                Ok(ln) => {
                    let (stop_tx, stop_rx) = watch::channel(false);
                    let count = {
                        let mut guard = self.state.lock();
                        if guard.listeners.contains_key(&port) {
                            continue;
                        }
                        guard.listeners.insert(port, stop_tx);
                        guard.open_order.push(port);
                        guard.listeners.len()
                    };
                    (self.serve_fn)(ln, stop_rx);
                    tracing::info!(port, active = count, "fragpoc dynamic port opened");
                    return;
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        if let Some(err) = last_err {
            tracing::warn!(attempts, %err, "fragpoc dynamic port open failed");
        } else {
            tracing::warn!("fragpoc dynamic port open skipped: no available candidate ports");
        }
    }

    fn scale_up_candidate_locked(
        &self,
        state: &ManagerState,
        attempted: &HashSet<u16>,
    ) -> Option<u16> {
        if self.cfg.max_ports == 0 || state.listeners.len() >= self.cfg.max_ports {
            return None;
        }
        let candidates = self.available_candidates_locked(state, attempted);
        if candidates.is_empty() {
            return None;
        }
        if self.cfg.mode == "list" {
            Some(candidates[0])
        } else {
            let idx = rand::thread_rng().gen_range(0..candidates.len());
            Some(candidates[idx])
        }
    }

    fn available_candidates_locked(
        &self,
        state: &ManagerState,
        attempted: &HashSet<u16>,
    ) -> Vec<u16> {
        let mut candidates = Vec::new();
        if self.cfg.mode != "list" && self.cfg.pool.is_empty() {
            for p in FRAGPOC_RANDOM_LO..=FRAGPOC_RANDOM_HI {
                if p != self.cfg.base_port
                    && !state.listeners.contains_key(&p)
                    && !attempted.contains(&p)
                {
                    candidates.push(p);
                }
            }
        } else {
            for &p in &self.cfg.pool {
                if p != 0
                    && p != self.cfg.base_port
                    && !state.listeners.contains_key(&p)
                    && !attempted.contains(&p)
                {
                    candidates.push(p);
                }
            }
        }
        candidates
    }

    fn scale_down(&self) {
        let removed = {
            let mut guard = self.state.lock();
            let Some(port) = guard.open_order.pop() else {
                return;
            };
            let stop_tx = guard.listeners.remove(&port);
            (port, stop_tx, guard.listeners.len())
        };
        let (port, stop_tx, count) = removed;
        if let Some(tx) = stop_tx {
            let _ = tx.send(true);
        }
        tracing::info!(port, active = count, "fragpoc dynamic port closed");
    }

    pub fn current_ports(&self) -> Vec<u16> {
        let guard = self.state.lock();
        let mut ports: Vec<u16> = guard.listeners.keys().copied().collect();
        ports.sort_unstable();
        ports
    }

    pub fn stop(&self) {
        let mut guard = self.state.lock();
        for (_, tx) in guard.listeners.drain() {
            let _ = tx.send(true);
        }
        guard.open_order.clear();
        guard.low_ticks = 0;
    }

    /// Ensure requested ports are open (when enabled) and return the full open
    /// list with `base_port` prepended.
    pub async fn request_ports(&self, requested: &[u16]) -> Vec<u16> {
        if !self.cfg.enabled {
            return vec![self.cfg.base_port];
        }
        for &p in requested {
            if p == 0 || p == self.cfg.base_port {
                continue;
            }
            self.open_fixed_port(p).await;
        }
        let mut out = vec![self.cfg.base_port];
        out.extend(self.current_ports());
        out
    }
}

/// Parse `"31510-31530,31540,31542"` into a sorted, deduplicated list of ports.
pub fn parse_fragpoc_port_pool(spec: &str) -> Result<Vec<u16>, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = BTreeSet::new();
    for raw in spec.split(',') {
        let item = raw.trim();
        if item.is_empty() {
            return Err("fragpoc port pool: empty item".into());
        }
        if let Some((lo_s, hi_s)) = item.split_once('-') {
            let lo = parse_port(lo_s.trim())
                .map_err(|e| format!("fragpoc port pool range {item:?}: {e}"))?;
            let hi = parse_port(hi_s.trim())
                .map_err(|e| format!("fragpoc port pool range {item:?}: {e}"))?;
            if lo > hi {
                return Err(format!(
                    "fragpoc port pool range {item:?}: lo greater than hi"
                ));
            }
            for p in lo..=hi {
                seen.insert(p);
            }
        } else {
            let p =
                parse_port(item).map_err(|e| format!("fragpoc port pool item {item:?}: {e}"))?;
            seen.insert(p);
        }
    }
    Ok(seen.into_iter().collect())
}

fn parse_port(s: &str) -> Result<u16, String> {
    let p: u32 = s.parse().map_err(|e| format!("{e}"))?;
    if !(1..=65535).contains(&p) {
        return Err(format!("port {p} out of range [1,65535]"));
    }
    Ok(p as u16)
}

pub(crate) fn desired_dynamic_ports(sessions: usize, max: usize) -> usize {
    if max == 0 {
        return 0;
    }
    let groups = sessions.div_ceil(FRAGPOC_SESSIONS_PER_PORT);
    groups.saturating_sub(1).min(max)
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_port_pool_ranges_and_dedup() {
        let ports = parse_fragpoc_port_pool("31510-31512, 31540, 31511").unwrap();
        assert_eq!(ports, vec![31510, 31511, 31512, 31540]);
        assert!(parse_fragpoc_port_pool("").unwrap().is_empty());
        assert!(parse_fragpoc_port_pool("31520-31510").is_err());
        assert!(parse_fragpoc_port_pool("0").is_err());
    }

    #[test]
    fn desired_dynamic_ports_matches_go() {
        assert_eq!(desired_dynamic_ports(0, 4), 0);
        assert_eq!(desired_dynamic_ports(4, 4), 0);
        assert_eq!(desired_dynamic_ports(5, 4), 1);
        assert_eq!(desired_dynamic_ports(8, 4), 1);
        assert_eq!(desired_dynamic_ports(9, 4), 2);
        assert_eq!(desired_dynamic_ports(100, 4), 4);
    }
}
