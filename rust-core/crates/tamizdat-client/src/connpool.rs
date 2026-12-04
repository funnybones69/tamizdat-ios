//! HTTP/2 transport connection pool — 1:1 port of Go `connpool.go`.
//!
//! Features:
//! * Pool variants `V1` (1..1, overlap 1), `V2` (1..2), `V3` (2..4) and exact
//!   server-authoritative `min_transports` / `max_transports` live `resize()`.
//! * Round-robin stream reservation across healthy transports.
//! * Closed-transport pruning at **any** cap (`ea48b59`) so dead sockets never
//!   pin capacity and cause `ErrPoolBackpressure` blackouts until cleanup ticks.
//! * Rotation overlap allowance while a byte-capped transport drains.
//! * Background idle cleanup (60s tick, idle > `idle_timeout`) and reaper
//!   top-up loop (5s tick).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tamizdat_core::telemetry::global_telemetry;
use thiserror::Error;
use tokio::sync::watch;

use crate::dial::{now_unix_ns, randomized_bytes_soft_cap, PoolTransport};

#[derive(Debug, Error)]
pub enum PoolError {
    #[error("tamizdat: pool at MaxTransports cap={0}")]
    Backpressure(usize),
    #[error("tamizdat: pool closed")]
    Closed,
    #[error("tamizdat: transport dial failed: {0}")]
    Dial(String),
}

/// Legacy named pool variants mapped onto `(min, max, overlap)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolVariant {
    V1,
    V2,
    V3,
}

impl PoolVariant {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "v1" => Some(Self::V1),
            "v2" => Some(Self::V2),
            "v3" => Some(Self::V3),
            _ => None,
        }
    }

    pub const fn bounds(self) -> (usize, usize) {
        match self {
            Self::V1 => (1, 1),
            Self::V2 => (1, 2),
            Self::V3 => (2, 4),
        }
    }
}

/// Pool sizing and rotation configuration.
#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub idle_timeout: Duration,
    pub min_transports: usize,
    pub max_transports: usize,
    pub bytes_soft_cap: i64,
    /// Negative means auto-default (`1` when `max_transports == 1 && bytes_soft_cap > 0`, else `0`).
    pub rotation_overlap_allowance: i32,
    pub start_background_tasks: bool,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(5 * 60),
            min_transports: 1,
            max_transports: 1,
            bytes_soft_cap: 0,
            rotation_overlap_allowance: -1,
            start_background_tasks: true,
        }
    }
}

pub type TransportFactory<T> =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<Arc<T>, String>> + Send>> + Send + Sync>;

struct Inner<T> {
    transports: Vec<Arc<T>>,
    min_transports: usize,
    max_transports: usize,
    creating: usize,
    bytes_soft_cap: i64,
    rotation_overlap_allowance: usize,
    round_robin: usize,
    closed: bool,
}

impl<T: PoolTransport> Inner<T> {
    fn has_draining(&self) -> bool {
        self.transports.iter().any(|t| t.is_draining())
    }

    fn effective_capacity(&self) -> usize {
        let mut cap = self.max_transports;
        if self.rotation_overlap_allowance > 0 && self.has_draining() {
            cap += self.rotation_overlap_allowance;
        }
        cap
    }

    fn prune_closed(&mut self) -> bool {
        let before = self.transports.len();
        self.transports.retain(|t| !t.is_closed());
        self.transports.len() != before
    }

    fn update_gauges(&self) {
        let alive = self
            .transports
            .iter()
            .filter(|t| !t.is_closed() && !t.is_draining())
            .count();
        global_telemetry().set_pool_bulk_alive(alive as i64);
    }

    fn reserve_round_robin(&mut self) -> Option<Arc<T>> {
        let n = self.transports.len();
        if n == 0 {
            return None;
        }
        let start = self.round_robin % n;
        for i in 0..n {
            let idx = (start + i) % n;
            if self.transports[idx].reserve_stream_slot() {
                self.round_robin = (idx + 1) % n;
                return Some(Arc::clone(&self.transports[idx]));
            }
        }
        None
    }

    fn enforce_max_transports(&mut self) {
        if self.max_transports < 1 {
            self.max_transports = 1;
        }
        let mut usable = 0usize;
        let mut kept = Vec::with_capacity(self.transports.len());
        for t in self.transports.drain(..) {
            if t.is_closed() {
                continue;
            }
            if t.is_draining() {
                kept.push(t);
                continue;
            }
            if usable < self.max_transports {
                usable += 1;
                kept.push(t);
                continue;
            }
            if t.stream_count() == 0 {
                t.close();
            } else {
                t.mark_draining();
                kept.push(t);
            }
        }
        self.transports = kept;
    }
}

/// Connection pool multiplexing H2 streams across `min..=max` transports.
pub struct ConnPool<T: PoolTransport> {
    inner: Mutex<Inner<T>>,
    idle_timeout: Duration,
    factory: TransportFactory<T>,
    stop_tx: watch::Sender<bool>,
}

impl<T: PoolTransport> ConnPool<T> {
    pub fn new(cfg: PoolConfig, factory: TransportFactory<T>) -> Arc<Self> {
        let min_t = cfg.min_transports.max(1);
        let max_t = cfg.max_transports.max(min_t);
        let overlap = if cfg.rotation_overlap_allowance < 0 {
            usize::from(max_t == 1 && cfg.bytes_soft_cap > 0)
        } else {
            cfg.rotation_overlap_allowance as usize
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let pool = Arc::new(Self {
            inner: Mutex::new(Inner {
                transports: Vec::new(),
                min_transports: min_t,
                max_transports: max_t,
                creating: 0,
                bytes_soft_cap: cfg.bytes_soft_cap,
                rotation_overlap_allowance: overlap,
                round_robin: 0,
                closed: false,
            }),
            idle_timeout: cfg.idle_timeout,
            factory,
            stop_tx,
        });

        if cfg.start_background_tasks {
            let p1 = Arc::clone(&pool);
            let mut rx1 = stop_rx.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(60));
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = rx1.changed() => { if *rx1.borrow() { return; } }
                        _ = tick.tick() => { p1.cleanup(); }
                    }
                }
            });

            let p2 = Arc::clone(&pool);
            let mut rx2 = stop_rx;
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(5));
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = rx2.changed() => { if *rx2.borrow() { return; } }
                        _ = tick.tick() => { p2.top_up().await; }
                    }
                }
            });
        }

        pool
    }

    /// Server-authoritative live pool resize (Go `connPool.resize`).
    pub fn resize(self: &Arc<Self>, new_min: usize, new_max: usize) {
        let new_min = new_min.max(1);
        let new_max = new_max.max(new_min);
        let should_top_up = {
            let mut inner = self.inner.lock().unwrap();
            if inner.min_transports == new_min && inner.max_transports == new_max {
                return;
            }
            let old_min = inner.min_transports;
            let old_max = inner.max_transports;
            inner.min_transports = new_min;
            inner.max_transports = new_max;
            if new_max < old_max {
                inner.enforce_max_transports();
            }
            inner.update_gauges();
            new_min > old_min || new_max > old_max
        };
        if should_top_up {
            let pool = Arc::clone(self);
            tokio::spawn(async move {
                pool.top_up().await;
            });
        }
    }

    pub fn bounds(&self) -> (usize, usize) {
        let inner = self.inner.lock().unwrap();
        (inner.min_transports, inner.max_transports)
    }

    /// Acquire a transport with a reserved stream slot, dialing a fresh one
    /// within capacity if none are available.
    pub async fn get_transport(&self) -> Result<Arc<T>, PoolError> {
        loop {
            enum Action<T> {
                Use(Arc<T>),
                WaitCreating,
                Create,
                Retry,
                Err(PoolError),
            }

            let action = {
                let mut inner = self.inner.lock().unwrap();
                if inner.closed {
                    Action::Err(PoolError::Closed)
                } else if let Some(t) = inner.reserve_round_robin() {
                    Action::Use(t)
                } else {
                    let cap = inner.effective_capacity();
                    if inner.transports.len() + inner.creating >= cap {
                        if inner.creating > 0 {
                            Action::WaitCreating
                        } else if inner.prune_closed() {
                            inner.update_gauges();
                            let cap = inner.effective_capacity();
                            if inner.transports.len() + inner.creating < cap {
                                Action::Retry
                            } else {
                                Action::Err(PoolError::Backpressure(cap))
                            }
                        } else if inner.max_transports == 1 {
                            let before = inner.transports.len();
                            inner.transports.retain(|t| {
                                if t.is_closed() {
                                    return false;
                                }
                                if t.is_draining() && t.stream_count() == 0 {
                                    t.close();
                                    return false;
                                }
                                true
                            });
                            if inner.transports.len() != before {
                                inner.update_gauges();
                                let cap = inner.effective_capacity();
                                if inner.transports.len() + inner.creating < cap {
                                    Action::Retry
                                } else {
                                    Action::Err(PoolError::Backpressure(cap))
                                }
                            } else {
                                Action::Err(PoolError::Backpressure(cap))
                            }
                        } else {
                            Action::Err(PoolError::Backpressure(cap))
                        }
                    } else {
                        inner.creating += 1;
                        Action::Create
                    }
                }
            };

            match action {
                Action::Use(t) => {
                    t.touch();
                    return Ok(t);
                }
                Action::WaitCreating => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Action::Retry => continue,
                Action::Err(e) => return Err(e),
                Action::Create => {
                    let created = (self.factory)().await;
                    let soft_cap = {
                        let mut inner = self.inner.lock().unwrap();
                        inner.creating = inner.creating.saturating_sub(1);
                        inner.bytes_soft_cap
                    };
                    let t = created.map_err(PoolError::Dial)?;
                    t.set_bytes_soft_cap(randomized_bytes_soft_cap(soft_cap));
                    if !t.reserve_stream_slot() {
                        t.close();
                        return Err(PoolError::Dial(
                            "freshly created transport rejected reservation".into(),
                        ));
                    }

                    let mut inner = self.inner.lock().unwrap();
                    if inner.closed {
                        t.close();
                        return Err(PoolError::Closed);
                    }
                    if inner.transports.len() >= inner.effective_capacity() {
                        drop(inner);
                        t.release_stream_slot();
                        t.close();
                        continue;
                    }
                    inner.transports.push(Arc::clone(&t));
                    inner.update_gauges();
                    drop(inner);
                    t.touch();
                    return Ok(t);
                }
            }
        }
    }

    /// Return SNIs of all non-closed transports currently in the pool.
    pub fn active_snis(&self) -> Vec<String> {
        let inner = self.inner.lock().unwrap();
        inner
            .transports
            .iter()
            .filter(|t| !t.is_closed() && !t.sni().is_empty())
            .map(|t| t.sni().to_string())
            .collect()
    }

    /// Remove closed, empty-draining, and idle-expired transports.
    pub fn cleanup(&self) {
        let mut inner = self.inner.lock().unwrap();
        let now_ns = now_unix_ns();
        let idle_ns = self.idle_timeout.as_nanos() as i64;
        inner.transports.retain(|t| {
            if t.is_closed() {
                return false;
            }
            if t.is_draining() && t.stream_count() == 0 {
                t.close();
                return false;
            }
            if t.stream_count() == 0 {
                let last = t.last_active_unix_ns();
                if last > 0 && now_ns.saturating_sub(last) > idle_ns {
                    t.close();
                    return false;
                }
            }
            true
        });
        inner.update_gauges();
    }

    /// Pre-warm transports up to `min_transports` (best-effort).
    pub async fn top_up(&self) {
        loop {
            let should_create = {
                let mut inner = self.inner.lock().unwrap();
                if inner.closed {
                    return;
                }
                if inner.prune_closed() {
                    inner.update_gauges();
                }
                let alive = inner
                    .transports
                    .iter()
                    .filter(|t| !t.is_closed() && !t.is_draining())
                    .count();
                if alive >= inner.min_transports
                    || inner.transports.len() + inner.creating >= inner.effective_capacity()
                {
                    false
                } else {
                    inner.creating += 1;
                    true
                }
            };
            if !should_create {
                return;
            }
            let created = (self.factory)().await;
            let soft_cap = {
                let mut inner = self.inner.lock().unwrap();
                inner.creating = inner.creating.saturating_sub(1);
                inner.bytes_soft_cap
            };
            let Ok(t) = created else {
                return;
            };
            t.set_bytes_soft_cap(randomized_bytes_soft_cap(soft_cap));
            let mut inner = self.inner.lock().unwrap();
            if inner.closed || inner.transports.len() >= inner.effective_capacity() {
                drop(inner);
                t.close();
                return;
            }
            inner.transports.push(t);
            inner.update_gauges();
        }
    }

    pub fn transport_count(&self) -> usize {
        self.inner.lock().unwrap().transports.len()
    }

    pub fn close(&self) {
        let transports = {
            let mut inner = self.inner.lock().unwrap();
            if inner.closed {
                return;
            }
            inner.closed = true;
            let _ = self.stop_tx.send(true);
            std::mem::take(&mut inner.transports)
        };
        for t in transports {
            t.close();
        }
        global_telemetry().set_pool_bulk_alive(0);
    }
}

impl<T: PoolTransport> Drop for ConnPool<T> {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};

    struct FakeTransport {
        id: usize,
        sni: String,
        max_streams: u32,
        streams: AtomicU32,
        draining: AtomicBool,
        closed: AtomicBool,
        soft_cap: AtomicI64,
        last_active: AtomicI64,
    }

    impl FakeTransport {
        fn new(id: usize, max_streams: u32) -> Arc<Self> {
            Arc::new(Self {
                id,
                sni: format!("sni-{id}.ru"),
                max_streams,
                streams: AtomicU32::new(0),
                draining: AtomicBool::new(false),
                closed: AtomicBool::new(false),
                soft_cap: AtomicI64::new(0),
                last_active: AtomicI64::new(now_unix_ns()),
            })
        }
    }

    impl PoolTransport for FakeTransport {
        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::Acquire)
        }
        fn is_draining(&self) -> bool {
            self.draining.load(Ordering::Acquire)
        }
        fn mark_draining(&self) {
            self.draining.store(true, Ordering::Release);
        }
        fn close(&self) {
            self.closed.store(true, Ordering::Release);
        }
        fn stream_count(&self) -> u32 {
            self.streams.load(Ordering::Acquire)
        }
        fn reserve_stream_slot(&self) -> bool {
            if self.is_closed() || self.is_draining() {
                return false;
            }
            let cur = self.streams.load(Ordering::Acquire);
            if self.max_streams > 0 && cur >= self.max_streams {
                return false;
            }
            self.streams.fetch_add(1, Ordering::AcqRel);
            true
        }
        fn release_stream_slot(&self) {
            self.streams.fetch_sub(1, Ordering::AcqRel);
        }
        fn set_bytes_soft_cap(&self, cap: i64) {
            self.soft_cap.store(cap, Ordering::Release);
        }
        fn sni(&self) -> &str {
            &self.sni
        }
        fn touch(&self) {
            self.last_active.store(now_unix_ns(), Ordering::Relaxed);
        }
        fn last_active_unix_ns(&self) -> i64 {
            self.last_active.load(Ordering::Relaxed)
        }
    }

    #[tokio::test]
    async fn closed_transport_pruned_at_any_cap_ea48b59() {
        let next_id = Arc::new(AtomicUsize::new(1));
        let n = next_id.clone();
        let factory: TransportFactory<FakeTransport> = Arc::new(move || {
            let id = n.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move { Ok(FakeTransport::new(id, 1)) })
        });
        let pool = ConnPool::new(
            PoolConfig {
                min_transports: 2,
                max_transports: 2,
                start_background_tasks: false,
                ..PoolConfig::default()
            },
            factory,
        );

        let t1 = pool.get_transport().await.unwrap();
        let t2 = pool.get_transport().await.unwrap();
        assert_eq!(pool.transport_count(), 2);

        // Peer kills both transports: next get_transport MUST prune and dial fresh ones.
        t1.close();
        t2.close();
        let t3 = pool.get_transport().await.unwrap();
        assert!(t3.id >= 3);
        assert_eq!(pool.transport_count(), 1);
    }

    #[tokio::test]
    async fn rotation_overlap_and_resize_enforced() {
        let next_id = Arc::new(AtomicUsize::new(1));
        let n = next_id.clone();
        let factory: TransportFactory<FakeTransport> = Arc::new(move || {
            let id = n.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move { Ok(FakeTransport::new(id, 4)) })
        });
        let pool = ConnPool::new(
            PoolConfig {
                min_transports: 1,
                max_transports: 1,
                bytes_soft_cap: 10_000,
                rotation_overlap_allowance: 1,
                start_background_tasks: false,
                ..PoolConfig::default()
            },
            factory,
        );

        // V1 + byte cap drain triggers overlap replacement.
        let t1 = pool.get_transport().await.unwrap();
        assert!(t1.soft_cap.load(Ordering::Relaxed) >= 10_000);
        t1.mark_draining();
        let t2 = pool.get_transport().await.unwrap();
        assert_ne!(t1.id, t2.id);
        assert_eq!(pool.transport_count(), 2);

        // Release draining transport and cleanup -> back to 1.
        t1.release_stream_slot();
        pool.cleanup();
        assert_eq!(pool.transport_count(), 1);

        // Server-authoritative resize to V3 (2..4) and shrink back to (1..1).
        pool.resize(2, 4);
        assert_eq!(pool.bounds(), (2, 4));
        pool.top_up().await;
        assert_eq!(pool.transport_count(), 2);

        t2.release_stream_slot();
        pool.resize(1, 1);
        assert_eq!(pool.bounds(), (1, 1));
        assert_eq!(pool.transport_count(), 1);
    }
}
