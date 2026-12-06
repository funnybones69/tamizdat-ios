//! Policy-guarded TUN dialer with admission gates, token-bucket pacing,
//! per-target cooldown / noisy-target suppression, active-slot idle reaping,
//! emergency recovery backoff, and exact `tamizdat_tun_dialer` expvar JSON.
//!
//! 1:1 port of Go `internal/tunengine/dialer_native.go`.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde_json::{json, Value};
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, timeout};
use tracing::{debug, info, warn};

use super::options::{
    AsyncDialerAdapter, FlowMetadata, FlowRequest, NetworkKind, Options, RequestProxyClient,
};

pub const DIALER_METRICS_INTERVAL: Duration = Duration::from_secs(10);
pub const DEFAULT_DIAL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
pub const OPEN_PACE_BURST: f64 = 24.0;

pub const NOISY_TARGET_WINDOW: Duration = Duration::from_secs(10);
pub const NOISY_TARGET_THRESHOLD: usize = 10;
pub const NOISY_TARGET_COOLDOWN: Duration = Duration::from_millis(750);

pub const MAX_CONCURRENT_PER_TARGET: usize = 6;
pub const TARGET_FAILURES_BEFORE_COOLDOWN: usize = 3;

pub const ACTIVE_SLOT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const ACTIVE_SLOT_EVICT_WAIT: Duration = Duration::from_millis(300);
pub const ACTIVE_SLOT_SOFT_EVICT_IDLE: Duration = Duration::from_secs(15);

static CURRENT_DIALER: OnceLock<Mutex<Option<Weak<NativeDialer>>>> = OnceLock::new();

fn current_dialer_cell() -> &'static Mutex<Option<Weak<NativeDialer>>> {
    CURRENT_DIALER.get_or_init(|| Mutex::new(None))
}

/// Snapshot published under expvar key `tamizdat_tun_dialer`.
/// Defaults to `{"active": false}` when no TUN dialer is active.
pub fn current_dialer_expvar_json() -> Value {
    let dialer = {
        let guard = current_dialer_cell().lock();
        guard.as_ref().and_then(Weak::upgrade)
    };
    match dialer {
        Some(d) => d.snapshot_json(),
        None => json!({ "active": false }),
    }
}

/// Convert an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) back to IPv4.
pub fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Filters out destinations that will never survive an internet round-trip:
/// unspecified (`0.0.0.0`, `::`), multicast (`224.0.0.0/4`, `ff00::/8`),
/// link-local (`169.254.0.0/16`, `fe80::/10`), and limited broadcast
/// (`255.255.255.255`).
pub fn is_junk_destination(ip: IpAddr) -> bool {
    let ip = unmap_ip(ip);
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast()
                || (v4.octets()[0] == 169 && v4.octets()[1] == 254)
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_multicast()
                || is_v6_link_local_unicast(v6)
                || is_v6_link_local_multicast(v6)
        }
    }
}

fn is_v6_link_local_unicast(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

fn is_v6_link_local_multicast(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    (seg0 & 0xff0f) == 0xff02 || (seg0 & 0xff0f) == 0xff01
}

/// RFC1918 / RFC4193 private IP detector matching Go `netip.Addr.Unmap().IsPrivate()`.
pub fn is_private_destination(ip: IpAddr) -> bool {
    match unmap_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Classifies transient outer-transport dial errors eligible for bounded retry.
pub fn is_retryable_dial_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::Interrupted
    ) {
        return true;
    }
    let s = err.to_string();
    s == "EOF"
        || s.contains("scheduler backpressure")
        || s.contains("ErrSchedulerBackpressure")
        || s.contains("transport is not active")
        || s.contains("no active transport")
        || s.contains("OPEN_STREAM")
        || s.contains("use of closed network connection")
        || s.contains("transport closed")
        || s.contains("transport draining")
        || s.contains("broken pipe")
        || s.contains("connection reset by peer")
        || s.contains("i/o timeout")
        || s.contains("connection timed out")
        || s.contains("context deadline exceeded")
        || s.contains("forcibly closed by the remote host")
        || s.contains("wsarecv")
        || s.contains("GOAWAY")
}

#[derive(Debug)]
struct TargetGate {
    in_flight: usize,
    cooldown_until: Option<Instant>,
    failures: usize,
    changed: Arc<Notify>,
    recent_opens: usize,
    window_start: Option<Instant>,
}

impl TargetGate {
    fn new() -> Self {
        Self {
            in_flight: 0,
            cooldown_until: None,
            failures: 0,
            changed: Arc::new(Notify::new()),
            recent_opens: 0,
            window_start: None,
        }
    }

    fn note_open(&mut self, now: Instant) {
        let stale = self
            .window_start
            .map(|start| now.saturating_duration_since(start) >= NOISY_TARGET_WINDOW)
            .unwrap_or(true);
        if stale {
            self.window_start = Some(now);
            self.recent_opens = 0;
        }
        self.recent_opens += 1;
    }

    fn is_noisy(&self, now: Instant) -> bool {
        self.window_start
            .map(|start| {
                now.saturating_duration_since(start) < NOISY_TARGET_WINDOW
                    && self.recent_opens > NOISY_TARGET_THRESHOLD
            })
            .unwrap_or(false)
    }

    fn rate_window_stale(&self, now: Instant) -> bool {
        self.window_start
            .map(|start| now.saturating_duration_since(start) >= NOISY_TARGET_WINDOW)
            .unwrap_or(true)
    }
}

#[derive(Debug)]
struct OpenPaceState {
    tokens: f64,
    tokens_at: Option<Instant>,
}

#[derive(Debug, Default)]
struct RecoveryState {
    failures: usize,
    until: Option<Instant>,
}

struct ActiveConnEntry {
    remote_addr: String,
    last_activity_ns: Arc<AtomicU64>,
    force_close: Arc<AtomicBool>,
}

fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

/// Policy-guarded tunnel dialer bridging userspace netstack flows to an
/// [`AsyncDialer`] or [`RequestProxyClient`].
pub struct NativeDialer {
    client: Arc<dyn RequestProxyClient>,
    debug: bool,
    dial_attempt_timeout: Duration,
    open_slots: Option<Arc<Semaphore>>,
    open_slots_cap: usize,
    active_slots: Option<Arc<Semaphore>>,
    active_slots_cap: usize,
    dial_open_interval: Duration,
    open_pace: Mutex<OpenPaceState>,
    dial_target_cooldown: Option<Duration>,
    dial_target_cooldown_max: Option<Duration>,
    dial_min_attempt_budget: Duration,
    dial_recovery_threshold: usize,
    dial_recovery_backoff: Duration,
    recovery: Mutex<RecoveryState>,
    target_gates: Mutex<HashMap<String, TargetGate>>,
    active_conns: Mutex<HashMap<u64, ActiveConnEntry>>,
    next_conn_id: AtomicU64,
    drop_private_destinations: bool,
    drop_all_udp: bool,
    drop_non_dns_udp: bool,
    drop_quic: bool,
    blocked_endpoints: HashSet<SocketAddr>,
    udp_dropped: AtomicU64,
    ipv6_drops: AtomicU64,
    dial_retries: AtomicU64,
    active_evictions: AtomicU64,
    noisy_throttles: AtomicU64,
    last_retry_sample: Mutex<Option<String>>,
    last_exhaust_log: Mutex<Option<Instant>>,
    stopped: AtomicBool,
    stop_notify: Notify,
}

impl NativeDialer {
    /// Create a [`NativeDialer`] wrapping a plain [`AsyncDialer`].
    pub fn from_async_dialer(dialer: Arc<dyn AsyncDialer>, opts: &Options) -> Arc<Self> {
        Self::new(Arc::new(AsyncDialerAdapter::new(dialer)), opts)
    }

    /// Create a [`NativeDialer`] wrapping a [`RequestProxyClient`] and register
    /// it as the active `tamizdat_tun_dialer` expvar publisher.
    pub fn new(client: Arc<dyn RequestProxyClient>, opts: &Options) -> Arc<Self> {
        let dial_attempt_timeout = if opts.dial_attempt_timeout.is_zero() {
            DEFAULT_DIAL_ATTEMPT_TIMEOUT
        } else {
            opts.dial_attempt_timeout
        };
        let open_slots =
            (opts.dial_concurrency > 0).then(|| Arc::new(Semaphore::new(opts.dial_concurrency)));
        let active_slots = (opts.dial_active_concurrency > 0)
            .then(|| Arc::new(Semaphore::new(opts.dial_active_concurrency)));

        let blocked_endpoints: HashSet<SocketAddr> = opts
            .blocked_endpoints
            .iter()
            .map(|ep| SocketAddr::new(unmap_ip(ep.ip()), ep.port()))
            .collect();

        let dialer = Arc::new(Self {
            client,
            debug: opts.debug,
            dial_attempt_timeout,
            open_slots,
            open_slots_cap: opts.dial_concurrency,
            active_slots,
            active_slots_cap: opts.dial_active_concurrency,
            dial_open_interval: opts.dial_open_interval,
            open_pace: Mutex::new(OpenPaceState {
                tokens: 0.0,
                tokens_at: None,
            }),
            dial_target_cooldown: opts.dial_target_cooldown,
            dial_target_cooldown_max: opts.dial_target_cooldown_max,
            dial_min_attempt_budget: opts.dial_min_attempt_budget,
            dial_recovery_threshold: opts.dial_recovery_threshold,
            dial_recovery_backoff: opts.dial_recovery_backoff,
            recovery: Mutex::new(RecoveryState::default()),
            target_gates: Mutex::new(HashMap::new()),
            active_conns: Mutex::new(HashMap::new()),
            next_conn_id: AtomicU64::new(1),
            drop_private_destinations: opts.drop_private_destinations,
            drop_all_udp: opts.drop_all_udp,
            drop_non_dns_udp: opts.drop_non_dns_udp,
            drop_quic: opts.drop_quic,
            blocked_endpoints,
            udp_dropped: AtomicU64::new(0),
            ipv6_drops: AtomicU64::new(0),
            dial_retries: AtomicU64::new(0),
            active_evictions: AtomicU64::new(0),
            noisy_throttles: AtomicU64::new(0),
            last_retry_sample: Mutex::new(None),
            last_exhaust_log: Mutex::new(None),
            stopped: AtomicBool::new(false),
            stop_notify: Notify::new(),
        });

        {
            let mut guard = current_dialer_cell().lock();
            *guard = Some(Arc::downgrade(&dialer));
        }

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let bg = Arc::downgrade(&dialer);
            handle.spawn(async move {
                summary_loop(bg).await;
            });
        }

        dialer
    }

    pub fn stop(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            self.stop_notify.notify_waiters();
            let mut guard = current_dialer_cell().lock();
            if let Some(weak) = guard.as_ref() {
                if weak
                    .upgrade()
                    .map(|d| std::ptr::eq(Arc::as_ptr(&d), self as *const Self))
                    .unwrap_or(true)
                {
                    *guard = None;
                }
            }
        }
    }

    /// Exact JSON snapshot matching Go `samizdatProxyDialer.snapshot()`
    /// (`PANEL_CONTRACT.md` §2.2 `tamizdat_tun_dialer`).
    pub fn snapshot_json(&self) -> Value {
        let target_gates = self.target_gates.lock().len();
        let (rec_failures, rec_remaining_ms) = {
            let rec = self.recovery.lock();
            let rem = rec
                .until
                .and_then(|u| u.checked_duration_since(Instant::now()))
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            (rec.failures, rem)
        };
        let active_conns = self.active_conns.lock().len();

        let (open_enabled, open_in_use, open_cap) = match &self.open_slots {
            Some(sem) => (
                true,
                self.open_slots_cap.saturating_sub(sem.available_permits()),
                self.open_slots_cap,
            ),
            None => (false, 0, 0),
        };
        let (active_enabled, active_in_use, active_cap) = match &self.active_slots {
            Some(sem) => (
                true,
                self.active_slots_cap
                    .saturating_sub(sem.available_permits()),
                self.active_slots_cap,
            ),
            None => (false, 0, 0),
        };

        json!({
            "active": true,
            "debug": self.debug,
            "active_conns": active_conns,
            "target_gates": target_gates,
            "recovery_failures": rec_failures,
            "recovery_active": rec_remaining_ms > 0,
            "recovery_remaining_ms": rec_remaining_ms,
            "udp_dropped_total": self.udp_dropped.load(Ordering::Relaxed),
            "ipv6_dropped_total": self.ipv6_drops.load(Ordering::Relaxed),
            "dial_retries_total": self.dial_retries.load(Ordering::Relaxed),
            "active_evictions_total": self.active_evictions.load(Ordering::Relaxed),
            "noisy_throttles_total": self.noisy_throttles.load(Ordering::Relaxed),
            "open_slots_enabled": open_enabled,
            "open_slots_in_use": open_in_use,
            "open_slots_capacity": open_cap,
            "active_slots_enabled": active_enabled,
            "active_slots_in_use": active_in_use,
            "active_slots_capacity": active_cap,
        })
    }

    pub fn is_blocked_endpoint(&self, ip: IpAddr, port: u16) -> bool {
        if self.blocked_endpoints.is_empty() || port == 0 {
            return false;
        }
        self.blocked_endpoints
            .contains(&SocketAddr::new(unmap_ip(ip), port))
    }

    /// Dial a TCP flow with all Go `dialer_native` guards, admission slots,
    /// pacing, per-target cooldown, recovery window, and 6x transient retry.
    pub async fn dial_tcp(
        self: &Arc<Self>,
        meta: &FlowMetadata,
        deadline: Option<Instant>,
    ) -> io::Result<Box<dyn AsyncStream>> {
        if meta.network != NetworkKind::Tcp {
            self.udp_dropped.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported network {}", meta.network),
            ));
        }
        if is_junk_destination(meta.dst_ip) {
            self.udp_dropped.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination is link-local/multicast/broadcast — not tunnelable",
            ));
        }
        if self.is_blocked_endpoint(meta.dst_ip, meta.dst_port) {
            self.udp_dropped.fetch_add(1, Ordering::Relaxed);
            if self.debug {
                debug!(
                    "[endpoint drop] {} -> {}",
                    meta.source_string(),
                    meta.destination_string()
                );
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination is protected endpoint — not tunnelable",
            ));
        }
        if self.drop_private_destinations && is_private_destination(meta.dst_ip) {
            self.udp_dropped.fetch_add(1, Ordering::Relaxed);
            if self.debug {
                debug!(
                    "[private drop] {} -> {}",
                    meta.source_string(),
                    meta.destination_string()
                );
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination is private/local — not tunnelable in emergency mode",
            ));
        }
        if !matches!(unmap_ip(meta.dst_ip), IpAddr::V4(_)) {
            self.ipv6_drops.fetch_add(1, Ordering::Relaxed);
            if self.debug {
                debug!(
                    "[ipv6 drop] {} -> {}",
                    meta.source_string(),
                    meta.destination_string()
                );
            }
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!(
                    "IPv6 destination {} disabled in v1",
                    meta.destination_string()
                ),
            ));
        }

        let dest = meta.destination_string();
        let started_at = Instant::now();
        if self.debug {
            debug!("[TCP-START] {} -> {}", meta.source_string(), dest);
        }

        self.wait_recovery_window(deadline).await?;
        let mut target_guard = match self.acquire_target_gate(&dest, deadline).await {
            Ok(g) => g,
            Err(e) => {
                self.record_dial_admission(false);
                return Err(e);
            }
        };

        self.require_attempt_budget(deadline)?;
        let active_permit = self.acquire_active_slot(deadline).await?;
        self.acquire_open_pace(deadline).await?;
        self.require_attempt_budget(deadline)?;
        let _open_permit = self.acquire_open_slot(deadline).await?;
        self.require_attempt_budget(deadline)?;

        let req = FlowRequest::from_metadata(meta);
        let mut last_err = io::Error::other("dial failed");
        for attempt in 0..6u32 {
            self.require_attempt_budget(deadline)?;
            let budget = effective_timeout(self.dial_attempt_timeout, deadline)?;
            match timeout(budget, self.client.dial_request(&req)).await {
                Ok(Ok(stream)) => {
                    target_guard.mark_ok();
                    if self.debug {
                        debug!(
                            "[TCP-OK] {} -> {} after {} attempt(s) in {}ms",
                            meta.source_string(),
                            dest,
                            attempt + 1,
                            started_at.elapsed().as_millis()
                        );
                    }
                    let wrapped = self.wrap_active_stream(stream, active_permit, dest);
                    return Ok(Box::new(wrapped));
                }
                Ok(Err(err)) => {
                    if !is_retryable_dial_error(&err) {
                        return Err(err);
                    }
                    last_err = err;
                }
                Err(_) => {
                    last_err = io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded");
                }
            }
            self.dial_retries.fetch_add(1, Ordering::Relaxed);
            *self.last_retry_sample.lock() = Some(format!("tcp {dest}: {last_err}"));
            let backoff = Duration::from_millis(50u64 << attempt);
            if let Some(dl) = deadline {
                let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "context deadline exceeded",
                    ));
                };
                if rem < backoff {
                    sleep(rem).await;
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "context deadline exceeded",
                    ));
                }
            }
            sleep(backoff).await;
        }
        {
            let now = Instant::now();
            let mut last = self.last_exhaust_log.lock();
            if last
                .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(2))
                .unwrap_or(true)
            {
                *last = Some(now);
                warn!("TCP dial {dest} failed after retries: {last_err}");
            }
        }
        Err(last_err)
    }

    /// Dial a UDP flow with all Go `dialer_native.DialUDP` guards (junk, endpoint,
    /// private, dropAllUDP, dropNonDNSUDP, dropQUIC, IPv6) and 4x retry with 8s min budget.
    pub async fn dial_udp(
        self: &Arc<Self>,
        meta: &FlowMetadata,
    ) -> io::Result<Box<dyn AsyncPacketConn>> {
        if is_junk_destination(meta.dst_ip) {
            self.udp_dropped.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination is link-local/multicast/broadcast — not tunnelable",
            ));
        }
        if self.is_blocked_endpoint(meta.dst_ip, meta.dst_port) {
            self.udp_dropped.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination is protected endpoint — not tunnelable",
            ));
        }
        if self.drop_private_destinations && is_private_destination(meta.dst_ip) {
            self.udp_dropped.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination is private/local — not tunnelable in emergency mode",
            ));
        }
        if self.drop_all_udp || (self.drop_non_dns_udp && meta.dst_port != 53) {
            self.udp_dropped.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "non-DNS UDP disabled in emergency mode",
            ));
        }
        if self.drop_quic && meta.dst_port == 443 {
            self.udp_dropped.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "non-DNS UDP disabled in emergency mode",
            ));
        }
        if !matches!(unmap_ip(meta.dst_ip), IpAddr::V4(_)) {
            self.ipv6_drops.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!(
                    "IPv6 UDP destination {} disabled in v1",
                    meta.destination_string()
                ),
            ));
        }

        let admission_deadline = Some(Instant::now() + Duration::from_secs(5));
        let _open_permit = match self.acquire_open_slot(admission_deadline).await {
            Ok(p) => p,
            Err(e) => {
                self.udp_dropped.fetch_add(1, Ordering::Relaxed);
                return Err(io::Error::new(
                    e.kind(),
                    format!("tamizdat UDP relay failed: {e}"),
                ));
            }
        };

        let req = FlowRequest::from_metadata(meta);
        let udp_budget = self.dial_attempt_timeout.max(Duration::from_secs(8));
        let mut last_err = io::Error::other("tamizdat UDP relay failed");
        for attempt in 0..4u32 {
            match timeout(udp_budget, self.client.dial_packet_request(&req)).await {
                Ok(Ok(pc)) => return Ok(pc),
                Ok(Err(err)) => {
                    if !is_retryable_dial_error(&err) {
                        self.udp_dropped.fetch_add(1, Ordering::Relaxed);
                        return Err(io::Error::new(
                            err.kind(),
                            format!("tamizdat UDP relay failed: {err}"),
                        ));
                    }
                    last_err = err;
                }
                Err(_) => {
                    last_err = io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded");
                }
            }
            self.dial_retries.fetch_add(1, Ordering::Relaxed);
            *self.last_retry_sample.lock() =
                Some(format!("udp {}: {last_err}", meta.destination_string()));
            sleep(Duration::from_millis(50u64 << attempt)).await;
        }
        self.udp_dropped.fetch_add(1, Ordering::Relaxed);
        Err(io::Error::new(
            last_err.kind(),
            format!("tamizdat UDP relay failed: {last_err}"),
        ))
    }

    fn require_attempt_budget(&self, deadline: Option<Instant>) -> io::Result<()> {
        if self.dial_min_attempt_budget.is_zero() {
            return Ok(());
        }
        let Some(dl) = deadline else {
            return Ok(());
        };
        let remaining = dl.saturating_duration_since(Instant::now());
        if remaining >= self.dial_min_attempt_budget {
            return Ok(());
        }
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "context deadline exceeded",
            ));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "insufficient dial attempt budget: remaining {}ms < {}ms",
                remaining.as_millis(),
                self.dial_min_attempt_budget.as_millis()
            ),
        ))
    }

    async fn wait_recovery_window(&self, deadline: Option<Instant>) -> io::Result<()> {
        if self.dial_recovery_threshold == 0 || self.dial_recovery_backoff.is_zero() {
            return Ok(());
        }
        loop {
            let wait = {
                let rec = self.recovery.lock();
                rec.until
                    .and_then(|u| u.checked_duration_since(Instant::now()))
                    .unwrap_or(Duration::ZERO)
            };
            if wait.is_zero() {
                return Ok(());
            }
            if let Some(dl) = deadline {
                let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "emergency recovery backoff active: deadline exceeded",
                    ));
                };
                if rem < wait {
                    sleep(rem).await;
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "emergency recovery backoff active: deadline exceeded",
                    ));
                }
            }
            sleep(wait).await;
        }
    }

    fn record_dial_admission(&self, success: bool) {
        if self.dial_recovery_threshold == 0 || self.dial_recovery_backoff.is_zero() {
            return;
        }
        let mut rec = self.recovery.lock();
        if success {
            rec.failures = 0;
            return;
        }
        let now = Instant::now();
        if rec.until.map(|u| now < u).unwrap_or(false) {
            return;
        }
        rec.failures += 1;
        if rec.failures < self.dial_recovery_threshold {
            return;
        }
        rec.failures = 0;
        rec.until = Some(now + self.dial_recovery_backoff);
        info!(
            "[TCP-RECOVERY] pausing new TCP opens for {:?} after {} failed admissions",
            self.dial_recovery_backoff, self.dial_recovery_threshold
        );
    }

    fn target_gate_enabled(&self) -> bool {
        self.dial_target_cooldown.is_some()
    }

    fn target_cooldown_duration(&self) -> Duration {
        let Some(base) = self.dial_target_cooldown else {
            return Duration::ZERO;
        };
        if base.is_zero() {
            return Duration::ZERO;
        }
        match self.dial_target_cooldown_max {
            Some(max) if !max.is_zero() && base > max => max,
            _ => base,
        }
    }

    async fn acquire_target_gate(
        self: &Arc<Self>,
        target: &str,
        deadline: Option<Instant>,
    ) -> io::Result<TargetGateGuard> {
        if !self.target_gate_enabled() {
            return Ok(TargetGateGuard::noop(Arc::clone(self)));
        }
        loop {
            let (changed, cooldown_until) = {
                let mut map = self.target_gates.lock();
                let g = map
                    .entry(target.to_string())
                    .or_insert_with(TargetGate::new);
                let now = Instant::now();
                let cooling = g.cooldown_until.map(|u| now < u).unwrap_or(false);
                if g.in_flight < MAX_CONCURRENT_PER_TARGET && !cooling {
                    g.in_flight += 1;
                    g.note_open(now);
                    return Ok(TargetGateGuard {
                        dialer: Arc::clone(self),
                        target: Some(target.to_string()),
                        ok: false,
                    });
                }
                (Arc::clone(&g.changed), g.cooldown_until)
            };

            let notified = changed.notified();
            let now = Instant::now();
            let cool_wait = cooldown_until.and_then(|u| u.checked_duration_since(now));
            let dl_wait = deadline.map(|d| d.saturating_duration_since(now));

            if let Some(Duration::ZERO) = dl_wait {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "target admission deadline exceeded",
                ));
            }

            match (cool_wait, dl_wait) {
                (Some(cw), Some(dw)) => {
                    let wait = cw.min(dw);
                    if timeout(wait, notified).await.is_err() && dw <= cw {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "target admission deadline exceeded",
                        ));
                    }
                }
                (Some(cw), None) => {
                    let _ = timeout(cw, notified).await;
                }
                (None, Some(dw)) => {
                    if timeout(dw, notified).await.is_err() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "target admission deadline exceeded",
                        ));
                    }
                }
                (None, None) => {
                    notified.await;
                }
            }
        }
    }

    fn release_target_gate(&self, target: &str, success: bool) {
        if !self.target_gate_enabled() {
            return;
        }
        let mut map = self.target_gates.lock();
        let Some(g) = map.get_mut(target) else {
            return;
        };
        let now = Instant::now();
        g.in_flight = g.in_flight.saturating_sub(1);
        if success {
            g.failures = 0;
            if self
                .dial_target_cooldown
                .map(|d| !d.is_zero())
                .unwrap_or(false)
                && g.is_noisy(now)
            {
                g.cooldown_until = Some(now + NOISY_TARGET_COOLDOWN);
                self.noisy_throttles.fetch_add(1, Ordering::Relaxed);
            } else {
                g.cooldown_until = None;
            }
        } else {
            g.failures += 1;
            if g.failures >= TARGET_FAILURES_BEFORE_COOLDOWN {
                let cd = self.target_cooldown_duration();
                if !cd.is_zero() {
                    g.cooldown_until = Some(now + cd);
                } else {
                    g.cooldown_until = None;
                }
            }
        }
        g.changed.notify_waiters();
        if g.in_flight == 0 && g.cooldown_until.is_none() && g.rate_window_stale(now) {
            map.remove(target);
        }
    }

    async fn acquire_open_pace(&self, deadline: Option<Instant>) -> io::Result<()> {
        if self.dial_open_interval.is_zero() {
            return Ok(());
        }
        let interval_secs = self.dial_open_interval.as_secs_f64();
        loop {
            let wait = {
                let mut st = self.open_pace.lock();
                let now = Instant::now();
                match st.tokens_at {
                    None => {
                        st.tokens = OPEN_PACE_BURST;
                        st.tokens_at = Some(now);
                    }
                    Some(prev) => {
                        let elapsed = now.saturating_duration_since(prev).as_secs_f64();
                        st.tokens = (st.tokens + elapsed / interval_secs).min(OPEN_PACE_BURST);
                        st.tokens_at = Some(now);
                    }
                }
                if st.tokens >= 1.0 {
                    st.tokens -= 1.0;
                    return Ok(());
                }
                Duration::from_secs_f64(((1.0 - st.tokens) * interval_secs).max(0.001))
            };

            if let Some(dl) = deadline {
                let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "open pace deadline exceeded",
                    ));
                };
                if rem < wait {
                    sleep(rem).await;
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "open pace deadline exceeded",
                    ));
                }
            }
            sleep(wait).await;
        }
    }

    async fn acquire_open_slot(
        &self,
        deadline: Option<Instant>,
    ) -> io::Result<Option<OwnedSemaphorePermit>> {
        let Some(sem) = &self.open_slots else {
            return Ok(None);
        };
        let fut = Arc::clone(sem).acquire_owned();
        let res = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                timeout(rem, fut).await.map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "open admission deadline exceeded")
                })?
            }
            None => fut.await,
        };
        res.map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "open slots closed"))
    }

    async fn acquire_active_slot(
        &self,
        deadline: Option<Instant>,
    ) -> io::Result<Option<OwnedSemaphorePermit>> {
        let Some(sem) = &self.active_slots else {
            return Ok(None);
        };
        loop {
            let step = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "active admission deadline exceeded",
                        ));
                    }
                    rem.min(ACTIVE_SLOT_EVICT_WAIT)
                }
                None => ACTIVE_SLOT_EVICT_WAIT,
            };
            match timeout(step, Arc::clone(sem).acquire_owned()).await {
                Ok(Ok(permit)) => return Ok(Some(permit)),
                Ok(Err(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "active slots closed",
                    ));
                }
                Err(_) => {
                    if let Some(dl) = deadline {
                        if Instant::now() >= dl {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "active admission deadline exceeded",
                            ));
                        }
                    }
                    self.evict_one_idle_active_conn();
                }
            }
        }
    }

    fn wrap_active_stream(
        self: &Arc<Self>,
        inner: Box<dyn AsyncStream>,
        permit: Option<OwnedSemaphorePermit>,
        remote_addr: String,
    ) -> ActiveSlotStream {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let last_activity_ns = Arc::new(AtomicU64::new(now_unix_nanos()));
        let force_close = Arc::new(AtomicBool::new(false));
        if self.active_slots.is_some() || self.debug {
            self.active_conns.lock().insert(
                id,
                ActiveConnEntry {
                    remote_addr,
                    last_activity_ns: Arc::clone(&last_activity_ns),
                    force_close: Arc::clone(&force_close),
                },
            );
        }
        ActiveSlotStream {
            inner,
            id,
            dialer: Arc::downgrade(self),
            _permit: permit,
            last_activity_ns,
            force_close,
        }
    }

    fn unregister_active_conn(&self, id: u64) {
        self.active_conns.lock().remove(&id);
    }

    pub fn active_slot_pressure(&self) -> f64 {
        if self.active_slots.is_none() || self.active_slots_cap == 0 {
            return 0.0;
        }
        let n = self.active_conns.lock().len();
        (n as f64) / (self.active_slots_cap as f64)
    }

    pub fn evict_one_idle_active_conn(&self) -> bool {
        let now_ns = now_unix_nanos();
        let victim = {
            let map = self.active_conns.lock();
            map.values()
                .filter(|e| !e.force_close.load(Ordering::Relaxed))
                .map(|e| {
                    let idle_ns = now_ns.saturating_sub(e.last_activity_ns.load(Ordering::Relaxed));
                    (idle_ns, e.remote_addr.clone(), Arc::clone(&e.force_close))
                })
                .max_by_key(|(idle_ns, _, _)| *idle_ns)
        };
        let Some((idle_ns, remote, flag)) = victim else {
            return false;
        };
        let idle = Duration::from_nanos(idle_ns);
        if idle < ACTIVE_SLOT_SOFT_EVICT_IDLE {
            return false;
        }
        flag.store(true, Ordering::SeqCst);
        self.active_evictions.fetch_add(1, Ordering::Relaxed);
        info!(
            "[ACTIVE-EVICT] reclaimed slot from {} (idle {:?})",
            remote, idle
        );
        true
    }

    pub fn reap_idle_active_conns(&self) -> usize {
        if self.active_slots.is_none() || ACTIVE_SLOT_IDLE_TIMEOUT.is_zero() {
            return 0;
        }
        let now_ns = now_unix_nanos();
        let threshold_ns = ACTIVE_SLOT_IDLE_TIMEOUT.as_nanos() as u64;
        let victims: Vec<_> = {
            let map = self.active_conns.lock();
            map.values()
                .filter_map(|e| {
                    let idle_ns = now_ns.saturating_sub(e.last_activity_ns.load(Ordering::Relaxed));
                    if idle_ns >= threshold_ns && !e.force_close.load(Ordering::Relaxed) {
                        Some((
                            e.remote_addr.clone(),
                            Duration::from_nanos(idle_ns),
                            Arc::clone(&e.force_close),
                        ))
                    } else {
                        None
                    }
                })
                .collect()
        };
        let count = victims.len();
        for (remote, idle, flag) in victims {
            info!(
                "[ACTIVE-REAP] force-closing idle flow {} (no I/O for {:?})",
                remote, idle
            );
            flag.store(true, Ordering::SeqCst);
        }
        count
    }

    pub fn reap_stale_target_gates(&self) {
        if !self.target_gate_enabled() {
            return;
        }
        let now = Instant::now();
        let mut map = self.target_gates.lock();
        map.retain(|_, g| {
            !(g.in_flight == 0
                && g.cooldown_until.map(|u| now >= u).unwrap_or(true)
                && g.rate_window_stale(now))
        });
    }

    /// Test helper to age an active connection's timestamp for eviction/reap tests.
    #[cfg(test)]
    pub(crate) fn set_all_active_idle_for_test(&self, idle: Duration) {
        let target_ns = now_unix_nanos().saturating_sub(idle.as_nanos() as u64);
        let map = self.active_conns.lock();
        for e in map.values() {
            e.last_activity_ns.store(target_ns, Ordering::Relaxed);
        }
    }
}

struct TargetGateGuard {
    dialer: Arc<NativeDialer>,
    target: Option<String>,
    ok: bool,
}

impl TargetGateGuard {
    fn noop(dialer: Arc<NativeDialer>) -> Self {
        Self {
            dialer,
            target: None,
            ok: false,
        }
    }

    fn mark_ok(&mut self) {
        self.ok = true;
    }
}

impl Drop for TargetGateGuard {
    fn drop(&mut self) {
        if let Some(target) = self.target.take() {
            self.dialer.release_target_gate(&target, self.ok);
            self.dialer.record_dial_admission(self.ok);
        }
    }
}

/// Active-slot tracked TCP stream that touches idle timestamps on every
/// non-empty read/write and frees its active slot automatically on Drop.
pub struct ActiveSlotStream {
    inner: Box<dyn AsyncStream>,
    id: u64,
    dialer: Weak<NativeDialer>,
    _permit: Option<OwnedSemaphorePermit>,
    last_activity_ns: Arc<AtomicU64>,
    force_close: Arc<AtomicBool>,
}

impl ActiveSlotStream {
    fn check_evicted(&self) -> io::Result<()> {
        if self.force_close.load(Ordering::Acquire) {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "active slot evicted due to inactivity",
            ))
        } else {
            Ok(())
        }
    }
}

impl AsyncRead for ActiveSlotStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(e) = self.check_evicted() {
            return Poll::Ready(Err(e));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            if buf.filled().len() > before {
                self.last_activity_ns
                    .store(now_unix_nanos(), Ordering::Relaxed);
            }
        }
        res
    }
}

impl AsyncWrite for ActiveSlotStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(e) = self.check_evicted() {
            return Poll::Ready(Err(e));
        }
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.last_activity_ns
                    .store(now_unix_nanos(), Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(e) = self.check_evicted() {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl Drop for ActiveSlotStream {
    fn drop(&mut self) {
        if let Some(d) = self.dialer.upgrade() {
            d.unregister_active_conn(self.id);
        }
    }
}

fn effective_timeout(default: Duration, deadline: Option<Instant>) -> io::Result<Duration> {
    match deadline {
        None => Ok(default),
        Some(dl) => {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "context deadline exceeded",
                ))
            } else {
                Ok(default.min(rem))
            }
        }
    }
}

async fn summary_loop(weak: Weak<NativeDialer>) {
    let mut tick = tokio::time::interval(DIALER_METRICS_INTERVAL);
    tick.tick().await;
    let mut last_udp = 0u64;
    let mut last_v6 = 0u64;
    let mut last_retries = 0u64;
    loop {
        let Some(dialer) = weak.upgrade() else {
            return;
        };
        if dialer.stopped.load(Ordering::Relaxed) {
            return;
        }
        tokio::select! {
            _ = tick.tick() => {}
            _ = dialer.stop_notify.notified() => return,
        }
        if dialer.stopped.load(Ordering::Relaxed) {
            return;
        }
        if dialer.active_slot_pressure() > 0.5 {
            dialer.reap_idle_active_conns();
        }
        dialer.reap_stale_target_gates();

        let udp = dialer.udp_dropped.load(Ordering::Relaxed);
        let v6 = dialer.ipv6_drops.load(Ordering::Relaxed);
        let retries = dialer.dial_retries.load(Ordering::Relaxed);
        let d_udp = udp.saturating_sub(last_udp);
        let d_v6 = v6.saturating_sub(last_v6);
        let d_retries = retries.saturating_sub(last_retries);
        last_udp = udp;
        last_v6 = v6;
        last_retries = retries;
        let retry_sample = dialer.last_retry_sample.lock().take();
        if d_retries > 0 {
            let active_now = dialer.active_conns.lock().len();
            let sample = retry_sample.as_deref().unwrap_or("unknown");
            info!(
                "dropped {} UDP/junk {} IPv6 flows; {} dials retried after transient transport failure (last {:?}, active={}, sample={:?})",
                d_udp, d_v6, d_retries, DIALER_METRICS_INTERVAL, active_now, sample
            );
        } else if d_udp > 0 || d_v6 > 0 {
            info!(
                "dropped {} UDP/junk {} IPv6 flows (last {:?})",
                d_udp, d_v6, DIALER_METRICS_INTERVAL
            );
        }
    }
}

/// Helper for converting an IPv4 literal into `IpAddr`.
pub fn ipv4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use tamizdat_core::traits::AsyncDialer;

    struct DummyDialer;
    #[async_trait]
    impl AsyncDialer for DummyDialer {
        async fn dial_tcp(&self, _addr: &str) -> io::Result<Box<dyn AsyncStream>> {
            let (a, _b) = tokio::io::duplex(1024);
            Ok(Box::new(a))
        }
        async fn dial_udp(&self, _addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
            Err(io::Error::other("unused"))
        }
    }

    #[tokio::test]
    async fn active_slot_eviction_and_idle_reap() {
        let opts = Options {
            dial_active_concurrency: 2,
            ..Options::default()
        };
        let dialer = NativeDialer::from_async_dialer(Arc::new(DummyDialer), &opts);
        let meta = FlowMetadata {
            network: NetworkKind::Tcp,
            src_ip: ipv4(10, 0, 0, 2),
            src_port: 40000,
            dst_ip: ipv4(1, 1, 1, 1),
            dst_port: 443,
        };
        let _s1 = dialer.dial_tcp(&meta, None).await.unwrap();
        let _s2 = dialer.dial_tcp(&meta, None).await.unwrap();
        assert!(dialer.active_slot_pressure() > 0.9);
        assert!(!dialer.evict_one_idle_active_conn());

        dialer.set_all_active_idle_for_test(Duration::from_secs(20));
        assert!(dialer.evict_one_idle_active_conn());
        assert_eq!(dialer.snapshot_json()["active_evictions_total"], 1);

        dialer.set_all_active_idle_for_test(Duration::from_secs(130));
        assert_eq!(dialer.reap_idle_active_conns(), 1);
        dialer.stop();
    }
}
