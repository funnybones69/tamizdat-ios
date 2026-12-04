//! Multi-outbound balancer (`alive` failover, `round_robin`, high-RTT
//! hysteresis failover, consecutive probe-failure demotion).
//!
//! Direct Rust port of Go `internal/outbounds/balancer.go`.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tamizdat_core::traits::{AsyncPacketConn, AsyncStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use url::Url;

use crate::outbounds::dialer::{DialerConfigKey, OutboundDialer, RttSnapshot};
use crate::outbounds::registry::{LeasedDialer, TrackedDialer};

pub const BALANCER_MODE_ROUND_ROBIN: &str = "round_robin";
pub const BALANCER_MODE_ALIVE: &str = "alive";

/// Default cooldown after a failed dial in `alive` mode (30s).
pub const BALANCER_ALIVE_FAILURE_COOLDOWN: Duration = Duration::from_secs(30);

/// Consecutive failed RTT probes before demoting a member to backup order.
pub const BALANCER_PROBE_FAIL_DEMOTE: usize = 3;

/// Per-member attempt timeout matching cold-connect budget (10s).
pub const BALANCER_MEMBER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// Normalized balancer configuration stored in `outbounds.uri` (`kind = "balancer"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalancerConfig {
    pub mode: String,
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub failover_on_high_rtt: bool,
    #[serde(default)]
    pub rtt_threshold_ms: i64,
}

#[derive(Debug, Deserialize)]
struct RawBalancerConfig {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    outbounds: Vec<String>,
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default)]
    failover_on_high_rtt: bool,
    #[serde(default)]
    rtt_threshold_ms: i64,
    #[serde(default)]
    high_rtt_ms: i64,
    #[serde(default)]
    max_rtt_ms: i64,
}

/// Parse balancer configuration from canonical JSON or `balancer://` URI.
pub fn parse_balancer_config(raw: &str) -> io::Result<BalancerConfig> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "balancer config is empty",
        ));
    }

    let (raw_mode, raw_members, failover_on_high_rtt, raw_rtt_threshold) = if raw.starts_with('{') {
        let rc: RawBalancerConfig = serde_json::from_str(raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("parse balancer json: {e}"),
            )
        })?;
        let members = if !rc.outbounds.is_empty() {
            rc.outbounds
        } else if !rc.members.is_empty() {
            rc.members
        } else {
            rc.targets
        };
        let threshold = first_positive(&[rc.rtt_threshold_ms, rc.high_rtt_ms, rc.max_rtt_ms]);
        (rc.mode, members, rc.failover_on_high_rtt, threshold)
    } else if raw.starts_with("balancer://") {
        let u = Url::parse(raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("parse balancer uri: {e}"),
            )
        })?;
        let mut params = HashMap::<String, String>::new();
        for (k, v) in u.query_pairs() {
            params
                .entry(k.into_owned())
                .or_insert_with(|| v.into_owned());
        }
        let get = |k: &str| params.get(k).map(String::as_str).unwrap_or("");
        let mut mode = get("mode").to_string();
        if mode.is_empty() {
            mode = u
                .host_str()
                .unwrap_or("")
                .trim()
                .trim_matches('/')
                .to_string();
        }
        if mode.is_empty() {
            mode = u.path().trim().trim_matches('/').to_string();
        }
        let members_str = if !get("outbounds").is_empty() {
            get("outbounds")
        } else if !get("members").is_empty() {
            get("members")
        } else {
            get("targets")
        };
        let members: Vec<String> = members_str
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let failover = parse_boolish(get("failover_on_high_rtt"));
        let threshold = first_positive(&[
            parse_positive_i64(get("rtt_threshold_ms")),
            parse_positive_i64(get("high_rtt_ms")),
            parse_positive_i64(get("max_rtt_ms")),
        ]);
        (mode, members, failover, threshold)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "balancer config must be JSON or balancer:// URI",
        ));
    };

    let mode = normalize_balancer_mode(&raw_mode)?;
    let outbounds: Vec<String> = raw_members
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if outbounds.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "balancer must reference at least one outbound",
        ));
    }

    Ok(BalancerConfig {
        mode,
        outbounds,
        failover_on_high_rtt,
        rtt_threshold_ms: raw_rtt_threshold.max(0),
    })
}

fn parse_boolish(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "y" | "on" | "enabled"
    )
}

fn parse_positive_i64(raw: &str) -> i64 {
    raw.trim()
        .parse::<i64>()
        .ok()
        .filter(|&v| v > 0)
        .unwrap_or(0)
}

fn first_positive(values: &[i64]) -> i64 {
    values.iter().copied().find(|&v| v > 0).unwrap_or(0)
}

pub(crate) fn normalize_balancer_mode(mode: &str) -> io::Result<String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "" | "alive" | "failover" | "first_alive" | "first-alive" => {
            Ok(BALANCER_MODE_ALIVE.to_string())
        }
        "round_robin" | "round-robin" | "rr" => Ok(BALANCER_MODE_ROUND_ROBIN.to_string()),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported balancer mode {other:?}"),
        )),
    }
}

pub(crate) struct BalancerMember {
    pub(crate) tag: String,
    pub(crate) dialer: Arc<TrackedDialer>,
}

/// Multi-member balancer outbound supporting `alive` (primary/backup failover,
/// cooldown, high-RTT hysteresis, consecutive probe-failure demotion) and
/// `round_robin` modes.
pub struct BalancerDialer {
    tag: String,
    mode: String,
    members: Vec<BalancerMember>,
    next: AtomicU64,
    alive_cooldown: Duration,
    attempt_timeout: Duration,
    failover_on_high_rtt: bool,
    rtt_threshold_ms: i64,
    cooldowns: Vec<AtomicI64>,
    high_rtt_states: Vec<AtomicBool>,
}

impl BalancerDialer {
    /// Construct a [`BalancerDialer`] referencing registered [`TrackedDialer`] members.
    pub fn new(
        tag: impl Into<String>,
        cfg: BalancerConfig,
        by_tag: &HashMap<String, Arc<TrackedDialer>>,
    ) -> io::Result<Self> {
        let tag = tag.into().trim().to_string();
        if tag.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "balancer tag is empty",
            ));
        }
        let mode = normalize_balancer_mode(&cfg.mode)?;
        let member_tags: Vec<String> = cfg
            .outbounds
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if member_tags.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("balancer {tag:?} must reference at least one outbound"),
            ));
        }
        let mut members = Vec::with_capacity(member_tags.len());
        for member_tag in member_tags {
            if member_tag == tag {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("balancer {tag:?} cannot reference itself"),
                ));
            }
            let Some(tracked) = by_tag.get(&member_tag) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("balancer {tag:?} references missing outbound {member_tag:?}"),
                ));
            };
            if tracked.kind() == "balancer" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("balancer {tag:?} cannot reference nested balancer {member_tag:?}"),
                ));
            }
            members.push(BalancerMember {
                tag: member_tag,
                dialer: Arc::clone(tracked),
            });
        }
        let rtt_threshold_ms = cfg.rtt_threshold_ms.max(0);
        let n = members.len();
        Ok(Self {
            tag,
            mode,
            members,
            next: AtomicU64::new(0),
            alive_cooldown: BALANCER_ALIVE_FAILURE_COOLDOWN,
            attempt_timeout: BALANCER_MEMBER_ATTEMPT_TIMEOUT,
            failover_on_high_rtt: cfg.failover_on_high_rtt && rtt_threshold_ms > 0,
            rtt_threshold_ms,
            cooldowns: (0..n).map(|_| AtomicI64::new(0)).collect(),
            high_rtt_states: (0..n).map(|_| AtomicBool::new(false)).collect(),
        })
    }

    /// Override cooldown and per-member attempt timeout (primarily for tests).
    pub fn with_timings(mut self, cooldown: Duration, attempt_timeout: Duration) -> Self {
        self.alive_cooldown = cooldown;
        self.attempt_timeout = attempt_timeout;
        self
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn mode(&self) -> &str {
        &self.mode
    }

    pub fn member_tags(&self) -> Vec<String> {
        self.members.iter().map(|m| m.tag.clone()).collect()
    }

    fn ordered_member_indices(&self) -> Vec<usize> {
        let n = self.members.len();
        if n == 0 {
            return Vec::new();
        }
        if self.mode == BALANCER_MODE_ALIVE {
            return self.ordered_alive_indices(now_nanos());
        }
        let start = (self.next.fetch_add(1, Ordering::Relaxed) % (n as u64)) as usize;
        (0..n).map(|i| (start + i) % n).collect()
    }

    fn ordered_alive_indices(&self, now_ns: i64) -> Vec<usize> {
        let n = self.members.len();
        let mut healthy = Vec::with_capacity(n);
        let mut high_rtt: Vec<(usize, i64)> = Vec::with_capacity(n);
        let mut cooling = Vec::with_capacity(n);

        for i in 0..n {
            if self.cooldowns[i].load(Ordering::Acquire) > now_ns {
                cooling.push(i);
                continue;
            }
            if let Some(rtt_ms) = self.note_high_rtt_if_unhealthy(i) {
                high_rtt.push((i, rtt_ms));
                continue;
            }
            healthy.push(i);
        }

        if high_rtt.len() > 1 {
            high_rtt.sort_by_key(|&(_, rtt)| rtt);
        }

        let mut ordered = Vec::with_capacity(n);
        ordered.extend(healthy);
        ordered.extend(high_rtt.into_iter().map(|(idx, _)| idx));
        ordered.extend(cooling);
        ordered
    }

    fn note_high_rtt_if_unhealthy(&self, index: usize) -> Option<i64> {
        if self.mode != BALANCER_MODE_ALIVE
            || !self.failover_on_high_rtt
            || self.rtt_threshold_ms <= 0
        {
            return None;
        }
        let st = match self.members[index].dialer.rtt_probe_snapshot() {
            Some(s) => s,
            None => {
                self.high_rtt_states[index].store(false, Ordering::Release);
                return None;
            }
        };
        let rtt_ms = balancer_rtt_metric_ms(st);
        if rtt_ms.is_none() && st.consec_fails < BALANCER_PROBE_FAIL_DEMOTE {
            self.high_rtt_states[index].store(false, Ordering::Release);
            return None;
        }
        if st.consec_fails >= BALANCER_PROBE_FAIL_DEMOTE {
            self.high_rtt_states[index].store(true, Ordering::Release);
            return Some(rtt_ms.unwrap_or(i64::MAX / 2));
        }
        let rtt = rtt_ms?;
        if self.high_rtt_states[index].load(Ordering::Acquire) {
            if rtt > self.rtt_recovery_threshold_ms() {
                return Some(rtt);
            }
            self.high_rtt_states[index].store(false, Ordering::Release);
            return None;
        }
        if rtt > self.rtt_threshold_ms {
            self.high_rtt_states[index].store(true, Ordering::Release);
            return Some(rtt);
        }
        None
    }

    fn rtt_recovery_threshold_ms(&self) -> i64 {
        if self.rtt_threshold_ms <= 1 {
            return 0;
        }
        let mut recovery = (self.rtt_threshold_ms * 9) / 10;
        if recovery >= self.rtt_threshold_ms {
            recovery = self.rtt_threshold_ms - 1;
        }
        recovery.max(1)
    }

    fn note_failure(&self, index: usize) {
        if self.mode != BALANCER_MODE_ALIVE || self.alive_cooldown.is_zero() {
            return;
        }
        let until = now_nanos().saturating_add(self.alive_cooldown.as_nanos() as i64);
        self.cooldowns[index].store(until, Ordering::Release);
    }

    fn note_success(&self, index: usize) {
        if self.mode != BALANCER_MODE_ALIVE {
            return;
        }
        self.cooldowns[index].store(0, Ordering::Release);
    }

    fn all_failed_error(&self, network: &str, target: &str, errs: &[String]) -> io::Error {
        if errs.is_empty() {
            return io::Error::other(format!("balancer {:?} has no outbounds", self.tag));
        }
        io::Error::other(format!(
            "balancer {:?}: all {network} outbounds failed for {target}: {}",
            self.tag,
            errs.join("; ")
        ))
    }
}

fn balancer_rtt_metric_ms(st: RttSnapshot) -> Option<i64> {
    match (st.p50_ms >= 0, st.last_ms >= 0) {
        (false, false) => None,
        (false, true) => Some(st.last_ms),
        (true, false) => Some(st.p50_ms),
        (true, true) => Some(st.p50_ms.max(st.last_ms)),
    }
}

fn now_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

#[async_trait]
impl OutboundDialer for BalancerDialer {
    fn kind(&self) -> &'static str {
        "balancer"
    }

    async fn dial_tcp(&self, target: &str) -> io::Result<Box<dyn AsyncStream>> {
        let mut errs = Vec::new();
        for idx in self.ordered_member_indices() {
            let member = &self.members[idx];
            let lease = member.dialer.acquire(None);
            let fut = lease.dial_tcp(target);
            let res = if self.attempt_timeout.is_zero() {
                fut.await
            } else {
                match tokio::time::timeout(self.attempt_timeout, fut).await {
                    Ok(r) => r,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "balancer member attempt timed out",
                    )),
                }
            };
            match res {
                Ok(stream) => {
                    self.note_success(idx);
                    return Ok(Box::new(BalancerStream {
                        inner: stream,
                        _lease: lease,
                    }));
                }
                Err(err) => {
                    drop(lease);
                    self.note_failure(idx);
                    errs.push(format!("{}: {err}", member.tag));
                }
            }
        }
        Err(self.all_failed_error("tcp", target, &errs))
    }

    async fn dial_udp(&self, target: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        let mut errs = Vec::new();
        for idx in self.ordered_member_indices() {
            let member = &self.members[idx];
            let lease = member.dialer.acquire(None);
            let fut = lease.dial_udp(target);
            let res = if self.attempt_timeout.is_zero() {
                fut.await
            } else {
                match tokio::time::timeout(self.attempt_timeout, fut).await {
                    Ok(r) => r,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "balancer member attempt timed out",
                    )),
                }
            };
            match res {
                Ok(pkt) => {
                    self.note_success(idx);
                    return Ok(Box::new(BalancerPacketConn {
                        inner: pkt,
                        _lease: lease,
                    }));
                }
                Err(err) => {
                    drop(lease);
                    self.note_failure(idx);
                    errs.push(format!("{}: {err}", member.tag));
                }
            }
        }
        Err(self.all_failed_error("udp", target, &errs))
    }

    fn config_key(&self) -> DialerConfigKey {
        DialerConfigKey::Balancer {
            tag: self.tag.clone(),
            mode: self.mode.clone(),
            members: self.member_tags(),
            failover_on_high_rtt: self.failover_on_high_rtt,
            rtt_threshold_ms: self.rtt_threshold_ms,
        }
    }
}

/// Stream wrapper holding the selected member's [`LeasedDialer`] alive until dropped.
struct BalancerStream {
    inner: Box<dyn AsyncStream>,
    _lease: LeasedDialer,
}

impl AsyncRead for BalancerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BalancerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// PacketConn wrapper holding the selected member's [`LeasedDialer`] alive until dropped.
struct BalancerPacketConn {
    inner: Box<dyn AsyncPacketConn>,
    _lease: LeasedDialer,
}

#[async_trait]
impl AsyncPacketConn for BalancerPacketConn {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.inner.send_to(buf, target).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}
