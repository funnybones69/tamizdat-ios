//! End-to-end real-internet HTTP HEAD ping prober for iOS UI health & auto-rewire.
//!
//! 1:1 port of `samizdat-ios/mobile/socksstub/ping_prober.go`:
//! - Dynamic cadence: 3 s while the foreground app polls status (within 5 s),
//!   30 s when backgrounded for battery efficiency.
//! - Carrier-aware timeouts: 3 s steady / 5 s first on H2 Main mode;
//!   20 s steady / 30 s first on VKS room mode.
//! - 2+ consecutive misses enter `failed = true` and fire the throttled
//!   `on_rewire_requested` callback (at most once every 15 s, H2 mode only).

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::config::UpstreamMode;
use crate::logging::append_log;
use crate::probe::shared_tls_client_config;
use crate::upstream::SwitchableUpstream;

pub const DEFAULT_PING_PROBE_URL: &str = "http://www.gstatic.com/generate_204";

const PING_INTERVAL_FG: Duration = Duration::from_secs(3);
const PING_INTERVAL_BG: Duration = Duration::from_secs(30);
const FOREGROUND_STALE_AFTER: Duration = Duration::from_secs(5);

const PING_TIMEOUT_H2: Duration = Duration::from_secs(5);
const PING_TIMEOUT_H2_FIRST: Duration = Duration::from_secs(5);
const PING_TIMEOUT_VKS: Duration = Duration::from_secs(20);
const PING_TIMEOUT_VKS_FIRST: Duration = Duration::from_secs(30);

const PING_FAILED_THRESHOLD: i32 = 2;
const REWIRE_THROTTLE: Duration = Duration::from_secs(15);
const VKS_RECOVERY_THROTTLE: Duration = Duration::from_secs(30);
const VKS_WARMUP_GRACE: Duration = Duration::from_secs(25);
const ACTIVE_TRAFFIC_SKIP_REWIRE_BYTES: i64 = 1024;

/// Lock-free JSON snapshot matching `SocksstubPingProbeSnapshot` / Swift `status` RPC.
#[derive(Debug, Clone, Serialize)]
pub struct PingSnapshot {
    #[serde(rename = "lastMs")]
    pub last_ms: i64,
    pub ok: bool,
    pub failed: bool,
    #[serde(rename = "lastProbedAt")]
    pub last_probed_at: i64,
    pub url: String,
}

/// Callback fired when consecutive H2 ping misses cross the rewire threshold.
pub type RewireCallback = Arc<dyn Fn() + Send + Sync>;

/// Shared ping-prober state + background task controller.
pub struct PingProber {
    last_ms: AtomicI64,
    ok: AtomicBool,
    consecutive_fails: AtomicI32,
    last_probed_at_nanos: AtomicI64,
    last_fg_poll_nanos: AtomicI64,
    last_rewire_req_nanos: AtomicI64,
    last_tunnel_bytes: AtomicI64,
    url: Mutex<String>,
    stop_tx: Mutex<Option<watch::Sender<bool>>>,
}

impl Default for PingProber {
    fn default() -> Self {
        Self::new()
    }
}

impl PingProber {
    pub fn new() -> Self {
        Self {
            last_ms: AtomicI64::new(-1),
            ok: AtomicBool::new(false),
            consecutive_fails: AtomicI32::new(0),
            last_probed_at_nanos: AtomicI64::new(0),
            last_fg_poll_nanos: AtomicI64::new(0),
            last_rewire_req_nanos: AtomicI64::new(0),
            last_tunnel_bytes: AtomicI64::new(current_tunnel_bytes()),
            url: Mutex::new(DEFAULT_PING_PROBE_URL.to_string()),
            stop_tx: Mutex::new(None),
        }
    }

    pub fn note_foreground_poll(&self) {
        self.last_fg_poll_nanos
            .store(now_unix_nanos(), Ordering::Relaxed);
    }

    pub fn set_url(&self, raw: &str) {
        let trimmed = raw.trim();
        let next = if trimmed.is_empty() {
            DEFAULT_PING_PROBE_URL.to_string()
        } else if validate_probe_url(trimmed) {
            trimmed.to_string()
        } else {
            append_log(&format!(
                "warn: ping probe URL {trimmed:?} invalid — using default"
            ));
            DEFAULT_PING_PROBE_URL.to_string()
        };
        *self.url.lock() = next.clone();
        append_log(&format!("info: ping probe URL = {next}"));
    }

    pub fn current_url(&self) -> String {
        let u = self.url.lock().clone();
        if u.is_empty() {
            DEFAULT_PING_PROBE_URL.to_string()
        } else {
            u
        }
    }

    pub fn snapshot(&self) -> PingSnapshot {
        PingSnapshot {
            last_ms: self.last_ms.load(Ordering::Relaxed),
            ok: self.ok.load(Ordering::Relaxed),
            failed: self.consecutive_fails.load(Ordering::Relaxed) >= PING_FAILED_THRESHOLD,
            last_probed_at: self.last_probed_at_nanos.load(Ordering::Relaxed),
            url: self.current_url(),
        }
    }

    pub fn reset_for_session(&self) {
        self.consecutive_fails.store(0, Ordering::Relaxed);
        self.ok.store(false, Ordering::Relaxed);
        self.last_tunnel_bytes
            .store(current_tunnel_bytes(), Ordering::Relaxed);
    }

    pub fn stop(&self) {
        if let Some(tx) = self.stop_tx.lock().take() {
            let _ = tx.send(true);
        }
    }

    /// Spawns (replacing any previous) background ping prober task on the given runtime handle.
    pub fn start(
        self: &Arc<Self>,
        handle: &tokio::runtime::Handle,
        upstream: Arc<SwitchableUpstream>,
        on_rewire: Option<RewireCallback>,
    ) {
        self.stop();
        self.reset_for_session();

        let (stop_tx, mut stop_rx) = watch::channel(false);
        *self.stop_tx.lock() = Some(stop_tx);

        let prober = Arc::clone(self);
        handle.spawn(async move {
            let mut is_first = true;
            // Short startup settle so the first probe doesn't race initial tunnel bringup.
            tokio::select! {
                _ = wait_stop(&mut stop_rx) => return,
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }

            loop {
                if *stop_rx.borrow() {
                    break;
                }
                prober
                    .probe_once(&upstream, is_first, on_rewire.as_ref())
                    .await;
                is_first = false;

                let cadence = prober.current_cadence();
                tokio::select! {
                    _ = wait_stop(&mut stop_rx) => break,
                    _ = tokio::time::sleep(cadence) => {}
                }
            }
        });
    }

    /// Runs a single end-to-end probe through `upstream` and returns the updated snapshot.
    pub async fn probe_once(
        &self,
        upstream: &SwitchableUpstream,
        is_first: bool,
        on_rewire: Option<&RewireCallback>,
    ) -> PingSnapshot {
        let mode = upstream.upstream_mode();
        let timeout = match (mode, is_first) {
            (UpstreamMode::Main, true) => PING_TIMEOUT_H2_FIRST,
            (UpstreamMode::Main, false) => PING_TIMEOUT_H2,
            (UpstreamMode::Vks, true) => PING_TIMEOUT_VKS_FIRST,
            (UpstreamMode::Vks, false) => PING_TIMEOUT_VKS,
        };
        let target_url = self.current_url();
        let started = Instant::now();
        let res =
            tokio::time::timeout(timeout, run_http_head_via_upstream(upstream, &target_url)).await;
        let now_ns = now_unix_nanos();
        self.last_probed_at_nanos.store(now_ns, Ordering::Relaxed);

        match res {
            Ok(Ok(_status)) => {
                let elapsed_ms = started.elapsed().as_millis().max(1) as i64;
                self.last_ms.store(elapsed_ms, Ordering::Relaxed);
                self.ok.store(true, Ordering::Relaxed);
                self.consecutive_fails.store(0, Ordering::Relaxed);
                self.last_tunnel_bytes
                    .store(current_tunnel_bytes(), Ordering::Relaxed);
            }
            Ok(Err(err)) => {
                let reason = err.to_string();
                self.handle_probe_failure(mode, upstream, &target_url, &reason, on_rewire);
            }
            Err(_) => {
                let reason = format!("timeout after {}ms", timeout.as_millis());
                self.handle_probe_failure(mode, upstream, &target_url, &reason, on_rewire);
            }
        }
        self.snapshot()
    }

    fn handle_probe_failure(
        &self,
        mode: UpstreamMode,
        upstream: &SwitchableUpstream,
        target_url: &str,
        reason: &str,
        on_rewire: Option<&RewireCallback>,
    ) {
        // Suppress early misses during VKS room join warmup.
        if mode == UpstreamMode::Vks && upstream.within_vks_warmup(VKS_WARMUP_GRACE) {
            return;
        }
        self.ok.store(false, Ordering::Relaxed);
        let fails = self.consecutive_fails.fetch_add(1, Ordering::Relaxed) + 1;
        append_log(&format!(
            "warn: ping probe {target_url} failed ({reason}) [fails={fails}]"
        ));
        let cur_bytes = current_tunnel_bytes();
        let prev_bytes = self.last_tunnel_bytes.swap(cur_bytes, Ordering::Relaxed);
        let moved_bytes = cur_bytes.saturating_sub(prev_bytes);
        if fails >= PING_FAILED_THRESHOLD {
            if moved_bytes >= ACTIVE_TRAFFIC_SKIP_REWIRE_BYTES {
                append_log(
                    "info: ping probe missed while tunnel traffic is active — skipping auto-rewire",
                );
            } else if mode == UpstreamMode::Main {
                self.maybe_request_rewire(on_rewire);
            } else if mode == UpstreamMode::Vks {
                self.maybe_recover_vks(upstream);
            }
        }
    }

    fn maybe_recover_vks(&self, upstream: &SwitchableUpstream) {
        let now_ns = now_unix_nanos();
        let prev = self.last_rewire_req_nanos.load(Ordering::Relaxed);
        let throttle_ns = VKS_RECOVERY_THROTTLE.as_nanos() as i64;
        if prev > 0 && now_ns.saturating_sub(prev) < throttle_ns {
            return;
        }
        if self
            .last_rewire_req_nanos
            .compare_exchange(prev, now_ns, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
            && upstream.recover_stalled_vks("vks ping consecutive timeouts")
        {
            self.consecutive_fails.store(0, Ordering::Relaxed);
        }
    }

    fn current_cadence(&self) -> Duration {
        let last = self.last_fg_poll_nanos.load(Ordering::Relaxed);
        if last <= 0 {
            return PING_INTERVAL_BG;
        }
        let elapsed_ns = now_unix_nanos().saturating_sub(last);
        if Duration::from_nanos(elapsed_ns as u64) > FOREGROUND_STALE_AFTER {
            PING_INTERVAL_BG
        } else {
            PING_INTERVAL_FG
        }
    }

    fn maybe_request_rewire(&self, on_rewire: Option<&RewireCallback>) {
        let Some(cb) = on_rewire else {
            return;
        };
        let now_ns = now_unix_nanos();
        let prev = self.last_rewire_req_nanos.load(Ordering::Relaxed);
        let throttle_ns = REWIRE_THROTTLE.as_nanos() as i64;
        if prev > 0 && now_ns.saturating_sub(prev) < throttle_ns {
            return;
        }
        if self
            .last_rewire_req_nanos
            .compare_exchange(prev, now_ns, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            append_log("info: ping prober requesting auto-rewire (consecutive fails)");
            cb();
        }
    }
}

fn validate_probe_url(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some()
}

/// Executes an HTTP/1.1 `HEAD` request over the active tunnel upstream.
/// Any valid HTTP status line counts as path-OK (matching Go `ping_prober_test.go`).
async fn run_http_head_via_upstream(
    upstream: &SwitchableUpstream,
    target_url: &str,
) -> anyhow::Result<u16> {
    let parsed = Url::parse(target_url)?;
    let is_https = parsed.scheme() == "https";
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("probe URL missing host"))?;
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let dial_addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let path_and_query = if path_and_query.is_empty() {
        "/".to_string()
    } else {
        path_and_query
    };
    let host_header = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };

    let req = format!(
        "HEAD {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Tamizdat-iOS\r\nConnection: close\r\n\r\n"
    );

    let stream = upstream.dial_tcp_direct(&dial_addr).await?;
    let mut head_buf = [0u8; 512];
    let n = if is_https {
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| anyhow::anyhow!("invalid TLS host {host:?}"))?;
        let connector = TlsConnector::from(shared_tls_client_config());
        let mut tls = connector.connect(server_name, stream).await?;
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        tls.read(&mut head_buf).await?
    } else {
        let mut stream = stream;
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        stream.read(&mut head_buf).await?
    };

    if n == 0 {
        anyhow::bail!("empty HTTP response");
    }
    let line = String::from_utf8_lossy(&head_buf[..n]);
    let status_line = line.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid HTTP status line: {status_line:?}"))?;
    Ok(code)
}

async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

fn current_tunnel_bytes() -> i64 {
    let t = tamizdat_core::telemetry::global_telemetry();
    t.bytes_client_to_target
        .load(Ordering::Relaxed)
        .saturating_add(t.bytes_target_to_client.load(Ordering::Relaxed))
}

fn now_unix_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_url_validation_and_defaults() {
        let prober = PingProber::new();
        let snap = prober.snapshot();
        assert_eq!(snap.last_ms, -1);
        assert!(!snap.ok);
        assert!(!snap.failed);
        assert_eq!(snap.url, DEFAULT_PING_PROBE_URL);

        prober.set_url("not-a-url");
        assert_eq!(prober.current_url(), DEFAULT_PING_PROBE_URL);

        prober.set_url("https://captive.apple.com/hotspot-detect.html");
        assert_eq!(
            prober.current_url(),
            "https://captive.apple.com/hotspot-detect.html"
        );

        prober.set_url("");
        assert_eq!(prober.current_url(), DEFAULT_PING_PROBE_URL);
    }

    #[tokio::test]
    async fn ping_prober_skips_auto_rewire_when_tunnel_traffic_active() {
        use std::sync::atomic::AtomicUsize;

        let upstream = SwitchableUpstream::new(None);
        let prober = PingProber::new();
        // No H2 client armed => `dial_tcp_direct` fails immediately with NotConnected.
        let rewire_hits = Arc::new(AtomicUsize::new(0));
        let hits_cb = Arc::clone(&rewire_hits);
        let cb: RewireCallback = Arc::new(move || {
            hits_cb.fetch_add(1, Ordering::SeqCst);
        });

        // Probe #1 fails (below threshold = 2).
        prober.probe_once(&upstream, false, Some(&cb)).await;
        assert_eq!(rewire_hits.load(Ordering::SeqCst), 0);

        // Simulate active tunnel traffic (> 1024 bytes) before Probe #2 fails.
        tamizdat_core::telemetry::global_telemetry()
            .bytes_target_to_client
            .fetch_add(4096, Ordering::Relaxed);

        let snap = prober.probe_once(&upstream, false, Some(&cb)).await;
        assert!(snap.failed, "2 consecutive misses should mark ping failed");
        assert_eq!(
            rewire_hits.load(Ordering::SeqCst),
            0,
            "auto-rewire must be skipped while tunnel bytes are actively flowing"
        );
        let logs = crate::logging::snapshot_logs();
        assert!(
            logs.iter().any(|l| l.contains(
                "info: ping probe missed while tunnel traffic is active — skipping auto-rewire"
            )),
            "expected skip-rewire log entry, got: {logs:?}"
        );
        assert!(
            logs.iter()
                .any(|l| l.contains("warn: ping probe") && l.contains("H2 client not configured")),
            "expected explicit failure reason in ping warn log"
        );

        // Now with zero new tunnel bytes, the next consecutive miss MUST fire auto-rewire.
        prober.probe_once(&upstream, false, Some(&cb)).await;
        assert_eq!(
            rewire_hits.load(Ordering::SeqCst),
            1,
            "auto-rewire should fire when tunnel traffic is stalled"
        );
    }
}
