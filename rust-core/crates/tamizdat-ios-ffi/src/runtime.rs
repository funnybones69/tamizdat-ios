//! Global 2-thread Tokio runtime and iOS tunnel session controller.
//!
//! Designed specifically for Apple's 50 MiB `NEPacketTunnelProvider` jetsam cap:
//! - Bounded 2-thread Tokio runtime (`thread_stack_size = 512 KiB`).
//! - Runs `smoltcp` directly over either `DarwinUtunDevice` (Apple `utun_fd >= 0`,
//!   using `FdOwnership::Dup` so Swift retains ownership) or `CallbackTunDevice`
//!   (`utun_fd < 0` for `NEPacketTunnelFlow` fallback & cross-platform host E2E tests).

use std::ffi::{c_void, CString};
use std::os::raw::c_char;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::Serialize;
use tamizdat_client::NotificationHook;
use tamizdat_core::bundle::NotificationEntry;
use tamizdat_tun::tunengine::{
    last_dns_rtt_ms, last_tcp_dial_ms, CallbackTunDevice, Engine, Options as TunOptions,
    Session as TunSession, TunDevice, TunPacketCounters,
};
use tamizdat_vks::beacon_dns::{clear_login_required_provider, login_required_providers};
use tamizdat_vks::credupload::upload_provider_credentials;
use tamizdat_vks::nativeconn::shutdown_native_sessions;

use crate::config::{parse_start_config, UpstreamMode};
use crate::logging::{append_log, init_tracing_subscriber, verbose_flow_logs};
use crate::ping::{PingProber, RewireCallback};
use crate::probe::{probe_direct, run_whitelist_probe_cycle_json};
use crate::upstream::SwitchableUpstream;

/// C-ABI callback table passed to `tamizdat_ios_start_tunnel`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TamizdatCallbacks {
    pub ctx: *mut c_void,
    pub on_packet_out: Option<extern "C" fn(*mut c_void, *const u8, usize, u8)>,
    pub on_notification: Option<extern "C" fn(*mut c_void, *const c_char)>,
    pub on_rewire_requested: Option<extern "C" fn(*mut c_void)>,
}

impl Default for TamizdatCallbacks {
    fn default() -> Self {
        Self {
            ctx: std::ptr::null_mut(),
            on_packet_out: None,
            on_notification: None,
            on_rewire_requested: None,
        }
    }
}

/// Wrapper certifying the caller's opaque `ctx` pointer + function pointers may be
/// invoked from tokio worker threads (documented contract in `TamizdatCore.h`).
#[derive(Clone, Copy)]
struct SendCallbacks(TamizdatCallbacks);

// SAFETY: `TamizdatCore.h` explicitly documents that callbacks may fire from
// background Rust worker threads and `ctx` must remain thread-safe while running.
unsafe impl Send for SendCallbacks {}
unsafe impl Sync for SendCallbacks {}

impl SendCallbacks {
    fn emit_packet(&self, pkt: &[u8], ip_version: u8) {
        if let Some(cb) = self.0.on_packet_out {
            cb(self.0.ctx, pkt.as_ptr(), pkt.len(), ip_version);
        }
    }

    fn emit_notification(&self, entry: &NotificationEntry) {
        let Some(cb) = self.0.on_notification else {
            return;
        };
        let posted_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let payload = serde_json::json!({
            "code": entry.code,
            "title": entry.title,
            "body": entry.body,
            "locale": entry.locale,
            "postedAt": posted_at,
        });
        let json = payload.to_string();
        if let Ok(cstr) = CString::new(json) {
            cb(self.0.ctx, cstr.as_ptr());
        }
    }

    fn emit_rewire(&self) {
        if let Some(cb) = self.0.on_rewire_requested {
            cb(self.0.ctx);
        }
    }
}

struct ActiveTunnel {
    session: Option<TunSession>,
    engine: Engine,
    callback_dev: Option<Arc<CallbackTunDevice>>,
    counters: Arc<TunPacketCounters>,
    started_at: Instant,
}

#[derive(Serialize)]
struct StatsSnapshotJson {
    running: bool,
    state: &'static str,
    #[serde(rename = "rxBytes")]
    rx_bytes: u64,
    #[serde(rename = "txBytes")]
    tx_bytes: u64,
    #[serde(rename = "rxPackets")]
    rx_packets: u64,
    #[serde(rename = "txPackets")]
    tx_packets: u64,
    #[serde(rename = "activeTcpFlows")]
    active_tcp_flows: u64,
    #[serde(rename = "activeUdpFlows")]
    active_udp_flows: u64,
    #[serde(rename = "totalFlows")]
    total_flows: u64,
    #[serde(rename = "uptimeSec")]
    uptime_sec: i64,
    #[serde(rename = "upstreamMode")]
    upstream_mode: &'static str,
    #[serde(rename = "vksRunning")]
    vks_running: bool,
    #[serde(rename = "vksNativeRunning")]
    vks_native_running: bool,
    #[serde(rename = "loginRequired")]
    login_required: String,
    #[serde(rename = "realShape")]
    real_shape: &'static str,
    #[serde(rename = "lockedFlows")]
    locked_flows: i32,
    #[serde(rename = "liteAlive")]
    lite_alive: i32,
    #[serde(rename = "rttLiteMs")]
    rtt_lite_ms: i64,
    #[serde(rename = "rttBulkMs")]
    rtt_bulk_ms: i64,
    #[serde(rename = "pingMs")]
    ping_ms: i64,
    #[serde(rename = "pingOK")]
    ping_ok: bool,
    #[serde(rename = "pingFailed")]
    ping_failed: bool,
    #[serde(rename = "pingURL")]
    ping_url: String,
    #[serde(rename = "rssBytes")]
    rss_bytes: u64,
    #[serde(rename = "lastDnsMs")]
    last_dns_ms: u64,
    #[serde(rename = "lastTcpDialMs")]
    last_tcp_dial_ms: u64,
}

/// Process-wide iOS core runtime singleton.
pub struct IosCoreRuntime {
    tokio_rt: tokio::runtime::Runtime,
    upstream: Arc<SwitchableUpstream>,
    ping: Arc<PingProber>,
    tunnel: Mutex<Option<ActiveTunnel>>,
    running: AtomicBool,
    last_error: Mutex<String>,
}

static GLOBAL_RUNTIME: OnceLock<IosCoreRuntime> = OnceLock::new();

pub fn global_runtime() -> &'static IosCoreRuntime {
    GLOBAL_RUNTIME.get_or_init(IosCoreRuntime::new)
}

impl IosCoreRuntime {
    fn new() -> Self {
        init_tracing_subscriber();
        let tokio_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .thread_stack_size(512 * 1024)
            .thread_name("tamizdat-ios")
            .enable_all()
            .build()
            .expect("build iOS 3-thread tokio runtime");
        Self {
            tokio_rt,
            upstream: SwitchableUpstream::new(None),
            ping: Arc::new(PingProber::new()),
            tunnel: Mutex::new(None),
            running: AtomicBool::new(false),
            last_error: Mutex::new(String::new()),
        }
    }

    /// Runs an async future on the iOS Tokio runtime without panicking if the
    /// C-ABI caller happens to invoke from an existing Tokio thread.
    fn run_blocking<F, T>(&self, fut: F) -> T
    where
        F: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        if tokio::runtime::Handle::try_current().is_ok() {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            self.tokio_rt.spawn(async move {
                let _ = tx.send(fut.await);
            });
            rx.recv().expect("ios runtime task finished")
        } else {
            self.tokio_rt.block_on(fut)
        }
    }

    pub fn last_error(&self) -> String {
        self.last_error.lock().clone()
    }

    pub fn set_last_error(&self, msg: impl Into<String>) {
        let s = msg.into();
        if !s.is_empty() {
            append_log(&format!("error: {s}"));
        }
        *self.last_error.lock() = s;
    }

    pub fn clear_last_error(&self) {
        self.last_error.lock().clear();
    }

    pub fn start_tunnel(
        &self,
        utun_fd: i32,
        mtu: u32,
        config_json: &str,
        callbacks: Option<TamizdatCallbacks>,
    ) -> Result<(), String> {
        let parsed = parse_start_config(config_json)?;
        let effective_mtu = if mtu == 0 { 1280 } else { mtu as usize };
        let send_cbs = SendCallbacks(callbacks.unwrap_or_default());

        // Stop any existing session cleanly before starting a new one.
        if self.running.load(Ordering::Acquire) {
            self.stop_tunnel();
        }
        self.clear_last_error();

        // Install notification callback BEFORE building the first H2 client so an
        // immediate quota/expiry bundle fetch fires it right away.
        let notif_hook: Option<NotificationHook> = send_cbs.0.on_notification.map(|_| {
            Arc::new(move |entry: NotificationEntry| {
                send_cbs.emit_notification(&entry);
            }) as NotificationHook
        });
        self.upstream.set_notification_hook(notif_hook);

        if let Some(ping_url) = &parsed.ping_url {
            self.ping.set_url(ping_url);
        }

        // Enter Tokio context so Client::new (background tasks) & AsyncFd/NetstackHandle::spawn work.
        let _guard = self.tokio_rt.enter();

        self.upstream.apply_h2_config(&parsed)?;

        if let Some(vks_cfg) = &parsed.vks {
            if !vks_cfg.specs.trim().is_empty() && !vks_cfg.short_id_hex.trim().is_empty() {
                self.upstream.start_vks_native(
                    &vks_cfg.specs,
                    &vks_cfg.short_id_hex,
                    &vks_cfg.wake_dns,
                    &vks_cfg.wake_zone,
                )?;
            }
        }

        let (tun_dev, callback_dev, counters): (
            Arc<dyn TunDevice>,
            Option<Arc<CallbackTunDevice>>,
            Arc<TunPacketCounters>,
        ) = if utun_fd >= 0 {
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            {
                let dev = Arc::new(
                    tamizdat_tun::tunengine::DarwinUtunDevice::from_ne_utun_fd(
                        utun_fd,
                        effective_mtu,
                    )
                    .map_err(|e| format!("DarwinUtunDevice::from_ne_utun_fd({utun_fd}): {e}"))?,
                );
                let counters = dev.counters();
                (dev as Arc<dyn TunDevice>, None, counters)
            }
            #[cfg(not(any(target_os = "ios", target_os = "macos")))]
            {
                return Err(format!(
                    "utun_fd={utun_fd} requires iOS/macOS; pass utun_fd=-1 for CallbackTunDevice on this platform"
                ));
            }
        } else {
            let cb_dev = CallbackTunDevice::new(
                "ios-callback0",
                effective_mtu,
                Arc::new(move |pkt, ver| {
                    send_cbs.emit_packet(pkt, ver);
                }),
            )
            .map_err(|e| format!("CallbackTunDevice::new: {e}"))?;
            let counters = cb_dev.counters();
            (cb_dev.clone() as Arc<dyn TunDevice>, Some(cb_dev), counters)
        };

        let tun_opts = TunOptions {
            name: tun_dev.name().to_string(),
            mtu: effective_mtu,
            debug: verbose_flow_logs(),
            // iOS 50 MiB jetsam budget: 64 KiB TCP rx/tx buffers cut peak multi-flow
            // heap in half (50 flows = 6.4 MiB vs 12.8 MiB) and curb Apple malloc
            // fragmentation while keeping 10+ Mbps throughput intact.
            tcp_receive_buffer_size: 64 * 1024,
            tcp_send_buffer_size: 64 * 1024,
            tun_ip: parsed.tun_ip.clone(),
            tun_prefix: parsed.tun_prefix,
            auto_route: false,
            dial_attempt_timeout: Duration::from_secs(5),
            dial_concurrency: 32,
            dial_active_concurrency: 128,
            udp_idle_timeout: Duration::from_secs(30),
            drop_quic: true,
            drop_private_destinations: false,
            ..TunOptions::default()
        };

        let engine = Engine::with_device(tun_dev);
        let session = engine
            .start(&tun_opts, Arc::clone(&self.upstream) as Arc<_>)
            .map_err(|e| format!("tunengine start: {e}"))?;

        let rewire_cb: Option<RewireCallback> = send_cbs.0.on_rewire_requested.map(|_| {
            Arc::new(move || {
                send_cbs.emit_rewire();
            }) as RewireCallback
        });
        self.ping.start(
            self.tokio_rt.handle(),
            Arc::clone(&self.upstream),
            rewire_cb,
        );

        *self.tunnel.lock() = Some(ActiveTunnel {
            session: Some(session),
            engine,
            callback_dev,
            counters,
            started_at: Instant::now(),
        });
        self.running.store(true, Ordering::Release);
        append_log(&format!(
            "info: rust tunnel started mode={} mtu={} fd={}",
            parsed.upstream_mode.as_str(),
            effective_mtu,
            utun_fd
        ));
        Ok(())
    }

    pub fn stop_tunnel(&self) {
        self.running.store(false, Ordering::Release);
        self.ping.stop();
        self.upstream.shutdown_all();

        let active = self.tunnel.lock().take();
        if let Some(mut active) = active {
            if let Some(session) = active.session.take() {
                self.run_blocking(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(2), session.stop()).await;
                });
            }
            active.engine.close();
            append_log("info: rust tunnel stopped");
        }
    }

    pub fn inject_packet(&self, pkt: &[u8]) -> Result<(), String> {
        let cb_dev = {
            let guard = self.tunnel.lock();
            guard.as_ref().and_then(|t| t.callback_dev.clone())
        };
        let Some(dev) = cb_dev else {
            return Err("callback tunnel not active".to_string());
        };
        dev.try_inject(pkt).map_err(|e| e.to_string())
    }

    pub fn rewire(&self, config_json: &str) -> Result<(), String> {
        let parsed = parse_start_config(config_json)?;
        let _guard = self.tokio_rt.enter();

        if let Some(ping_url) = &parsed.ping_url {
            self.ping.set_url(ping_url);
        }
        self.upstream.apply_h2_config(&parsed)?;
        if let Some(vks_cfg) = &parsed.vks {
            if !vks_cfg.specs.trim().is_empty() && !vks_cfg.short_id_hex.trim().is_empty() {
                self.upstream.start_vks_native(
                    &vks_cfg.specs,
                    &vks_cfg.short_id_hex,
                    &vks_cfg.wake_dns,
                    &vks_cfg.wake_zone,
                )?;
            } else if parsed.upstream_mode == UpstreamMode::Main {
                self.upstream.stop_vks();
            }
        }
        self.ping.reset_for_session();
        append_log("info: rust tunnel rewired");
        Ok(())
    }

    pub fn close_all_flows(&self) -> i32 {
        let n = self
            .upstream
            .flows()
            .close_all("memory pressure / explicit");
        if n == 0 && self.upstream.upstream_mode() == UpstreamMode::Vks {
            // If critical memory pressure fired with zero active user flows, any
            // retained footprint belongs to the idle VKS/WebRTC session; recycle it
            // cleanly rather than looping no-op nuclear closes until Jetsam kills us.
            let _guard = self.tokio_rt.enter();
            let _ = self
                .upstream
                .recover_stalled_vks("memory pressure with 0 flows");
        }
        release_os_memory();
        n.min(i32::MAX as u64) as i32
    }

    pub fn set_upstream_mode(&self, mode: &str) -> Result<(), String> {
        let parsed =
            UpstreamMode::parse(mode).ok_or_else(|| format!("unknown upstream mode {mode:?}"))?;
        self.upstream.set_upstream_mode(parsed);
        Ok(())
    }

    pub fn set_ping_url(&self, url: &str) {
        self.ping.set_url(url);
    }

    pub fn note_foreground_poll(&self) {
        self.ping.note_foreground_poll();
    }

    pub fn ping_snapshot_json(&self) -> String {
        serde_json::to_string(&self.ping.snapshot()).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn ping_now_json(&self) -> String {
        let ping = Arc::clone(&self.ping);
        let upstream = Arc::clone(&self.upstream);
        let snap = self.run_blocking(async move { ping.probe_once(&upstream, false, None).await });
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn start_vks_native(
        &self,
        specs: &str,
        short_id_hex: &str,
        wake_dns: &str,
        wake_zone: &str,
    ) -> String {
        let _guard = self.tokio_rt.enter();
        match self
            .upstream
            .start_vks_native(specs, short_id_hex, wake_dns, wake_zone)
        {
            Ok(()) => serde_json::json!({ "status": "started" }).to_string(),
            Err(e) => {
                self.set_last_error(&e);
                serde_json::json!({ "status": "error", "error": e }).to_string()
            }
        }
    }

    pub fn stop_vks(&self) -> String {
        self.upstream.stop_vks();
        serde_json::json!({ "status": "stopped" }).to_string()
    }

    pub fn upload_vks_creds(&self, provider: &str, cookie_header: &str) -> String {
        let upstream = Arc::clone(&self.upstream);
        let provider_owned = provider.to_string();
        let cookie_header = cookie_header.to_string();
        let res = self.run_blocking(async move {
            tokio::time::timeout(
                Duration::from_secs(45),
                upload_provider_credentials(
                    move |addr| {
                        let up = Arc::clone(&upstream);
                        Box::pin(async move { up.dial_tcp_direct(&addr).await })
                    },
                    &provider_owned,
                    &cookie_header,
                ),
            )
            .await
        });
        match res {
            Ok(Ok(())) => {
                clear_login_required_provider(provider);
                append_log("info: vks creds upload accepted");
                String::new()
            }
            Ok(Err(e)) => {
                let msg = e.to_string();
                append_log(&format!("warn: vks creds upload failed: {msg}"));
                msg
            }
            Err(_) => {
                let msg = "vks creds upload timed out".to_string();
                append_log(&format!("warn: {msg}"));
                msg
            }
        }
    }

    pub fn vks_login_required(&self) -> String {
        login_required_providers().join(",")
    }

    pub fn shutdown_vks_sessions(&self) {
        shutdown_native_sessions();
    }

    pub fn probe_direct_json(&self, url: &str, timeout_ms: u32) -> String {
        let owned = url.to_string();
        let res = self.run_blocking(async move { probe_direct(&owned, timeout_ms).await });
        serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn run_whitelist_probe_json(&self, config_json: &str) -> String {
        let owned = config_json.to_string();
        self.run_blocking(async move { run_whitelist_probe_cycle_json(&owned).await })
    }

    pub fn stats_json(&self) -> String {
        let running = self.running.load(Ordering::Acquire);
        let (rx_bytes, tx_bytes, rx_packets, tx_packets, uptime_sec) = {
            let guard = self.tunnel.lock();
            if let Some(active) = guard.as_ref() {
                let snap = active.counters.snapshot();
                (
                    snap.rx_bytes,
                    snap.tx_bytes,
                    snap.rx_packets,
                    snap.tx_packets,
                    active.started_at.elapsed().as_secs() as i64,
                )
            } else {
                (0, 0, 0, 0, 0)
            }
        };

        let rtt_bulk_ms = self
            .upstream
            .active_h2_client()
            .map(|c| c.rtt_probe_snapshot().p50_ms)
            .unwrap_or(-1);
        let ping_snap = self.ping.snapshot();
        let flows = self.upstream.flows();

        let state_str = if running {
            "connected"
        } else if !self.last_error().is_empty() {
            "error"
        } else {
            "disconnected"
        };

        let snapshot = StatsSnapshotJson {
            running,
            state: state_str,
            rx_bytes,
            tx_bytes,
            rx_packets,
            tx_packets,
            active_tcp_flows: flows.active_tcp(),
            active_udp_flows: flows.active_udp(),
            total_flows: flows.total_flows(),
            uptime_sec,
            upstream_mode: self.upstream.upstream_mode().as_str(),
            vks_running: self.upstream.vks_running(),
            vks_native_running: self.upstream.vks_native_running(),
            login_required: self.vks_login_required(),
            real_shape: "bulk",
            locked_flows: 0,
            lite_alive: 0,
            rtt_lite_ms: -1,
            rtt_bulk_ms,
            ping_ms: ping_snap.last_ms,
            ping_ok: ping_snap.ok,
            ping_failed: ping_snap.failed,
            ping_url: ping_snap.url,
            rss_bytes: current_process_rss_bytes(),
            last_dns_ms: last_dns_rtt_ms(),
            last_tcp_dial_ms: last_tcp_dial_ms(),
        };
        serde_json::to_string(&snapshot).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Best-effort current process memory footprint in bytes for jetsam telemetry.
///
/// On iOS/macOS queries Mach `task_info(TASK_VM_INFO)` for `task_vm_info.phys_footprint`
/// (live physical footprint used by Apple's jetsam watchdog), falling back to
/// `rusage.ru_maxrss` only if the Mach call fails.
fn current_process_rss_bytes() -> u64 {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        if let Some(footprint) = darwin_phys_footprint_bytes() {
            return footprint;
        }
        // Fallback: `rusage.ru_maxrss` is in bytes on Darwin (monotonic peak).
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: valid mutable `rusage` pointer passed to `getrusage(RUSAGE_SELF)`.
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } == 0 {
            return usage.ru_maxrss.max(0) as u64;
        }
        0
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
            {
                // SAFETY: `sysconf(_SC_PAGESIZE)` is always safe to call.
                let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
                return rss_pages.saturating_mul(page_size);
            }
        }
        0
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "linux")))]
    {
        0
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn darwin_phys_footprint_bytes() -> Option<u64> {
    // Matches Apple XNU `<mach/task_info.h>` `TASK_VM_INFO` / `struct task_vm_info`
    // prefix through revision 1 (`TASK_VM_INFO_REV1_COUNT` = 38 `integer_t` words = 152 bytes).
    // Fields 0..16 are `u64 + i32 + i32`, followed by 17 `u64` fields, so natural C
    // alignment and `#pragma pack(4)` produce identical offsets on 64-bit Darwin.
    const TASK_VM_INFO: libc::task_flavor_t = 22;

    #[repr(C)]
    struct TaskVmInfoRev1 {
        virtual_size: libc::mach_vm_size_t,
        region_count: libc::integer_t,
        page_size: libc::integer_t,
        resident_size: libc::mach_vm_size_t,
        resident_size_peak: libc::mach_vm_size_t,
        device: libc::mach_vm_size_t,
        device_peak: libc::mach_vm_size_t,
        internal: libc::mach_vm_size_t,
        internal_peak: libc::mach_vm_size_t,
        external: libc::mach_vm_size_t,
        external_peak: libc::mach_vm_size_t,
        reusable: libc::mach_vm_size_t,
        reusable_peak: libc::mach_vm_size_t,
        purgeable_volatile_pmap: libc::mach_vm_size_t,
        purgeable_volatile_resident: libc::mach_vm_size_t,
        purgeable_volatile_virtual: libc::mach_vm_size_t,
        compressed: libc::mach_vm_size_t,
        compressed_peak: libc::mach_vm_size_t,
        compressed_lifetime: libc::mach_vm_size_t,
        phys_footprint: libc::mach_vm_size_t,
    }

    const _: () = assert!(std::mem::size_of::<TaskVmInfoRev1>() == 152);
    const TASK_VM_INFO_REV1_COUNT: libc::mach_msg_type_number_t =
        (std::mem::size_of::<TaskVmInfoRev1>() / std::mem::size_of::<libc::integer_t>())
            as libc::mach_msg_type_number_t;

    extern "C" {
        static mach_task_self_: libc::mach_port_t;
    }

    let mut info: TaskVmInfoRev1 = unsafe { std::mem::zeroed() };
    let mut count = TASK_VM_INFO_REV1_COUNT;
    // SAFETY: `info` is a valid zero-initialized `TaskVmInfoRev1` buffer whose size in
    // `integer_t` units matches `count`, and `mach_task_self_` is the current task port.
    let kr = unsafe {
        libc::task_info(
            mach_task_self_,
            TASK_VM_INFO,
            (&mut info as *mut TaskVmInfoRev1).cast::<libc::integer_t>(),
            &mut count,
        )
    };
    if kr == libc::KERN_SUCCESS && count >= TASK_VM_INFO_REV1_COUNT && info.phys_footprint > 0 {
        Some(info.phys_footprint)
    } else {
        None
    }
}

/// Hints the Darwin allocator to immediately purge freed pages from malloc zones back to XNU
/// so `phys_footprint` drops right after nuclear flow close or VKS session teardown.
fn release_os_memory() {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut c_void, goal: usize) -> usize;
        }
        // SAFETY: Passing `NULL` zone + `goal = 0` is Apple's documented `<malloc/malloc.h>`
        // contract to relieve pressure across all malloc zones as aggressively as possible.
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}
