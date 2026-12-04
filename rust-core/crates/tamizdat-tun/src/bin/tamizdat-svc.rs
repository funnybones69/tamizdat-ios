//! `tamizdat-svc` — Windows Service (SCM) + Named Pipe JSON-RPC server +
//! WinTun controller.
//!
//! 1:1 port of Go `cmd/tamizdat-svc/*.go`. Compiles cleanly on non-Windows
//! targets with a graceful unsupported-platform message.

use std::process::ExitCode;

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!(
        "tamizdat-svc is Windows-only (current platform: {})",
        std::env::consts::OS
    );
    ExitCode::from(1)
}

#[cfg(windows)]
fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if let Some(cmd) = args.get(1).map(String::as_str) {
        let res = match cmd {
            "install" => win_scm::install_service(),
            "uninstall" => win_scm::uninstall_service(),
            "start" => win_scm::start_service(),
            "stop" => win_scm::stop_service(),
            "debug" => win_runtime::run_console(),
            other => {
                eprintln!(
                    "unknown command {other:?}\nusage: tamizdat-svc [install|uninstall|start|stop|debug]"
                );
                return ExitCode::from(2);
            }
        };
        return match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("tamizdat-svc {cmd}: {e}");
                ExitCode::from(1)
            }
        };
    }

    // Attempt SCM dispatch first; fall back to console mode if launched interactively.
    match win_scm::try_run_as_service() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => match win_runtime::run_console() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("tamizdat-svc: {e}");
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("tamizdat-svc: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(windows)]
mod win_runtime {
    use std::io;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use async_trait::async_trait;
    use parking_lot::Mutex;
    use tamizdat_client::{
        build_transport_dialer, ClientConfig, FragpocTransportConfig, TransportConfig,
        TransportDialer, TransportMode,
    };
    use tamizdat_core::rtt_probe::RttProbe;
    use tamizdat_routing::os_route::{
        cleanup_orphan_tun_routes, configure_auto_routing, next_hop_from_tun_ip, AutoRouteConfig,
        RouteGuard,
    };
    use tamizdat_tun::desktop::{parse_tray_uri, NodeRoutingProxyClient};
    use tamizdat_tun::svcipc::{
        find_wintun_dll, serve_windows_named_pipe, stats_from_telemetry, ConnectRequest,
        ConnectResponse, LogHub, ServiceRuntime, StatsResponse, TunnelEngine, TunnelSession,
        TunnelStatus, PIPE_NAME,
    };
    use tamizdat_tun::tunengine::{Engine, Options as TunOptions, Session as TunSession};
    use tokio::sync::Notify;

    pub const SERVICE_VERSION: &str = "tamizdat-svc-rs";

    pub struct WindowsEngine {
        wintun_path: Option<PathBuf>,
        engine: Mutex<Option<Arc<Engine>>>,
    }

    impl WindowsEngine {
        pub fn new(wintun_path: Option<PathBuf>) -> Self {
            Self {
                wintun_path,
                engine: Mutex::new(None),
            }
        }
    }

    struct ActiveWindowsSession {
        dialer: Arc<TransportDialer>,
        rtt_probe: Arc<RttProbe>,
        probe_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
        route_guard: Mutex<Option<RouteGuard>>,
        tun_session: tokio::sync::Mutex<Option<TunSession>>,
        server_addr: String,
        started_at: Instant,
    }

    #[async_trait]
    impl TunnelSession for ActiveWindowsSession {
        async fn stop(&self) -> io::Result<()> {
            if let Some(h) = self.probe_task.lock().take() {
                h.abort();
            }
            if let Some(rg) = self.route_guard.lock().take() {
                rg.cleanup();
            }
            if let Some(sess) = self.tun_session.lock().await.take() {
                sess.stop().await?;
            }
            self.dialer.close();
            Ok(())
        }

        fn status(&self) -> TunnelStatus {
            let snap = self.rtt_probe.snapshot();
            TunnelStatus {
                server_addr: self.server_addr.clone(),
                rtt: snap.p50_ms,
            }
        }

        fn stats(&self) -> StatsResponse {
            let mut resp = stats_from_telemetry(Some(self.started_at));
            let snap = self.rtt_probe.snapshot();
            resp.rtt_ms = snap.p50_ms;
            resp.last_rtt_ms = snap.last_ms;
            resp
        }
    }

    #[async_trait]
    impl TunnelEngine for WindowsEngine {
        async fn connect(
            &self,
            req: &ConnectRequest,
        ) -> io::Result<(Arc<dyn TunnelSession>, ConnectResponse)> {
            let uri = req.config_uri.trim();
            let profile = parse_tray_uri(uri).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("config URL: {e}"))
            })?;
            let mut h2_cfg = ClientConfig::from_url(uri).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("config URL: {e}"))
            })?;
            h2_cfg.tcp_fragmentation = true;
            if !req.pool_variant.trim().is_empty() {
                h2_cfg.pool_variant = req.pool_variant.trim().to_string();
            }
            let server_addr = h2_cfg.server_addr.clone();
            let mode = TransportMode::parse(&profile.transport).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("transport: {e}"))
            })?;
            let short_id = h2_cfg.master_short_id;
            let tcfg = TransportConfig {
                mode,
                h2: h2_cfg,
                fragpoc: FragpocTransportConfig {
                    server_addr: server_addr.clone(),
                    short_id,
                    secure: profile.fragpoc_secure,
                    workers: profile.fragpoc_workers.max(0) as usize,
                    down_window: profile.fragpoc_down_window.max(0) as usize,
                    ..FragpocTransportConfig::default()
                },
                ..TransportConfig::default()
            };
            let dialer = build_transport_dialer(tcfg)
                .map_err(|e| io::Error::other(format!("transport init: {e}")))?;

            let tun_ip = if profile.tun.ip.is_empty() {
                "10.255.0.2".to_string()
            } else {
                profile.tun.ip.clone()
            };
            let tun_prefix = if profile.tun.prefix == 0 {
                24
            } else {
                profile.tun.prefix
            };
            let tun_name = "Samizdat".to_string();
            let is_fragpoc = mode == TransportMode::FragPoc;
            let udp_policy = profile.fragpoc_udp_policy.trim().to_ascii_lowercase();
            let opts = TunOptions {
                name: tun_name.clone(),
                mtu: profile.tun.mtu.max(576),
                debug: req.debug || profile.debug,
                tcp_moderate_receive_buffer: true,
                tun_ip: tun_ip.clone(),
                tun_prefix,
                auto_route: true,
                dial_attempt_timeout: if profile.fragpoc_dial_timeout_ms > 0 {
                    Duration::from_millis(profile.fragpoc_dial_timeout_ms as u64)
                } else if is_fragpoc {
                    Duration::from_millis(4500)
                } else {
                    Duration::from_secs(3)
                },
                dial_concurrency: if profile.fragpoc_dial_concurrency > 0 {
                    profile.fragpoc_dial_concurrency as usize
                } else if is_fragpoc {
                    6
                } else {
                    0
                },
                dial_active_concurrency: if profile.fragpoc_active_concurrency > 0 {
                    profile.fragpoc_active_concurrency as usize
                } else if is_fragpoc {
                    48
                } else {
                    0
                },
                dial_open_interval: if profile.fragpoc_open_interval_ms > 0 {
                    Duration::from_millis(profile.fragpoc_open_interval_ms as u64)
                } else if is_fragpoc {
                    Duration::from_millis(750)
                } else {
                    Duration::ZERO
                },
                dial_target_cooldown: if profile.fragpoc_target_cooldown_ms > 0 {
                    Some(Duration::from_millis(
                        profile.fragpoc_target_cooldown_ms as u64,
                    ))
                } else if is_fragpoc {
                    Some(Duration::from_secs(3))
                } else {
                    None
                },
                dial_target_cooldown_max: if profile.fragpoc_target_cooldown_max_ms > 0 {
                    Some(Duration::from_millis(
                        profile.fragpoc_target_cooldown_max_ms as u64,
                    ))
                } else if is_fragpoc {
                    Some(Duration::from_secs(30))
                } else {
                    None
                },
                dial_min_attempt_budget: if profile.fragpoc_min_attempt_ms > 0 {
                    Duration::from_millis(profile.fragpoc_min_attempt_ms as u64)
                } else if is_fragpoc {
                    Duration::from_millis(1500)
                } else {
                    Duration::ZERO
                },
                dial_recovery_threshold: if profile.fragpoc_recovery_threshold > 0 {
                    profile.fragpoc_recovery_threshold as usize
                } else if is_fragpoc {
                    12
                } else {
                    0
                },
                dial_recovery_backoff: if profile.fragpoc_recovery_backoff_ms > 0 {
                    Duration::from_millis(profile.fragpoc_recovery_backoff_ms as u64)
                } else if is_fragpoc {
                    Duration::from_secs(15)
                } else {
                    Duration::ZERO
                },
                drop_private_destinations: is_fragpoc,
                drop_all_udp: is_fragpoc && udp_policy == "off",
                drop_non_dns_udp: is_fragpoc && (udp_policy.is_empty() || udp_policy == "dns-only"),
                ..TunOptions::default()
            };

            let routing_proxy = if !req.routing_config_path.trim().is_empty() {
                match NodeRoutingProxyClient::from_file(req.routing_config_path.trim()) {
                    Ok(rp) => Some(rp),
                    Err(e) => {
                        dialer.close();
                        return Err(e);
                    }
                }
            } else {
                None
            };

            cleanup_orphan_tun_routes(&next_hop_from_tun_ip(&tun_ip), &tun_ip);

            let eng = {
                let mut guard = self.engine.lock();
                if let Some(existing) = guard.as_ref() {
                    Arc::clone(existing)
                } else {
                    let mut created = match Engine::new(&opts) {
                        Ok(e) => e,
                        Err(err) => {
                            dialer.close();
                            return Err(err);
                        }
                    };
                    if let Some(p) = &self.wintun_path {
                        created = created.with_wintun_dll(p);
                    }
                    let created = Arc::new(created);
                    *guard = Some(Arc::clone(&created));
                    created
                }
            };

            let tun_session = match if let Some(rp) = routing_proxy {
                eng.start(&opts, rp)
            } else {
                eng.start_with_dialer(&opts, dialer.clone())
            } {
                Ok(s) => s,
                Err(e) => {
                    dialer.close();
                    return Err(e);
                }
            };

            let mut bypass_hosts = profile.bypass_routes;
            for b in &req.bypass_routes {
                if !bypass_hosts.iter().any(|x| x.eq_ignore_ascii_case(b)) {
                    bypass_hosts.push(b.clone());
                }
            }
            let route_cfg = AutoRouteConfig {
                server_host: server_addr.clone(),
                tun_alias: tun_name,
                tun_ip: tun_ip.clone(),
                tun_prefix,
                selective_hosts: req.selective_routes.clone(),
                bypass_hosts,
                selective_refresh: Duration::from_secs(300),
            };
            let route_guard = match configure_auto_routing(&route_cfg) {
                Ok(g) => g,
                Err(e) => {
                    let _ = tun_session.stop().await;
                    dialer.close();
                    return Err(e);
                }
            };

            let rtt_probe = Arc::new(RttProbe::new("1.1.1.1:80"));
            let probe_task = rtt_probe.spawn(dialer.clone());

            let conn_id = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                .to_string();
            let resp = ConnectResponse {
                connection_id: conn_id,
                server_addr: server_addr.clone(),
                local_tun_ip: tun_ip,
            };
            let sess: Arc<dyn TunnelSession> = Arc::new(ActiveWindowsSession {
                dialer,
                rtt_probe,
                probe_task: Mutex::new(Some(probe_task)),
                route_guard: Mutex::new(Some(route_guard)),
                tun_session: tokio::sync::Mutex::new(Some(tun_session)),
                server_addr,
                started_at: Instant::now(),
            });
            Ok((sess, resp))
        }

        async fn close(&self) -> io::Result<()> {
            if let Some(eng) = self.engine.lock().take() {
                eng.close();
            }
            Ok(())
        }
    }

    pub fn run_with_shutdown(shutdown: Arc<Notify>) -> io::Result<()> {
        let rt_tokio = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        rt_tokio.block_on(async move {
            let logs = Arc::new(LogHub::new(2000));
            let wintun = find_wintun_dll(&[]);
            logs.add(
                "info",
                "svc",
                &format!("tamizdat-svc starting (wintun={:?})", wintun),
            );
            let engine = Arc::new(WindowsEngine::new(wintun));
            let runtime = Arc::new(ServiceRuntime::new(engine));

            let pipe_shutdown = Arc::clone(&shutdown);
            let pipe_res = serve_windows_named_pipe(
                PIPE_NAME,
                Arc::clone(&runtime),
                Arc::clone(&logs),
                SERVICE_VERSION.to_string(),
                pipe_shutdown,
            )
            .await;

            let _ = runtime.shutdown(Duration::from_secs(25)).await;
            pipe_res
        })
    }

    pub fn run_console() -> io::Result<()> {
        let shutdown = Arc::new(Notify::new());
        let s = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            if let Ok(rt) = rt {
                let _ = rt.block_on(tokio::signal::ctrl_c());
                s.notify_waiters();
            }
        });
        tracing::info!("tamizdat-svc listening on {PIPE_NAME} (console mode; Ctrl+C to stop)");
        run_with_shutdown(shutdown)
    }
}

#[cfg(windows)]
mod win_scm {
    use std::ffi::{c_void, OsStr};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::{Arc, OnceLock};

    use parking_lot::Mutex;
    use tokio::sync::Notify;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
        OpenServiceW, RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        StartServiceW, SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    const SERVICE_NAME: &str = "TamizdatService";
    const SERVICE_DISPLAY: &str = "Tamizdat VPN Service";

    static SCM_SHUTDOWN: OnceLock<Mutex<Option<Arc<Notify>>>> = OnceLock::new();
    static SCM_STATUS_HANDLE: OnceLock<Mutex<SERVICE_STATUS_HANDLE>> = OnceLock::new();

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn install_service() -> io::Result<()> {
        let exe = std::env::current_exe()?;
        let exe_str = exe.to_string_lossy();
        let name_w = to_wide(SERVICE_NAME);
        let disp_w = to_wide(SERVICE_DISPLAY);
        let path_w = to_wide(&format!("\"{exe_str}\""));

        // SAFETY: Win32 SCM API calls with valid NUL-terminated UTF-16 strings.
        unsafe {
            let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm == 0 {
                return Err(io::Error::last_os_error());
            }
            let svc = CreateServiceW(
                scm,
                name_w.as_ptr(),
                disp_w.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                path_w.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            );
            if svc == 0 {
                let err = io::Error::last_os_error();
                CloseServiceHandle(scm);
                return Err(err);
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        println!("Installed Windows service {SERVICE_NAME}");
        Ok(())
    }

    pub fn uninstall_service() -> io::Result<()> {
        let name_w = to_wide(SERVICE_NAME);
        // SAFETY: Win32 SCM open + delete service.
        unsafe {
            let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm == 0 {
                return Err(io::Error::last_os_error());
            }
            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
            if svc == 0 {
                let err = io::Error::last_os_error();
                CloseServiceHandle(scm);
                return Err(err);
            }
            let ok = DeleteService(svc);
            let err = if ok == 0 {
                Some(io::Error::last_os_error())
            } else {
                None
            };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if let Some(e) = err {
                return Err(e);
            }
        }
        println!("Uninstalled Windows service {SERVICE_NAME}");
        Ok(())
    }

    pub fn start_service() -> io::Result<()> {
        let name_w = to_wide(SERVICE_NAME);
        // SAFETY: Win32 SCM open + start service.
        unsafe {
            let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm == 0 {
                return Err(io::Error::last_os_error());
            }
            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
            if svc == 0 {
                let err = io::Error::last_os_error();
                CloseServiceHandle(scm);
                return Err(err);
            }
            let ok = StartServiceW(svc, 0, ptr::null());
            let err = if ok == 0 {
                Some(io::Error::last_os_error())
            } else {
                None
            };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if let Some(e) = err {
                return Err(e);
            }
        }
        println!("Started Windows service {SERVICE_NAME}");
        Ok(())
    }

    pub fn stop_service() -> io::Result<()> {
        let name_w = to_wide(SERVICE_NAME);
        // SAFETY: Win32 SCM open + stop service.
        unsafe {
            let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm == 0 {
                return Err(io::Error::last_os_error());
            }
            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
            if svc == 0 {
                let err = io::Error::last_os_error();
                CloseServiceHandle(scm);
                return Err(err);
            }
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let ok = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
            let err = if ok == 0 {
                Some(io::Error::last_os_error())
            } else {
                None
            };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if let Some(e) = err {
                return Err(e);
            }
        }
        println!("Stopped Windows service {SERVICE_NAME}");
        Ok(())
    }

    pub fn try_run_as_service() -> io::Result<bool> {
        let mut name_w = to_wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name_w.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        // SAFETY: valid null-terminated SERVICE_TABLE_ENTRYW array.
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok != 0 {
            return Ok(true);
        }
        // SAFETY: GetLastError immediately after StartServiceCtrlDispatcherW.
        let code = unsafe { GetLastError() };
        if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            return Ok(false);
        }
        Err(io::Error::from_raw_os_error(code as i32))
    }

    fn report_status(handle: SERVICE_STATUS_HANDLE, state: u32, controls: u32, exit_code: u32) {
        if handle == 0 {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 5000,
        };
        // SAFETY: valid SERVICE_STATUS_HANDLE from RegisterServiceCtrlHandlerExW.
        unsafe {
            SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Some(h) = SCM_STATUS_HANDLE.get() {
                    report_status(*h.lock(), SERVICE_STOP_PENDING, 0, 0);
                }
                if let Some(cell) = SCM_SHUTDOWN.get() {
                    if let Some(n) = cell.lock().as_ref() {
                        n.notify_waiters();
                    }
                }
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name_w = to_wide(SERVICE_NAME);
        let handle = RegisterServiceCtrlHandlerExW(
            name_w.as_ptr(),
            Some(service_ctrl_handler),
            ptr::null_mut(),
        );
        if handle == 0 {
            return;
        }
        *SCM_STATUS_HANDLE.get_or_init(|| Mutex::new(0)).lock() = handle;
        report_status(handle, SERVICE_START_PENDING, 0, 0);

        let shutdown = Arc::new(Notify::new());
        *SCM_SHUTDOWN.get_or_init(|| Mutex::new(None)).lock() = Some(Arc::clone(&shutdown));

        report_status(
            handle,
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            0,
        );
        let exit_code = match super::win_runtime::run_with_shutdown(shutdown) {
            Ok(()) => 0,
            Err(_) => 1,
        };
        report_status(handle, SERVICE_STOPPED, 0, exit_code);
    }
}
