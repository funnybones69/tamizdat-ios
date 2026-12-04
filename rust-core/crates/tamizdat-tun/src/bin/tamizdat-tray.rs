//! `tamizdat-tray` — Native Windows system tray application managing
//! multi-profile `config.uri`, `tamizdat-svc` Named Pipe IPC or direct TUN/SOCKS5
//! child runner, connection health classification, and rotating logs.
//!
//! 1:1 port of Go `cmd/tamizdat-tray/*.go`. Compiles cleanly on non-Windows
//! targets for cross-platform workspace checks.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use tamizdat_core::cli_args::normalize_os_args;
use tamizdat_tun::desktop::CONFIG_FILE_NAME;
#[cfg(windows)]
use tamizdat_tun::desktop::{
    load_tray_config, LogRing, RotatingLogWriter, TRAY_LOG_MAX_BACKUPS, TRAY_LOG_MAX_BYTES,
};

#[derive(Debug, Parser)]
#[command(name = "tamizdat-tray", about = "Tamizdat Windows System Tray")]
struct Args {
    #[arg(long = "config", default_value = "")]
    config: String,
    #[arg(long = "socks-listen", default_value = "")]
    socks_listen: String,
    #[arg(long = "use-service", default_value_t = false)]
    use_service: bool,
    #[arg(long = "headless", default_value_t = false)]
    headless: bool,
}

fn resolve_config_path(explicit: &str) -> PathBuf {
    if !explicit.trim().is_empty() {
        return PathBuf::from(explicit.trim());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let next_to_exe = dir.join(CONFIG_FILE_NAME);
            if next_to_exe.is_file() {
                return next_to_exe;
            }
        }
    }
    PathBuf::from(CONFIG_FILE_NAME)
}

fn main() -> ExitCode {
    let args = Args::parse_from(normalize_os_args(std::env::args_os()));
    let cfg_path = resolve_config_path(&args.config);

    #[cfg(not(windows))]
    {
        let _ = (cfg_path, args);
        eprintln!(
            "tamizdat-tray is Windows-only (current platform: {})",
            std::env::consts::OS
        );
        ExitCode::from(1)
    }

    #[cfg(windows)]
    {
        let ring = std::sync::Arc::new(LogRing::new(1000));
        let log_path = cfg_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("tamizdat-tray.log");
        if let Ok(writer) =
            RotatingLogWriter::open(&log_path, TRAY_LOG_MAX_BYTES, TRAY_LOG_MAX_BACKUPS)
        {
            ring.set_file(Some(writer));
        }

        let cfg_set = match load_tray_config(&cfg_path) {
            Ok(c) => c,
            Err(e) => {
                ring.log_line(&format!("config load failed ({}): {e}", cfg_path.display()));
                eprintln!("tamizdat-tray: {e}");
                return ExitCode::from(1);
            }
        };

        ring.log_line(&format!(
            "loaded {} profile(s); active={}",
            cfg_set.profiles.len(),
            cfg_set.active().label
        ));

        match win_tray::run(&args, cfg_set, ring) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("tamizdat-tray: {e}");
                ExitCode::from(1)
            }
        }
    }
}

#[cfg(windows)]
mod win_tray {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::Arc;
    use std::time::Duration;

    use parking_lot::Mutex;
    use tamizdat_client::{
        build_transport_dialer, serve_socks5, ClientConfig, FragpocTransportConfig, Socks5Config,
        TransportConfig, TransportMode,
    };
    use tamizdat_tun::desktop::{
        classify_connection_log, ConnectionLogSignal, LogRing, TrayConfigSet,
    };
    use tamizdat_tun::svcipc::{dial_pipe, ConnectRequest, PIPE_NAME};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
        DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, PostQuitMessage, RegisterClassExW,
        SetForegroundWindow, TrackPopupMenu, TranslateMessage, IDI_APPLICATION, MF_CHECKED,
        MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND,
        WM_DESTROY, WM_RBUTTONUP, WNDCLASSEXW,
    };

    use super::Args;

    const WM_TRAYICON: u32 = WM_APP + 1;
    const CMD_CONNECT: usize = 1001;
    const CMD_DISCONNECT: usize = 1002;
    const CMD_RECONNECT: usize = 1003;
    const CMD_EXIT: usize = 1004;
    const CMD_SERVER_BASE: usize = 2000;

    static TRAY_STATE: std::sync::OnceLock<Arc<TrayRuntime>> = std::sync::OnceLock::new();

    struct TrayRuntime {
        cfg: Mutex<TrayConfigSet>,
        ring: Arc<LogRing>,
        use_service: bool,
        socks_listen: String,
        rt: tokio::runtime::Runtime,
        active_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
        connected: std::sync::atomic::AtomicBool,
    }

    impl TrayRuntime {
        fn start_active(&self) {
            self.stop_active();
            let profile = self.cfg.lock().active().clone();
            let ring = Arc::clone(&self.ring);
            let use_service = self.use_service;
            let socks_listen = self.socks_listen.clone();

            ring.log_line(&format!(
                "connecting to {} ({})",
                profile.label, profile.transport
            ));
            self.connected
                .store(true, std::sync::atomic::Ordering::SeqCst);

            let handle = self.rt.spawn(async move {
                if use_service {
                    match dial_pipe(PIPE_NAME, Duration::from_secs(5)).await {
                        Ok(ipc) => {
                            let req = ConnectRequest {
                                config_uri: profile.uri.clone(),
                                pool_variant: "v1".to_string(),
                                debug: profile.debug,
                                bypass_routes: profile.bypass_routes.clone(),
                                ..ConnectRequest::default()
                            };
                            match ipc.connect(&req, Duration::from_secs(30)).await {
                                Ok(resp) => {
                                    ring.log_line(&format!(
                                        "service connected: {} tun={}",
                                        resp.server_addr, resp.local_tun_ip
                                    ));
                                    while let Some(ev) = ipc.next_event().await {
                                        let line = format!("event {}: {:?}", ev.method, ev.payload);
                                        if classify_connection_log(&line)
                                            == ConnectionLogSignal::Degraded
                                        {
                                            ring.log_line(&format!("[degraded] {line}"));
                                        }
                                    }
                                }
                                Err(e) => {
                                    ring.log_line(&format!("service connect failed: {e}"));
                                }
                            }
                        }
                        Err(e) => {
                            ring.log_line(&format!("svcipc dial failed: {e}"));
                        }
                    }
                    return;
                }

                // Direct in-process SOCKS5 runner fallback when no service/elevation is requested.
                if let Ok(h2_cfg) = ClientConfig::from_url(&profile.uri) {
                    let mode = TransportMode::parse(&profile.transport).unwrap_or_default();
                    let tcfg = TransportConfig {
                        mode,
                        fragpoc: FragpocTransportConfig {
                            server_addr: h2_cfg.server_addr.clone(),
                            short_id: h2_cfg.master_short_id,
                            secure: profile.fragpoc_secure,
                            workers: profile.fragpoc_workers.max(0) as usize,
                            down_window: profile.fragpoc_down_window.max(0) as usize,
                            ..FragpocTransportConfig::default()
                        },
                        h2: h2_cfg,
                        ..TransportConfig::default()
                    };
                    match build_transport_dialer(tcfg) {
                        Ok(dialer) => {
                            let listen = if socks_listen.is_empty() {
                                "127.0.0.1:1080".to_string()
                            } else {
                                socks_listen
                            };
                            match tokio::net::TcpListener::bind(&listen).await {
                                Ok(listener) => {
                                    ring.log_line(&format!(
                                        "SOCKS5 ({}) listening on {listen}",
                                        mode.as_str()
                                    ));
                                    let scfg = Socks5Config {
                                        debug: profile.debug,
                                        ..Socks5Config::default()
                                    };
                                    if let Err(e) = serve_socks5(listener, dialer, scfg).await {
                                        ring.log_line(&format!("SOCKS5 exited: {e}"));
                                    }
                                }
                                Err(e) => {
                                    ring.log_line(&format!("SOCKS5 bind {listen} failed: {e}"));
                                }
                            }
                        }
                        Err(e) => {
                            ring.log_line(&format!("transport init failed: {e}"));
                        }
                    }
                }
            });
            *self.active_task.lock() = Some(handle);
        }

        fn stop_active(&self) {
            self.connected
                .store(false, std::sync::atomic::Ordering::SeqCst);
            if let Some(h) = self.active_task.lock().take() {
                h.abort();
            }
            if self.use_service {
                let ring = Arc::clone(&self.ring);
                self.rt.spawn(async move {
                    if let Ok(ipc) = dial_pipe(PIPE_NAME, Duration::from_secs(2)).await {
                        let _ = ipc.disconnect(Duration::from_secs(15)).await;
                        ring.log_line("service disconnected");
                    }
                });
            }
        }

        fn switch_server(&self, idx: usize) {
            let label = {
                let mut guard = self.cfg.lock();
                if idx >= guard.profiles.len() {
                    return;
                }
                guard.active_index = idx;
                let _ = guard.save_active();
                guard.active().label.clone()
            };
            self.ring.log_line(&format!("switched server to {label}"));
            self.start_active();
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn run(args: &Args, cfg: TrayConfigSet, ring: Arc<LogRing>) -> io::Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let state = Arc::new(TrayRuntime {
            cfg: Mutex::new(cfg),
            ring,
            use_service: args.use_service,
            socks_listen: args.socks_listen.clone(),
            rt,
            active_task: Mutex::new(None),
            connected: std::sync::atomic::AtomicBool::new(false),
        });

        if args.headless {
            state.start_active();
            let _ = state.rt.block_on(tokio::signal::ctrl_c());
            state.stop_active();
            return Ok(());
        }

        let _ = TRAY_STATE.set(Arc::clone(&state));
        state.start_active();

        let class_name = to_wide("TamizdatTrayWindow");
        let title = to_wide("Tamizdat Tray");
        // SAFETY: Win32 window + Shell_NotifyIconW message loop on main OS thread.
        unsafe {
            let hinst = GetModuleHandleW(ptr::null());
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: 0,
                lpfnWndProc: Some(tray_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: LoadIconW(0, IDI_APPLICATION),
                hCursor: 0,
                hbrBackground: 0,
                lpszMenuName: ptr::null(),
                lpszClassName: class_name.as_ptr(),
                hIconSm: 0,
            };
            RegisterClassExW(&wc);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                hinst,
                ptr::null(),
            );
            if hwnd == 0 {
                return Err(io::Error::last_os_error());
            }

            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            nid.uCallbackMessage = WM_TRAYICON;
            nid.hIcon = LoadIconW(0, IDI_APPLICATION);
            let tip = to_wide("Tamizdat");
            for (dst, &src) in nid.szTip.iter_mut().zip(tip.iter()) {
                *dst = src;
            }
            Shell_NotifyIconW(NIM_ADD, &nid);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            Shell_NotifyIconW(NIM_DELETE, &nid);
            DestroyWindow(hwnd);
        }
        state.stop_active();
        Ok(())
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAYICON if (lparam as u32) == WM_RBUTTONUP => {
                show_context_menu(hwnd);
                0
            }
            WM_COMMAND => {
                let cmd = wparam & 0xffff;
                if let Some(state) = TRAY_STATE.get() {
                    match cmd {
                        CMD_CONNECT | CMD_RECONNECT => state.start_active(),
                        CMD_DISCONNECT => state.stop_active(),
                        CMD_EXIT => PostQuitMessage(0),
                        n if n >= CMD_SERVER_BASE => state.switch_server(n - CMD_SERVER_BASE),
                        _ => {}
                    }
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe fn show_context_menu(hwnd: HWND) {
        let menu = CreatePopupMenu();
        if menu == 0 {
            return;
        }
        let Some(state) = TRAY_STATE.get() else {
            DestroyMenu(menu);
            return;
        };
        let connect_w = to_wide("Connect");
        let disconnect_w = to_wide("Disconnect");
        let reconnect_w = to_wide("Reconnect");
        let exit_w = to_wide("Exit");
        AppendMenuW(menu, MF_STRING, CMD_CONNECT, connect_w.as_ptr());
        AppendMenuW(menu, MF_STRING, CMD_DISCONNECT, disconnect_w.as_ptr());
        AppendMenuW(menu, MF_STRING, CMD_RECONNECT, reconnect_w.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());

        {
            let cfg = state.cfg.lock();
            for (idx, p) in cfg.profiles.iter().enumerate() {
                let flags = if idx == cfg.active_index {
                    MF_STRING | MF_CHECKED
                } else {
                    MF_STRING
                };
                let label_w = to_wide(&p.label);
                AppendMenuW(menu, flags, CMD_SERVER_BASE + idx, label_w.as_ptr());
            }
        }
        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
        AppendMenuW(menu, MF_STRING, CMD_EXIT, exit_w.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            ptr::null(),
        );
        DestroyMenu(menu);
    }
}
