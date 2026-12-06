//! `tamizdat-tray` — Single-EXE Windows system tray VPN client with embedded
//! `wintun.dll`, direct WinTUN child supervision (`--tun-child`), colored status
//! icons (green/orange/red), live `Show Log` window, health & physical network
//! change monitors, single-instance guard, and UAC auto-elevation.
//!
//! 1:1 port of Go `cmd/tamizdat-tray/*.go`. Compiles cleanly on non-Windows
//! targets for cross-platform workspace checks.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use tamizdat_core::cli_args::normalize_os_args;
use tamizdat_tun::desktop::CONFIG_FILE_NAME;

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

    // Internal self-spawned TUN child flags (1:1 replacement for Go embed-tun.exe
    // without doubling binary size).
    #[arg(long = "tun-child", hide = true, default_value_t = false)]
    tun_child: bool,
    #[arg(long = "wintun-dll", hide = true, default_value = "")]
    wintun_dll: String,
    #[arg(long = "tun-name", hide = true, default_value = "TUN")]
    tun_name: String,
    #[arg(long = "tun-ip", hide = true, default_value = "10.255.0.2")]
    tun_ip: String,
    #[arg(long = "tun-prefix", hide = true, default_value_t = 24)]
    tun_prefix: u8,
    #[arg(long = "mtu", hide = true, default_value_t = 1500)]
    mtu: usize,
    #[arg(long = "bypass-routes", hide = true, default_value = "")]
    bypass_routes: String,
    #[arg(long = "debug", hide = true, default_value_t = false)]
    debug: bool,
    #[arg(long = "debug-listen", hide = true, default_value = "")]
    debug_listen: String,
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
            return next_to_exe;
        }
    }
    PathBuf::from(CONFIG_FILE_NAME)
}

fn main() -> ExitCode {
    let args = Args::parse_from(normalize_os_args(std::env::args_os()));

    #[cfg(not(windows))]
    {
        let _ = resolve_config_path(&args.config);
        eprintln!(
            "tamizdat-tray is Windows-only (current platform: {})",
            std::env::consts::OS
        );
        ExitCode::from(1)
    }

    #[cfg(windows)]
    {
        if args.tun_child {
            return win_child::run_tun_child(&args);
        }
        win_tray::entry(&args)
    }
}

#[cfg(windows)]
mod win_child {
    use std::io::{self, Read};
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::Duration;

    use tamizdat_client::{
        build_transport_dialer, ClientConfig, TransportConfig, TransportMode,
    };
    use tamizdat_core::configurl;
    use tamizdat_core::rtt_probe::RttProbe;
    use tamizdat_routing::os_route::{
        cleanup_orphan_tun_routes, configure_auto_routing, next_hop_from_tun_ip, AutoRouteConfig,
    };
    use tamizdat_tun::desktop::{spawn_expvar_server, ExpvarExtras};
    use tamizdat_tun::svcipc::find_wintun_dll;
    use tamizdat_tun::tunengine::device_windows::probe_wintun_dll;
    use tamizdat_tun::tunengine::{Engine, Options as TunOptions};

    use super::Args;

    fn split_csv(raw: &str) -> Vec<String> {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    }

    async fn protected_server_endpoints(server_addr: &str) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        if let Ok(iter) = tokio::net::lookup_host(server_addr).await {
            for addr in iter {
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
        out
    }

    pub fn run_tun_child(args: &Args) -> ExitCode {
        let filter = if args.debug {
            "info,tamizdat_tun=debug,tamizdat_client=debug,tamizdat_routing=info,h2=warn,rustls=warn,hyper=warn"
        } else {
            "info,h2=warn,rustls=warn,hyper=warn"
        };
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
            )
            .init();

        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("tun-child runtime init failed: {e}");
                return ExitCode::from(1);
            }
        };

        match rt.block_on(run_tun_child_async(args)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("tun-child error: {e}");
                ExitCode::from(1)
            }
        }
    }

    async fn run_tun_child_async(args: &Args) -> io::Result<()> {
        let raw_uri = args.config.trim();
        if raw_uri.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing --config URI",
            ));
        }

        let parsed = configurl::parse(raw_uri)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("config URL: {e}")))?;

        let dll_path = if !args.wintun_dll.trim().is_empty() {
            Some(PathBuf::from(args.wintun_dll.trim()))
        } else {
            find_wintun_dll(&[])
        };
        probe_wintun_dll(dll_path.as_deref()).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("wintun.dll load failed ({:?}): {e}", dll_path),
            )
        })?;

        let h2_cfg = ClientConfig::from_url(raw_uri)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let tcfg = TransportConfig {
            mode: TransportMode::H2,
            h2: h2_cfg,
            ..TransportConfig::default()
        };
        let dialer =
            build_transport_dialer(tcfg).map_err(|e| io::Error::other(e.to_string()))?;

        let rtt_probe = Arc::new(RttProbe::new("1.1.1.1:80"));
        let _expvar_task = if !args.debug_listen.trim().is_empty() {
            match spawn_expvar_server(
                args.debug_listen.trim(),
                ExpvarExtras {
                    rtt_probe: Some(Arc::clone(&rtt_probe)),
                    transport: Some("h2".to_string()),
                },
            )
            .await
            {
                Ok((addr, handle)) => {
                    tracing::info!("expvar /debug/vars listening on {addr}");
                    Some(handle)
                }
                Err(e) => {
                    tracing::warn!("debug-listen {} failed: {e}", args.debug_listen);
                    None
                }
            }
        } else {
            None
        };

        let blocked_endpoints = protected_server_endpoints(&parsed.server_addr).await;
        let tun_opts = TunOptions {
            name: args.tun_name.clone(),
            mtu: args.mtu,
            debug: args.debug,
            tun_ip: args.tun_ip.clone(),
            tun_prefix: args.tun_prefix,
            auto_route: true,
            dial_attempt_timeout: Duration::from_secs(3),
            blocked_endpoints,
            ..TunOptions::default()
        };

        cleanup_orphan_tun_routes(
            &next_hop_from_tun_ip(&tun_opts.tun_ip),
            &tun_opts.tun_ip,
        );

        let probe_task = rtt_probe.spawn(dialer.clone());
        let mut engine = Engine::new(&tun_opts)?;
        if let Some(p) = dll_path {
            engine = engine.with_wintun_dll(p);
        }
        let session = match engine.start_with_dialer(&tun_opts, dialer.clone()) {
            Ok(s) => s,
            Err(e) => {
                probe_task.abort();
                engine.close();
                dialer.close();
                return Err(e);
            }
        };

        let route_cfg = AutoRouteConfig {
            server_host: parsed.server_addr.clone(),
            tun_alias: tun_opts.name.clone(),
            tun_ip: tun_opts.tun_ip.clone(),
            tun_prefix: tun_opts.tun_prefix,
            selective_hosts: Vec::new(),
            bypass_hosts: split_csv(&args.bypass_routes),
            selective_refresh: Duration::from_secs(300),
        };
        let route_guard = match configure_auto_routing(&route_cfg) {
            Ok(g) => g,
            Err(e) => {
                probe_task.abort();
                let _ = session.stop().await;
                engine.close();
                dialer.close();
                return Err(e);
            }
        };

        tracing::info!(
            "TUN active on {} ({}/{}, server={})",
            tun_opts.name,
            tun_opts.tun_ip,
            tun_opts.tun_prefix,
            parsed.server_addr
        );

        // Parent closes our stdin pipe to request clean route teardown before exit.
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
        std::thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0u8; 64];
            while let Ok(n) = stdin.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
            let _ = eof_tx.send(());
        });

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("shutdown signal (ctrl-c) received");
            }
            _ = eof_rx => {
                tracing::info!("shutdown requested by tray parent");
            }
        }

        probe_task.abort();
        route_guard.cleanup();
        let _ = session.stop().await;
        engine.close();
        dialer.close();
        tracing::info!("TUN child stopped cleanly");
        Ok(())
    }
}

#[cfg(windows)]
mod win_tray {
    use std::ffi::OsStr;
    use std::io::{self, BufRead, BufReader};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStdin, Command, ExitCode, Stdio};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use parking_lot::Mutex;
    use tamizdat_client::{
        build_transport_dialer, serve_socks5, ClientConfig, Socks5Config, TransportConfig,
        TransportMode,
    };
    use tamizdat_routing::os_route::{cleanup_orphan_tun_routes, next_hop_from_tun_ip};
    use tamizdat_tun::desktop::{
        classify_connection_log, fingerprint_physical_network, load_tray_config, on_ready_hit,
        short_network_fingerprint, ConnectionLogSignal, LogRing, PhysicalAdapterSnapshot,
        RotatingLogWriter, TrayConfigSet, TrayProfile, CONFIG_FILE_NAME, TRAY_LOG_MAX_BACKUPS,
        TRAY_LOG_MAX_BYTES,
    };
    use tamizdat_tun::svcipc::{
        dial_pipe, extract_wintun_to_dir, ConnectRequest, PIPE_NAME,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_BUFFER_OVERFLOW, HANDLE, HWND,
        LPARAM, LRESULT, POINT, RECT, WPARAM,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        CreateFontW, DeleteObject, UpdateWindow, COLOR_WINDOW, FW_NORMAL, HFONT,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::Shell::{
        IsUserAnAdmin, ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD,
        NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetClientRect, GetCursorPos,
        GetMessageW, GetWindowTextLengthW, LoadCursorW, LoadIconW, LookupIconIdFromDirectoryEx,
        MessageBoxW, MoveWindow, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW,
        SetForegroundWindow, ShowWindow, TrackPopupMenu, TranslateMessage, CS_HREDRAW,
        CS_VREDRAW, CW_USEDEFAULT, HICON, IDC_ARROW, IDI_APPLICATION, LR_DEFAULTCOLOR, MB_ICONERROR,
        MB_ICONINFORMATION, MB_OK, MF_CHECKED, MF_POPUP, MF_SEPARATOR, MF_STRING, MSG, SW_HIDE,
        SW_SHOW, SW_SHOWNORMAL, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_CLOSE, WM_COMMAND,
        WM_DESTROY, WM_ENDSESSION, WM_LBUTTONUP, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETFONT,
        WM_SIZE, WNDCLASSEXW, WS_BORDER, WS_CHILD, WS_OVERLAPPEDWINDOW, WS_VISIBLE, WS_VSCROLL,
    };

    use super::{resolve_config_path, Args};

    static EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!("../../assets/tray/wintun.dll");
    static EMBEDDED_ICON_RED: &[u8] = include_bytes!("../../assets/tray/icon-red.ico");
    static EMBEDDED_ICON_ORANGE: &[u8] = include_bytes!("../../assets/tray/icon-orange.ico");
    static EMBEDDED_ICON_GREEN: &[u8] = include_bytes!("../../assets/tray/icon-green.ico");
    static EMBEDDED_ICON_APP: &[u8] = include_bytes!("../../assets/tray/icon-app.ico");

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_TUNNEL: u32 = 131;

    const HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(8);
    const DEGRADED_HOLD_NANOS: i64 = 12_000_000_000;
    const NETWORK_POLL_INTERVAL: Duration = Duration::from_secs(2);
    const CHILD_READY_TIMEOUT: Duration = Duration::from_secs(20);
    const HEALTH_TARGETS: &[&str] = &["1.1.1.1:443", "9.9.9.9:443"];

    const WM_TRAYICON: u32 = WM_APP + 1;
    const WM_TRAY_REFRESH: u32 = WM_APP + 2;
    const WM_LOG_APPEND: u32 = WM_APP + 3;

    const CMD_TOGGLE_CONNECT: usize = 1001;
    const CMD_TOGGLE_LOG: usize = 1002;
    const CMD_EXIT: usize = 1004;
    const CMD_SERVER_BASE: usize = 2000;

    const ES_MULTILINE: u32 = 0x0004;
    const ES_AUTOVSCROLL: u32 = 0x0040;
    const ES_READONLY: u32 = 0x0800;
    const EM_SETSEL: u32 = 0x00B1;
    const EM_SCROLLCARET: u32 = 0x00B7;
    const EM_GETLINECOUNT: u32 = 0x00BA;
    const EM_LINEINDEX: u32 = 0x00BB;
    const EM_REPLACESEL: u32 = 0x00C2;
    const EM_SETLIMITTEXT: u32 = 0x00C5;
    const EDIT_TEXT_LIMIT: usize = 2 * 1024 * 1024;
    const EDIT_TRIM_THRESHOLD: usize = 8000;
    const EDIT_TRIM_FRACTION: usize = 4;

    static TRAY_STATE: OnceLock<Arc<TrayApp>> = OnceLock::new();
    static LOG_WIN_STATE: OnceLock<Arc<LogWindow>> = OnceLock::new();

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn show_msg_box(text: &str, flags: u32) {
        let t = to_wide(text);
        let cap = to_wide("Tamizdat tray");
        unsafe {
            MessageBoxW(0, t.as_ptr(), cap.as_ptr(), flags);
        }
    }

    fn is_elevated() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }

    fn relaunch_elevated() -> io::Result<()> {
        let exe = std::env::current_exe()?;
        let cwd = exe.parent().unwrap_or_else(|| Path::new("."));
        let raw_args: Vec<String> = std::env::args().skip(1).collect();
        let params_str = raw_args
            .iter()
            .map(|a| {
                if a.contains(' ') || a.contains('"') {
                    format!("\"{}\"", a.replace('"', "\\\""))
                } else {
                    a.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");

        let verb = to_wide("runas");
        let exe_w = to_wide(&exe.to_string_lossy());
        let cwd_w = to_wide(&cwd.to_string_lossy());
        let params_w = to_wide(&params_str);
        let params_ptr = if params_str.is_empty() {
            ptr::null()
        } else {
            params_w.as_ptr()
        };
        let r = unsafe {
            ShellExecuteW(
                0,
                verb.as_ptr(),
                exe_w.as_ptr(),
                params_ptr,
                cwd_w.as_ptr(),
                SW_SHOWNORMAL,
            )
        };
        if (r as isize) <= 32 {
            return Err(io::Error::other(format!(
                "ShellExecuteW failed (code={})",
                r as isize
            )));
        }
        Ok(())
    }

    struct SingleInstanceGuard(HANDLE);

    impl SingleInstanceGuard {
        fn acquire() -> Option<Self> {
            let name = to_wide("Local\\TamizdatTraySingleInstance");
            unsafe {
                let h = CreateMutexW(ptr::null(), 0, name.as_ptr());
                if h == 0 {
                    return None;
                }
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    CloseHandle(h);
                    return None;
                }
                Some(Self(h))
            }
        }
    }

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn asset_dir() -> PathBuf {
        if let Ok(override_dir) = std::env::var("TAMIZDAT_TRAY_ASSET_DIR") {
            let trimmed = override_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        let base = std::env::var("LocalAppData")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("Tamizdat-Tray")
    }

    fn load_ico_bytes(bytes: &[u8], cx: i32, cy: i32) -> HICON {
        unsafe {
            let offset = LookupIconIdFromDirectoryEx(bytes.as_ptr(), 1, cx, cy, LR_DEFAULTCOLOR);
            if offset <= 0 || (offset as usize) >= bytes.len() {
                return LoadIconW(0, IDI_APPLICATION);
            }
            let slice = &bytes[offset as usize..];
            let icon = CreateIconFromResourceEx(
                slice.as_ptr(),
                slice.len() as u32,
                1,
                0x0003_0000,
                cx,
                cy,
                LR_DEFAULTCOLOR,
            );
            if icon == 0 {
                LoadIconW(0, IDI_APPLICATION)
            } else {
                icon
            }
        }
    }

    struct TrayIcons {
        red: HICON,
        orange: HICON,
        green: HICON,
        app: HICON,
    }

    // SAFETY: Win32 HICON handles are shared across the GUI thread for NIM_MODIFY.
    unsafe impl Send for TrayIcons {}
    unsafe impl Sync for TrayIcons {}

    impl TrayIcons {
        fn load() -> Self {
            Self {
                red: load_ico_bytes(EMBEDDED_ICON_RED, 16, 16),
                orange: load_ico_bytes(EMBEDDED_ICON_ORANGE, 16, 16),
                green: load_ico_bytes(EMBEDDED_ICON_GREEN, 16, 16),
                app: load_ico_bytes(EMBEDDED_ICON_APP, 32, 32),
            }
        }
    }

    impl Drop for TrayIcons {
        fn drop(&mut self) {
            unsafe {
                for h in [self.red, self.orange, self.green, self.app] {
                    if h != 0 {
                        DestroyIcon(h);
                    }
                }
            }
        }
    }

    fn now_nanos() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0)
    }

    fn probe_tunnel_health() -> Result<(), String> {
        let mut last_err = String::new();
        for target in HEALTH_TARGETS {
            if let Ok(addr) = target.parse::<SocketAddr>() {
                match TcpStream::connect_timeout(&addr, Duration::from_millis(2500)) {
                    Ok(_) => return Ok(()),
                    Err(e) => last_err = format!("{target}: {e}"),
                }
            }
        }
        Err(if last_err.is_empty() {
            "no health targets".to_string()
        } else {
            last_err
        })
    }

    fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }

    fn format_guid(g: &windows_sys::core::GUID) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            g.data1,
            g.data2,
            g.data3,
            g.data4[0],
            g.data4[1],
            g.data4[2],
            g.data4[3],
            g.data4[4],
            g.data4[5],
            g.data4[6],
            g.data4[7],
        )
    }

    fn sockaddr_to_ipv4(sa: *const windows_sys::Win32::Networking::WinSock::SOCKADDR) -> Option<Ipv4Addr> {
        if sa.is_null() {
            return None;
        }
        unsafe {
            if (*sa).sa_family != AF_INET {
                return None;
            }
            let sin = &*(sa as *const SOCKADDR_IN);
            let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
            Some(Ipv4Addr::from(bytes))
        }
    }

    fn physical_network_fingerprint(tun_name: &str, tun_ip: &str) -> io::Result<String> {
        let flags = GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER
            | GAA_FLAG_INCLUDE_GATEWAYS;
        let mut size: u32 = 16 * 1024;
        for _ in 0..3 {
            let mut buf = vec![0u8; size as usize];
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_INET as u32,
                    flags,
                    ptr::null_mut(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                )
            };
            if rc == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if rc != 0 {
                return Err(io::Error::other(format!(
                    "GetAdaptersAddresses failed (code={rc})"
                )));
            }

            let mut snapshots = Vec::new();
            let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                unsafe {
                    let ad = &*cur;
                    if ad.OperStatus == IfOperStatusUp
                        && ad.IfType != IF_TYPE_SOFTWARE_LOOPBACK
                        && ad.IfType != IF_TYPE_TUNNEL
                    {
                        let name = wide_ptr_to_string(ad.FriendlyName);
                        let is_tun_name = !tun_name.trim().is_empty()
                            && name.trim().eq_ignore_ascii_case(tun_name.trim());
                        if !is_tun_name {
                            let mut ips = Vec::new();
                            let mut is_tun_ip = false;
                            let mut ua = ad.FirstUnicastAddress;
                            while !ua.is_null() {
                                if let Some(ip) = sockaddr_to_ipv4((*ua).Address.lpSockaddr) {
                                    if !ip.is_loopback() && !ip.is_unspecified() {
                                        let text = ip.to_string();
                                        if !tun_ip.is_empty() && text == tun_ip {
                                            is_tun_ip = true;
                                            break;
                                        }
                                        ips.push(text);
                                    }
                                }
                                ua = (*ua).Next;
                            }
                            if !is_tun_ip && !ips.is_empty() {
                                let mut gateways = Vec::new();
                                let mut gw = ad.FirstGatewayAddress;
                                while !gw.is_null() {
                                    if let Some(ip) = sockaddr_to_ipv4((*gw).Address.lpSockaddr) {
                                        if !ip.is_unspecified() {
                                            gateways.push(ip.to_string());
                                        }
                                    }
                                    gw = (*gw).Next;
                                }
                                if !gateways.is_empty() {
                                    ips.sort();
                                    gateways.sort();
                                    snapshots.push(PhysicalAdapterSnapshot {
                                        network_guid: format_guid(&ad.NetworkGuid),
                                        if_index: ad.Anonymous1.Anonymous.IfIndex,
                                        luid: ad.Luid.Value,
                                        name,
                                        ipv4: ips,
                                        gateways,
                                    });
                                }
                            }
                        }
                    }
                    cur = ad.Next;
                }
            }
            return Ok(fingerprint_physical_network(&snapshots));
        }
        Err(io::Error::other(
            "GetAdaptersAddresses buffer kept changing",
        ))
    }

    // -------------------------------------------------------------------------
    // Live Win32 Log Window (1:1 port of Go logwin.go)
    // -------------------------------------------------------------------------

    struct LogWindow {
        ring: Arc<LogRing>,
        hwnd: Mutex<HWND>,
        hwnd_edit: Mutex<HWND>,
        font: Mutex<HFONT>,
        pending_lines: Mutex<Vec<String>>,
        visible: AtomicBool,
        started: AtomicBool,
    }

    impl LogWindow {
        fn new(ring: Arc<LogRing>) -> Arc<Self> {
            Arc::new(Self {
                ring,
                hwnd: Mutex::new(0),
                hwnd_edit: Mutex::new(0),
                font: Mutex::new(0),
                pending_lines: Mutex::new(Vec::new()),
                visible: AtomicBool::new(false),
                started: AtomicBool::new(false),
            })
        }

        fn is_visible(&self) -> bool {
            self.visible.load(Ordering::Acquire)
        }

        fn open(self: &Arc<Self>) {
            let hwnd = *self.hwnd.lock();
            if hwnd != 0 {
                unsafe {
                    ShowWindow(hwnd, SW_SHOW);
                    SetForegroundWindow(hwnd);
                }
                self.visible.store(true, Ordering::Release);
                return;
            }
            if self.started.swap(true, Ordering::SeqCst) {
                return;
            }
            let _ = LOG_WIN_STATE.set(Arc::clone(self));
            let this = Arc::clone(self);
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            thread::spawn(move || {
                this.thread_main(tx);
            });
            let _ = rx.recv_timeout(Duration::from_secs(3));
        }

        fn hide(&self) {
            let hwnd = *self.hwnd.lock();
            if hwnd != 0 {
                unsafe {
                    ShowWindow(hwnd, SW_HIDE);
                }
                self.visible.store(false, Ordering::Release);
            }
        }

        fn close_permanently(&self) {
            let hwnd = *self.hwnd.lock();
            if hwnd != 0 {
                unsafe {
                    PostMessageW(hwnd, WM_DESTROY, 0, 0);
                }
            }
        }

        fn thread_main(self: Arc<Self>, ready_tx: std::sync::mpsc::Sender<()>) {
            let class_name = to_wide("TamizdatTrayLog");
            let title = to_wide("Tamizdat — Log");
            let edit_class = to_wide("EDIT");
            let font_face = to_wide("Consolas");

            unsafe {
                let hinst = GetModuleHandleW(ptr::null());
                let icon = load_ico_bytes(EMBEDDED_ICON_APP, 32, 32);
                let wc = WNDCLASSEXW {
                    cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                    style: CS_HREDRAW | CS_VREDRAW,
                    lpfnWndProc: Some(log_wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinst,
                    hIcon: icon,
                    hCursor: LoadCursorW(0, IDC_ARROW),
                    hbrBackground: (COLOR_WINDOW + 1) as _,
                    lpszMenuName: ptr::null(),
                    lpszClassName: class_name.as_ptr(),
                    hIconSm: icon,
                };
                RegisterClassExW(&wc);

                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    title.as_ptr(),
                    WS_OVERLAPPEDWINDOW,
                    CW_USEDEFAULT,
                    CW_USEDEFAULT,
                    900,
                    600,
                    0,
                    0,
                    hinst,
                    ptr::null(),
                );
                if hwnd == 0 {
                    let _ = ready_tx.send(());
                    return;
                }
                *self.hwnd.lock() = hwnd;

                let h_edit = CreateWindowExW(
                    0,
                    edit_class.as_ptr(),
                    ptr::null(),
                    WS_CHILD
                        | WS_VISIBLE
                        | WS_BORDER
                        | WS_VSCROLL
                        | ES_MULTILINE
                        | ES_AUTOVSCROLL
                        | ES_READONLY,
                    0,
                    0,
                    884,
                    561,
                    hwnd,
                    0,
                    hinst,
                    ptr::null(),
                );
                *self.hwnd_edit.lock() = h_edit;

                let hfont = CreateFontW(
                    -14,
                    0,
                    0,
                    0,
                    FW_NORMAL as i32,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    font_face.as_ptr(),
                );
                if hfont != 0 {
                    *self.font.lock() = hfont;
                    SendMessageW(h_edit, WM_SETFONT, hfont as WPARAM, 1);
                }

                SendMessageW(h_edit, EM_SETLIMITTEXT, EDIT_TEXT_LIMIT, 0);
                self.replace_all_on_gui(&self.ring.snapshot());

                let mut rx = self.ring.subscribe();
                let pump_self = Arc::clone(&self);
                thread::spawn(move || loop {
                    match rx.blocking_recv() {
                        Ok(line) => {
                            pump_self.pending_lines.lock().push(line);
                            let h = *pump_self.hwnd.lock();
                            if h != 0 {
                                PostMessageW(h, WM_LOG_APPEND, 0, 0);
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                });

                ShowWindow(hwnd, SW_SHOW);
                UpdateWindow(hwnd);
                self.visible.store(true, Ordering::Release);
                let _ = ready_tx.send(());

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let f = *self.font.lock();
                if f != 0 {
                    DeleteObject(f);
                }
            }
        }

        unsafe fn replace_all_on_gui(&self, text: &str) {
            let h_edit = *self.hwnd_edit.lock();
            if h_edit == 0 {
                return;
            }
            let wide = to_wide(text);
            SendMessageW(h_edit, EM_SETSEL, 0, -1isize);
            SendMessageW(h_edit, EM_REPLACESEL, 0, wide.as_ptr() as LPARAM);
            SendMessageW(h_edit, EM_SCROLLCARET, 0, 0);
        }

        unsafe fn drain_pending_on_gui(&self) {
            let lines: Vec<String> = {
                let mut q = self.pending_lines.lock();
                if q.is_empty() {
                    return;
                }
                std::mem::take(&mut *q)
            };
            let h_edit = *self.hwnd_edit.lock();
            if h_edit == 0 {
                return;
            }
            let line_count = SendMessageW(h_edit, EM_GETLINECOUNT, 0, 0) as usize;
            if line_count >= EDIT_TRIM_THRESHOLD {
                let cut_line = line_count / EDIT_TRIM_FRACTION;
                let char_idx = SendMessageW(h_edit, EM_LINEINDEX, cut_line, 0);
                let empty = to_wide("");
                SendMessageW(h_edit, EM_SETSEL, 0, char_idx);
                SendMessageW(h_edit, EM_REPLACESEL, 0, empty.as_ptr() as LPARAM);
            }
            let mut chunk = String::new();
            for line in lines {
                chunk.push_str(&line);
                if !line.ends_with("\r\n") {
                    chunk.push_str("\r\n");
                }
            }
            let wide = to_wide(&chunk);
            let end = GetWindowTextLengthW(h_edit).max(0) as usize;
            SendMessageW(h_edit, EM_SETSEL, end, end as LPARAM);
            SendMessageW(h_edit, EM_REPLACESEL, 0, wide.as_ptr() as LPARAM);
            SendMessageW(h_edit, EM_SCROLLCARET, 0, 0);
        }
    }

    unsafe extern "system" fn log_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_CLOSE => {
                ShowWindow(hwnd, SW_HIDE);
                if let Some(lw) = LOG_WIN_STATE.get() {
                    lw.visible.store(false, Ordering::Release);
                }
                if let Some(app) = TRAY_STATE.get() {
                    app.post_refresh();
                }
                0
            }
            WM_LOG_APPEND => {
                if let Some(lw) = LOG_WIN_STATE.get() {
                    lw.drain_pending_on_gui();
                }
                0
            }
            WM_SIZE => {
                if let Some(lw) = LOG_WIN_STATE.get() {
                    let h_edit = *lw.hwnd_edit.lock();
                    if h_edit != 0 {
                        let mut rc: RECT = std::mem::zeroed();
                        GetClientRect(hwnd, &mut rc);
                        MoveWindow(h_edit, 0, 0, rc.right - rc.left, rc.bottom - rc.top, 1);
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

    // -------------------------------------------------------------------------
    // Supervised TUN Child Process (self --tun-child)
    // -------------------------------------------------------------------------

    struct RunningChild {
        generation: u64,
        profile: TrayProfile,
        stdin: Option<ChildStdin>,
        child: Arc<Mutex<Option<Child>>>,
        running: Arc<AtomicBool>,
        exited: Arc<(Mutex<bool>, std::sync::Condvar)>,
    }

    impl RunningChild {
        fn is_running(&self) -> bool {
            self.running.load(Ordering::Acquire)
        }

        fn stop(&mut self, ring: &LogRing) {
            if !self.is_running() {
                return;
            }
            ring.log_line("stopping child …");
            // Drop stdin pipe to signal graceful teardown (RouteGuard::cleanup).
            self.stdin.take();

            let (lock, cvar) = &*self.exited;
            let mut done = lock.lock();
            if !*done {
                let deadline = Instant::now() + Duration::from_secs(4);
                while !*done {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let wait = deadline.saturating_duration_since(now);
                    // parking_lot::Mutex cannot use std::sync::Condvar directly, so poll briefly.
                    drop(done);
                    thread::sleep(wait.min(Duration::from_millis(50)));
                    done = lock.lock();
                }
            }
            let reaped = *done;
            let _ = cvar;
            drop(done);

            if !reaped {
                ring.log_line("child not responding — hard kill");
                if let Some(ch) = self.child.lock().as_mut() {
                    let _ = ch.kill();
                }
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    if *lock.lock() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                // Defensive cleanup in case hard-kill bypassed child RouteGuard.
                cleanup_orphan_tun_routes(
                    &next_hop_from_tun_ip(&self.profile.tun.ip),
                    &self.profile.tun.ip,
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // Main Tray Application Controller (1:1 state machine with Go tray.go)
    // -------------------------------------------------------------------------

    struct TrayApp {
        cfg: Mutex<TrayConfigSet>,
        wintun_dll: PathBuf,
        ring: Arc<LogRing>,
        logwin: Arc<LogWindow>,
        icons: TrayIcons,
        tray_hwnd: Mutex<HWND>,
        last_tray_state: Mutex<String>,
        child: Mutex<Option<RunningChild>>,
        switch_lock: Mutex<()>,

        child_generation: AtomicU64,
        want_connected: AtomicBool,
        route_ready: AtomicBool,
        healthy: AtomicBool,
        intentional_stop: AtomicBool,
        reconnect_pending: AtomicBool,
        health_probe_busy: AtomicBool,
        degraded_until: AtomicI64,
        stop_monitors: AtomicBool,
    }

    impl TrayApp {
        fn active_profile(&self) -> TrayProfile {
            self.cfg.lock().active().clone()
        }

        fn active_label(&self) -> String {
            self.cfg.lock().active().label.clone()
        }

        fn is_current_generation(&self, gen: u64) -> bool {
            self.child_generation.load(Ordering::Acquire) == gen
        }

        fn is_child_running(&self) -> bool {
            self.child
                .lock()
                .as_ref()
                .map(RunningChild::is_running)
                .unwrap_or(false)
        }

        fn post_refresh(&self) {
            let hwnd = *self.tray_hwnd.lock();
            if hwnd != 0 {
                unsafe {
                    PostMessageW(hwnd, WM_TRAY_REFRESH, 0, 0);
                }
            }
        }

        fn apply_tray_icon_and_tooltip_on_gui(&self) {
            let hwnd = *self.tray_hwnd.lock();
            if hwnd == 0 {
                return;
            }
            let running = self.is_child_running();
            let wanted = self.want_connected.load(Ordering::Acquire);
            let healthy = self.healthy.load(Ordering::Acquire);
            let route_ready = self.route_ready.load(Ordering::Acquire);
            let server = self.active_label();

            let (state_name, icon, tooltip) = if !wanted || !running {
                (
                    "red (disconnected)",
                    self.icons.red,
                    format!("Tamizdat — disconnected: {server}"),
                )
            } else if healthy {
                (
                    "green (connected)",
                    self.icons.green,
                    format!("Tamizdat — connected: {server}"),
                )
            } else if route_ready {
                (
                    "orange (network problem)",
                    self.icons.orange,
                    format!("Tamizdat — network problem: {server}"),
                )
            } else {
                (
                    "orange (connecting)",
                    self.icons.orange,
                    format!("Tamizdat — connecting: {server}"),
                )
            };

            {
                let mut prev = self.last_tray_state.lock();
                if prev.as_str() != state_name {
                    if !prev.is_empty() {
                        self.ring.log_line(&format!(
                            "tray state: {} -> {} ({server})",
                            *prev, state_name
                        ));
                    }
                    *prev = state_name.to_string();
                }
            }

            unsafe {
                let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = 1;
                nid.uFlags = NIF_ICON | NIF_TIP;
                nid.hIcon = icon;
                let tip_w = to_wide(&tooltip);
                let max_len = nid.szTip.len().saturating_sub(1);
                for (dst, &src) in nid.szTip.iter_mut().take(max_len).zip(tip_w.iter()) {
                    *dst = src;
                }
                Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
        }

        fn child_ready(self: &Arc<Self>, gen: u64) {
            if !self.is_current_generation(gen) || !self.want_connected.load(Ordering::Acquire) {
                return;
            }
            self.route_ready.store(true, Ordering::Release);
            self.healthy.store(false, Ordering::Release);
            self.ring
                .log_line("connection routes ready; validating tunnel traffic");
            self.post_refresh();
            let this = Arc::clone(self);
            thread::spawn(move || this.probe_and_update_health(gen));
        }

        fn child_degraded(&self, gen: u64) {
            if !self.is_current_generation(gen) || !self.want_connected.load(Ordering::Acquire) {
                return;
            }
            self.mark_degraded("transport/network failure reported");
        }

        fn child_exited(self: &Arc<Self>, gen: u64) {
            if !self.is_current_generation(gen) {
                return;
            }
            self.route_ready.store(false, Ordering::Release);
            self.healthy.store(false, Ordering::Release);
            self.post_refresh();
            if self.want_connected.load(Ordering::Acquire)
                && !self.intentional_stop.load(Ordering::Acquire)
            {
                self.ring
                    .log_line("connection process exited unexpectedly; reconnect scheduled");
                self.schedule_reconnect("process exited");
            }
        }

        fn mark_degraded(&self, reason: &str) {
            self.degraded_until
                .store(now_nanos().saturating_add(DEGRADED_HOLD_NANOS), Ordering::Release);
            let was_healthy = self.healthy.swap(false, Ordering::AcqRel);
            if was_healthy {
                self.ring
                    .log_line(&format!("connection degraded: {reason}"));
                self.post_refresh();
            }
        }

        fn mark_healthy(&self) {
            if now_nanos() < self.degraded_until.load(Ordering::Acquire) {
                return;
            }
            if !self.healthy.swap(true, Ordering::AcqRel) {
                self.ring
                    .log_line("connection healthy: tunnel traffic probe succeeded");
            }
            self.post_refresh();
        }

        fn probe_and_update_health(&self, gen: u64) {
            if self
                .health_probe_busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
            struct ResetBusy<'a>(&'a AtomicBool);
            impl Drop for ResetBusy<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _guard = ResetBusy(&self.health_probe_busy);

            if !self.is_current_generation(gen)
                || !self.want_connected.load(Ordering::Acquire)
                || !self.route_ready.load(Ordering::Acquire)
                || !self.is_child_running()
            {
                return;
            }
            let probe_res = probe_tunnel_health();
            if !self.is_current_generation(gen) || !self.want_connected.load(Ordering::Acquire) {
                return;
            }
            match probe_res {
                Ok(()) => self.mark_healthy(),
                Err(e) => self.mark_degraded(&format!("tunnel traffic probe failed ({e})")),
            }
        }

        fn start_active_child(self: &Arc<Self>) -> io::Result<()> {
            if self.is_child_running() {
                self.post_refresh();
                return Ok(());
            }
            let profile = self.active_profile();
            let gen = self.child_generation.fetch_add(1, Ordering::AcqRel) + 1;
            self.route_ready.store(false, Ordering::Release);
            self.healthy.store(false, Ordering::Release);

            let exe = std::env::current_exe()?;
            let mut cmd = Command::new(&exe);
            cmd.arg("--tun-child")
                .arg("--config")
                .arg(&profile.uri)
                .arg("--wintun-dll")
                .arg(&self.wintun_dll)
                .arg("--tun-name")
                .arg(&profile.tun.name)
                .arg("--tun-ip")
                .arg(&profile.tun.ip)
                .arg("--tun-prefix")
                .arg(profile.tun.prefix.to_string())
                .arg("--mtu")
                .arg(profile.tun.mtu.to_string());
            if profile.debug {
                cmd.arg("--debug");
            }
            if !profile.debug_listen.is_empty() {
                cmd.arg("--debug-listen").arg(&profile.debug_listen);
            }
            if !profile.bypass_routes.is_empty() {
                cmd.arg("--bypass-routes")
                    .arg(profile.bypass_routes.join(","));
            }

            self.ring.log_line(&format!(
                "spawn tun-child server={} tun={} ({}/{})",
                profile.server, profile.tun.name, profile.tun.ip, profile.tun.prefix
            ));

            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);

            let mut child = cmd.spawn()?;
            let stdin = child.stdin.take();
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();

            let running = Arc::new(AtomicBool::new(true));
            let ready_hit = Arc::new(AtomicBool::new(false));
            let exited = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            let child_slot = Arc::new(Mutex::new(Some(child)));

            let spawn_pump = |stream: Box<dyn io::Read + Send>,
                              app: Arc<TrayApp>,
                              ready_flag: Arc<AtomicBool>| {
                thread::spawn(move || {
                    let reader = BufReader::new(stream);
                    for line in reader.lines().map_while(Result::ok) {
                        app.ring.log_line(&format!("[tun] {line}"));
                        if on_ready_hit(&line) && !ready_flag.swap(true, Ordering::AcqRel) {
                            app.child_ready(gen);
                        }
                        if classify_connection_log(&line) == ConnectionLogSignal::Degraded {
                            app.child_degraded(gen);
                        }
                    }
                });
            };
            if let Some(out) = stdout {
                spawn_pump(Box::new(out), Arc::clone(self), Arc::clone(&ready_hit));
            }
            if let Some(err) = stderr {
                spawn_pump(Box::new(err), Arc::clone(self), Arc::clone(&ready_hit));
            }

            // Single reaper thread for child.wait().
            {
                let child_slot = Arc::clone(&child_slot);
                let running = Arc::clone(&running);
                let exited = Arc::clone(&exited);
                let app = Arc::clone(self);
                thread::spawn(move || {
                    loop {
                        let done = {
                            let mut guard = child_slot.lock();
                            match guard.as_mut() {
                                Some(ch) => match ch.try_wait() {
                                    Ok(Some(_)) => true,
                                    Ok(None) => false,
                                    Err(_) => true,
                                },
                                None => true,
                            }
                        };
                        if done {
                            break;
                        }
                        thread::sleep(Duration::from_millis(80));
                    }
                    child_slot.lock().take();
                    running.store(false, Ordering::Release);
                    *exited.0.lock() = true;
                    app.ring.log_line("child exited");
                    app.child_exited(gen);
                });
            }

            // Readiness watchdog (20s): kill child if routes never come up.
            {
                let child_slot = Arc::clone(&child_slot);
                let running = Arc::clone(&running);
                let ready_hit = Arc::clone(&ready_hit);
                let ring = Arc::clone(&self.ring);
                thread::spawn(move || {
                    let deadline = Instant::now() + CHILD_READY_TIMEOUT;
                    while Instant::now() < deadline {
                        if !running.load(Ordering::Acquire) || ready_hit.load(Ordering::Acquire) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(250));
                    }
                    if running.load(Ordering::Acquire) && !ready_hit.load(Ordering::Acquire) {
                        ring.log_line(&format!(
                            "connect failed: TUN engine did not report ready in {}s — killing child",
                            CHILD_READY_TIMEOUT.as_secs()
                        ));
                        if let Some(ch) = child_slot.lock().as_mut() {
                            let _ = ch.kill();
                        }
                    }
                });
            }

            *self.child.lock() = Some(RunningChild {
                generation: gen,
                profile,
                stdin,
                child: child_slot,
                running,
                exited,
            });
            self.post_refresh();
            Ok(())
        }

        fn stop_active_child(&self) {
            let mut slot = self.child.lock().take();
            if let Some(ref mut ch) = slot {
                let _ = ch.generation;
                ch.stop(&self.ring);
            }
            self.route_ready.store(false, Ordering::Release);
            self.healthy.store(false, Ordering::Release);
        }

        fn toggle_connect(self: &Arc<Self>) {
            let this = Arc::clone(self);
            thread::spawn(move || {
                let _guard = this.switch_lock.lock();
                if this.want_connected.load(Ordering::Acquire) {
                    this.want_connected.store(false, Ordering::Release);
                    this.intentional_stop.store(true, Ordering::Release);
                    this.stop_active_child();
                    this.intentional_stop.store(false, Ordering::Release);
                } else {
                    this.want_connected.store(true, Ordering::Release);
                    if let Err(e) = this.start_active_child() {
                        this.ring.log_line(&format!("start failed: {e}"));
                        this.schedule_reconnect("start failed");
                    }
                }
                this.post_refresh();
            });
        }

        fn switch_server(self: &Arc<Self>, index: usize) {
            let this = Arc::clone(self);
            thread::spawn(move || {
                let _guard = this.switch_lock.lock();
                let (old_label, new_label) = {
                    let mut cfg = this.cfg.lock();
                    if index >= cfg.profiles.len() || index == cfg.active_index {
                        drop(cfg);
                        this.post_refresh();
                        return;
                    }
                    let old = cfg.active().label.clone();
                    cfg.active_index = index;
                    if let Err(e) = cfg.save_active() {
                        this.ring
                            .log_line(&format!("remember active server failed: {e}"));
                    }
                    (old, cfg.active().label.clone())
                };

                let should_run = this.want_connected.load(Ordering::Acquire);
                this.intentional_stop.store(true, Ordering::Release);
                this.stop_active_child();
                this.intentional_stop.store(false, Ordering::Release);
                this.ring
                    .log_line(&format!("server switch: {old_label} -> {new_label}"));

                if should_run {
                    this.ring.log_line(&format!("reconnect to {new_label} …"));
                    if let Err(e) = this.start_active_child() {
                        this.ring.log_line(&format!("reconnect failed: {e}"));
                        this.schedule_reconnect("server switch failed");
                    }
                }
                this.post_refresh();
            });
        }

        fn schedule_reconnect(self: &Arc<Self>, reason: &'static str) {
            if !self.want_connected.load(Ordering::Acquire) {
                return;
            }
            if self
                .reconnect_pending
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
            let gen = self.child_generation.load(Ordering::Acquire);
            let this = Arc::clone(self);
            thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    if this.stop_monitors.load(Ordering::Acquire) {
                        this.reconnect_pending.store(false, Ordering::Release);
                        return;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                this.reconnect_pending.store(false, Ordering::Release);
                if this.want_connected.load(Ordering::Acquire) && this.is_current_generation(gen) {
                    this.reconnect(reason);
                }
            });
        }

        fn reconnect(self: &Arc<Self>, reason: &str) {
            let _guard = self.switch_lock.lock();
            if !self.want_connected.load(Ordering::Acquire) {
                return;
            }
            self.ring
                .log_line(&format!("automatic reconnect: {reason}"));
            self.intentional_stop.store(true, Ordering::Release);
            self.stop_active_child();
            self.intentional_stop.store(false, Ordering::Release);
            if let Err(e) = self.start_active_child() {
                self.ring
                    .log_line(&format!("automatic reconnect start failed: {e}"));
                self.schedule_reconnect("retry after start failure");
            }
        }

        fn start_monitors(self: &Arc<Self>) {
            // Health probe monitor (every 8s)
            {
                let app = Arc::clone(self);
                thread::spawn(move || {
                    while !app.stop_monitors.load(Ordering::Acquire) {
                        let deadline = Instant::now() + HEALTH_PROBE_INTERVAL;
                        while Instant::now() < deadline {
                            if app.stop_monitors.load(Ordering::Acquire) {
                                return;
                            }
                            thread::sleep(Duration::from_millis(250));
                        }
                        let gen = app.child_generation.load(Ordering::Acquire);
                        app.probe_and_update_health(gen);
                    }
                });
            }

            // Physical network change monitor (every 2s)
            {
                let app = Arc::clone(self);
                thread::spawn(move || {
                    let init_profile = app.active_profile();
                    let mut baseline = match physical_network_fingerprint(
                        &init_profile.tun.name,
                        &init_profile.tun.ip,
                    ) {
                        Ok(fp) => fp,
                        Err(e) => {
                            app.ring
                                .log_line(&format!("network monitor initial snapshot failed: {e}"));
                            String::new()
                        }
                    };
                    let mut candidate = String::new();
                    let mut stable_count = 0usize;
                    let mut saw_unavailable = baseline.is_empty();

                    while !app.stop_monitors.load(Ordering::Acquire) {
                        let deadline = Instant::now() + NETWORK_POLL_INTERVAL;
                        while Instant::now() < deadline {
                            if app.stop_monitors.load(Ordering::Acquire) {
                                return;
                            }
                            thread::sleep(Duration::from_millis(200));
                        }
                        let p = app.active_profile();
                        let Ok(fp) = physical_network_fingerprint(&p.tun.name, &p.tun.ip) else {
                            continue;
                        };
                        if !app.want_connected.load(Ordering::Acquire) {
                            baseline = fp;
                            candidate.clear();
                            stable_count = 0;
                            saw_unavailable = baseline.is_empty();
                            continue;
                        }
                        if fp.is_empty() {
                            saw_unavailable = true;
                            candidate.clear();
                            stable_count = 0;
                            app.mark_degraded("physical network unavailable");
                            continue;
                        }
                        let changed = fp != baseline || saw_unavailable;
                        if !changed {
                            candidate.clear();
                            stable_count = 0;
                            continue;
                        }
                        if candidate != fp {
                            candidate = fp;
                            stable_count = 1;
                            continue;
                        }
                        stable_count += 1;
                        if stable_count < 2 {
                            continue;
                        }
                        let old = std::mem::replace(&mut baseline, fp);
                        candidate.clear();
                        stable_count = 0;
                        saw_unavailable = false;
                        app.ring.log_line(&format!(
                            "physical network changed: {} -> {}",
                            short_network_fingerprint(&old),
                            short_network_fingerprint(&baseline)
                        ));
                        let app_rc = Arc::clone(&app);
                        thread::spawn(move || app_rc.reconnect("physical network changed"));
                    }
                });
            }
        }

        fn shutdown(&self) {
            self.want_connected.store(false, Ordering::Release);
            self.stop_monitors.store(true, Ordering::Release);
            self.intentional_stop.store(true, Ordering::Release);
            self.stop_active_child();
            self.logwin.close_permanently();
            self.intentional_stop.store(false, Ordering::Release);
        }
    }

    pub fn entry(args: &Args) -> ExitCode {
        let cfg_path = resolve_config_path(&args.config);

        // Preserve legacy `--use-service` / `--socks-listen` / `--headless` modes if requested.
        if args.use_service || !args.socks_listen.trim().is_empty() {
            return run_legacy_service_or_socks(args, &cfg_path);
        }

        if !args.headless && !is_elevated() {
            if let Err(e) = relaunch_elevated() {
                show_msg_box(
                    &format!(
                        "Tamizdat tray must be run as Administrator (route + netsh).\n\n{e}"
                    ),
                    MB_OK | MB_ICONERROR,
                );
            }
            return ExitCode::SUCCESS;
        }

        let _instance_guard = if !args.headless {
            match SingleInstanceGuard::acquire() {
                Some(g) => Some(g),
                None => {
                    show_msg_box(
                        "Tamizdat tray is already running.",
                        MB_OK | MB_ICONINFORMATION,
                    );
                    return ExitCode::SUCCESS;
                }
            }
        } else {
            None
        };

        if !cfg_path.is_file() {
            let msg = format!(
                "{CONFIG_FILE_NAME} not found next to the .exe\nlooking at: {}",
                cfg_path.display()
            );
            if args.headless {
                eprintln!("tamizdat-tray: {msg}");
            } else {
                show_msg_box(&msg, MB_OK | MB_ICONERROR);
            }
            return ExitCode::from(1);
        }

        let cfg_set = match load_tray_config(&cfg_path) {
            Ok(c) => c,
            Err(e) => {
                let msg = format!("{CONFIG_FILE_NAME}: {e}");
                if args.headless {
                    eprintln!("tamizdat-tray: {msg}");
                } else {
                    show_msg_box(&msg, MB_OK | MB_ICONERROR);
                }
                return ExitCode::from(1);
            }
        };

        let wintun_dll = match extract_wintun_to_dir(&asset_dir(), EMBEDDED_WINTUN_DLL) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("failed to extract bundled wintun.dll: {e}");
                if args.headless {
                    eprintln!("tamizdat-tray: {msg}");
                } else {
                    show_msg_box(&msg, MB_OK | MB_ICONERROR);
                }
                return ExitCode::from(1);
            }
        };

        let ring = Arc::new(LogRing::new(2000));
        let log_path = cfg_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("tamizdat-tray.log");
        if let Ok(writer) =
            RotatingLogWriter::open(&log_path, TRAY_LOG_MAX_BYTES, TRAY_LOG_MAX_BACKUPS)
        {
            ring.set_file(Some(writer));
            ring.log_line(&format!(
                "file-log: {} (rotate>{} bytes, backups={})",
                log_path.display(),
                TRAY_LOG_MAX_BYTES,
                TRAY_LOG_MAX_BACKUPS
            ));
        }

        let logwin = LogWindow::new(Arc::clone(&ring));
        let icons = TrayIcons::load();
        let active_summary = {
            let p = cfg_set.active();
            format!(
                "server={} transport={} tun={} ({}/{}) profiles={}",
                p.server,
                p.transport,
                p.tun.name,
                p.tun.ip,
                p.tun.prefix,
                cfg_set.profiles.len()
            )
        };

        let app = Arc::new(TrayApp {
            cfg: Mutex::new(cfg_set),
            wintun_dll: wintun_dll.clone(),
            ring: Arc::clone(&ring),
            logwin,
            icons,
            tray_hwnd: Mutex::new(0),
            last_tray_state: Mutex::new(String::new()),
            child: Mutex::new(None),
            switch_lock: Mutex::new(()),
            child_generation: AtomicU64::new(0),
            want_connected: AtomicBool::new(true),
            route_ready: AtomicBool::new(false),
            healthy: AtomicBool::new(false),
            intentional_stop: AtomicBool::new(false),
            reconnect_pending: AtomicBool::new(false),
            health_probe_busy: AtomicBool::new(false),
            degraded_until: AtomicI64::new(0),
            stop_monitors: AtomicBool::new(false),
        });

        ring.log_line("=== tamizdat-tray (Rust) ready ===");
        ring.log_line(&format!("config: {active_summary}"));
        ring.log_line(&format!("wintun.dll: {}", wintun_dll.display()));

        if args.headless {
            if let Err(e) = app.start_active_child() {
                ring.log_line(&format!("headless start failed: {e}"));
                return ExitCode::from(1);
            }
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let _ = rt.block_on(tokio::signal::ctrl_c());
            }
            app.shutdown();
            return ExitCode::SUCCESS;
        }

        let _ = TRAY_STATE.set(Arc::clone(&app));
        app.start_monitors();

        // Auto-connect in background thread so tray icon appears immediately.
        {
            let app_start = Arc::clone(&app);
            thread::spawn(move || {
                app_start.ring.log_line("auto-connect …");
                if let Err(e) = app_start.start_active_child() {
                    app_start
                        .ring
                        .log_line(&format!("auto-connect start failed: {e}"));
                    app_start.schedule_reconnect("start failed");
                }
            });
        }

        if let Err(e) = run_tray_message_loop(&app) {
            ring.log_line(&format!("tray UI error: {e}"));
            app.shutdown();
            return ExitCode::from(1);
        }

        app.shutdown();
        ExitCode::SUCCESS
    }

    fn run_tray_message_loop(app: &Arc<TrayApp>) -> io::Result<()> {
        let class_name = to_wide("TamizdatTrayWindow");
        let title = to_wide("Tamizdat Tray");
        unsafe {
            let hinst = GetModuleHandleW(ptr::null());
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: 0,
                lpfnWndProc: Some(tray_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: app.icons.app,
                hCursor: 0,
                hbrBackground: 0,
                lpszMenuName: ptr::null(),
                lpszClassName: class_name.as_ptr(),
                hIconSm: app.icons.app,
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
            *app.tray_hwnd.lock() = hwnd;

            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            nid.uCallbackMessage = WM_TRAYICON;
            nid.hIcon = app.icons.orange;
            let tip = to_wide("Tamizdat — starting…");
            for (dst, &src) in nid.szTip.iter_mut().zip(tip.iter()) {
                *dst = src;
            }
            Shell_NotifyIconW(NIM_ADD, &nid);
            app.apply_tray_icon_and_tooltip_on_gui();

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            Shell_NotifyIconW(NIM_DELETE, &nid);
            DestroyWindow(hwnd);
        }
        Ok(())
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAYICON
                if (lparam as u32) == WM_RBUTTONUP || (lparam as u32) == WM_LBUTTONUP =>
            {
                show_context_menu(hwnd);
                0
            }
            WM_TRAY_REFRESH => {
                if let Some(app) = TRAY_STATE.get() {
                    app.apply_tray_icon_and_tooltip_on_gui();
                }
                0
            }
            WM_COMMAND => {
                let cmd = wparam & 0xffff;
                if let Some(app) = TRAY_STATE.get() {
                    match cmd {
                        CMD_TOGGLE_CONNECT => app.toggle_connect(),
                        CMD_TOGGLE_LOG => {
                            if app.logwin.is_visible() {
                                app.logwin.hide();
                            } else {
                                app.logwin.open();
                            }
                            app.post_refresh();
                        }
                        CMD_EXIT => {
                            PostQuitMessage(0);
                        }
                        n if n >= CMD_SERVER_BASE => {
                            app.switch_server(n - CMD_SERVER_BASE);
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if wparam != 0 {
                    if let Some(app) = TRAY_STATE.get() {
                        app.shutdown();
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
        let Some(app) = TRAY_STATE.get() else {
            DestroyMenu(menu);
            return;
        };

        let connect_label = if app.want_connected.load(Ordering::Acquire) {
            "Disconnect"
        } else {
            "Connect"
        };
        let connect_w = to_wide(connect_label);
        AppendMenuW(menu, MF_STRING, CMD_TOGGLE_CONNECT, connect_w.as_ptr());

        let mut servers_sub = 0isize;
        {
            let cfg = app.cfg.lock();
            if cfg.profiles.len() > 1 {
                servers_sub = CreatePopupMenu();
                if servers_sub != 0 {
                    for (idx, p) in cfg.profiles.iter().enumerate() {
                        let flags = if idx == cfg.active_index {
                            MF_STRING | MF_CHECKED
                        } else {
                            MF_STRING
                        };
                        let label_w = to_wide(&p.label);
                        AppendMenuW(servers_sub, flags, CMD_SERVER_BASE + idx, label_w.as_ptr());
                    }
                    let servers_w = to_wide("Servers");
                    AppendMenuW(menu, MF_POPUP, servers_sub as usize, servers_w.as_ptr());
                }
            }
        }

        let log_label = if app.logwin.is_visible() {
            "Hide Log"
        } else {
            "Show Log"
        };
        let log_w = to_wide(log_label);
        AppendMenuW(menu, MF_STRING, CMD_TOGGLE_LOG, log_w.as_ptr());

        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
        let exit_w = to_wide("Exit");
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
        // DestroyMenu destroys attached submenus automatically.
        let _ = servers_sub;
        DestroyMenu(menu);
    }

    fn run_legacy_service_or_socks(args: &Args, cfg_path: &Path) -> ExitCode {
        let cfg_set = match load_tray_config(cfg_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("tamizdat-tray: {e}");
                return ExitCode::from(1);
            }
        };
        let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        else {
            return ExitCode::from(1);
        };
        let profile = cfg_set.active().clone();
        let use_service = args.use_service;
        let socks_listen = args.socks_listen.clone();
        rt.block_on(async move {
            if use_service {
                if let Ok(ipc) = dial_pipe(PIPE_NAME, Duration::from_secs(5)).await {
                    let req = ConnectRequest {
                        config_uri: profile.uri.clone(),
                        pool_variant: "v1".to_string(),
                        debug: profile.debug,
                        bypass_routes: profile.bypass_routes.clone(),
                        ..ConnectRequest::default()
                    };
                    if ipc.connect(&req, Duration::from_secs(30)).await.is_ok() {
                        let _ = tokio::signal::ctrl_c().await;
                        let _ = ipc.disconnect(Duration::from_secs(15)).await;
                    }
                }
                return;
            }
            if let Ok(h2_cfg) = ClientConfig::from_url(&profile.uri) {
                let mode = TransportMode::parse(&profile.transport).unwrap_or_default();
                let tcfg = TransportConfig {
                    mode,
                    h2: h2_cfg,
                    ..TransportConfig::default()
                };
                if let Ok(dialer) = build_transport_dialer(tcfg) {
                    let listen = if socks_listen.is_empty() {
                        "127.0.0.1:1080".to_string()
                    } else {
                        socks_listen
                    };
                    if let Ok(listener) = tokio::net::TcpListener::bind(&listen).await {
                        let _ = serve_socks5(
                            listener,
                            dialer,
                            Socks5Config {
                                debug: profile.debug,
                                ..Socks5Config::default()
                            },
                        )
                        .await;
                    }
                }
            }
        });
        ExitCode::SUCCESS
    }
}
