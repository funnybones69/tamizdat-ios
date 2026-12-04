//! `tamizdat-windows-gui` — Native Win32 desktop GUI controller talking to
//! `tamizdat-svc` over Named Pipe IPC (or launching `tamizdat-tun-windows` in
//! `--legacy` mode).
//!
//! 1:1 port of Go `cmd/tamizdat-windows-gui/main.go`. Compiles cleanly on
//! non-Windows targets for cross-platform workspace checks.

use std::process::ExitCode;

use clap::Parser;
use tamizdat_core::cli_args::normalize_os_args;

#[derive(Debug, Parser)]
#[command(name = "tamizdat-windows-gui", about = "Tamizdat Windows GUI")]
struct Args {
    #[arg(long = "legacy", default_value_t = false)]
    legacy: bool,
    #[arg(long = "uri", default_value = "")]
    uri: String,
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    let _ = Args::parse_from(normalize_os_args(std::env::args_os()));
    eprintln!(
        "tamizdat-windows-gui is Windows-only (current platform: {})",
        std::env::consts::OS
    );
    ExitCode::from(1)
}

#[cfg(windows)]
fn main() -> ExitCode {
    let args = Args::parse_from(normalize_os_args(std::env::args_os()));
    match win_gui::run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tamizdat-windows-gui: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(windows)]
mod win_gui {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use parking_lot::Mutex;
    use tamizdat_tun::svcipc::{dial_pipe, ConnectRequest, PIPE_NAME};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::COLOR_BTNFACE;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, GetWindowTextLengthW,
        GetWindowTextW, LoadCursorW, PostQuitMessage, RegisterClassExW, SetWindowTextW, ShowWindow,
        TranslateMessage, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, ES_AUTOHSCROLL, ES_MULTILINE,
        ES_READONLY, IDC_ARROW, MSG, SW_SHOW, WM_COMMAND, WM_DESTROY, WNDCLASSEXW, WS_BORDER,
        WS_CHILD, WS_OVERLAPPEDWINDOW, WS_VISIBLE, WS_VSCROLL,
    };

    use super::Args;

    const ID_BTN_TOGGLE: usize = 101;
    const ID_EDIT_URI: usize = 102;
    const ID_EDIT_BYPASS: usize = 103;
    const ID_EDIT_LOG: usize = 104;

    const DEFAULT_BYPASS_HOSTS: &[&str] = &[
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
    ];

    static GUI_APP: OnceLock<Arc<GuiState>> = OnceLock::new();

    struct GuiState {
        hwnd_uri: Mutex<HWND>,
        hwnd_bypass: Mutex<HWND>,
        hwnd_status: Mutex<HWND>,
        hwnd_btn: Mutex<HWND>,
        hwnd_log: Mutex<HWND>,
        connected: AtomicBool,
        legacy: bool,
        rt: tokio::runtime::Runtime,
        child: Mutex<Option<std::process::Child>>,
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    unsafe fn get_window_text(hwnd: HWND) -> String {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..copied.max(0) as usize])
    }

    unsafe fn set_window_text(hwnd: HWND, text: &str) {
        let w = to_wide(text);
        SetWindowTextW(hwnd, w.as_ptr());
    }

    impl GuiState {
        fn toggle(&self) {
            if self.connected.load(Ordering::Acquire) {
                self.disconnect();
            } else {
                self.connect();
            }
        }

        fn connect(&self) {
            let (uri, bypass_raw) = unsafe {
                (
                    get_window_text(*self.hwnd_uri.lock()),
                    get_window_text(*self.hwnd_bypass.lock()),
                )
            };
            let uri = uri.trim().to_string();
            if uri.is_empty() {
                unsafe { set_window_text(*self.hwnd_status.lock(), "Enter tamizdat:// URI") };
                return;
            }
            let bypass: Vec<String> = bypass_raw
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();

            self.connected.store(true, Ordering::SeqCst);
            unsafe {
                set_window_text(*self.hwnd_status.lock(), "Connecting...");
                set_window_text(*self.hwnd_btn.lock(), "Disconnect");
            }

            if self.legacy {
                let mut cmd = std::process::Command::new("tamizdat-tun-windows.exe");
                cmd.args(["--config", &uri]);
                if !bypass.is_empty() {
                    cmd.args(["--bypass-routes", &bypass.join(",")]);
                }
                match cmd.spawn() {
                    Ok(child) => {
                        *self.child.lock() = Some(child);
                        unsafe { set_window_text(*self.hwnd_status.lock(), "Connected (legacy)") };
                    }
                    Err(e) => {
                        self.connected.store(false, Ordering::SeqCst);
                        unsafe {
                            set_window_text(*self.hwnd_status.lock(), &format!("Error: {e}"));
                            set_window_text(*self.hwnd_btn.lock(), "Connect");
                        }
                    }
                }
                return;
            }

            let hwnd_status = *self.hwnd_status.lock();
            let hwnd_btn = *self.hwnd_btn.lock();
            let hwnd_log = *self.hwnd_log.lock();
            let res = self.rt.block_on(async move {
                let ipc = dial_pipe(PIPE_NAME, Duration::from_secs(3)).await?;
                let req = ConnectRequest {
                    config_uri: uri,
                    pool_variant: "v1".to_string(),
                    debug: false,
                    bypass_routes: bypass,
                    ..ConnectRequest::default()
                };
                ipc.connect(&req, Duration::from_secs(30)).await
            });
            match res {
                Ok(resp) => unsafe {
                    set_window_text(
                        hwnd_status,
                        &format!("Connected: {} ({})", resp.server_addr, resp.local_tun_ip),
                    );
                    set_window_text(
                        hwnd_log,
                        &format!("[gui] connected via service id={}\r\n", resp.connection_id),
                    );
                },
                Err(e) => {
                    self.connected.store(false, Ordering::SeqCst);
                    unsafe {
                        set_window_text(hwnd_status, &format!("Service error: {e}"));
                        set_window_text(hwnd_btn, "Connect");
                    }
                }
            }
        }

        fn disconnect(&self) {
            self.connected.store(false, Ordering::SeqCst);
            if let Some(mut c) = self.child.lock().take() {
                let _ = c.kill();
            }
            if !self.legacy {
                self.rt.block_on(async {
                    if let Ok(ipc) = dial_pipe(PIPE_NAME, Duration::from_secs(2)).await {
                        let _ = ipc.disconnect(Duration::from_secs(15)).await;
                    }
                });
            }
            unsafe {
                set_window_text(*self.hwnd_status.lock(), "Disconnected");
                set_window_text(*self.hwnd_btn.lock(), "Connect");
            }
        }
    }

    pub fn run(args: &Args) -> io::Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let state = Arc::new(GuiState {
            hwnd_uri: Mutex::new(0),
            hwnd_bypass: Mutex::new(0),
            hwnd_status: Mutex::new(0),
            hwnd_btn: Mutex::new(0),
            hwnd_log: Mutex::new(0),
            connected: AtomicBool::new(false),
            legacy: args.legacy,
            rt,
            child: Mutex::new(None),
        });
        let _ = GUI_APP.set(Arc::clone(&state));

        let class_name = to_wide("TamizdatMainWnd");
        let title = to_wide("Tamizdat — Windows");
        let static_cls = to_wide("STATIC");
        let edit_cls = to_wide("EDIT");
        let button_cls = to_wide("BUTTON");

        // SAFETY: standard Win32 main-thread window lifecycle.
        unsafe {
            let hinst = GetModuleHandleW(ptr::null());
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(gui_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: 0,
                hCursor: LoadCursorW(0, IDC_ARROW),
                hbrBackground: (COLOR_BTNFACE + 1) as _,
                lpszMenuName: ptr::null(),
                lpszClassName: class_name.as_ptr(),
                hIconSm: 0,
            };
            if RegisterClassExW(&wc) == 0 {
                return Err(io::Error::last_os_error());
            }
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                100,
                100,
                820,
                600,
                0,
                0,
                hinst,
                ptr::null(),
            );
            if hwnd == 0 {
                return Err(io::Error::last_os_error());
            }

            let lbl_uri = to_wide("Config URI:");
            CreateWindowExW(
                0,
                static_cls.as_ptr(),
                lbl_uri.as_ptr(),
                WS_CHILD | WS_VISIBLE,
                16,
                16,
                120,
                20,
                hwnd,
                0,
                hinst,
                ptr::null(),
            );

            let uri_init = to_wide(args.uri.trim());
            let hwnd_uri = CreateWindowExW(
                0,
                edit_cls.as_ptr(),
                uri_init.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL as u32,
                16,
                40,
                770,
                26,
                hwnd,
                ID_EDIT_URI as _,
                hinst,
                ptr::null(),
            );
            *state.hwnd_uri.lock() = hwnd_uri;

            let lbl_byp = to_wide("Bypass routes (one host/IP per line):");
            CreateWindowExW(
                0,
                static_cls.as_ptr(),
                lbl_byp.as_ptr(),
                WS_CHILD | WS_VISIBLE,
                16,
                76,
                320,
                20,
                hwnd,
                0,
                hinst,
                ptr::null(),
            );

            let byp_init = to_wide(&DEFAULT_BYPASS_HOSTS.join("\r\n"));
            let hwnd_bypass = CreateWindowExW(
                0,
                edit_cls.as_ptr(),
                byp_init.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE as u32,
                16,
                100,
                770,
                80,
                hwnd,
                ID_EDIT_BYPASS as _,
                hinst,
                ptr::null(),
            );
            *state.hwnd_bypass.lock() = hwnd_bypass;

            let btn_txt = to_wide("Connect");
            let hwnd_btn = CreateWindowExW(
                0,
                button_cls.as_ptr(),
                btn_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON as u32,
                16,
                194,
                150,
                32,
                hwnd,
                ID_BTN_TOGGLE as _,
                hinst,
                ptr::null(),
            );
            *state.hwnd_btn.lock() = hwnd_btn;

            let status_txt = to_wide("Disconnected");
            let hwnd_status = CreateWindowExW(
                0,
                static_cls.as_ptr(),
                status_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE,
                184,
                200,
                600,
                24,
                hwnd,
                0,
                hinst,
                ptr::null(),
            );
            *state.hwnd_status.lock() = hwnd_status;

            let log_init = to_wide("[gui] Tamizdat Windows GUI ready\r\n");
            let hwnd_log = CreateWindowExW(
                0,
                edit_cls.as_ptr(),
                log_init.as_ptr(),
                WS_CHILD
                    | WS_VISIBLE
                    | WS_BORDER
                    | WS_VSCROLL
                    | ES_MULTILINE as u32
                    | ES_READONLY as u32,
                16,
                240,
                770,
                300,
                hwnd,
                ID_EDIT_LOG as _,
                hinst,
                ptr::null(),
            );
            *state.hwnd_log.lock() = hwnd_log;

            ShowWindow(hwnd, SW_SHOW);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        state.disconnect();
        Ok(())
    }

    unsafe extern "system" fn gui_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_COMMAND if (wparam & 0xffff) == ID_BTN_TOGGLE => {
                if let Some(app) = GUI_APP.get() {
                    app.toggle();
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
}
