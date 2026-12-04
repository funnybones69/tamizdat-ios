//! C-ABI FFI surface for `TamizdatCore.xcframework` (iOS & macOS).
//!
//! Replaces BOTH `SamizdatClient.xcframework` (Go) and `HevSocks5Tunnel.xcframework`
//! (C/lwIP) with a single panic-safe Rust static library exporting the symbols
//! declared in `include/TamizdatCore.h`.

pub mod config;
pub mod logging;
pub mod ping;
pub mod probe;
pub mod runtime;
pub mod upstream;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

pub use runtime::TamizdatCallbacks;

use crate::config::validate_config_blob;
use crate::logging::{append_log, set_log_file, set_verbose_flow_logs};
use crate::runtime::global_runtime;

const IOS_CORE_VERSION: &str = concat!("tamizdat-rs-ios/", env!("CARGO_PKG_VERSION"));

fn into_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => {
            // Strip any embedded NUL defensively so we never panic across FFI.
            CString::new("ffi string error")
                .expect("static valid CString")
                .into_raw()
        }
    }
}

unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> &'a str {
    if ptr.is_null() {
        return "";
    }
    CStr::from_ptr(ptr).to_str().unwrap_or("")
}

// ---------------------------------------------------------------------------
// Memory management
// ---------------------------------------------------------------------------

/// Frees a C string previously returned by any `tamizdat_ios_*` function.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously allocated by this crate via `CString::into_raw`.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_free_string(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            drop(CString::from_raw(ptr));
        }
    }));
}

// ---------------------------------------------------------------------------
// Version, config validation & error reporting
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn tamizdat_ios_version() -> *mut c_char {
    catch_unwind(|| into_c_string(IOS_CORE_VERSION.to_string()))
        .unwrap_or_else(|_| into_c_string(String::new()))
}

/// Validates a `tamizdat://` or `samizdat://` URL / multiline blob.
/// Returns `""` on success or an error description string (caller frees).
///
/// # Safety
/// `url` must be NULL or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_parse_config_error(url: *const c_char) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let raw = cstr_to_str(url);
        match validate_config_blob(raw) {
            Ok(()) => into_c_string(String::new()),
            Err(e) => into_c_string(e),
        }
    }))
    .unwrap_or_else(|_| into_c_string("panic in parse_config_error".to_string()))
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_last_error() -> *mut c_char {
    catch_unwind(|| into_c_string(global_runtime().last_error()))
        .unwrap_or_else(|_| into_c_string(String::new()))
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

/// Attaches (or detaches when NULL/`""`) the App Group log file.
///
/// # Safety
/// `path` must be NULL or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_set_log_file(path: *const c_char) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let p = cstr_to_str(path);
        match set_log_file(p) {
            Ok(()) => 0,
            Err(e) => {
                global_runtime().set_last_error(format!("set_log_file: {e}"));
                -1
            }
        }
    }))
    .unwrap_or(-1)
}

/// Appends one line to the ring buffer and attached App Group log file.
///
/// # Safety
/// `msg` must be NULL or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_add_log(msg: *const c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let s = cstr_to_str(msg);
        append_log(s);
    }));
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_set_verbose_flow_logs(enabled: bool) {
    let _ = catch_unwind(|| set_verbose_flow_logs(enabled));
}

// ---------------------------------------------------------------------------
// Tunnel lifecycle
// ---------------------------------------------------------------------------

/// Starts the full Rust tunnel (`smoltcp` + H2/VKS + ping prober).
///
/// # Safety
/// `config_json` must be NULL or a valid NUL-terminated UTF-8 C string.
/// `callbacks` may be NULL or point to a valid [`TamizdatCallbacks`] struct.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_start_tunnel(
    utun_fd: i32,
    mtu: u32,
    config_json: *const c_char,
    callbacks: *const TamizdatCallbacks,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let cfg = cstr_to_str(config_json);
        let cb = if callbacks.is_null() {
            None
        } else {
            Some(*callbacks)
        };
        let rt = global_runtime();
        match rt.start_tunnel(utun_fd, mtu, cfg, cb) {
            Ok(()) => 0,
            Err(e) => {
                rt.set_last_error(e);
                -1
            }
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_stop_tunnel() {
    let _ = catch_unwind(|| global_runtime().stop_tunnel());
}

/// Injects one raw L3 IPv4/IPv6 packet when running in callback mode (`utun_fd < 0`).
///
/// # Safety
/// When `len > 0`, `data` must point to at least `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_inject_packet(data: *const u8, len: usize) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if data.is_null() || len == 0 {
            return -1;
        }
        let slice = std::slice::from_raw_parts(data, len);
        match global_runtime().inject_packet(slice) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Live-rebuilds the upstream client without tearing down the TUN / `smoltcp` stack.
///
/// # Safety
/// `config_json` must be NULL or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_rewire(config_json: *const c_char) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let cfg = cstr_to_str(config_json);
        let rt = global_runtime();
        match rt.rewire(cfg) {
            Ok(()) => 0,
            Err(e) => {
                rt.set_last_error(e);
                -1
            }
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_close_all_flows() -> i32 {
    catch_unwind(|| global_runtime().close_all_flows()).unwrap_or(0)
}

/// Switches upstream carrier mode (`"main"` or `"vks"`).
///
/// # Safety
/// `mode` must be NULL or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_set_upstream_mode(mode: *const c_char) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let m = cstr_to_str(mode);
        let rt = global_runtime();
        match rt.set_upstream_mode(m) {
            Ok(()) => 0,
            Err(e) => {
                rt.set_last_error(e);
                -1
            }
        }
    }))
    .unwrap_or(-1)
}

// ---------------------------------------------------------------------------
// Ping prober & runtime telemetry
// ---------------------------------------------------------------------------

/// Sets the HTTP HEAD ping probe URL (empty/NULL resets to default).
///
/// # Safety
/// `url` must be NULL or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_set_ping_url(url: *const c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let u = cstr_to_str(url);
        global_runtime().set_ping_url(u);
    }));
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_note_foreground_poll() {
    let _ = catch_unwind(|| global_runtime().note_foreground_poll());
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_ping_now() -> *mut c_char {
    catch_unwind(|| into_c_string(global_runtime().ping_now_json()))
        .unwrap_or_else(|_| into_c_string("{}".to_string()))
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_ping_snapshot_json() -> *mut c_char {
    catch_unwind(|| into_c_string(global_runtime().ping_snapshot_json()))
        .unwrap_or_else(|_| into_c_string("{}".to_string()))
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_get_stats_json() -> *mut c_char {
    catch_unwind(|| into_c_string(global_runtime().stats_json()))
        .unwrap_or_else(|_| into_c_string("{}".to_string()))
}

// ---------------------------------------------------------------------------
// VKS controls
// ---------------------------------------------------------------------------

/// Arms/re-arms native VKS room transport.
///
/// # Safety
/// All string pointers must be NULL or valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_start_vks_native(
    specs: *const c_char,
    short_id_hex: *const c_char,
    wake_dns: *const c_char,
    wake_zone: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        into_c_string(global_runtime().start_vks_native(
            cstr_to_str(specs),
            cstr_to_str(short_id_hex),
            cstr_to_str(wake_dns),
            cstr_to_str(wake_zone),
        ))
    }))
    .unwrap_or_else(|_| {
        into_c_string(r#"{"status":"error","error":"panic in start_vks_native"}"#.to_string())
    })
}

/// Starts legacy OLC VKS failover ladder.
///
/// # Safety
/// All string pointers must be NULL or valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_start_vks_olc(
    specs: *const c_char,
    short_id_hex: *const c_char,
    wake_dns: *const c_char,
    wake_zone: *const c_char,
    listen_port: u16,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        into_c_string(global_runtime().start_vks_olc(
            cstr_to_str(specs),
            cstr_to_str(short_id_hex),
            cstr_to_str(wake_dns),
            cstr_to_str(wake_zone),
            listen_port,
        ))
    }))
    .unwrap_or_else(|_| {
        into_c_string(r#"{"status":"error","error":"panic in start_vks_olc"}"#.to_string())
    })
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_stop_vks() -> *mut c_char {
    catch_unwind(|| into_c_string(global_runtime().stop_vks()))
        .unwrap_or_else(|_| into_c_string(r#"{"status":"stopped"}"#.to_string()))
}

/// Uploads WebView-captured provider cookies through the active carrier.
///
/// # Safety
/// `provider` and `cookie_header` must be NULL or valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_upload_vks_creds(
    provider: *const c_char,
    cookie_header: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        into_c_string(
            global_runtime().upload_vks_creds(cstr_to_str(provider), cstr_to_str(cookie_header)),
        )
    }))
    .unwrap_or_else(|_| into_c_string("panic in upload_vks_creds".to_string()))
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_vks_login_required() -> *mut c_char {
    catch_unwind(|| into_c_string(global_runtime().vks_login_required()))
        .unwrap_or_else(|_| into_c_string(String::new()))
}

#[no_mangle]
pub extern "C" fn tamizdat_ios_shutdown_vks_sessions() {
    let _ = catch_unwind(|| global_runtime().shutdown_vks_sessions());
}

// ---------------------------------------------------------------------------
// Direct / Whitelist probing
// ---------------------------------------------------------------------------

/// Direct out-of-tunnel HTTP/HTTPS probe.
///
/// # Safety
/// `url` must be NULL or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_probe_direct(
    url: *const c_char,
    timeout_ms: u32,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        into_c_string(global_runtime().probe_direct_json(cstr_to_str(url), timeout_ms))
    }))
    .unwrap_or_else(|_| {
        into_c_string(r#"{"ok":false,"error":"panic in probe_direct"}"#.to_string())
    })
}

/// Comparative domestic-vs-foreign whitelist probe cycle.
///
/// # Safety
/// `config_json` must be NULL or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn tamizdat_ios_run_whitelist_probe_json(
    config_json: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        into_c_string(global_runtime().run_whitelist_probe_json(cstr_to_str(config_json)))
    }))
    .unwrap_or_else(|_| {
        into_c_string(r#"{"ok":false,"classification":"error","error":"panic"}"#.to_string())
    })
}
