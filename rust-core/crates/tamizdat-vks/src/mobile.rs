//! Mobile runtime & C-ABI FFI surface for iOS Network Extension / Android bindings
//! (`internal/vks/mobile/mobile.go`).

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::watch;

use crate::client::ClientConfig;
use crate::ladder::{parse_specs, run_ladder};

#[derive(Default)]
struct RuntimeState {
    stop_tx: Option<watch::Sender<bool>>,
    running: bool,
    socks: String,
    last_err: String,
}

/// Scalar-argument VKS ladder runtime suitable for mobile extensions and C FFI.
pub struct Runtime {
    state: Arc<Mutex<RuntimeState>>,
    rt: Mutex<Option<tokio::runtime::Runtime>>,
}

impl Runtime {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(RuntimeState::default())),
            rt: Mutex::new(None),
        }
    }

    /// Launches the VKS failover ladder asynchronously.
    pub fn start(
        &self,
        specs: &str,
        key_hex: &str,
        short_id_hex: &str,
        listen_addr: &str,
    ) -> anyhow::Result<()> {
        {
            let g = self.state.lock();
            if g.running {
                return Ok(());
            }
        }
        let mut cfgs = parse_specs(specs)?;
        let ladder: Vec<ClientConfig> = cfgs
            .drain(..)
            .map(|mut c| {
                c.key_hex = key_hex.to_owned();
                ClientConfig {
                    config: c,
                    short_id_hex: short_id_hex.to_owned(),
                    listen_addr: listen_addr.to_owned(),
                    ..Default::default()
                }
            })
            .collect();

        let (stop_tx, stop_rx) = watch::channel(false);
        {
            let mut g = self.state.lock();
            g.stop_tx = Some(stop_tx);
            g.running = true;
            g.socks = listen_addr.to_owned();
            g.last_err.clear();
        }

        let state = Arc::clone(&self.state);
        let fut = async move {
            let res = run_ladder(ladder, Duration::from_secs(2), 0, stop_rx.clone()).await;
            let mut g = state.lock();
            g.running = false;
            if let Err(e) = res {
                if !*stop_rx.borrow() {
                    g.last_err = e.to_string();
                }
            }
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(fut);
        } else {
            let mut rt_slot = self.rt.lock();
            let rt = rt_slot.get_or_insert_with(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .worker_threads(2)
                    .build()
                    .expect("tokio runtime")
            });
            rt.spawn(fut);
        }
        Ok(())
    }

    pub fn stop(&self) {
        let mut g = self.state.lock();
        if let Some(tx) = g.stop_tx.take() {
            let _ = tx.send(true);
        }
        g.running = false;
    }

    pub fn state(&self) -> String {
        let g = self.state.lock();
        if g.running {
            return format!("running {}", g.socks);
        }
        if !g.last_err.is_empty() {
            return format!("error {}", g.last_err);
        }
        "stopped".to_owned()
    }

    pub fn is_running(&self) -> bool {
        self.state.lock().running
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------
// C-ABI FFI Exports (iOS Network Extension / Android JNI)
// ---------------------------------------------------------------------------

unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> &'a str {
    if ptr.is_null() {
        return "";
    }
    CStr::from_ptr(ptr).to_str().unwrap_or("")
}

/// Allocates an idle [`Runtime`] handle. Caller must release with [`vks_runtime_free`].
#[no_mangle]
pub extern "C" fn vks_runtime_new() -> *mut Runtime {
    Box::into_raw(Box::new(Runtime::new()))
}

/// Starts the VKS ladder. Returns `0` on success, `-1` on invalid arguments/error.
///
/// # Safety
/// `rt` must be a valid pointer returned by [`vks_runtime_new`], and string pointers must be
/// valid null-terminated UTF-8 C strings (or null).
#[no_mangle]
pub unsafe extern "C" fn vks_runtime_start(
    rt: *mut Runtime,
    specs: *const c_char,
    key_hex: *const c_char,
    short_id_hex: *const c_char,
    listen_addr: *const c_char,
) -> i32 {
    let Some(runtime) = rt.as_ref() else {
        return -1;
    };
    let res = runtime.start(
        cstr_to_str(specs),
        cstr_to_str(key_hex),
        cstr_to_str(short_id_hex),
        cstr_to_str(listen_addr),
    );
    if res.is_ok() {
        0
    } else {
        -1
    }
}

/// Stops the running VKS ladder.
///
/// # Safety
/// `rt` must be a valid pointer returned by [`vks_runtime_new`] (or null).
#[no_mangle]
pub unsafe extern "C" fn vks_runtime_stop(rt: *mut Runtime) {
    if let Some(runtime) = rt.as_ref() {
        runtime.stop();
    }
}

/// Returns `1` if the runtime is running, `0` otherwise.
///
/// # Safety
/// `rt` must be a valid pointer returned by [`vks_runtime_new`] (or null).
#[no_mangle]
pub unsafe extern "C" fn vks_runtime_is_running(rt: *const Runtime) -> i32 {
    match rt.as_ref() {
        Some(runtime) if runtime.is_running() => 1,
        _ => 0,
    }
}

/// Returns a newly allocated C string describing runtime state (`"running ..."`, `"error ..."`,
/// or `"stopped"`). Caller must free with [`vks_string_free`].
///
/// # Safety
/// `rt` must be a valid pointer returned by [`vks_runtime_new`] (or null).
#[no_mangle]
pub unsafe extern "C" fn vks_runtime_state(rt: *const Runtime) -> *mut c_char {
    let text = rt
        .as_ref()
        .map(Runtime::state)
        .unwrap_or_else(|| "stopped".to_owned());
    CString::new(text)
        .unwrap_or_else(|_| CString::new("stopped").expect("cstring"))
        .into_raw()
}

/// Frees a [`Runtime`] allocated by [`vks_runtime_new`].
///
/// # Safety
/// `rt` must be a pointer returned by [`vks_runtime_new`] (or null) and must not be used after.
#[no_mangle]
pub unsafe extern "C" fn vks_runtime_free(rt: *mut Runtime) {
    if !rt.is_null() {
        drop(Box::from_raw(rt));
    }
}

/// Frees a C string allocated by [`vks_runtime_state`].
///
/// # Safety
/// `s` must be a pointer returned by [`vks_runtime_state`] (or null).
#[no_mangle]
pub unsafe extern "C" fn vks_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}
