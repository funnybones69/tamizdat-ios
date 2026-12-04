//! Dynamic Windows WinTun L3 adapter (`wintun.dll` loaded at runtime via
//! `LoadLibraryW` / `GetProcAddress` — zero external `.lib` build dependency).

#![cfg(windows)]

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HANDLE, HMODULE, WAIT_OBJECT_0};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use super::options::TunDevice;

const WINTUN_RING_CAPACITY: u32 = 4 * 1024 * 1024;
const ERROR_NO_MORE_ITEMS: u32 = 259;

type WintunAdapterHandle = *mut c_void;
type WintunSessionHandle = *mut c_void;

type FnCreateAdapter =
    unsafe extern "system" fn(*const u16, *const u16, *const u8) -> WintunAdapterHandle;
type FnOpenAdapter = unsafe extern "system" fn(*const u16) -> WintunAdapterHandle;
type FnCloseAdapter = unsafe extern "system" fn(WintunAdapterHandle);
type FnGetAdapterLuid = unsafe extern "system" fn(WintunAdapterHandle, *mut u64);
type FnStartSession = unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle;
type FnEndSession = unsafe extern "system" fn(WintunSessionHandle);
type FnGetReadWaitEvent = unsafe extern "system" fn(WintunSessionHandle) -> HANDLE;
type FnReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *mut u8;
type FnReleaseReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);
type FnAllocateSendPacket = unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8;
type FnSendPacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);

struct WintunApi {
    module: HMODULE,
    create_adapter: FnCreateAdapter,
    open_adapter: FnOpenAdapter,
    close_adapter: FnCloseAdapter,
    get_adapter_luid: FnGetAdapterLuid,
    start_session: FnStartSession,
    end_session: FnEndSession,
    get_read_wait_event: FnGetReadWaitEvent,
    receive_packet: FnReceivePacket,
    release_receive_packet: FnReleaseReceivePacket,
    allocate_send_packet: FnAllocateSendPacket,
    send_packet: FnSendPacket,
}

// SAFETY: Wintun DLL function pointers are process-wide immutable symbols.
unsafe impl Send for WintunApi {}
unsafe impl Sync for WintunApi {}

impl Drop for WintunApi {
    fn drop(&mut self) {
        if self.module != 0 {
            // SAFETY: module handle returned by LoadLibraryW.
            unsafe { FreeLibrary(self.module) };
        }
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

unsafe fn load_sym<T>(module: HMODULE, name: &[u8]) -> io::Result<T> {
    let ptr = GetProcAddress(module, name.as_ptr());
    if ptr.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "missing WinTun export {}",
                String::from_utf8_lossy(name).trim_end_matches('\0')
            ),
        ));
    }
    Ok(std::mem::transmute_copy(&ptr))
}

impl WintunApi {
    fn load(dll_path: Option<&Path>) -> io::Result<Self> {
        let wide = match dll_path {
            Some(p) => to_wide_null(p.as_os_str()),
            None => to_wide_null(OsStr::new("wintun.dll")),
        };
        // SAFETY: NUL-terminated UTF-16 path passed to LoadLibraryW.
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: resolving documented WinTun 0.14 C ABI exports.
        let loaded = unsafe {
            (|| -> io::Result<Self> {
                Ok(Self {
                    module,
                    create_adapter: load_sym(module, b"WintunCreateAdapter\0")?,
                    open_adapter: load_sym(module, b"WintunOpenAdapter\0")?,
                    close_adapter: load_sym(module, b"WintunCloseAdapter\0")?,
                    get_adapter_luid: load_sym(module, b"WintunGetAdapterLUID\0")?,
                    start_session: load_sym(module, b"WintunStartSession\0")?,
                    end_session: load_sym(module, b"WintunEndSession\0")?,
                    get_read_wait_event: load_sym(module, b"WintunGetReadWaitEvent\0")?,
                    receive_packet: load_sym(module, b"WintunReceivePacket\0")?,
                    release_receive_packet: load_sym(module, b"WintunReleaseReceivePacket\0")?,
                    allocate_send_packet: load_sym(module, b"WintunAllocateSendPacket\0")?,
                    send_packet: load_sym(module, b"WintunSendPacket\0")?,
                })
            })()
        };
        if loaded.is_err() {
            // SAFETY: valid module handle.
            unsafe { FreeLibrary(module) };
        }
        loaded
    }
}

struct WintunSessionHandles {
    api: Arc<WintunApi>,
    adapter: WintunAdapterHandle,
    session: WintunSessionHandle,
    luid: u64,
    closed: AtomicBool,
    /// Synchronizes WinTun C API calls (`read` lock for packet I/O, `write` lock
    /// for `WintunEndSession` / `WintunCloseAdapter`) to prevent UAF on close.
    op_lock: RwLock<()>,
}

// SAFETY: WinTun session handles support concurrent send/receive per WinTun docs;
// close/drop synchronizes lifecycle via `closed` + `op_lock`.
unsafe impl Send for WintunSessionHandles {}
unsafe impl Sync for WintunSessionHandles {}

impl WintunSessionHandles {
    fn shutdown(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            let _exclusive = self.op_lock.write();
            // SAFETY: exclusive lock ensures no in-flight WinTun packet API calls.
            unsafe {
                if !self.session.is_null() {
                    (self.api.end_session)(self.session);
                }
                if !self.adapter.is_null() {
                    (self.api.close_adapter)(self.adapter);
                }
            }
        }
    }
}

impl Drop for WintunSessionHandles {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Windows WinTun L3 TUN adapter.
pub struct WindowsTunDevice {
    name: String,
    mtu: usize,
    handles: Arc<WintunSessionHandles>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    send_mu: Mutex<()>,
}

impl WindowsTunDevice {
    /// Open or create a WinTun adapter using `wintun.dll` (next to exe or System32,
    /// or from an explicit path).
    pub fn open(name: &str, mtu: usize, dll_path: Option<&Path>) -> io::Result<Self> {
        if mtu == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MTU must be > 0",
            ));
        }
        let api = Arc::new(WintunApi::load(dll_path)?);
        let name_w = to_wide_null(OsStr::new(name));
        let tunnel_type_w = to_wide_null(OsStr::new("Tamizdat"));

        // SAFETY: NUL-terminated UTF-16 strings passed to WinTun exports.
        let adapter = unsafe {
            let existing = (api.open_adapter)(name_w.as_ptr());
            if !existing.is_null() {
                existing
            } else {
                (api.create_adapter)(name_w.as_ptr(), tunnel_type_w.as_ptr(), ptr::null())
            }
        };
        if adapter.is_null() {
            return Err(io::Error::last_os_error());
        }

        let mut luid = 0u64;
        // SAFETY: valid adapter handle.
        unsafe { (api.get_adapter_luid)(adapter, &mut luid) };

        // SAFETY: valid adapter handle.
        let session = unsafe { (api.start_session)(adapter, WINTUN_RING_CAPACITY) };
        if session.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: adapter handle valid.
            unsafe { (api.close_adapter)(adapter) };
            return Err(err);
        }

        let handles = Arc::new(WintunSessionHandles {
            api,
            adapter,
            session,
            luid,
            closed: AtomicBool::new(false),
            op_lock: RwLock::new(()),
        });

        let (tx, rx) = mpsc::channel::<Vec<u8>>(512);
        let reader_handles = Arc::clone(&handles);
        std::thread::Builder::new()
            .name(format!("wintun-rx-{name}"))
            .spawn(move || wintun_read_loop(reader_handles, tx))
            .map_err(|e| io::Error::other(format!("spawn wintun reader: {e}")))?;

        Ok(Self {
            name: name.to_string(),
            mtu,
            handles,
            rx: tokio::sync::Mutex::new(rx),
            send_mu: Mutex::new(()),
        })
    }

    pub fn luid(&self) -> u64 {
        self.handles.luid
    }
}

fn wintun_read_loop(handles: Arc<WintunSessionHandles>, tx: mpsc::Sender<Vec<u8>>) {
    // SAFETY: valid active session handle.
    let wait_event = unsafe { (handles.api.get_read_wait_event)(handles.session) };
    while !handles.closed.load(Ordering::Acquire) {
        let received = {
            let _io_guard = handles.op_lock.read();
            if handles.closed.load(Ordering::Acquire) {
                break;
            }
            let mut size = 0u32;
            // SAFETY: valid session handle held under shared `op_lock` while `!closed`.
            let pkt_ptr = unsafe { (handles.api.receive_packet)(handles.session, &mut size) };
            if !pkt_ptr.is_null() {
                // SAFETY: WinTun guarantees `size` readable bytes until release.
                let data = unsafe { std::slice::from_raw_parts(pkt_ptr, size as usize).to_vec() };
                // SAFETY: release packet buffer back to WinTun ring.
                unsafe { (handles.api.release_receive_packet)(handles.session, pkt_ptr) };
                Ok(data)
            } else {
                // SAFETY: GetLastError after null return.
                Err(unsafe { GetLastError() })
            }
        };
        match received {
            Ok(data) => {
                if tx.blocking_send(data).is_err() {
                    break;
                }
            }
            Err(code) if code == ERROR_NO_MORE_ITEMS => {
                // SAFETY: WaitForSingleObject on WinTun read wait event with 100ms timeout
                // so shutdown is always observed cleanly (not holding `op_lock`).
                let wait = unsafe { WaitForSingleObject(wait_event, 100) };
                if wait != WAIT_OBJECT_0 && handles.closed.load(Ordering::Acquire) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

#[async_trait]
impl TunDevice for WindowsTunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "wintun"
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rx = self.rx.lock().await;
        let Some(pkt) = rx.recv().await else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wintun session closed",
            ));
        };
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok(n)
    }

    async fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        let _io_guard = self.handles.op_lock.read();
        if self.handles.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wintun session closed",
            ));
        }
        let _guard = self.send_mu.lock();
        if self.handles.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wintun session closed",
            ));
        }
        let len = u32::try_from(pkt.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?;
        // SAFETY: WinTun ring allocation and immediate send under `op_lock` + `send_mu`.
        unsafe {
            let dst = (self.handles.api.allocate_send_packet)(self.handles.session, len);
            if dst.is_null() {
                return Err(io::Error::last_os_error());
            }
            ptr::copy_nonoverlapping(pkt.as_ptr(), dst, pkt.len());
            (self.handles.api.send_packet)(self.handles.session, dst);
        }
        Ok(pkt.len())
    }

    fn close(&self) {
        self.handles.shutdown();
    }
}

/// Verify that `wintun.dll` can be loaded from disk without creating an adapter.
pub fn probe_wintun_dll(dll_path: Option<&Path>) -> io::Result<()> {
    let _api = WintunApi::load(dll_path)?;
    Ok(())
}
