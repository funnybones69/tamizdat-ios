//! Native Linux `/dev/net/tun` L3 adapter (`IFF_TUN | IFF_NO_PI`) with
//! 20-attempt `EBUSY` retry matching Go `internal/tunengine/engine_linux.go`.

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::unix::AsyncFd;
use tokio::sync::watch;

use super::options::TunDevice;

const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

/// Linux kernel TUN device backed by `/dev/net/tun` and `AsyncFd`.
pub struct LinuxTunDevice {
    fd: AsyncFd<File>,
    name: String,
    mtu: usize,
    closed: AtomicBool,
    close_tx: watch::Sender<bool>,
}

impl LinuxTunDevice {
    /// Open or attach to a named Linux TUN interface, retrying up to 20 times
    /// (100ms apart) on transient `EBUSY` (OpenWrt SIGHUP rebuild parity).
    pub fn open(name: &str, mtu: usize) -> io::Result<Self> {
        if mtu == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MTU must be > 0",
            ));
        }
        let mut last_err = None;
        for attempt in 1..=20 {
            match open_once(name, mtu) {
                Ok(dev) => return Ok(dev),
                Err(err) => {
                    let is_busy = err.raw_os_error() == Some(libc::EBUSY)
                        || err
                            .to_string()
                            .to_ascii_lowercase()
                            .contains("device or resource busy");
                    if !is_busy || attempt == 20 {
                        return Err(io::Error::new(
                            err.kind(),
                            format!("open tun device {name:?}: {err}"),
                        ));
                    }
                    last_err = Some(err);
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("open tun device failed")))
    }
}

fn open_once(name: &str, mtu: usize) -> io::Result<LinuxTunDevice> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;

    let mut req = IfReq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0; 22],
    };
    if !name.is_empty() {
        let c_name = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TUN name contains NUL"))?;
        let bytes = c_name.as_bytes_with_nul();
        if bytes.len() > libc::IFNAMSIZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("TUN name {name:?} exceeds IFNAMSIZ"),
            ));
        }
        for (dst, &b) in req.ifr_name.iter_mut().zip(bytes.iter()) {
            *dst = b as libc::c_char;
        }
    }

    let raw_fd: RawFd = file.as_raw_fd();
    // SAFETY: valid open `/dev/net/tun` fd and initialized `IfReq` struct.
    let rc = unsafe { libc::ioctl(raw_fd, TUNSETIFF as _, &mut req) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    // Set non-blocking mode for tokio AsyncFd.
    // SAFETY: standard fcntl F_GETFL/F_SETFL on owned fd.
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let actual_name = {
        let nul = req
            .ifr_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(req.ifr_name.len());
        let bytes: Vec<u8> = req.ifr_name[..nul].iter().map(|&c| c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };

    // SAFETY: `file` is exclusively owned, opened on `/dev/net/tun` with O_NONBLOCK,
    // and its fd remains valid for the entire lifetime of the returned `AsyncFd`.
    let fd = unsafe { AsyncFd::register(file) }?;
    let (close_tx, _close_rx) = watch::channel(false);
    Ok(LinuxTunDevice {
        fd,
        name: actual_name,
        mtu,
        closed: AtomicBool::new(false),
        close_tx,
    })
}

async fn wait_tun_close(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[async_trait]
impl TunDevice for LinuxTunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "tun"
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut close_rx = self.close_tx.subscribe();
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN closed"));
            }
            let mut guard = tokio::select! {
                biased;
                _ = wait_tun_close(&mut close_rx) => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN closed"));
                }
                res = self.fd.readable() => res?,
            };
            match guard.try_io(|inner| (&*inner.get_ref()).read(buf)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    async fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        let mut close_rx = self.close_tx.subscribe();
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN closed"));
            }
            let mut guard = tokio::select! {
                biased;
                _ = wait_tun_close(&mut close_rx) => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN closed"));
                }
                res = self.fd.writable() => res?,
            };
            match guard.try_io(|inner| (&*inner.get_ref()).write(pkt)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.close_tx.send(true);
    }
}
