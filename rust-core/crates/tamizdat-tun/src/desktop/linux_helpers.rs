//! Shared Linux `tamizdat-tun-linux` helpers: `SO_MARK` parsing/socket option,
//! RAII PID file guard, and Go-style duration parser.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Parse decimal or `0x`-prefixed hex `SO_MARK` flag value.
pub fn parse_so_mark(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if s.is_empty() || s == "0" {
        return Ok(0);
    }
    if let Some(hex_part) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex_part, 16).map_err(|e| format!("invalid hex so-mark {s:?}: {e}"))
    } else {
        s.parse::<u32>()
            .map_err(|e| format!("invalid decimal so-mark {s:?}: {e}"))
    }
}

/// Apply Linux `SO_MARK` on an open socket file descriptor.
#[cfg(target_os = "linux")]
pub fn apply_so_mark_fd(fd: std::os::unix::io::RawFd, mark: u32) -> io::Result<()> {
    if mark == 0 {
        return Ok(());
    }
    let val: libc::c_int = mark as libc::c_int;
    // SAFETY: valid socket fd and pointer to c_int for SO_MARK.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Write PID file (`<pid>\n`) and return RAII guard that deletes it only if
/// contents still match our own PID.
pub struct PidFileGuard {
    path: PathBuf,
    pid: u32,
}

impl PidFileGuard {
    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let pid = std::process::id();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(&path, format!("{pid}\n"))?;
        Ok(Self { path, pid })
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if let Ok(contents) = fs::read_to_string(&self.path) {
            if contents.trim() == self.pid.to_string() {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

/// Parse Go-style duration strings (`3s`, `500ms`, `5m`, `1h`, `0`, `-1ms`).
pub fn parse_go_duration(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() || s == "0" {
        return Ok(Duration::ZERO);
    }
    if s.starts_with('-') {
        return Err(format!("negative duration {s:?}"));
    }
    if let Some(v) = s.strip_suffix("ms") {
        let n: u64 = v.parse().map_err(|_| format!("invalid duration {s:?}"))?;
        return Ok(Duration::from_millis(n));
    }
    if let Some(v) = s.strip_suffix("us").or_else(|| s.strip_suffix("µs")) {
        let n: u64 = v.parse().map_err(|_| format!("invalid duration {s:?}"))?;
        return Ok(Duration::from_micros(n));
    }
    if let Some(v) = s.strip_suffix("ns") {
        let n: u64 = v.parse().map_err(|_| format!("invalid duration {s:?}"))?;
        return Ok(Duration::from_nanos(n));
    }
    if let Some(v) = s.strip_suffix('s') {
        let n: u64 = v.parse().map_err(|_| format!("invalid duration {s:?}"))?;
        return Ok(Duration::from_secs(n));
    }
    if let Some(v) = s.strip_suffix('m') {
        let n: u64 = v.parse().map_err(|_| format!("invalid duration {s:?}"))?;
        return Ok(Duration::from_secs(n * 60));
    }
    if let Some(v) = s.strip_suffix('h') {
        let n: u64 = v.parse().map_err(|_| format!("invalid duration {s:?}"))?;
        return Ok(Duration::from_secs(n * 3600));
    }
    Err(format!("unsupported duration unit in {s:?}"))
}
