//! App Group log file sink and bounded in-memory log ring for iOS.
//!
//! Mirrors Go `socksstub.go` logging semantics:
//! - Appends formatted lines (`HH:MM:SS.mmm <msg>`) to the App Group container
//!   file (e.g. `extension-log.txt`) without per-line `fsync` (avoiding IPA-A8
//!   data-path stalls under heavy throughput).
//! - Retains the latest [`LOG_RING_CAP`] lines in memory for diagnostics.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;

const LOG_RING_CAP: usize = 500;

struct LogState {
    file: Option<File>,
    ring: VecDeque<String>,
}

impl LogState {
    fn new() -> Self {
        Self {
            file: None,
            ring: VecDeque::with_capacity(LOG_RING_CAP),
        }
    }
}

static LOG_STATE: OnceLock<Mutex<LogState>> = OnceLock::new();
static VERBOSE_FLOW_LOGS: AtomicBool = AtomicBool::new(false);

fn state() -> &'static Mutex<LogState> {
    LOG_STATE.get_or_init(|| Mutex::new(LogState::new()))
}

/// Attaches an append-only log file (or detaches when `path` is empty).
pub fn set_log_file(path: &str) -> io::Result<()> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        state().lock().file = None;
        return Ok(());
    }
    let file = OpenOptions::new().create(true).append(true).open(trimmed)?;
    state().lock().file = Some(file);
    Ok(())
}

/// Toggles high-volume per-flow diagnostic log emission (default: `false`).
pub fn set_verbose_flow_logs(enabled: bool) {
    VERBOSE_FLOW_LOGS.store(enabled, Ordering::Relaxed);
    append_log(if enabled {
        "info: verbose per-flow logs = ON"
    } else {
        "info: verbose per-flow logs = OFF (errors+heartbeat only)"
    });
}

/// Returns whether verbose per-flow logging is currently enabled.
pub fn verbose_flow_logs() -> bool {
    VERBOSE_FLOW_LOGS.load(Ordering::Relaxed)
}

/// Appends one line to the ring buffer and attached App Group log file.
pub fn append_log(msg: &str) {
    let trimmed = msg.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return;
    }
    let line = format!("{} {trimmed}", format_local_hms_millis());
    let mut g = state().lock();
    if g.ring.len() >= LOG_RING_CAP {
        g.ring.pop_front();
    }
    g.ring.push_back(line.clone());
    if let Some(file) = g.file.as_mut() {
        let _ = writeln!(file, "{line}");
    }
}

/// Appends a per-flow log line only when [`verbose_flow_logs`] is enabled.
pub fn append_flow_log(msg: &str) {
    if verbose_flow_logs() {
        append_log(msg);
    }
}

/// Returns a snapshot of buffered log lines (for diagnostics and tests).
#[cfg(test)]
pub fn snapshot_logs() -> Vec<String> {
    state().lock().ring.iter().cloned().collect()
}

fn format_local_hms_millis() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let millis = dur.subsec_millis();
    #[cfg(unix)]
    {
        let secs = dur.as_secs() as libc::time_t;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        let res = unsafe { libc::localtime_r(&secs, &mut tm) };
        if !res.is_null() {
            return format!(
                "{:02}:{:02}:{:02}.{millis:03}",
                tm.tm_hour, tm.tm_min, tm.tm_sec
            );
        }
    }
    let total_secs = dur.as_secs() % 86_400;
    let hours = total_secs / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    format!("{hours:02}:{mins:02}:{secs:02}.{millis:03}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_file_appends_lines_and_detaches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("extension-log.txt");
        set_log_file(log_path.to_str().unwrap()).expect("set_log_file");
        append_log("info: ios core booted");
        set_log_file("").expect("detach");
        append_log("info: after detach");

        let body = std::fs::read_to_string(&log_path).expect("read log");
        assert!(body.contains("info: ios core booted"));
        assert!(!body.contains("info: after detach"));
    }
}
