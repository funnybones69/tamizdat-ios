//! App Group log file sink and bounded in-memory log ring for iOS.
//!
//! Mirrors Go `socksstub.go` logging semantics:
//! - Appends formatted lines (`HH:MM:SS.mmm <msg>`) to the App Group container
//!   file (e.g. `extension-log.txt`) without per-line `fsync` (avoiding IPA-A8
//!   data-path stalls under heavy throughput).
//! - Retains the latest [`LOG_RING_CAP`] lines in memory for diagnostics.

use std::collections::VecDeque;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Once, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tracing::field::{Field, Visit};
use tracing::metadata::LevelFilter;
use tracing::{span, Event, Level, Metadata, Subscriber};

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
static TRACING_INIT: Once = Once::new();

const NOISY_TARGETS: &[&str] = &["h2::codec", "rustls", "webrtc_srtp"];
const INFO_TARGETS: &[&str] = &[
    "tamizdat_vks",
    "tamizdat_client",
    "tamizdat_tun",
    "tamizdat_h2",
    "tamizdat_ios_ffi",
];

fn target_matches(target: &str, prefix: &str) -> bool {
    target == prefix
        || target
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with("::"))
}

fn should_forward_event(level: &Level, target: &str) -> bool {
    if NOISY_TARGETS.iter().any(|p| target_matches(target, p)) {
        return false;
    }
    match *level {
        Level::ERROR | Level::WARN => true,
        Level::INFO => INFO_TARGETS.iter().any(|p| target_matches(target, p)),
        Level::DEBUG | Level::TRACE => false,
    }
}

struct MessageVisitor {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl MessageVisitor {
    fn new() -> Self {
        Self {
            message: None,
            fields: Vec::new(),
        }
    }

    fn finish(self) -> String {
        let mut out = self.message.unwrap_or_default();
        for (k, v) in self.fields {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&k);
            out.push('=');
            out.push_str(&v);
        }
        out
    }
}

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields.push((field.name().to_string(), value.to_string()));
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields.push((field.name().to_string(), value.to_string()));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let formatted = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(formatted);
        } else {
            self.fields.push((field.name().to_string(), formatted));
        }
    }
}

/// Zero-dependency `tracing::Subscriber` that routes Rust crate diagnostics into
/// the iOS App Group log file and in-memory ring via [`append_log`].
pub struct IosLogSubscriber;

impl Subscriber for IosLogSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        should_forward_event(metadata.level(), metadata.target())
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::INFO)
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        if !should_forward_event(meta.level(), meta.target()) {
            return;
        }
        let mut visitor = MessageVisitor::new();
        event.record(&mut visitor);
        let body = visitor.finish();
        if body.is_empty() {
            return;
        }
        let level_prefix = match *meta.level() {
            Level::ERROR => "error",
            Level::WARN => "warn",
            Level::INFO => "info",
            Level::DEBUG => "debug",
            Level::TRACE => "trace",
        };
        append_log(&format!("{level_prefix}: [{}] {body}", meta.target()));
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

/// Installs [`IosLogSubscriber`] as the process-wide global `tracing` default once.
pub fn init_tracing_subscriber() {
    TRACING_INIT.call_once(|| {
        let _ = tracing::subscriber::set_global_default(IosLogSubscriber);
    });
}

fn state() -> &'static Mutex<LogState> {
    LOG_STATE.get_or_init(|| Mutex::new(LogState::new()))
}

/// Attaches an append-only log file (or detaches when `path` is empty).
pub fn set_log_file(path: &str) -> io::Result<()> {
    init_tracing_subscriber();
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

    #[test]
    fn ios_log_subscriber_forwards_warn_and_filters_spam() {
        tracing::subscriber::with_default(IosLogSubscriber, || {
            tracing::warn!(target: "external_crate::net", code = 502, "upstream reset");
            tracing::info!(target: "tamizdat_vks::nativeconn", "room joined ok");
            tracing::info!(target: "unrelated_crate::misc", "should be ignored info");
            tracing::warn!(target: "h2::codec::framed_read", "noisy h2 frame spam");
            tracing::warn!(target: "rustls::conn", "noisy rustls spam");
            tracing::warn!(target: "webrtc_srtp::stream", "srtp duplicated spam");
            tracing::debug!(target: "tamizdat_tun::netstack", "debug ignored");
        });

        let logs = snapshot_logs();
        assert!(
            logs.iter()
                .any(|l| l.contains("warn: [external_crate::net] upstream reset code=502")),
            "expected warn event in append_log ring, got: {logs:?}"
        );
        assert!(
            logs.iter()
                .any(|l| l.contains("info: [tamizdat_vks::nativeconn] room joined ok")),
            "expected tamizdat_vks info event in append_log ring, got: {logs:?}"
        );
        assert!(!logs.iter().any(|l| l.contains("should be ignored info")));
        assert!(!logs.iter().any(|l| l.contains("noisy h2 frame spam")));
        assert!(!logs.iter().any(|l| l.contains("noisy rustls spam")));
        assert!(!logs.iter().any(|l| l.contains("srtp duplicated spam")));
        assert!(!logs.iter().any(|l| l.contains("debug ignored")));
    }
}
