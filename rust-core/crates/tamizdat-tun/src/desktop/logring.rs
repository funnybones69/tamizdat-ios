//! Bounded in-memory log ring buffer with live subscribers and size-based log
//! rotator matching Go `cmd/tamizdat-tray/{logring.go,logrotate.go}`.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use time::OffsetDateTime;
use tokio::sync::broadcast;

pub const TRAY_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const TRAY_LOG_MAX_BACKUPS: usize = 0;

/// Size-bounded rotating log file writer matching Go `rotatingLogWriter`.
pub struct RotatingLogWriter {
    path: PathBuf,
    max_bytes: u64,
    max_backups: usize,
    file: Option<File>,
    size: u64,
}

impl RotatingLogWriter {
    pub fn open(path: impl AsRef<Path>, max_bytes: u64, max_backups: usize) -> io::Result<Self> {
        let max_bytes = if max_bytes == 0 {
            TRAY_LOG_MAX_BYTES
        } else {
            max_bytes
        };
        let mut w = Self {
            path: path.as_ref().to_path_buf(),
            max_bytes,
            max_backups,
            file: None,
            size: 0,
        };
        w.open_append()?;
        Ok(w)
    }

    pub fn write_str(&mut self, s: &str) -> io::Result<usize> {
        if self.file.is_none() {
            self.open_append()?;
        }
        if self.size.saturating_add(s.len() as u64) > self.max_bytes && self.size > 0 {
            self.rotate()?;
        }
        let file = self.file.as_mut().expect("opened");
        file.write_all(s.as_bytes())?;
        self.size += s.len() as u64;
        Ok(s.len())
    }

    fn open_append(&mut self) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let size = file.metadata()?.len();
        self.file = Some(file);
        self.size = size;
        if self.size > self.max_bytes {
            self.rotate()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.take();
        if self.max_backups > 0 {
            let _ = fs::remove_file(self.backup_path(self.max_backups));
            for i in (1..self.max_backups).rev() {
                let _ = fs::rename(self.backup_path(i), self.backup_path(i + 1));
            }
            let _ = fs::rename(&self.path, self.backup_path(1));
        } else {
            let _ = fs::remove_file(&self.path);
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&self.path)?;
        self.file = Some(file);
        self.size = 0;
        Ok(())
    }

    fn backup_path(&self, n: usize) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(format!(".{n}"));
        PathBuf::from(os)
    }
}

/// Bounded in-memory log ring buffer with broadcast subscribers and optional
/// rotating backing file.
pub struct LogRing {
    cap: usize,
    inner: Mutex<LogRingInner>,
    tx: broadcast::Sender<String>,
}

struct LogRingInner {
    lines: VecDeque<String>,
    file: Option<RotatingLogWriter>,
}

impl LogRing {
    pub fn new(capacity: usize) -> Self {
        let cap = if capacity == 0 { 1000 } else { capacity };
        let (tx, _) = broadcast::channel(256);
        Self {
            cap,
            inner: Mutex::new(LogRingInner {
                lines: VecDeque::with_capacity(cap),
                file: None,
            }),
            tx,
        }
    }

    pub fn set_file(&self, writer: Option<RotatingLogWriter>) {
        self.inner.lock().file = writer;
    }

    pub fn log_line(&self, msg: &str) -> String {
        let now = OffsetDateTime::now_utc();
        let line = format!(
            "[{:02}:{:02}:{:02}] {}",
            now.hour(),
            now.minute(),
            now.second(),
            msg
        );
        {
            let mut st = self.inner.lock();
            if st.lines.len() >= self.cap {
                st.lines.pop_front();
            }
            st.lines.push_back(line.clone());
            if let Some(f) = st.file.as_mut() {
                let _ = f.write_str(&format!("{line}\r\n"));
            }
        }
        let _ = self.tx.send(line.clone());
        line
    }

    pub fn snapshot(&self) -> String {
        let st = self.inner.lock();
        if st.lines.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        for l in &st.lines {
            out.push_str(l);
            out.push_str("\r\n");
        }
        out
    }

    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.tx.subscribe()
    }
}
