//! Size-based rotating append-only log writer — 1:1 port of Go
//! `rotating_writer.go`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use time::OffsetDateTime;

/// Default maximum bytes per active shape-event log file (2 MiB).
pub const DEFAULT_SHAPE_EVENT_LOG_MAX_BYTES: u64 = 2 << 20;
/// Default number of rotated timestamped backups to retain.
pub const DEFAULT_SHAPE_EVENT_LOG_MAX_BACKUPS: usize = 4;

struct Inner {
    file: Option<File>,
    size: u64,
}

/// Thread-safe append-only log file rotating when the next write would exceed
/// `max_bytes`. Setting `max_bytes == 0` disables rotation.
pub struct RotatingWriter {
    path: PathBuf,
    max_bytes: u64,
    max_backups: usize,
    inner: Mutex<Inner>,
}

impl RotatingWriter {
    /// Open or create `path` for appending, adopting any existing size toward
    /// the rotation budget.
    pub fn open(path: impl Into<PathBuf>, max_bytes: u64, max_backups: usize) -> io::Result<Self> {
        let path = path.into();
        let file = open_append(&path)?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            max_bytes,
            max_backups,
            inner: Mutex::new(Inner {
                file: Some(file),
                size,
            }),
        })
    }

    pub fn write_bytes(&self, p: &[u8]) -> io::Result<usize> {
        let mut inner = self.inner.lock().unwrap();
        if self.max_bytes > 0
            && inner.size > 0
            && inner.file.is_some()
            && inner.size.saturating_add(p.len() as u64) > self.max_bytes
        {
            let _ = self.rotate_locked(&mut inner);
        }
        let Some(file) = inner.file.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "rotating writer closed",
            ));
        };
        let n = file.write(p)?;
        inner.size = inner.size.saturating_add(n as u64);
        Ok(n)
    }

    pub fn write_str(&self, s: &str) -> io::Result<usize> {
        self.write_bytes(s.as_bytes())
    }

    pub fn close(&self) -> io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(mut file) = inner.file.take() {
            file.flush()?;
        }
        Ok(())
    }

    fn rotate_locked(&self, inner: &mut Inner) -> io::Result<()> {
        if let Some(mut f) = inner.file.take() {
            let _ = f.flush();
        }
        let backup = backup_path(&self.path, OffsetDateTime::now_utc());
        if let Err(err) = fs::rename(&self.path, &backup) {
            let reopened = open_append(&self.path)?;
            inner.size = reopened.metadata().map(|m| m.len()).unwrap_or(0);
            inner.file = Some(reopened);
            return Err(err);
        }
        prune_backups(&self.path, self.max_backups);
        let fresh = open_append(&self.path)?;
        inner.file = Some(fresh);
        inner.size = 0;
        Ok(())
    }
}

impl Write for &RotatingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(file) = inner.file.as_mut() {
            file.flush()?;
        }
        Ok(())
    }
}

fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

fn split_log_name(path: &Path) -> (PathBuf, String, String) {
    let dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("log")
        .to_string();
    match base.rfind('.') {
        Some(dot) if dot > 0 => (dir, base[..dot].to_string(), base[dot..].to_string()),
        _ => (dir, base, String::new()),
    }
}

fn backup_path(path: &Path, t: OffsetDateTime) -> PathBuf {
    let (dir, stem, ext) = split_log_name(path);
    let stamp = format!(
        "{:04}-{:02}-{:02}T{:02}-{:02}-{:02}.{:03}",
        t.year(),
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    );
    let cand = dir.join(format!("{stem}-{stamp}{ext}"));
    if cand.exists() {
        dir.join(format!("{stem}-{stamp}-{:09}{ext}", t.nanosecond()))
    } else {
        cand
    }
}

fn prune_backups(path: &Path, max_backups: usize) {
    let (dir, stem, ext) = split_log_name(path);
    let prefix = format!("{stem}-");
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let mut matches: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(&ext))
        })
        .collect();
    matches.sort();
    while matches.len() > max_backups {
        let oldest = matches.remove(0);
        let _ = fs::remove_file(oldest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_and_prunes_oldest_backups() {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("shape.log");
        let w = RotatingWriter::open(&active, 32, 2).unwrap();

        for i in 0..6 {
            w.write_str(&format!("event-line-{i:02}-0123456789\n"))
                .unwrap();
        }
        w.close().unwrap();

        let backups: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("shape-"))
            .collect();
        assert!(
            backups.len() <= 2,
            "expected at most 2 backups, found {}",
            backups.len()
        );
        assert!(active.exists());
    }
}
