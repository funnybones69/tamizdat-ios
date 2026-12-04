//! Crash-safe disk cache for server-pushed cover-config bundles —
//! port of Go `internal/bundlecache/bundlecache.go` with cross-platform
//! path-traversal-safe filenames (fixing Windows `../` sanitization).

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Cache slot key: `(server_host_without_port, master_short_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub host: String,
    pub short_id: [u8; 8],
}

impl CacheKey {
    pub fn new(host: impl Into<String>, short_id: [u8; 8]) -> Self {
        Self {
            host: host.into(),
            short_id,
        }
    }

    /// Produce a strictly safe single-component filename inside the cache
    /// directory regardless of host characters (`..`, `/`, `\`, `:`, etc.).
    pub fn filename(&self) -> String {
        let trimmed = self.host.trim().to_ascii_lowercase();
        let is_plain_safe = !trimmed.is_empty()
            && !trimmed.contains("..")
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        let host_part = if is_plain_safe {
            trimmed
        } else {
            let mut sanitized = String::with_capacity(trimmed.len().min(32) + 17);
            for ch in trimmed.chars().take(32) {
                if ch.is_ascii_alphanumeric() || ch == '-' {
                    sanitized.push(ch);
                } else {
                    sanitized.push('_');
                }
            }
            let hash = Sha256::digest(trimmed.as_bytes());
            format!(
                "{}_{}",
                sanitized.trim_matches('_'),
                hex::encode(&hash[..8])
            )
        };
        format!("bundle-{host_part}-{}.json", hex::encode(self.short_id))
    }
}

/// Strip the `:port` suffix from a server address (`[2001:db8::1]:443` -> `2001:db8::1`).
pub fn host_key_from_addr(server_addr: &str) -> &str {
    let s = server_addr.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, _)) = rest.split_once("]:") {
            return h;
        }
    }
    if let Some((h, _)) = s.rsplit_once(':') {
        if !h.contains(':') {
            return h;
        }
    }
    s
}

/// Disk-backed bundle cache persisting JSON bodies and `.etag` sidecars.
#[derive(Debug, Clone)]
pub struct BundleCache {
    dir: Option<PathBuf>,
}

impl BundleCache {
    /// Construct a cache rooted at `dir`. `None` or empty path disables persistence.
    pub fn new(dir: Option<PathBuf>) -> Self {
        let dir = dir.filter(|p| !p.as_os_str().is_empty());
        Self { dir }
    }

    pub fn enabled(&self) -> bool {
        self.dir.is_some()
    }

    /// Load cached `(body, etag)`. Returns `Ok(None)` when disabled or absent.
    pub fn load(&self, key: &CacheKey) -> io::Result<Option<(Vec<u8>, String)>> {
        let Some(dir) = &self.dir else {
            return Ok(None);
        };
        let body_path = dir.join(key.filename());
        let body = match fs::read(&body_path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let etag_path = append_etag(&body_path);
        let etag = fs::read_to_string(etag_path)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        Ok(Some((body, etag)))
    }

    /// Atomically persist `body` (temp + fsync + rename) and its `.etag` sidecar.
    pub fn save(&self, key: &CacheKey, body: &[u8], etag: &str) -> io::Result<()> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        fs::create_dir_all(dir)?;
        let body_path = dir.join(key.filename());
        write_atomic(dir, &body_path, body)?;

        let etag_path = append_etag(&body_path);
        let trimmed_etag = etag.trim();
        if trimmed_etag.is_empty() {
            match fs::remove_file(&etag_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        } else {
            write_atomic(dir, &etag_path, trimmed_etag.as_bytes())?;
        }
        Ok(())
    }

    /// Remove body and `.etag` sidecar if present.
    pub fn delete(&self, key: &CacheKey) -> io::Result<()> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        let body_path = dir.join(key.filename());
        for p in [body_path.clone(), append_etag(&body_path)] {
            match fs::remove_file(p) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn append_etag(body_path: &Path) -> PathBuf {
    let mut os = body_path.as_os_str().to_os_string();
    os.push(".etag");
    PathBuf::from(os)
}

fn write_atomic(dir: &Path, dest: &Path, data: &[u8]) -> io::Result<()> {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("bundle-{}-{seq}.tmp", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_save_load_delete_and_etag_clear() {
        let dir = tempfile::tempdir().unwrap();
        let cache = BundleCache::new(Some(dir.path().to_path_buf()));
        let key = CacheKey::new("ya.ru", *b"short123");

        assert!(cache.load(&key).unwrap().is_none());
        cache.save(&key, br#"{"version":1}"#, "\"etag-1\"").unwrap();
        let (body, etag) = cache.load(&key).unwrap().unwrap();
        assert_eq!(body, br#"{"version":1}"#);
        assert_eq!(etag, "\"etag-1\"");

        // Saving with empty etag removes stale sidecar.
        cache.save(&key, br#"{"version":1}"#, "").unwrap();
        let (_, etag2) = cache.load(&key).unwrap().unwrap();
        assert_eq!(etag2, "");

        cache.delete(&key).unwrap();
        assert!(cache.load(&key).unwrap().is_none());
    }

    #[test]
    fn filename_is_traversal_safe_on_windows_and_posix() {
        let dir = tempfile::tempdir().unwrap();
        let cache = BundleCache::new(Some(dir.path().to_path_buf()));
        for nasty in ["../escape", "..\\escape", "a/b/c", "2001:db8::1", ""] {
            let key = CacheKey::new(nasty, *b"12345678");
            let name = key.filename();
            assert!(!name.contains('/'));
            assert!(!name.contains('\\'));
            assert!(!name.contains(".."));
            assert!(!name.contains(':'));
            cache.save(&key, b"{}", "\"e\"").unwrap();
            assert!(dir.path().join(&name).exists());
        }
    }
}
