//! Mutable server-side VKS credential store + MTS 24h auto-refresher
//! (`internal/vks/credstore.go` + commit `9f20cd1` empty-configured Telemost login flag).

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::telemost_rooms::{yandex_refresh_cookies, ProviderCredError};

pub fn valid_cred_provider(provider: &str) -> bool {
    provider == "telemost"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CredFileEnvelope {
    cookie_header: String,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    expires: HashMap<String, i64>,
}

#[derive(Default)]
struct CredStoreInner {
    cookies: HashMap<String, String>,
    paths: HashMap<String, PathBuf>,
    expires: HashMap<String, HashMap<String, i64>>,
    login_req: HashMap<String, bool>,
}

/// Thread-safe server-side credential store for Telemost (Yandex) and MTS Link cookies.
#[derive(Default)]
pub struct CredStore {
    inner: Mutex<CredStoreInner>,
}

impl CredStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `path` as the persistence file for `provider` and loads initial cookies.
    /// Accepts both raw `Cookie:` header text and the persisted JSON envelope.
    pub fn load_file(&self, provider: &str, path: impl AsRef<Path>) -> anyhow::Result<()> {
        if !valid_cred_provider(provider) {
            anyhow::bail!("credstore: unknown provider {provider:?} (want telemost)");
        }
        let path_ref = path.as_ref();
        if path_ref.as_os_str().is_empty() {
            anyhow::bail!("credstore: empty path for {provider}");
        }
        let data = fs::read(path_ref)
            .map_err(|e| anyhow::anyhow!("credstore: read {}: {e}", path_ref.display()))?;
        let mut g = self.inner.lock();
        g.paths.insert(provider.to_owned(), path_ref.to_path_buf());
        g.cookies
            .insert(provider.to_owned(), parse_cred_file(&data));
        if let Some(env) = parse_cred_envelope(&data) {
            if !env.expires.is_empty() {
                g.expires.insert(provider.to_owned(), env.expires);
            }
        }
        Ok(())
    }

    /// Commit `9f20cd1` helper: loads a configured provider cookie file and, if the
    /// configured Telemost store has an empty cookie header (missing or empty file),
    /// immediately sets `login_required("telemost", true)` so beacons advertise the
    /// first-time login UI while preserving static-room fallback.
    pub fn load_configured_file(&self, provider: &str, path: impl AsRef<Path>) {
        if let Err(e) = self.load_file(provider, &path) {
            tracing::warn!("vks: {e}");
            // Still remember the persistence path so an in-tunnel upload can persist to it!
            if valid_cred_provider(provider) && !path.as_ref().as_os_str().is_empty() {
                self.inner
                    .lock()
                    .paths
                    .insert(provider.to_owned(), path.as_ref().to_path_buf());
            }
        }
        if provider == "telemost" && self.cookie_header("telemost").is_empty() {
            self.set_login_required("telemost", true);
        }
    }

    pub fn cookie_header(&self, provider: &str) -> String {
        self.inner
            .lock()
            .cookies
            .get(provider)
            .cloned()
            .unwrap_or_default()
    }

    /// Atomically replaces the provider's cookies, persists to disk (`0600`), and clears `login_required`.
    pub fn replace(&self, provider: &str, cookie_header: &str) -> anyhow::Result<()> {
        if !valid_cred_provider(provider) {
            anyhow::bail!("credstore: unknown provider {provider:?}");
        }
        let trimmed = cookie_header.trim().to_owned();
        let mut g = self.inner.lock();
        g.cookies.insert(provider.to_owned(), trimmed);
        g.expires.remove(provider);
        g.login_req.insert(provider.to_owned(), false);
        persist_locked(&g, provider)?;
        if !g.paths.contains_key(provider) {
            tracing::warn!(
                "credstore: {provider} credentials replaced, but no persistence file configured"
            );
        }
        Ok(())
    }

    /// Merges `Set-Cookie` headers into the stored cookie header, records `Expires` timestamps,
    /// persists atomically (`0600`), and clears `login_required`.
    pub fn merge_cookies(&self, provider: &str, set_cookies: &[String]) -> anyhow::Result<String> {
        if !valid_cred_provider(provider) {
            anyhow::bail!("credstore: unknown provider {provider:?}");
        }
        let mut g = self.inner.lock();
        let existing = g.cookies.get(provider).cloned().unwrap_or_default();
        let (merged, exp_map) = merge_cookie_header(&existing, set_cookies);
        g.cookies.insert(provider.to_owned(), merged.clone());
        if !exp_map.is_empty() {
            let entry = g.expires.entry(provider.to_owned()).or_default();
            for (k, v) in exp_map {
                entry.insert(k, v);
            }
        }
        g.login_req.insert(provider.to_owned(), false);
        persist_locked(&g, provider)?;
        Ok(merged)
    }

    pub fn cookie_expiry(&self, provider: &str, cookie_name: &str) -> Option<SystemTime> {
        let g = self.inner.lock();
        let unix = *g.expires.get(provider)?.get(cookie_name)?;
        if unix <= 0 {
            return None;
        }
        Some(UNIX_EPOCH + Duration::from_secs(unix as u64))
    }

    pub fn set_login_required(&self, provider: &str, required: bool) {
        self.inner
            .lock()
            .login_req
            .insert(provider.to_owned(), required);
    }

    pub fn login_required(&self) -> Vec<String> {
        let g = self.inner.lock();
        let mut out: Vec<String> = g
            .login_req
            .iter()
            .filter_map(|(k, &v)| if v { Some(k.clone()) } else { None })
            .collect();
        out.sort();
        out
    }
}

fn persist_locked(g: &CredStoreInner, provider: &str) -> anyhow::Result<()> {
    let Some(path) = g.paths.get(provider) else {
        return Ok(());
    };
    let env = CredFileEnvelope {
        cookie_header: g.cookies.get(provider).cloned().unwrap_or_default(),
        expires: g.expires.get(provider).cloned().unwrap_or_default(),
    };
    let mut bytes = serde_json::to_vec_pretty(&env)?;
    bytes.push(b'\n');
    write_file_atomic_0600(path, &bytes)
        .map_err(|e| anyhow::anyhow!("credstore: persist {provider}: {e}"))
}

/// Atomically writes `data` to `path` via a sibling temp file + rename, enforcing mode `0600` on Unix.
pub fn write_file_atomic_0600(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("cred");
    let tmp_name = format!("{base}.tmp-{}", uuid::Uuid::new_v4());
    let tmp_path = dir.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        // On Windows, fs::rename fails if target exists; remove or replace cleanly.
        #[cfg(windows)]
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn parse_cred_envelope(data: &[u8]) -> Option<CredFileEnvelope> {
    let s = std::str::from_utf8(data).ok()?.trim();
    if !s.starts_with('{') {
        return None;
    }
    serde_json::from_str::<CredFileEnvelope>(s).ok()
}

fn parse_cred_file(data: &[u8]) -> String {
    if let Some(env) = parse_cred_envelope(data) {
        return env.cookie_header.trim().to_owned();
    }
    String::from_utf8_lossy(data).trim().to_owned()
}

pub fn set_cookie_name(sc: &str) -> Option<&str> {
    let first = sc.split(';').next()?.trim();
    let (k, _) = first.split_once('=')?;
    let k = k.trim();
    if k.is_empty() {
        None
    } else {
        Some(k)
    }
}

pub fn set_cookie_value(sc: &str) -> &str {
    let first = sc.split(';').next().unwrap_or("").trim();
    first.split_once('=').map(|(_, v)| v.trim()).unwrap_or("")
}

pub fn parse_http_date_unix(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let normalized = if let Some(prefix) = s.strip_suffix(" UTC") {
        format!("{prefix} GMT")
    } else if let Some(prefix) = s.strip_suffix(" utc") {
        format!("{prefix} GMT")
    } else {
        s.to_owned()
    };
    const FORMATS: &[&str] = &[
        "[weekday repr:short], [day padding:zero] [month repr:short] [year] [hour]:[minute]:[second] GMT",
        "[weekday repr:short], [day padding:none] [month repr:short] [year] [hour]:[minute]:[second] GMT",
        "[weekday repr:short], [day padding:zero]-[month repr:short]-[year] [hour]:[minute]:[second] GMT",
        "[weekday repr:short], [day padding:none]-[month repr:short]-[year] [hour]:[minute]:[second] GMT",
    ];
    for pattern in FORMATS {
        if let Ok(fmt) = time::format_description::parse_borrowed::<2>(pattern) {
            if let Ok(dt) = time::PrimitiveDateTime::parse(&normalized, &fmt) {
                return Some(dt.assume_utc().unix_timestamp());
            }
        }
    }
    None
}

/// Returns `true` when a `Set-Cookie` header is deleting or immediately expiring the cookie
/// (empty value, `"deleted"`, `Max-Age <= 0`, or `Expires` in the past).
pub fn is_deleted_set_cookie(sc: &str) -> bool {
    let val = set_cookie_value(sc);
    if val.is_empty() || val.eq_ignore_ascii_case("deleted") {
        return true;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    for part in sc.split(';').skip(1) {
        if let Some((k, v)) = part.trim().split_once('=') {
            let k = k.trim();
            if k.eq_ignore_ascii_case("max-age") {
                if let Ok(secs) = v.trim().parse::<i64>() {
                    if secs <= 0 {
                        return true;
                    }
                }
            } else if k.eq_ignore_ascii_case("expires") {
                if let Some(u) = parse_http_date_unix(v) {
                    if u <= now {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn set_cookie_expires_unix(sc: &str) -> Option<i64> {
    for part in sc.split(';').skip(1) {
        if let Some((k, v)) = part.trim().split_once('=') {
            let k = k.trim();
            if k.eq_ignore_ascii_case("expires") {
                if let Some(u) = parse_http_date_unix(v) {
                    return Some(u);
                }
            } else if k.eq_ignore_ascii_case("max-age") {
                if let Ok(secs) = v.trim().parse::<i64>() {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    return Some(now + secs);
                }
            }
        }
    }
    None
}

pub fn merge_cookie_header(
    existing: &str,
    set_cookies: &[String],
) -> (String, HashMap<String, i64>) {
    let mut pairs: Vec<(String, String)> = existing
        .split(';')
        .filter_map(|part| {
            let (k, v) = part.trim().split_once('=')?;
            Some((k.trim().to_owned(), v.trim().to_owned()))
        })
        .collect();
    let mut expires = HashMap::new();

    for sc in set_cookies {
        let Some(name) = set_cookie_name(sc) else {
            continue;
        };
        if is_deleted_set_cookie(sc) {
            continue;
        }
        let value = set_cookie_value(sc).to_owned();
        if let Some(slot) = pairs.iter_mut().find(|(k, _)| k == name) {
            slot.1 = value;
        } else {
            pairs.push((name.to_owned(), value));
        }
        if let Some(exp) = set_cookie_expires_unix(sc) {
            expires.insert(name.to_owned(), exp);
        }
    }

    let rendered = pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    (rendered, expires)
}

/// Runs one headless Yandex Passport cookie rotation pass (`GET passport.yandex.ru/auth/update`)
/// and merges any returned `Set-Cookie` headers (`Session_id`, `sessionid2`, `sessar`).
pub async fn refresh_telemost_cookies(store: &CredStore, url_override: Option<&str>) {
    let header = store.cookie_header("telemost");
    if header.is_empty() {
        store.set_login_required("telemost", true);
        return;
    }
    match yandex_refresh_cookies(&header, url_override).await {
        Ok(set_cookies) => {
            if set_cookies.is_empty() {
                store.set_login_required("telemost", false);
                tracing::info!("vks telemost refresh: session validated (no cookie rotation)");
            } else if let Err(e) = store.merge_cookies("telemost", &set_cookies) {
                tracing::warn!("vks telemost refresh: merged but persist failed: {e}");
            } else {
                tracing::info!(
                    "vks telemost refresh: session validated ({} set-cookie values merged)",
                    set_cookies.len()
                );
            }
        }
        Err(ProviderCredError::LoginRequired(msg)) => {
            tracing::warn!("vks telemost refresh: {msg} — marking login required");
            store.set_login_required("telemost", true);
        }
        Err(ProviderCredError::Other(msg)) => {
            tracing::warn!("vks telemost refresh: transient error: {msg}");
        }
    }
}

/// Launches the 24-hour headless Telemost/Yandex background cookie refresher
/// (plus immediate startup validation pass).
pub fn start_telemost_refresher(
    store: Arc<CredStore>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        refresh_telemost_cookies(&store, None).await;
        let mut iv = tokio::time::interval(Duration::from_secs(24 * 3600));
        iv.tick().await;
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = iv.tick() => {
                    refresh_telemost_cookies(&store, None).await;
                }
            }
        }
    })
}
