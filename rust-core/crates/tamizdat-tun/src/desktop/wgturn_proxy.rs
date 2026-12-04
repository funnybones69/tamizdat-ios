//! Linux `tamizdat-tun-linux` helpers: `SO_MARK` parsing/socket option,
//! WGTURN credential cache JSON v1/v2 codec, TURN URL metadata normalization,
//! and atomic status file writer.
//!
//! 1:1 port of Go `cmd/tamizdat-tun-linux/{somark_linux.go,wgturn_proxy.go}`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tamizdat_core::AsyncDialer;
use tamizdat_transports::wgturnclient::{
    AttachResult, Config as WgTurnRunnerConfig, Credentials as RunnerCredentials,
    Runner as WgTurnRunner, TurnServer as RunnerTurnServer,
};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};

pub const DEFAULT_WGTURN_STATE_PATH: &str = "/tmp/tamizdat-wgturn-state.json";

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnServerMeta {
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub transport: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgTurnCredentials {
    pub user: String,
    pub pass: String,
    pub turn_urls: Vec<String>,
    pub turn_servers: Vec<TurnServerMeta>,
    pub lifetime_sec: i32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct WireCredsIn {
    username: String,
    password: String,
    turn_servers: Vec<String>,
    turn_servers_v2: Vec<TurnServerMeta>,
    lifetime_sec: i32,
    turn_user: String,
    turn_pass: String,
    turn_urls: Vec<String>,
    lifetime: i32,
    expires_at: String,
}

#[derive(Debug, Serialize)]
struct WireCredsOut<'a> {
    version: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    hash_digest: String,
    username: &'a str,
    password: &'a str,
    turn_servers: &'a [String],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    turn_servers_v2: Vec<TurnServerMeta>,
    lifetime_sec: i32,
    fetched_at: String,
    expires_at: String,
}

/// Normalize TURN server host/port/scheme/transport into metadata + `host:port`.
pub fn normalize_turn_server(
    host: &str,
    port: u16,
    scheme: &str,
    transport: &str,
) -> Option<(TurnServerMeta, String)> {
    let host = host.trim();
    if host.is_empty() || port == 0 {
        return None;
    }
    let scheme = match scheme.trim().to_ascii_lowercase().as_str() {
        "turns" => "turns".to_string(),
        _ => "turn".to_string(),
    };
    let transport = match transport.trim().to_ascii_lowercase().as_str() {
        "tcp" => "tcp".to_string(),
        "udp" => "udp".to_string(),
        _ => String::new(),
    };
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Some((
        TurnServerMeta {
            host: host.to_string(),
            port,
            scheme,
            transport,
        },
        addr,
    ))
}

/// Parse `turn:host:port?transport=tcp`, `turns:host:port`, or bare `host:port`.
pub fn parse_turn_url_metadata(raw: &str) -> Option<(TurnServerMeta, String)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (scheme, rest) = if let Some(r) = s.strip_prefix("turns:") {
        ("turns", r)
    } else if let Some(r) = s.strip_prefix("turn:") {
        ("turn", r)
    } else {
        ("turn", s)
    };
    let (hostport, query) = rest.split_once('?').unwrap_or((rest, ""));
    let hostport = hostport.trim_start_matches("//");
    let (host, port_str) = if let Some(after_open) = hostport.strip_prefix('[') {
        after_open.split_once("]:")?
    } else {
        hostport.rsplit_once(':')?
    };
    let port: u16 = port_str.parse().ok()?;
    let mut transport = "";
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("transport") {
                transport = v;
            }
        }
    }
    normalize_turn_server(host, port, scheme, transport)
}

/// Parse Go-compatible WGTURN credentials JSON (v1 legacy & v2 structured format).
pub fn parse_wgturn_creds_json(
    raw: &[u8],
) -> Result<(WgTurnCredentials, Option<OffsetDateTime>), String> {
    let w: WireCredsIn = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    let user = if !w.username.trim().is_empty() {
        w.username.trim().to_string()
    } else {
        w.turn_user.trim().to_string()
    };
    let pass = if !w.password.trim().is_empty() {
        w.password.trim().to_string()
    } else {
        w.turn_pass.trim().to_string()
    };

    let raw_urls = if !w.turn_servers.is_empty() {
        w.turn_servers
    } else {
        w.turn_urls
    };
    let mut urls: Vec<String> = raw_urls
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut turn_servers = Vec::new();
    if !w.turn_servers_v2.is_empty() {
        urls.clear();
        for s in w.turn_servers_v2 {
            if let Some((meta, addr)) =
                normalize_turn_server(&s.host, s.port, &s.scheme, &s.transport)
            {
                turn_servers.push(meta);
                urls.push(addr);
            }
        }
    } else {
        for raw_url in &urls {
            if let Some((meta, _)) = parse_turn_url_metadata(raw_url) {
                turn_servers.push(meta);
            }
        }
    }
    let mut lifetime = if w.lifetime_sec > 0 {
        w.lifetime_sec
    } else {
        w.lifetime
    };
    if lifetime <= 0 {
        lifetime = 1800;
    }
    if user.is_empty() || pass.is_empty() || urls.is_empty() {
        return Err("missing user/pass/urls".to_string());
    }
    let expires = if !w.expires_at.trim().is_empty() {
        OffsetDateTime::parse(w.expires_at.trim(), &Rfc3339).ok()
    } else {
        None
    };
    Ok((
        WgTurnCredentials {
            user,
            pass,
            turn_urls: urls,
            turn_servers,
            lifetime_sec: lifetime,
        },
        expires,
    ))
}

pub fn credential_hash_digest(hashes: &[String]) -> String {
    let mut clean: Vec<String> = hashes
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if clean.is_empty() {
        return String::new();
    }
    clean.sort();
    let mut h = Sha256::new();
    h.update(clean.join("\n").as_bytes());
    hex::encode(h.finalize())
}

/// Atomically persist WGTURN v2 credentials cache (`0600` on Unix).
pub fn save_wgturn_creds(
    path: &Path,
    hashes: &[String],
    creds: &WgTurnCredentials,
) -> io::Result<()> {
    if creds.user.trim().is_empty() || creds.pass.trim().is_empty() || creds.turn_urls.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to persist incomplete TURN credentials",
        ));
    }
    let lifetime = if creds.lifetime_sec > 0 {
        creds.lifetime_sec
    } else {
        600
    };
    let now = OffsetDateTime::now_utc();
    let exp = now + time::Duration::seconds(i64::from(lifetime));
    let wire = WireCredsOut {
        version: 2,
        hash_digest: credential_hash_digest(hashes),
        username: &creds.user,
        password: &creds.pass,
        turn_servers: &creds.turn_urls,
        turn_servers_v2: creds.turn_servers.clone(),
        lifetime_sec: lifetime,
        fetched_at: now.format(&Rfc3339).unwrap_or_default(),
        expires_at: exp.format(&Rfc3339).unwrap_or_default(),
    };
    let raw = serde_json::to_vec_pretty(&wire)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, &raw)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)
}

/// Load WGTURN credentials cache file, rejecting expired snapshots and clamping
/// `lifetime_sec` to the remaining TTL before `expires_at` (Go `wgturn_proxy.go:342-347`).
pub fn load_wgturn_creds_file(path: &Path) -> Result<WgTurnCredentials, String> {
    let raw = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let (mut creds, expires) = parse_wgturn_creds_json(&raw)?;
    if let Some(exp) = expires {
        let now = OffsetDateTime::now_utc();
        if exp <= now + time::Duration::seconds(30) {
            return Err("cached TURN credentials expired".to_string());
        }
        let remaining = (exp - now).whole_seconds().max(1);
        let remaining_i32 = remaining.min(i32::MAX as i64) as i32;
        if creds.lifetime_sec <= 0 || creds.lifetime_sec > remaining_i32 {
            creds.lifetime_sec = remaining_i32;
        }
    }
    Ok(creds)
}

/// Write a JSON status object atomically to `path`.
pub fn write_wgturn_state(path: &Path, state: &serde_json::Value) {
    if let Ok(raw) = serde_json::to_vec_pretty(state) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = path.with_extension(format!("state-tmp-{}", std::process::id()));
        if fs::write(&tmp, raw).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }
}

/// Write PID file (`<pid>\n`) and return RAII guard that deletes it only if
/// contents still match our own PID.
pub struct PidFileGuard {
    path: std::path::PathBuf,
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
    let _ = SystemTime::now();
    Err(format!("unsupported duration unit in {s:?}"))
}

/// Configuration for [`WGTurnProxyClient`] mirroring Go `cmd/tamizdat-tun-linux/wgturn_proxy.go`.
#[derive(Debug, Clone)]
pub struct WgTurnProxyConfig {
    pub listen: String,
    pub peer_addr: String,
    pub workers: usize,
    pub use_udp: bool,
    pub vk_hashes: Vec<String>,
    pub device_id: String,
    pub conn_password: String,
    pub vk_app_id: String,
    pub vk_app_secret: String,
    pub user_agent: String,
    pub captcha_mode: String,
    pub captcha_dir: Option<PathBuf>,
    pub captcha_wait: Duration,
    pub credential_mode: String,
    pub turn_host: String,
    pub turn_port: String,
    pub sni: String,
    pub cred_cache: Option<PathBuf>,
    pub state_path: PathBuf,
    pub turn_user: String,
    pub turn_pass: String,
    pub turn_urls: Vec<String>,
    pub startup_wait: Duration,
}

impl Default for WgTurnProxyConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:19000".to_string(),
            peer_addr: String::new(),
            workers: 12,
            use_udp: false,
            vk_hashes: Vec::new(),
            device_id: "tamizdat-router-v1".to_string(),
            conn_password: String::new(),
            vk_app_id: "6287487".to_string(),
            vk_app_secret: "QbYic1K3lEV5kTGiqlq2".to_string(),
            user_agent:
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
                    .to_string(),
            captcha_mode: "rjs".to_string(),
            captcha_dir: None,
            captcha_wait: Duration::from_secs(15 * 60),
            credential_mode: "auto".to_string(),
            turn_host: String::new(),
            turn_port: String::new(),
            sni: String::new(),
            cred_cache: None,
            state_path: PathBuf::from(DEFAULT_WGTURN_STATE_PATH),
            turn_user: String::new(),
            turn_pass: String::new(),
            turn_urls: Vec::new(),
            startup_wait: Duration::from_secs(7 * 60),
        }
    }
}

fn to_runner_creds(creds: &WgTurnCredentials, source: &str) -> RunnerCredentials {
    RunnerCredentials {
        user: creds.user.clone(),
        pass: creds.pass.clone(),
        source: source.to_string(),
        turn_urls: creds.turn_urls.clone(),
        turn_servers: creds
            .turn_servers
            .iter()
            .map(|s| RunnerTurnServer {
                host: s.host.clone(),
                port: s.port,
                scheme: s.scheme.clone(),
                transport: s.transport.clone(),
            })
            .collect(),
        lifetime: creds.lifetime_sec as i64,
    }
}

fn from_runner_creds(creds: &RunnerCredentials) -> WgTurnCredentials {
    WgTurnCredentials {
        user: creds.user.clone(),
        pass: creds.pass.clone(),
        turn_urls: creds.turn_urls.clone(),
        turn_servers: creds
            .turn_servers
            .iter()
            .map(|s| TurnServerMeta {
                host: s.host.clone(),
                port: s.port,
                scheme: s.scheme.clone(),
                transport: s.transport.clone(),
            })
            .collect(),
        lifetime_sec: creds.lifetime as i32,
    }
}

fn load_initial_wgturn_creds(
    cfg: &WgTurnProxyConfig,
) -> Result<Option<(RunnerCredentials, &'static str)>, String> {
    if !cfg.turn_user.trim().is_empty()
        && !cfg.turn_pass.trim().is_empty()
        && !cfg.turn_urls.is_empty()
    {
        let mut urls = Vec::new();
        let mut metas = Vec::new();
        for raw in &cfg.turn_urls {
            if let Some((meta, addr)) = parse_turn_url_metadata(raw) {
                urls.push(addr);
                metas.push(meta);
            }
        }
        if urls.is_empty() {
            return Err("pre-shared -vk-turn-urls contained no valid TURN endpoints".to_string());
        }
        let creds = WgTurnCredentials {
            user: cfg.turn_user.trim().to_string(),
            pass: cfg.turn_pass.trim().to_string(),
            turn_urls: urls,
            turn_servers: metas,
            lifetime_sec: 1800,
        };
        return Ok(Some((to_runner_creds(&creds, "pre-shared"), "pre-shared")));
    }

    if let Some(cache_path) = &cfg.cred_cache {
        if !cache_path.as_os_str().is_empty() {
            let creds = load_wgturn_creds_file(cache_path)?;
            return Ok(Some((to_runner_creds(&creds, "cache"), "cache")));
        }
    }
    Ok(None)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() > max_chars {
        s.chars().take(max_chars).collect()
    } else {
        s.to_string()
    }
}

fn wgturn_state_is_attached(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| {
            v.get("state")
                .and_then(|s| s.as_str())
                .map(|s| s == "attached")
        })
        .unwrap_or(false)
}

fn cred_cache_signature(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some(format!("{mtime_ns}:{}", meta.len()))
}

async fn watch_cred_cache_loop(
    cache_path: PathBuf,
    state_path: PathBuf,
    workers: usize,
    use_udp: bool,
    mut last_sig: Option<String>,
    runner: Arc<WgTurnRunner>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        if *stop_rx.borrow_and_update() {
            return;
        }
        tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow_and_update() {
                    return;
                }
            }
            _ = tick.tick() => {
                let sig = cred_cache_signature(&cache_path);
                if sig.is_none() || sig == last_sig {
                    continue;
                }
                match load_wgturn_creds_file(&cache_path) {
                    Ok(creds) => {
                        last_sig = sig;
                        let rcreds = to_runner_creds(&creds, "cache-watch");
                        let urls_len = rcreds.turn_urls.len();
                        let life = rcreds.lifetime;
                        runner.update_preloaded_creds(rcreds);
                        write_wgturn_state(
                            &state_path,
                            &serde_json::json!({
                                "state": if wgturn_state_is_attached(&state_path) { "attached" } else { "credentials_ready" },
                                "source": "cache-watch",
                                "turn_urls": urls_len,
                                "lifetime_sec": life,
                                "updated_at": OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default(),
                                "workers": workers,
                                "use_udp": use_udp,
                            }),
                        );
                        tracing::info!(
                            "wgturn credential cache hot-reloaded: urls={urls_len} lifetime={life}s"
                        );
                    }
                    Err(err) => {
                        tracing::debug!("wgturn credential cache watch skipped: {err}");
                    }
                }
            }
        }
    }
}

/// Live WGTURN proxy client backed by `tamizdat_transports::wgturnclient::Runner`
/// + userspace `boringtun`/`smoltcp` `AttachResult` implementing [`AsyncDialer`].
pub struct WgTurnProxyClient {
    runner: Arc<WgTurnRunner>,
    stop_tx: watch::Sender<bool>,
    runner_task: Mutex<Option<tokio::task::JoinHandle<io::Result<()>>>>,
    watcher_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    attach: AttachResult,
}

impl WgTurnProxyClient {
    /// Start the multi-room VK TURN bonding runner, await WireGuard config
    /// delivery, and attach the userspace WireGuard netstack.
    pub async fn start(mut cfg: WgTurnProxyConfig) -> io::Result<Self> {
        if cfg.listen.trim().is_empty() {
            cfg.listen = "127.0.0.1:19000".to_string();
        }
        if cfg.workers == 0 {
            cfg.workers = 12;
        }
        if cfg.startup_wait.is_zero() {
            cfg.startup_wait = Duration::from_secs(7 * 60);
        }
        if cfg.captcha_dir.is_some() && !cfg.captcha_wait.is_zero() {
            let min_wait = cfg.captcha_wait + Duration::from_secs(120);
            if cfg.startup_wait < min_wait {
                cfg.startup_wait = min_wait;
            }
        }
        if cfg.state_path.as_os_str().is_empty() {
            cfg.state_path = PathBuf::from(DEFAULT_WGTURN_STATE_PATH);
        }

        let now_rfc3339 = || {
            OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default()
        };
        write_wgturn_state(
            &cfg.state_path,
            &serde_json::json!({
                "state": "starting",
                "updated_at": now_rfc3339(),
                "workers": cfg.workers,
                "use_udp": cfg.use_udp,
            }),
        );

        let preloaded = match load_initial_wgturn_creds(&cfg) {
            Ok(Some((creds, source))) => {
                write_wgturn_state(
                    &cfg.state_path,
                    &serde_json::json!({
                        "state": "credentials_ready",
                        "source": source,
                        "turn_urls": creds.turn_urls.len(),
                        "lifetime_sec": creds.lifetime,
                        "updated_at": now_rfc3339(),
                        "workers": cfg.workers,
                        "use_udp": cfg.use_udp,
                    }),
                );
                Some(creds)
            }
            Ok(None) => None,
            Err(err) => {
                write_wgturn_state(
                    &cfg.state_path,
                    &serde_json::json!({
                        "state": "degraded",
                        "last_error": "creds",
                        "reason": truncate_chars(&err, 220),
                        "updated_at": now_rfc3339(),
                        "workers": cfg.workers,
                        "use_udp": cfg.use_udp,
                    }),
                );
                if cfg.vk_hashes.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, err));
                }
                tracing::warn!("wgturn credential cache unavailable; acquiring anonymously: {err}");
                None
            }
        };

        let (cfg_tx, mut cfg_rx) = mpsc::channel::<String>(1);
        let on_config = Arc::new(move |conf: String| {
            let _ = cfg_tx.try_send(conf);
        });

        let cache_path_cb = cfg.cred_cache.clone();
        let hashes_cb = cfg.vk_hashes.clone();
        let state_path_creds = cfg.state_path.clone();
        let workers_cb = cfg.workers;
        let use_udp_cb = cfg.use_udp;
        let on_credentials = Arc::new(move |fresh: RunnerCredentials| {
            let Some(ref path) = cache_path_cb else {
                return;
            };
            if path.as_os_str().is_empty() {
                return;
            }
            let converted = from_runner_creds(&fresh);
            if let Err(err) = save_wgturn_creds(path, &hashes_cb, &converted) {
                tracing::warn!("wgturn credential cache save failed: {err}");
                return;
            }
            let source = if fresh.source.trim().is_empty() {
                "credential-refresh"
            } else {
                fresh.source.trim()
            };
            write_wgturn_state(
                &state_path_creds,
                &serde_json::json!({
                    "state": "credentials_ready",
                    "source": source,
                    "turn_urls": fresh.turn_urls.len(),
                    "lifetime_sec": fresh.lifetime,
                    "updated_at": OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default(),
                    "workers": workers_cb,
                    "use_udp": use_udp_cb,
                }),
            );
        });

        let state_path_quota = cfg.state_path.clone();
        let on_quota = Arc::new(move |reason: String| {
            let now = OffsetDateTime::now_utc();
            if wgturn_state_is_attached(&state_path_quota) {
                write_wgturn_state(
                    &state_path_quota,
                    &serde_json::json!({
                        "state": "degraded",
                        "last_error": "quota",
                        "reason": truncate_chars(&reason, 220),
                        "updated_at": now.format(&Rfc3339).unwrap_or_default(),
                        "workers": workers_cb,
                        "use_udp": use_udp_cb,
                    }),
                );
            } else {
                let backoff_until = now + time::Duration::minutes(10);
                write_wgturn_state(
                    &state_path_quota,
                    &serde_json::json!({
                        "state": "backoff",
                        "last_error": "quota",
                        "reason": truncate_chars(&reason, 220),
                        "backoff_until": backoff_until.format(&Rfc3339).unwrap_or_default(),
                        "updated_at": now.format(&Rfc3339).unwrap_or_default(),
                        "workers": workers_cb,
                        "use_udp": use_udp_cb,
                    }),
                );
            }
        });

        let runner_cfg = WgTurnRunnerConfig {
            listen: cfg.listen.clone(),
            peer_addr: cfg.peer_addr.trim().to_string(),
            workers: cfg.workers,
            use_udp: cfg.use_udp,
            use_tcp: !cfg.use_udp,
            vk_hashes: cfg.vk_hashes.clone(),
            device_id: cfg.device_id.clone(),
            conn_password: cfg.conn_password.clone(),
            vk_app_id: cfg.vk_app_id.trim().to_string(),
            vk_app_secret: cfg.vk_app_secret.trim().to_string(),
            user_agent: cfg.user_agent.clone(),
            captcha_mode: cfg.captcha_mode.clone(),
            captcha_dir: cfg.captcha_dir.clone(),
            captcha_wait: cfg.captcha_wait,
            credential_mode: cfg.credential_mode.clone(),
            preloaded_creds: preloaded,
            on_config: Some(on_config),
            on_quota: Some(on_quota),
            on_credentials: Some(on_credentials),
            turn_host: cfg.turn_host.clone(),
            turn_port: cfg.turn_port.clone(),
            sni: cfg.sni.clone(),
            ..WgTurnRunnerConfig::default()
        };

        let runner = WgTurnRunner::new(runner_cfg).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("wgturnclient: {e}"))
        })?;

        let (stop_tx, stop_rx) = watch::channel(false);
        let runner_bg = Arc::clone(&runner);
        let mut runner_task = tokio::spawn(async move { runner_bg.start(stop_rx).await });

        let wg_conf = tokio::select! {
            maybe_conf = cfg_rx.recv() => {
                let raw = maybe_conf.ok_or_else(|| io::Error::other("wgturn runner closed before delivering WireGuard config"))?;
                if raw.trim().is_empty() {
                    let _ = stop_tx.send(true);
                    runner.shutdown();
                    runner_task.abort();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "wgturn runner delivered empty WireGuard config",
                    ));
                }
                raw
            }
            res = &mut runner_task => {
                let err_msg = match res {
                    Ok(Ok(())) => "wgturn runner exited before delivering WireGuard config".to_string(),
                    Ok(Err(e)) => format!("wgturn runner exited early: {e}"),
                    Err(e) => format!("wgturn runner task failed: {e}"),
                };
                return Err(io::Error::other(err_msg));
            }
            _ = tokio::time::sleep(cfg.startup_wait) => {
                let _ = stop_tx.send(true);
                runner.shutdown();
                runner_task.abort();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out waiting for WGTURN WireGuard config after {:?}", cfg.startup_wait),
                ));
            }
        };

        let attach = match runner.attach_wireguard_userspace(&wg_conf).await {
            Ok(a) => a,
            Err(err) => {
                let _ = stop_tx.send(true);
                runner.shutdown();
                runner_task.abort();
                return Err(err);
            }
        };

        let watcher_task = cfg
            .cred_cache
            .clone()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|cache_path| {
                let initial_sig = cred_cache_signature(&cache_path);
                tokio::spawn(watch_cred_cache_loop(
                    cache_path,
                    cfg.state_path.clone(),
                    cfg.workers,
                    cfg.use_udp,
                    initial_sig,
                    Arc::clone(&runner),
                    stop_tx.subscribe(),
                ))
            });

        write_wgturn_state(
            &cfg.state_path,
            &serde_json::json!({
                "state": "attached",
                "updated_at": now_rfc3339(),
                "workers": cfg.workers,
                "use_udp": cfg.use_udp,
            }),
        );

        Ok(Self {
            runner,
            stop_tx,
            runner_task: Mutex::new(Some(runner_task)),
            watcher_task: Mutex::new(watcher_task),
            attach,
        })
    }

    /// Returns the userspace WireGuard netstack as an [`AsyncDialer`].
    pub fn dialer(&self) -> Arc<dyn AsyncDialer> {
        Arc::clone(&self.attach.net) as Arc<dyn AsyncDialer>
    }

    /// Gracefully stop the userspace WireGuard attachment, credential watcher, and TURN runner.
    pub async fn stop(&self) {
        self.attach.stop();
        let _ = self.stop_tx.send(true);
        self.runner.shutdown();
        if let Some(w) = self.watcher_task.lock().take() {
            w.abort();
        }
        let handle = self.runner_task.lock().take();
        if let Some(h) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
        }
    }
}

impl Drop for WgTurnProxyClient {
    fn drop(&mut self) {
        self.attach.stop();
        let _ = self.stop_tx.send(true);
        self.runner.shutdown();
        if let Some(w) = self.watcher_task.lock().take() {
            w.abort();
        }
        if let Some(h) = self.runner_task.lock().take() {
            h.abort();
        }
    }
}
