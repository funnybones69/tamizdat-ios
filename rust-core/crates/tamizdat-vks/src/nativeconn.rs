//! Native VKS tunnel carrier (`internal/vks/nativeconn.go` + commit `b4eb6d5`).
//!
//! Turns a VKS conference room carrier (`datachannel`, `vp8channel`, or `seichannel`) into a
//! reliable ordered `AsyncStream` (`DcConn`) + listener (`DcListener`) ready for native
//! Tamizdat TLS + masquerade + shortID sessions (no separate `olcRTC` wire key).
//!
//! Features:
//!   - 4-byte per-dial session tag isolating concurrent dials on one shared room session
//!   - `TMZD_HELLO` + 4B tag -> `TMZD_SERVER` + 4B tag peer discovery (30s `DISCOVERY_BUDGET`)
//!   - Commit `b4eb6d5`: KCP carriers (`vp8channel` / `seichannel`) run client-side with
//!     `auto_confirm_targeted = true` and stay on the broadcast plane (`!kcp_carrier`)
//!   - Single-flight shared room session cache (`dc_cache`) + `shutdown_native_sessions`
//!   - Single-flight beacon wake spec resolution (`resolve_wake_spec`)
//!   - Server-side `DcListener` idle reaper (`live_conns == 0 && silence >= idle`)
//!   - Optional `ShortIdAuthenticator` hook for beacon/session validation

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rand::RngCore;
use tamizdat_core::traits::{AsyncStream, ShortIdAuthenticator};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, Notify};

use crate::beacon_dns::{login_required_providers, send_wake_provider};
use crate::client::ClientConfig;
use crate::ladder::split_provider_room;
use crate::olc::transport::{self, Transport, TransportConfig, TransportOptions};
use crate::VksConfig;

pub const DC_MAX_MESSAGE: usize = 12 * 1024;
pub const DC_TAG_LEN: usize = 4;
pub const DC_CHUNK_SIZE: usize = DC_MAX_MESSAGE - DC_TAG_LEN - 24;
pub const DC_JOIN_TIMEOUT: Duration = Duration::from_secs(45);
pub const DISCOVERY_BUDGET: Duration = Duration::from_secs(30);
pub const SPEC_CACHE_TTL: Duration = Duration::from_secs(60);

pub const TMZD_HELLO: &[u8; 10] = b"TMZD_HELLO";
pub const TMZD_SERVER: &[u8; 11] = b"TMZD_SERVER";

/// Returns `true` for KCP-based video carriers (`vp8channel`).
pub fn kcp_carrier(name: &str) -> bool {
    name == "vp8channel"
}

/// Commit `b4eb6d5`: KCP video carrier runs client-side with targeted peer confirmation.
pub fn auto_confirm_carrier(name: &str) -> bool {
    name == "vp8channel"
}

/// Returns `true` when `room_url` is a real static room target suitable for direct fallback
/// (rejecting empty strings and wake-only placeholders like `"stub"` or `"auto"`).
pub fn is_valid_static_room(provider: &str, room_url: &str) -> bool {
    let trimmed = room_url.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("stub")
        || trimmed.eq_ignore_ascii_case("auto")
    {
        return false;
    }
    if provider == "telemost" {
        trimmed.starts_with("https://telemost.yandex.ru/j/")
            || trimmed.starts_with("https://telemost.yandex.com/j/")
            || trimmed.bytes().all(|b| b.is_ascii_digit())
    } else {
        true
    }
}

fn send_to(tr: &dyn Transport, peer_id: &str, data: &[u8]) -> io::Result<()> {
    if peer_id.is_empty() {
        tr.send(data)
    } else {
        tr.send_to(peer_id, data)
    }
}

fn now_unix_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// DcConn: AsyncStream (AsyncRead + AsyncWrite + Unpin + Send + Sync)
// ---------------------------------------------------------------------------

type CloseCallback = Arc<dyn Fn() + Send + Sync>;
type WriteErrCallback = Arc<dyn Fn(&io::Error) + Send + Sync>;

struct DcConnInner {
    tr: Option<Arc<dyn Transport>>,
    sid: [u8; DC_TAG_LEN],
    peer: Mutex<String>,
    rbuf: Mutex<DcReadBuf>,
    closed: AtomicBool,
    on_close: Mutex<Option<CloseCallback>>,
    on_write_err: Mutex<Option<WriteErrCallback>>,
}

struct DcReadBuf {
    chunks: VecDeque<Vec<u8>>,
    head_off: usize,
    waker: Option<Waker>,
}

impl DcReadBuf {
    fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            head_off: 0,
            waker: None,
        }
    }

    fn wake(&mut self) {
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }
}

impl DcConnInner {
    fn new(tr: Option<Arc<dyn Transport>>, sid: [u8; DC_TAG_LEN], peer: String) -> Arc<Self> {
        Arc::new(Self {
            tr,
            sid,
            peer: Mutex::new(peer),
            rbuf: Mutex::new(DcReadBuf::new()),
            closed: AtomicBool::new(false),
            on_close: Mutex::new(None),
            on_write_err: Mutex::new(None),
        })
    }

    fn latch_peer(&self, peer_id: &str) {
        let mut p = self.peer.lock();
        if p.is_empty() {
            *p = peer_id.to_owned();
        }
    }

    fn feed(&self, data: &[u8]) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if data.len() < DC_TAG_LEN || data[..DC_TAG_LEN] != self.sid {
            return;
        }
        if data.len() == DC_TAG_LEN {
            return;
        }
        let mut rb = self.rbuf.lock();
        rb.chunks.push_back(data[DC_TAG_LEN..].to_vec());
        rb.wake();
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            {
                let mut rb = self.rbuf.lock();
                rb.chunks.clear();
                rb.chunks.shrink_to_fit();
                rb.head_off = 0;
                rb.wake();
            }
            let _ = self.on_write_err.lock().take();
            if let Some(cb) = self.on_close.lock().take() {
                cb();
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

/// Ordered reliable byte stream over a VKS conference room carrier (`net.Conn` equivalent).
pub struct DcConn {
    inner: Arc<DcConnInner>,
    local_addr: String,
    remote_addr: String,
    write_wait: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl DcConn {
    pub fn local_addr(&self) -> &str {
        &self.local_addr
    }

    pub fn remote_addr(&self) -> &str {
        &self.remote_addr
    }

    /// Marks this connection as manufactured in-process (bypass PROXY protocol trust gate).
    pub fn in_process_transport(&self) -> bool {
        true
    }

    pub fn session_tag(&self) -> [u8; DC_TAG_LEN] {
        self.inner.sid
    }

    pub fn close(&self) {
        self.inner.close();
    }

    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

impl Drop for DcConn {
    fn drop(&mut self) {
        self.inner.close();
    }
}

impl tokio::io::AsyncRead for DcConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut rb = self.inner.rbuf.lock();
        let mut copied = 0usize;
        while buf.remaining() > 0 {
            let (take, front_len) = {
                let Some(front) = rb.chunks.front() else {
                    break;
                };
                let avail = front.len() - rb.head_off;
                let take = avail.min(buf.remaining());
                buf.put_slice(&front[rb.head_off..rb.head_off + take]);
                (take, front.len())
            };
            rb.head_off += take;
            copied += take;
            if rb.head_off >= front_len {
                rb.chunks.pop_front();
                rb.head_off = 0;
            }
        }
        if copied > 0 {
            return Poll::Ready(Ok(()));
        }
        if self.inner.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        rb.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl tokio::io::AsyncWrite for DcConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.inner.closed.load(Ordering::Acquire) {
            this.write_wait = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "dcConn closed",
            )));
        }
        if let Some(sleep) = this.write_wait.as_mut() {
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.write_wait = None;
        }
        let Some(tr) = &this.inner.tr else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "dcConn unbound",
            )));
        };
        let peer = this.inner.peer.lock().clone();
        let mut offset = 0usize;
        while offset < buf.len() {
            let end = (offset + DC_CHUNK_SIZE).min(buf.len());
            let mut msg = Vec::with_capacity(DC_TAG_LEN + (end - offset));
            msg.extend_from_slice(&this.inner.sid);
            msg.extend_from_slice(&buf[offset..end]);
            match send_to(tr.as_ref(), &peer, &msg) {
                Ok(()) => {
                    offset = end;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // Transient carrier backpressure (e.g. KCP send window full): yield without
                    // calling `on_write_err` so the room session stays alive.
                    if offset > 0 {
                        return Poll::Ready(Ok(offset));
                    }
                    let sleep = this
                        .write_wait
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(2))));
                    if sleep.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    this.write_wait = None;
                    // Timer completed immediately; yield once via waker to avoid spinning.
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Err(e) => {
                    if let Some(cb) = this.inner.on_write_err.lock().clone() {
                        cb(&e);
                    }
                    if offset > 0 {
                        return Poll::Ready(Ok(offset));
                    }
                    return Poll::Ready(Err(e));
                }
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.close();
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Client side: shared room session cache + discovery + ladder dial
// ---------------------------------------------------------------------------

struct DcDialEntry {
    conn: Arc<DcConnInner>,
    notify: Arc<dyn Fn(String) + Send + Sync>,
}

struct DcSession {
    tr: parking_lot::RwLock<Option<Arc<dyn Transport>>>,
    dead: AtomicBool,
    closed: AtomicBool,
    dead_notify: Notify,
    ever_healthy: AtomicBool,
    dials: Mutex<HashMap<[u8; DC_TAG_LEN], DcDialEntry>>,
    watch_stop: Mutex<Option<watch::Sender<bool>>>,
}

impl DcSession {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tr: parking_lot::RwLock::new(None),
            dead: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            dead_notify: Notify::new(),
            ever_healthy: AtomicBool::new(false),
            dials: Mutex::new(HashMap::new()),
            watch_stop: Mutex::new(None),
        })
    }

    fn add(&self, sid: [u8; DC_TAG_LEN], entry: DcDialEntry) {
        self.dials.lock().insert(sid, entry);
    }

    fn remove(&self, sid: &[u8; DC_TAG_LEN]) {
        self.dials.lock().remove(sid);
    }

    fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
        self.dead_notify.notify_waiters();
    }

    fn close(&self) {
        self.dead.store(true, Ordering::Release);
        self.dead_notify.notify_waiters();
        // Gate teardown on `closed` (distinct from `dead`) so a prior `mark_dead()`
        // never prevents `tr.close()`, `dials.drain()`, and `watch_stop` from running.
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Some(tx) = self.watch_stop.lock().take() {
                let _ = tx.send(true);
            }
            let conns: Vec<Arc<DcConnInner>> =
                self.dials.lock().drain().map(|(_, d)| d.conn).collect();
            for c in conns {
                c.close();
            }
            if let Some(tr) = self.tr.write().take() {
                let _ = tr.close();
            }
        }
    }

    fn handle_incoming(&self, peer_id: &str, data: &[u8]) {
        if data.len() >= 15 && &data[..11] == TMZD_SERVER {
            let sid: [u8; 4] = data[11..15].try_into().expect("4");
            let entry = self.dials.lock().get(&sid).map(|d| Arc::clone(&d.notify));
            if let Some(notify) = entry {
                notify(peer_id.to_owned());
            }
            return;
        }
        if data.len() >= 14 && &data[..10] == TMZD_HELLO {
            return; // own hello echo
        }
        if data.len() >= 4 {
            let sid: [u8; 4] = data[..4].try_into().expect("4");
            let conn = self.dials.lock().get(&sid).map(|d| Arc::clone(&d.conn));
            if let Some(c) = conn {
                c.feed(data);
            }
        }
    }
}

static DC_EPOCH: AtomicU64 = AtomicU64::new(0);
static DC_CACHE: OnceLock<Mutex<HashMap<String, Arc<DcSession>>>> = OnceLock::new();
static DC_JOIN_LOCKS: OnceLock<Mutex<HashMap<String, Arc<AsyncMutex<()>>>>> = OnceLock::new();
static SPEC_CACHE: OnceLock<Mutex<HashMap<String, (String, Instant)>>> = OnceLock::new();
static SPEC_WAKE_LOCKS: OnceLock<Mutex<HashMap<String, Arc<AsyncMutex<()>>>>> = OnceLock::new();

fn dc_cache() -> &'static Mutex<HashMap<String, Arc<DcSession>>> {
    DC_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}
fn dc_join_locks() -> &'static Mutex<HashMap<String, Arc<AsyncMutex<()>>>> {
    DC_JOIN_LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn spec_cache() -> &'static Mutex<HashMap<String, (String, Instant)>> {
    SPEC_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}
fn spec_wake_locks() -> &'static Mutex<HashMap<String, Arc<AsyncMutex<()>>>> {
    SPEC_WAKE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dc_key(cfg: &ClientConfig) -> String {
    format!(
        "{}\0{}\0{}",
        cfg.config.provider, cfg.config.room_url, cfg.short_id_hex
    )
}

fn wake_spec_key(cfg: &ClientConfig) -> String {
    format!("{}\0{}", cfg.config.provider, cfg.short_id_hex)
}

fn drop_wake_spec(key: &str) {
    spec_cache().lock().remove(key);
}

fn evict_dc_session(key: &str, sess: &Arc<DcSession>) {
    {
        let mut g = dc_cache().lock();
        if g.get(key).map(|s| Arc::ptr_eq(s, sess)).unwrap_or(false) {
            g.remove(key);
        }
    }
    dc_join_locks().lock().remove(key);
    // Also evict any matching SPEC_CACHE entry so subsequent dials re-query the beacon
    // instead of repeatedly returning a dead room URL.
    let mut parts = key.splitn(3, '\0');
    if let (Some(provider), Some(room_url), Some(short_id)) =
        (parts.next(), parts.next(), parts.next())
    {
        let wk = format!("{provider}\0{short_id}");
        let mut sc = spec_cache().lock();
        if let Some((cached_spec, _)) = sc.get(&wk) {
            if let Some((cp, cr)) = split_provider_room(cached_spec) {
                if cp == provider && cr == room_url {
                    sc.remove(&wk);
                }
            }
        }
    }
    sess.close();
}

/// Closes every cached native room session and bumps the join epoch so in-flight joins discard.
pub fn shutdown_native_sessions() {
    DC_EPOCH.fetch_add(1, Ordering::AcqRel);
    let sessions: Vec<Arc<DcSession>> = dc_cache().lock().drain().map(|(_, s)| s).collect();
    dc_join_locks().lock().clear();
    for s in sessions {
        s.close();
    }
    spec_cache().lock().clear();
}

/// Probes the authoritative DNS wake beacon once (single-flight per `(provider, shortid)`).
/// Returns `Some((provider, room_url))` when the beacon assigned a non-empty room spec, or `None`
/// on timeout / transport error / empty TXT spec (leaving caller free to fall back to static rooms).
async fn query_wake_spec(cfg: &ClientConfig, key: &str) -> Option<(String, String)> {
    let lock = {
        let mut g = spec_wake_locks().lock();
        g.entry(key.to_owned())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    };
    let _guard = lock.lock().await;

    let cached = {
        let mut sc = spec_cache().lock();
        match sc.get(key) {
            Some((s, ts)) if ts.elapsed() < SPEC_CACHE_TTL => Some(s.clone()),
            Some(_) => {
                sc.remove(key);
                None
            }
            None => None,
        }
    };
    let spec = match cached {
        Some(s) => s,
        None => {
            match send_wake_provider(
                &cfg.wake_dns_server,
                &cfg.wake_zone,
                &cfg.config.provider,
                &cfg.short_id_hex,
            )
            .await
            {
                Ok((s, _flags)) => {
                    if !s.trim().is_empty() {
                        spec_cache()
                            .lock()
                            .insert(key.to_owned(), (s.clone(), Instant::now()));
                    }
                    s
                }
                Err(e) => {
                    tracing::warn!(
                        "[native] wake beacon for {} failed: {e} (will fall back to static room if available)",
                        cfg.config.provider
                    );
                    return None;
                }
            }
        }
    };

    if spec.trim().is_empty() {
        tracing::warn!(
            "[native] wake beacon for {} answered empty spec (login required: {:?})",
            cfg.config.provider,
            login_required_providers()
        );
        return None;
    }
    split_provider_room(&spec)
}

async fn acquire_dc_session(cfg: &ClientConfig) -> anyhow::Result<Arc<DcSession>> {
    let key = dc_key(cfg);
    let lock = {
        let mut g = dc_join_locks().lock();
        g.entry(key.clone())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    };
    let _guard = lock.lock().await;
    let epoch = DC_EPOCH.load(Ordering::Acquire);

    if let Some(s) = dc_cache().lock().get(&key).cloned() {
        if !s.dead.load(Ordering::Acquire) {
            return Ok(s);
        }
        evict_dc_session(&key, &s);
    }

    let sess = join_dc_session(cfg, &key).await?;
    let superseded: Vec<Arc<DcSession>> = {
        let mut g = dc_cache().lock();
        if DC_EPOCH.load(Ordering::Acquire) != epoch {
            drop(g);
            sess.close();
            anyhow::bail!(
                "native: session for {}/{} discarded: native path shut down during join",
                cfg.config.provider,
                cfg.config.room_url
            );
        }
        // Evict any prior session for the same `(provider, short_id)` on a different
        // room URL (e.g. beacon rotated rooms on reconnect) so old WebRTC PeerConnections
        // never linger as zombies consuming ~10 MiB each.
        let prefix = format!("{}\0", cfg.config.provider);
        let suffix = format!("\0{}", cfg.short_id_hex);
        let stale_keys: Vec<String> = g
            .keys()
            .filter(|k| *k != &key && k.starts_with(&prefix) && k.ends_with(&suffix))
            .cloned()
            .collect();
        let mut old = Vec::with_capacity(stale_keys.len());
        for sk in stale_keys {
            if let Some(prev) = g.remove(&sk) {
                old.push(prev);
            }
            dc_join_locks().lock().remove(&sk);
        }
        if let Some(prev) = g.insert(key, Arc::clone(&sess)) {
            if !Arc::ptr_eq(&prev, &sess) {
                old.push(prev);
            }
        }
        old
    };
    for prev in superseded {
        prev.close();
    }
    Ok(sess)
}

async fn join_dc_session(cfg: &ClientConfig, cache_key: &str) -> anyhow::Result<Arc<DcSession>> {
    let sess = DcSession::new();
    let tr_name = cfg.config.transport_name();
    let mut opts = cfg.config.transport_options();

    let s_data = Arc::downgrade(&sess);
    let s_peer = Arc::downgrade(&sess);
    let mut on_peer_data: Option<transport::PeerDataCallback> = Some(Arc::new(move |pid, data| {
        if let Some(s) = s_peer.upgrade() {
            s.handle_incoming(pid, data);
        }
    }));

    if auto_confirm_carrier(&tr_name) {
        // Commit b4eb6d5: KCP carriers use one client-side data plane; targeted discovery binds peer.
        on_peer_data = None;
        if let TransportOptions::Vp8(o) = &mut opts {
            o.auto_confirm_targeted = true;
        }
    }

    let tcfg = TransportConfig {
        provider: cfg.config.provider.clone(),
        room_url: cfg.config.room_url.clone(),
        channel_id: cfg.config.channel_id.clone(),
        name: cfg.config.resolved_name(),
        dns_server: cfg.config.dns_server.clone(),
        provider_token: cfg.config.provider_token.clone(),
        options: opts,
        on_data: Some(Arc::new(move |data| {
            if let Some(s) = s_data.upgrade() {
                s.handle_incoming("broadcast", data);
            }
        })),
        on_peer_data,
        engine_override: cfg.config.engine_override.clone(),
        ..Default::default()
    };

    let tr = tokio::time::timeout(DC_JOIN_TIMEOUT, transport::new_transport(&tr_name, tcfg))
        .await
        .map_err(|_| anyhow::anyhow!("native: open {tr_name} timeout"))??;
    *sess.tr.write() = Some(Arc::clone(&tr));

    match tokio::time::timeout(DC_JOIN_TIMEOUT, tr.connect()).await {
        Ok(Ok(())) => {}
        Ok(Err(connect_err)) => {
            let _ = tr.close();
            sess.close();
            anyhow::bail!("native: connect failed: {connect_err}");
        }
        Err(e) => {
            let _ = tr.close();
            sess.close();
            anyhow::bail!("native: connect timeout: {e}");
        }
    }

    let (stop_tx, mut stop_rx) = watch::channel(false);
    *sess.watch_stop.lock() = Some(stop_tx);

    let key_end = cache_key.to_owned();
    let sess_end = Arc::downgrade(&sess);
    tr.set_ended_callback(Arc::new(move |_reason| {
        if let Some(s) = sess_end.upgrade() {
            evict_dc_session(&key_end, &s);
        }
    }));

    let sess_sr = Arc::downgrade(&sess);
    tr.set_should_reconnect(Arc::new(move || {
        sess_sr
            .upgrade()
            .is_some_and(|s| !s.dead.load(Ordering::Acquire))
    }));

    let tr_w = Arc::clone(&tr);
    let key_w = cache_key.to_owned();
    let sess_w = Arc::downgrade(&sess);
    tokio::spawn(async move {
        tokio::select! {
            _ = tr_w.watch_connection() => {}
            _ = stop_rx.changed() => {}
        }
        if let Some(s) = sess_w.upgrade() {
            evict_dc_session(&key_w, &s);
        }
    });

    Ok(sess)
}

/// Dials a native `DcConn` over the VKS room carrier (`TMZD_HELLO` -> `TMZD_SERVER`).
///
/// When `wake_dns_server` and `wake_zone` are both set, tries the beacon-assigned room first
/// and falls back to `cfg.config.room_url` if it is a real static room URL (rejecting placeholders
/// such as `"stub"`). When beacon fields are empty, dials the static room directly without UDP/53.
pub async fn native_dial(cfg: ClientConfig) -> anyhow::Result<DcConn> {
    let has_beacon = !cfg.wake_dns_server.trim().is_empty() && !cfg.wake_zone.trim().is_empty();
    let wake_key = wake_spec_key(&cfg);
    if has_beacon {
        if let Some((p, r)) = query_wake_spec(&cfg, &wake_key).await {
            let mut assigned = cfg.clone();
            assigned.config.provider = p;
            assigned.config.room_url = r;
            match native_dial_room(&assigned, Some(&wake_key)).await {
                Ok(conn) => return Ok(conn),
                Err(e) => {
                    if !is_valid_static_room(&cfg.config.provider, &cfg.config.room_url)
                        || (assigned.config.provider == cfg.config.provider
                            && assigned.config.room_url == cfg.config.room_url)
                    {
                        return Err(e);
                    }
                    tracing::warn!(
                        "[native] beacon room {}/{} failed ({e}); falling back to static room {}",
                        assigned.config.provider,
                        assigned.config.room_url,
                        cfg.config.room_url
                    );
                }
            }
        }
    }

    if !is_valid_static_room(&cfg.config.provider, &cfg.config.room_url) {
        anyhow::bail!(
            "native dial: no room assigned for {} and static room {:?} is not dialable (login required: {:?})",
            cfg.config.provider,
            cfg.config.room_url,
            login_required_providers()
        );
    }
    native_dial_room(&cfg, None).await
}

async fn native_dial_room(
    cfg: &ClientConfig,
    evict_wake_key: Option<&str>,
) -> anyhow::Result<DcConn> {
    let sess = match acquire_dc_session(cfg).await {
        Ok(s) => s,
        Err(e) => {
            if let Some(wk) = evict_wake_key {
                drop_wake_spec(wk);
            }
            return Err(e);
        }
    };

    let tr = sess
        .tr
        .read()
        .clone()
        .ok_or_else(|| anyhow::anyhow!("native dial: transport missing"))?;

    let mut sid = [0u8; DC_TAG_LEN];
    rand::thread_rng().fill_bytes(&mut sid);

    let inner = DcConnInner::new(Some(Arc::clone(&tr)), sid, String::new());
    let key_err = dc_key(cfg);
    let sess_err = Arc::downgrade(&sess);
    *inner.on_write_err.lock() = Some(Arc::new(move |_err| {
        if let Some(s) = sess_err.upgrade() {
            s.mark_dead();
            evict_dc_session(&key_err, &s);
        }
    }));
    let sess_rm = Arc::downgrade(&sess);
    *inner.on_close.lock() = Some(Arc::new(move || {
        if let Some(s) = sess_rm.upgrade() {
            s.remove(&sid);
        }
    }));

    let (peer_tx, mut peer_rx) = mpsc::channel::<String>(1);
    sess.add(
        sid,
        DcDialEntry {
            conn: Arc::clone(&inner),
            notify: Arc::new(move |pid| {
                let _ = peer_tx.try_send(pid);
            }),
        },
    );

    let mut hello = Vec::with_capacity(TMZD_HELLO.len() + DC_TAG_LEN);
    hello.extend_from_slice(TMZD_HELLO);
    hello.extend_from_slice(&sid);

    let _ = send_to(tr.as_ref(), "", &hello);
    let mut resend = tokio::time::interval(Duration::from_secs(1));
    resend.tick().await;
    let budget = tokio::time::sleep(DISCOVERY_BUDGET);
    tokio::pin!(budget);

    let key = dc_key(cfg);
    let tr_name = cfg.config.transport_name();
    let discovered_peer = loop {
        if sess.dead.load(Ordering::Acquire) {
            inner.close();
            evict_dc_session(&key, &sess);
            if let Some(wk) = evict_wake_key {
                drop_wake_spec(wk);
            }
            anyhow::bail!(
                "native dial {}: room {} session closed during discovery",
                cfg.config.provider,
                cfg.config.room_url
            );
        }
        let dead_notified = sess.dead_notify.notified();
        tokio::pin!(dead_notified);
        dead_notified.as_mut().enable();
        if sess.dead.load(Ordering::Acquire) {
            inner.close();
            evict_dc_session(&key, &sess);
            if let Some(wk) = evict_wake_key {
                drop_wake_spec(wk);
            }
            anyhow::bail!(
                "native dial {}: room {} session closed during discovery",
                cfg.config.provider,
                cfg.config.room_url
            );
        }
        tokio::select! {
            Some(peer) = peer_rx.recv() => break peer,
            _ = resend.tick() => {
                let _ = send_to(tr.as_ref(), "", &hello);
            }
            _ = &mut dead_notified => {
                inner.close();
                evict_dc_session(&key, &sess);
                if let Some(wk) = evict_wake_key {
                    drop_wake_spec(wk);
                }
                anyhow::bail!(
                    "native dial {}: room {} session marked dead during discovery",
                    cfg.config.provider,
                    cfg.config.room_url
                );
            }
            _ = tr.watch_connection() => {
                inner.close();
                evict_dc_session(&key, &sess);
                if let Some(wk) = evict_wake_key {
                    drop_wake_spec(wk);
                }
                anyhow::bail!(
                    "native dial {}: transport disconnected during discovery in room {}",
                    cfg.config.provider,
                    cfg.config.room_url
                );
            }
            _ = &mut budget => {
                inner.close();
                evict_dc_session(&key, &sess);
                if let Some(wk) = evict_wake_key {
                    drop_wake_spec(wk);
                }
                anyhow::bail!(
                    "native dial {}: no server in room {} after {:?} (discovery timeout)",
                    cfg.config.provider,
                    cfg.config.room_url,
                    DISCOVERY_BUDGET
                );
            }
        }
    };

    sess.ever_healthy.store(true, Ordering::Release);
    if discovered_peer != "broadcast" && !kcp_carrier(&tr_name) {
        inner.latch_peer(&discovered_peer);
    }
    Ok(DcConn {
        inner,
        local_addr: "vks-dc:client".to_owned(),
        remote_addr: format!("vks-dc:{discovered_peer}"),
        write_wait: None,
    })
}

/// Dials the first spec in the ladder that succeeds.
///
/// Probes the DNS wake beacon at most once per `(provider, shortid)` across the pass;
/// if a beacon-assigned room fails or UDP/53 is blocked, iterates through all remaining
/// valid static `room_url` specs without re-querying UDP/53 or overwriting them.
pub async fn native_dial_ladder(cfgs: &[ClientConfig]) -> anyhow::Result<DcConn> {
    if cfgs.is_empty() {
        anyhow::bail!("native ladder: no spec to dial");
    }
    let mut last_err: Option<anyhow::Error> = None;
    let mut tried_rooms: Vec<(String, String)> = Vec::new();
    let mut probed_beacons: Vec<String> = Vec::new();

    // 1. Try beacon assignment at most once per unique `(provider, shortid)` that has beacon config.
    for cfg in cfgs {
        if cfg.wake_dns_server.trim().is_empty() || cfg.wake_zone.trim().is_empty() {
            continue;
        }
        let wk = wake_spec_key(cfg);
        if probed_beacons.iter().any(|k| k == &wk) {
            continue;
        }
        probed_beacons.push(wk.clone());

        if let Some((p, r)) = query_wake_spec(cfg, &wk).await {
            tried_rooms.push((p.clone(), r.clone()));
            let mut assigned = cfg.clone();
            assigned.config.provider = p;
            assigned.config.room_url = r;
            match native_dial_room(&assigned, Some(&wk)).await {
                Ok(conn) => return Ok(conn),
                Err(e) => {
                    tracing::warn!(
                        "[native] ladder: beacon room {}/{} failed: {e} — falling back to static rooms",
                        assigned.config.provider,
                        assigned.config.room_url
                    );
                    last_err = Some(e);
                }
            }
        }
    }

    // 2. Iterate remaining valid static room specs without repeating UDP/53 wake queries.
    for cfg in cfgs {
        if !is_valid_static_room(&cfg.config.provider, &cfg.config.room_url) {
            continue;
        }
        let pair = (cfg.config.provider.clone(), cfg.config.room_url.clone());
        if tried_rooms.iter().any(|p| p == &pair) {
            continue;
        }
        tried_rooms.push(pair);
        match native_dial_room(cfg, None).await {
            Ok(conn) => return Ok(conn),
            Err(e) => {
                tracing::warn!(
                    "[native] ladder: static room {}/{} failed: {e} — trying next spec",
                    cfg.config.provider,
                    cfg.config.room_url
                );
                last_err = Some(e);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        anyhow::anyhow!(
            "native ladder: no reachable room (beacon failed/empty and no valid static room; login required: {:?})",
            login_required_providers()
        )
    }))
}

// ---------------------------------------------------------------------------
// Server side: DcListener + watch_idle
// ---------------------------------------------------------------------------

struct DcListenerInner {
    tr: parking_lot::RwLock<Option<Arc<dyn Transport>>>,
    conns: Mutex<HashMap<[u8; DC_TAG_LEN], Arc<DcConnInner>>>,
    accept_tx: mpsc::Sender<DcConn>,
    closed: AtomicBool,
    close_notify: Notify,
    idle: Duration,
    pin_peer: bool,
    last_activity_ns: AtomicI64,
    authenticator: Option<Arc<dyn ShortIdAuthenticator>>,
}

impl DcListenerInner {
    fn touch(&self) {
        self.last_activity_ns
            .store(now_unix_nanos(), Ordering::Release);
    }

    fn live_conns(&self) -> usize {
        self.conns
            .lock()
            .values()
            .filter(|c| !c.is_closed())
            .count()
    }

    fn idle_expired(&self) -> bool {
        if self.idle.is_zero() {
            return false;
        }
        if self.live_conns() > 0 {
            return false;
        }
        let last = self.last_activity_ns.load(Ordering::Acquire);
        if last == 0 {
            return false;
        }
        let elapsed_ns = now_unix_nanos().saturating_sub(last);
        elapsed_ns >= self.idle.as_nanos() as i64
    }

    fn handle_hello(self: &Arc<Self>, peer_id: &str, sid: [u8; DC_TAG_LEN]) {
        self.touch();
        let target_peer = if self.pin_peer { peer_id } else { "" };
        let mut answer = Vec::with_capacity(TMZD_SERVER.len() + DC_TAG_LEN);
        answer.extend_from_slice(TMZD_SERVER);
        answer.extend_from_slice(&sid);

        let tr = self.tr.read().clone();
        let Some(tr) = tr else {
            return;
        };

        {
            let g = self.conns.lock();
            if g.contains_key(&sid) {
                drop(g);
                let _ = send_to(tr.as_ref(), target_peer, &answer);
                return;
            }
        }

        let Ok(permit) = self.accept_tx.try_reserve() else {
            return;
        };

        let inner = DcConnInner::new(Some(Arc::clone(&tr)), sid, target_peer.to_owned());
        let l_weak = Arc::downgrade(self);
        *inner.on_close.lock() = Some(Arc::new(move || {
            if let Some(l) = l_weak.upgrade() {
                l.conns.lock().remove(&sid);
            }
        }));
        self.conns.lock().insert(sid, Arc::clone(&inner));
        let _ = send_to(tr.as_ref(), target_peer, &answer);

        let conn = DcConn {
            inner,
            local_addr: "vks-dc:server".to_owned(),
            remote_addr: format!("vks-dc:{}", hex::encode(sid)),
            write_wait: None,
        };
        permit.send(conn);
    }

    fn route(&self, data: &[u8]) {
        if data.len() < DC_TAG_LEN {
            return;
        }
        self.touch();
        let sid: [u8; DC_TAG_LEN] = data[..DC_TAG_LEN].try_into().expect("4");
        let conn = self.conns.lock().get(&sid).cloned();
        if let Some(c) = conn {
            c.feed(data);
        }
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.close_notify.notify_waiters();
            let conns: Vec<Arc<DcConnInner>> = self.conns.lock().drain().map(|(_, c)| c).collect();
            for c in conns {
                c.close();
            }
            if let Some(tr) = self.tr.write().take() {
                let _ = tr.close();
            }
        }
    }
}

/// Listener accepting `DcConn` streams over a VKS conference room.
pub struct DcListener {
    inner: Arc<DcListenerInner>,
    accept_rx: AsyncMutex<mpsc::Receiver<DcConn>>,
}

impl DcListener {
    pub async fn accept(&self) -> io::Result<DcConn> {
        let mut rx = self.accept_rx.lock().await;
        let closed = self.inner.close_notify.notified();
        tokio::pin!(closed);
        closed.as_mut().enable();
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "listener closed",
            ));
        }
        tokio::select! {
            biased;
            _ = &mut closed => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "listener closed")),
            maybe = rx.recv() => maybe.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "listener closed")),
        }
    }

    /// Accepts the next connection boxed as a `tamizdat_core::traits::AsyncStream`.
    pub async fn accept_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        self.accept()
            .await
            .map(|c| Box::new(c) as Box<dyn AsyncStream>)
    }

    pub fn authenticator(&self) -> Option<Arc<dyn ShortIdAuthenticator>> {
        self.inner.authenticator.clone()
    }

    pub fn live_conns(&self) -> usize {
        self.inner.live_conns()
    }

    pub fn idle_expired(&self) -> bool {
        self.inner.idle_expired()
    }

    pub fn touch(&self) {
        self.inner.touch();
    }

    pub fn close(&self) {
        self.inner.close();
    }
}

impl Drop for DcListener {
    fn drop(&mut self) {
        self.close();
    }
}

/// Joins the room as the server host and returns a [`DcListener`] yielding one `DcConn` per
/// discovered client session.
pub async fn native_listen(
    cfg: VksConfig,
    authenticator: Option<Arc<dyn ShortIdAuthenticator>>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<DcListener> {
    let (accept_tx, accept_rx) = mpsc::channel::<DcConn>(16);
    let tr_name = cfg.transport_name();
    let inner = Arc::new(DcListenerInner {
        tr: parking_lot::RwLock::new(None),
        conns: Mutex::new(HashMap::new()),
        accept_tx,
        closed: AtomicBool::new(false),
        close_notify: Notify::new(),
        idle: cfg.idle_timeout,
        pin_peer: kcp_carrier(&tr_name),
        last_activity_ns: AtomicI64::new(0),
        authenticator,
    });

    let l_data = Arc::downgrade(&inner);
    let l_peer = Arc::downgrade(&inner);
    let tcfg = TransportConfig {
        provider: cfg.provider.clone(),
        room_url: cfg.room_url.clone(),
        channel_id: cfg.channel_id.clone(),
        name: cfg.resolved_name(),
        dns_server: cfg.dns_server.clone(),
        provider_token: cfg.provider_token.clone(),
        options: cfg.transport_options(),
        on_data: Some(Arc::new(move |data| {
            let Some(l) = l_data.upgrade() else { return };
            if data.len() >= 14 && &data[..10] == TMZD_HELLO {
                let sid: [u8; 4] = data[10..14].try_into().expect("4");
                l.handle_hello("", sid);
                return;
            }
            l.route(data);
        })),
        on_peer_data: Some(Arc::new(move |pid, data| {
            let Some(l) = l_peer.upgrade() else { return };
            if data.len() >= 14 && &data[..10] == TMZD_HELLO {
                let sid: [u8; 4] = data[10..14].try_into().expect("4");
                l.handle_hello(pid, sid);
                return;
            }
            l.route(data);
        })),
        engine_override: cfg.engine_override.clone(),
        ..Default::default()
    };

    let tr = transport::new_transport(&tr_name, tcfg).await?;
    *inner.tr.write() = Some(Arc::clone(&tr));
    if let Err(e) = tr.connect().await {
        let _ = tr.close();
        return Err(e);
    }

    let l_end = Arc::downgrade(&inner);
    tr.set_ended_callback(Arc::new(move |_reason| {
        if let Some(l) = l_end.upgrade() {
            l.close();
        }
    }));

    let l_sh = Arc::clone(&inner);
    tokio::spawn(async move {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    l_sh.close();
                }
            }
            _ = l_sh.close_notify.notified() => {}
        }
    });

    if !inner.idle.is_zero() {
        let l_idle = Arc::clone(&inner);
        l_idle.touch();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = l_idle.close_notify.notified() => break,
                    _ = iv.tick() => {
                        if l_idle.idle_expired() {
                            tracing::info!("[native] listen: room idle for {:?} — releasing", l_idle.idle);
                            l_idle.close();
                            break;
                        }
                    }
                }
            }
        });
    }

    Ok(DcListener {
        inner,
        accept_rx: AsyncMutex::new(accept_rx),
    })
}

/// Test helper exposing idle expiration rules directly without joining a room.
pub struct IdleTestListener {
    inner: Arc<DcListenerInner>,
    _rx: mpsc::Receiver<DcConn>,
}

impl IdleTestListener {
    pub fn new(idle: Duration) -> Self {
        let (tx, rx) = mpsc::channel(4);
        Self {
            inner: Arc::new(DcListenerInner {
                tr: parking_lot::RwLock::new(None),
                conns: Mutex::new(HashMap::new()),
                accept_tx: tx,
                closed: AtomicBool::new(false),
                close_notify: Notify::new(),
                idle,
                pin_peer: false,
                last_activity_ns: AtomicI64::new(0),
                authenticator: None,
            }),
            _rx: rx,
        }
    }

    pub fn touch(&self) {
        self.inner.touch();
    }

    pub fn set_last_activity_unix_nanos(&self, ns: i64) {
        self.inner.last_activity_ns.store(ns, Ordering::Release);
    }

    pub fn add_open_conn(&self, tag: [u8; 4]) {
        let c = DcConnInner::new(None, tag, String::new());
        self.inner.conns.lock().insert(tag, c);
    }

    pub fn idle_expired(&self) -> bool {
        self.inner.idle_expired()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;

    struct DummyTransport {
        closed: AtomicBool,
    }

    impl DummyTransport {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                closed: AtomicBool::new(false),
            })
        }
    }

    #[async_trait]
    impl Transport for DummyTransport {
        async fn connect(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn send(&self, _data: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn close(&self) -> io::Result<()> {
            self.closed.store(true, Ordering::Release);
            Ok(())
        }
        fn set_reconnect_callback(&self, _cb: Arc<dyn Fn() + Send + Sync>) {}
        fn set_should_reconnect(&self, _f: Arc<dyn Fn() -> bool + Send + Sync>) {}
        fn set_ended_callback(&self, _cb: Arc<dyn Fn(String) + Send + Sync>) {}
        async fn watch_connection(&self) {}
        fn can_send(&self) -> bool {
            !self.closed.load(Ordering::Acquire)
        }
        fn features(&self) -> crate::olc::transport::Features {
            crate::olc::transport::Features::default()
        }
        fn reconnect(&self, _reason: &str) {}
    }

    #[test]
    fn dc_session_close_still_closes_transport_after_mark_dead() {
        let sess = DcSession::new();
        let tr = DummyTransport::new();
        *sess.tr.write() = Some(Arc::clone(&tr) as Arc<dyn Transport>);

        let conn = DcConnInner::new(Some(Arc::clone(&tr) as Arc<dyn Transport>), [1, 2, 3, 4], String::new());
        let weak_sess = Arc::downgrade(&sess);
        *conn.on_write_err.lock() = Some(Arc::new(move |_| {
            if let Some(s) = weak_sess.upgrade() {
                s.mark_dead();
            }
        }));
        sess.add(
            [1, 2, 3, 4],
            DcDialEntry {
                conn: Arc::clone(&conn),
                notify: Arc::new(|_| {}),
            },
        );

        // Regression test: previously `mark_dead()` set `dead=true` which caused `close()`
        // to skip `tr.close()` and leak the entire WebRTC/Goolom session forever.
        sess.mark_dead();
        assert!(!tr.closed.load(Ordering::Acquire));

        sess.close();
        assert!(tr.closed.load(Ordering::Acquire), "transport must be closed even after mark_dead");
        assert!(conn.is_closed(), "child DcConn must be closed");
        assert!(sess.tr.read().is_none(), "transport slot must be cleared");
        assert!(conn.on_write_err.lock().is_none(), "on_write_err callback must be cleared");
    }

    #[test]
    fn dc_cache_eviction_and_shutdown_drop_sessions_without_cycles() {
        let sess1 = DcSession::new();
        let tr1 = DummyTransport::new();
        *sess1.tr.write() = Some(Arc::clone(&tr1) as Arc<dyn Transport>);

        let key1 = "telemost\0https://telemost.yandex.ru/j/room-old\0deadbeef01020304".to_owned();
        let weak1 = Arc::downgrade(&sess1);
        dc_cache().lock().insert(key1.clone(), sess1);

        // Simulate `acquire_dc_session` superseding an old room for the same (provider, short_id).
        let key2 = "telemost\0https://telemost.yandex.ru/j/room-new\0deadbeef01020304".to_owned();
        let sess2 = DcSession::new();
        let tr2 = DummyTransport::new();
        *sess2.tr.write() = Some(Arc::clone(&tr2) as Arc<dyn Transport>);

        let old: Vec<Arc<DcSession>> = {
            let mut g = dc_cache().lock();
            let prefix = "telemost\0";
            let suffix = "\0deadbeef01020304";
            let stale: Vec<String> = g
                .keys()
                .filter(|k| *k != &key2 && k.starts_with(prefix) && k.ends_with(suffix))
                .cloned()
                .collect();
            let mut evicted = Vec::new();
            for sk in stale {
                if let Some(p) = g.remove(&sk) {
                    evicted.push(p);
                }
            }
            g.insert(key2.clone(), sess2);
            evicted
        };
        for p in old {
            p.close();
        }

        assert!(tr1.closed.load(Ordering::Acquire), "superseded room transport must be closed");
        assert!(weak1.upgrade().is_none(), "superseded DcSession must have zero lingering strong refs");

        shutdown_native_sessions();
        assert!(tr2.closed.load(Ordering::Acquire));
    }
}
