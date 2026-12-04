//! Authenticated TLS 1.3 + HTTP/2 dialer and transport stream wrappers.
//!
//! Uses vendored `rustls` 0.23.44 (`session_id_hook` + `tamizdat_server_static_pub`
//! + `Resumption::disabled()`), ClientHello fragmentation (`ClientHelloFragmenter`
//! + `GenevaBandit`), Linux `TCP_QUICKACK`, and `RecordFragmenter` H2 shaping.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use rand::Rng;
use rustls::client::BrowserFingerprint;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tamizdat_auth::{build_session_id, derive_psk};
use tamizdat_core::dpi::fingerprint::{BrowserProfile, FingerprintId};
use tamizdat_core::dpi::fragmenter::ClientHelloFragmenter;
use tamizdat_core::dpi::geneva::GenevaBandit;
use tamizdat_core::dpi::shaper::RecordFragmenter;
use tamizdat_core::quickack::set_tcp_quickack;
use tamizdat_core::telemetry::global_telemetry;
use tamizdat_core::{AsyncPacketConn, AsyncStream};
use tamizdat_h2::client::{ConfigBundleFetch, H2Client, H2ClientConfig};
use tamizdat_h2::{
    ConnectRequest, H2StreamConn, H2TunnelError, UdpFrameDecoder, CLOSE_WRITE_DRAIN_TIMEOUT,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{watch, Mutex};
use tokio_rustls::TlsConnector;

use crate::sessionid_cache::SessionIdCache;

/// Process-wide v2 SessionID nonce cache.
pub fn global_session_id_cache() -> &'static SessionIdCache {
    static CACHE: OnceLock<SessionIdCache> = OnceLock::new();
    CACHE.get_or_init(SessionIdCache::new)
}

/// Process-wide adaptive Geneva fragmentation bandit shared across clients.
pub fn global_geneva_bandit() -> &'static Arc<GenevaBandit> {
    static BANDIT: OnceLock<Arc<GenevaBandit>> = OnceLock::new();
    BANDIT.get_or_init(|| Arc::new(GenevaBandit::new()))
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("bad server name: {0}")]
    BadServerName(String),
    #[error("h2: {0}")]
    H2(#[from] H2TunnelError),
    #[error("config: {0}")]
    Config(String),
    #[error("client is closed")]
    Closed,
    #[error("handshake rate limited")]
    RateLimited,
}

/// Server authentication parameters from a `tamizdat://` URI.
#[derive(Clone, Debug)]
pub struct ServerIdentity {
    pub server_pub: [u8; 32],
    pub short_id: [u8; 8],
}

/// Custom underlying stream dialer hook (used for `vksnative` datachannel or tests).
pub type RawDialHook = Arc<
    dyn Fn(
            String,
        )
            -> Pin<Box<dyn std::future::Future<Output = io::Result<Box<dyn AsyncStream>>> + Send>>
        + Send
        + Sync,
>;

/// Options controlling TLS + ClientHello obfuscation during dial.
#[derive(Clone)]
pub struct DialOptions {
    pub wire_version: u8,
    pub tcp_fragmentation: bool,
    pub connect_timeout: Duration,
    pub bandit: Option<Arc<GenevaBandit>>,
    pub raw_dialer: Option<RawDialHook>,
    /// Browser TLS 1.3 ClientHello fingerprint mimicry profile (None = stock rustls).
    pub fingerprint: Option<FingerprintId>,
    /// Optional TCP keepalive idle interval (e.g. `Some(Duration::from_secs(300))`
    /// on iOS to let the cellular radio drop to IDLE between keepalive probes).
    pub tcp_keepalive: Option<Duration>,
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            wire_version: 2,
            tcp_fragmentation: true,
            connect_timeout: Duration::from_secs(15),
            bandit: Some(global_geneva_bandit().clone()),
            raw_dialer: None,
            fingerprint: Some(FingerprintId::ChromeAuto),
            tcp_keepalive: None,
        }
    }
}

/// Map a Tamizdat [`FingerprintId`] to the vendored `rustls` [`BrowserFingerprint`].
pub const fn to_rustls_fingerprint(fp: FingerprintId) -> BrowserFingerprint {
    match fp.browser_profile() {
        BrowserProfile::Chrome => BrowserFingerprint::Chrome,
        BrowserProfile::Safari => BrowserFingerprint::Safari,
        BrowserProfile::Ios => BrowserFingerprint::Ios,
        BrowserProfile::Firefox => BrowserFingerprint::Firefox,
        BrowserProfile::Edge => BrowserFingerprint::Edge,
    }
}

/// Build the vendored `rustls::ClientConfig` with Tamizdat's `session_id_hook`
/// and optional browser TLS 1.3 ClientHello mimicry.
pub fn build_tls_client_config(
    identity: &ServerIdentity,
    wire_version: u8,
    cached_nonce: Option<[u8; 8]>,
    fingerprint: Option<FingerprintId>,
) -> Result<rustls::ClientConfig, ClientError> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let server_pub = identity.server_pub;
    let short_id = identity.short_id;
    let wire_version = wire_version.clamp(1, 2);

    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
    .with_no_client_auth();
    // Real browsers advertise ["h2", "http/1.1"]; both Go and Rust tamizdat-server
    // configure ALPN ["h2"] and always negotiate "h2".
    config.alpn_protocols = if fingerprint.is_some() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"h2".to_vec()]
    };
    config.tamizdat_server_static_pub = server_pub;
    config.resumption = rustls::client::Resumption::disabled();
    config.browser_fingerprint = fingerprint.map(to_rustls_fingerprint);
    config.session_id_hook = Some(Arc::new(move |shared, ks| {
        let psk = derive_psk(shared.secret_bytes(), &short_id)
            .map_err(|e| rustls::Error::General(format!("tamizdat psk: {e}")))?;
        let eph_pub: [u8; 32] = ks
            .pub_key()
            .try_into()
            .map_err(|_| rustls::Error::General("tamizdat: bad key share length".into()))?;
        let sid = build_session_id(&psk, &short_id, &eph_pub, cached_nonce, wire_version);
        Ok(sid.0)
    }));

    Ok(config)
}

/// Dial an authenticated Tamizdat TLS 1.3 stream over TCP (or custom raw dialer).
pub async fn dial_authenticated(
    addr: &str,
    sni: &str,
    identity: &ServerIdentity,
    wire_version: u8,
) -> Result<Box<dyn AsyncStream>, ClientError> {
    let opts = DialOptions {
        wire_version,
        ..DialOptions::default()
    };
    dial_authenticated_with_options(addr, sni, identity, &opts, global_session_id_cache()).await
}

/// Full-featured authenticated TLS 1.3 dial with custom options & nonce cache.
pub async fn dial_authenticated_with_options(
    addr: &str,
    sni: &str,
    identity: &ServerIdentity,
    opts: &DialOptions,
    nonce_cache: &SessionIdCache,
) -> Result<Box<dyn AsyncStream>, ClientError> {
    let wire_version = opts.wire_version.clamp(1, 2);

    let cached_nonce = if wire_version >= 2 {
        Some(nonce_cache.acquire(addr, identity.short_id)?)
    } else {
        None
    };

    let config = build_tls_client_config(identity, wire_version, cached_nonce, opts.fingerprint)?;

    let connector = TlsConnector::from(Arc::new(config));
    let dns_name = ServerName::try_from(sni.to_string())
        .map_err(|_| ClientError::BadServerName(sni.to_string()))?;

    let start = std::time::Instant::now();
    if let Some(raw_dial) = &opts.raw_dialer {
        let stream = tokio::time::timeout(opts.connect_timeout, (raw_dial)(addr.to_string()))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "raw dial timeout"))??;
        let frag = wrap_fragmenter(stream, opts, addr);
        let bandit_ctx = opts
            .bandit
            .as_ref()
            .and_then(|b| frag.strategy().map(|st| (Arc::clone(b), st)));
        let tls_res = tokio::time::timeout(opts.connect_timeout, connector.connect(dns_name, frag))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"));
        match tls_res {
            Ok(Ok(s)) => {
                if opts.fingerprint.is_some() && s.get_ref().1.alpn_protocol() != Some(b"h2") {
                    let negotiated = s
                        .get_ref()
                        .1
                        .alpn_protocol()
                        .map(|p| String::from_utf8_lossy(p).into_owned())
                        .unwrap_or_else(|| "<none>".into());
                    s.get_ref().0.report_outcome(false);
                    return Err(ClientError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("expected ALPN h2, negotiated {negotiated}"),
                    )));
                }
                s.get_ref().0.report_outcome(true);
                global_telemetry().observe_handshake_nanos(start.elapsed().as_nanos() as i64);
                Ok(Box::new(s))
            }
            Ok(Err(e)) => {
                if let Some((b, st)) = bandit_ctx {
                    b.report_outcome(addr, st, false);
                }
                Err(ClientError::Io(e))
            }
            Err(e) => {
                if let Some((b, st)) = bandit_ctx {
                    b.report_outcome(addr, st, false);
                }
                Err(ClientError::Io(e))
            }
        }
    } else {
        let tcp = tokio::time::timeout(opts.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timeout"))??;
        let _ = tcp.set_nodelay(true);
        if let Some(keepalive) = opts.tcp_keepalive {
            let _ = apply_tcp_keepalive(&tcp, keepalive);
        }
        let frag = wrap_fragmenter(tcp, opts, addr);
        let bandit_ctx = opts
            .bandit
            .as_ref()
            .and_then(|b| frag.strategy().map(|st| (Arc::clone(b), st)));
        let tls_res = tokio::time::timeout(opts.connect_timeout, connector.connect(dns_name, frag))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"));
        match tls_res {
            Ok(Ok(s)) => {
                if opts.fingerprint.is_some() && s.get_ref().1.alpn_protocol() != Some(b"h2") {
                    let negotiated = s
                        .get_ref()
                        .1
                        .alpn_protocol()
                        .map(|p| String::from_utf8_lossy(p).into_owned())
                        .unwrap_or_else(|| "<none>".into());
                    s.get_ref().0.report_outcome(false);
                    return Err(ClientError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("expected ALPN h2, negotiated {negotiated}"),
                    )));
                }
                s.get_ref().0.report_outcome(true);
                let _ = set_tcp_quickack(s.get_ref().0.inner(), true);
                global_telemetry().observe_handshake_nanos(start.elapsed().as_nanos() as i64);
                Ok(Box::new(s))
            }
            Ok(Err(e)) => {
                if let Some((b, st)) = bandit_ctx {
                    b.report_outcome(addr, st, false);
                }
                Err(ClientError::Io(e))
            }
            Err(e) => {
                if let Some((b, st)) = bandit_ctx {
                    b.report_outcome(addr, st, false);
                }
                Err(ClientError::Io(e))
            }
        }
    }
}

fn wrap_fragmenter<S>(inner: S, opts: &DialOptions, server_addr: &str) -> ClientHelloFragmenter<S> {
    if opts.tcp_fragmentation {
        if let Some(bandit) = &opts.bandit {
            return ClientHelloFragmenter::with_bandit(
                inner,
                true,
                bandit.clone(),
                server_addr,
                None,
            );
        }
    }
    ClientHelloFragmenter::new(inner, opts.tcp_fragmentation)
}

/// Abstract poolable transport trait (implemented by [`H2Transport`] and mock
/// transports in `connpool` unit tests).
pub trait PoolTransport: Send + Sync + 'static {
    fn is_closed(&self) -> bool;
    fn is_draining(&self) -> bool;
    fn mark_draining(&self);
    fn close(&self);
    fn stream_count(&self) -> u32;
    fn reserve_stream_slot(&self) -> bool;
    fn release_stream_slot(&self);
    fn set_bytes_soft_cap(&self, cap: i64);
    fn sni(&self) -> &str;
    fn touch(&self);
    fn last_active_unix_ns(&self) -> i64;
}

/// Live H2 client transport tracked inside `ConnPool`.
pub struct H2Transport {
    client: H2Client,
    server_addr: String,
    sni: String,
    max_streams: u32,
    active_streams: AtomicU32,
    bytes_sent: AtomicI64,
    bytes_soft_cap: AtomicI64,
    last_active_unix_ns: AtomicI64,
    draining: AtomicBool,
    closed: Arc<AtomicBool>,
    fragmenter: RecordFragmenter,
    drain_timeout: Duration,
}

impl H2Transport {
    pub async fn connect_over(
        io: Box<dyn AsyncStream>,
        server_addr: impl Into<String>,
        sni: impl Into<String>,
        max_streams: u32,
        record_fragmentation: bool,
        drain_timeout: Duration,
    ) -> Result<Arc<Self>, ClientError> {
        Self::connect_over_with_config(
            io,
            server_addr,
            sni,
            max_streams,
            record_fragmentation,
            drain_timeout,
            H2ClientConfig::default(),
        )
        .await
    }

    pub async fn connect_over_with_config(
        io: Box<dyn AsyncStream>,
        server_addr: impl Into<String>,
        sni: impl Into<String>,
        max_streams: u32,
        record_fragmentation: bool,
        drain_timeout: Duration,
        h2_config: H2ClientConfig,
    ) -> Result<Arc<Self>, ClientError> {
        let h2_client = H2Client::connect_with_config(io, h2_config).await?;
        let t = Arc::new(Self {
            client: h2_client,
            server_addr: server_addr.into(),
            sni: sni.into(),
            max_streams,
            active_streams: AtomicU32::new(0),
            bytes_sent: AtomicI64::new(0),
            bytes_soft_cap: AtomicI64::new(0),
            last_active_unix_ns: AtomicI64::new(now_unix_ns()),
            draining: AtomicBool::new(false),
            closed: Arc::new(AtomicBool::new(false)),
            fragmenter: RecordFragmenter::new(record_fragmentation),
            drain_timeout,
        });
        Ok(t)
    }

    fn handle_tunnel_error(&self, e: &H2TunnelError, holds_caller_slot: bool) {
        if self.client.is_closed() {
            self.close();
            return;
        }
        if is_outer_dead_error(e) {
            let other_streams = if holds_caller_slot {
                self.stream_count() > 1
            } else {
                self.stream_count() > 0
            };
            if e.is_go_away() && other_streams {
                self.mark_draining();
            } else {
                self.close();
            }
        }
    }

    pub fn add_bytes_sent(&self, n: usize) {
        if n == 0 {
            return;
        }
        // Conservative 6x outer-wire budget multiplier matching Go h2transport.go.
        let total = self.bytes_sent.fetch_add((n as i64) * 6, Ordering::Relaxed) + (n as i64) * 6;
        let cap = self.bytes_soft_cap.load(Ordering::Relaxed);
        if cap > 0 && total >= cap {
            self.mark_draining();
        }
    }

    /// Open a TCP CONNECT tunnel stream (caller must have reserved a stream slot).
    pub async fn open_tcp_stream(
        self: &Arc<Self>,
        destination: &str,
    ) -> Result<Box<dyn AsyncStream>, ClientError> {
        self.touch();
        let req = ConnectRequest::tcp(destination);
        let res = self.client.open_connect(&self.server_addr, req).await;
        let connected = match res {
            Ok(c) => c,
            Err(e) => {
                self.handle_tunnel_error(&e, true);
                return Err(ClientError::H2(e));
            }
        };
        Ok(Box::new(ShapedH2Stream {
            inner: connected.into_stream_conn(),
            transport: Arc::clone(self),
            fragmenter: self.fragmenter,
        }))
    }

    /// Open a UDP CONNECT packet tunnel (`Samizdat-Protocol: udp/1`).
    pub async fn open_udp_tunnel(
        self: &Arc<Self>,
        destination: &str,
    ) -> Result<Box<dyn AsyncPacketConn>, ClientError> {
        self.touch();
        let req = ConnectRequest::udp(destination);
        let res = self.client.open_connect(&self.server_addr, req).await;
        let connected = match res {
            Ok(c) => c,
            Err(e) => {
                self.handle_tunnel_error(&e, true);
                return Err(ClientError::H2(e));
            }
        };
        let target_addr = destination
            .parse::<SocketAddr>()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let (close_tx, _) = watch::channel(false);
        Ok(Box::new(H2UdpPacketConn {
            send: Mutex::new(connected.send),
            recv: Mutex::new((connected.recv, UdpFrameDecoder::new(), VecDeque::new())),
            target_addr,
            transport: Arc::clone(self),
            closed: AtomicBool::new(false),
            close_tx,
        }))
    }

    /// Fetch the server-pushed cover-config bundle over `tamizdat-config.invalid:443`.
    pub async fn fetch_config_bundle(
        &self,
        if_none_match: Option<&str>,
    ) -> Result<ConfigBundleFetch, ClientError> {
        match self
            .client
            .fetch_config_bundle_parsed(false, if_none_match)
            .await
        {
            Ok(v) => Ok(v),
            Err(e) => {
                self.handle_tunnel_error(&e, false);
                Err(ClientError::H2(e))
            }
        }
    }

    pub fn drain_timeout(&self) -> Duration {
        self.drain_timeout
    }
}

impl PoolTransport for H2Transport {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.client.is_closed()
    }

    fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire) || self.client.is_draining()
    }

    fn mark_draining(&self) {
        if !self.draining.swap(true, Ordering::AcqRel) {
            self.client.mark_draining();
            let timeout = self.drain_timeout;
            if !timeout.is_zero() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let closed = Arc::clone(&self.closed);
                    let client = self.client.clone();
                    handle.spawn(async move {
                        tokio::time::sleep(timeout).await;
                        if !closed.swap(true, Ordering::AcqRel) {
                            client.close();
                        }
                    });
                }
            }
        }
    }

    fn close(&self) {
        self.draining.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
        self.client.close();
    }

    fn stream_count(&self) -> u32 {
        self.active_streams.load(Ordering::Acquire)
    }

    fn reserve_stream_slot(&self) -> bool {
        if self.is_closed() || self.is_draining() {
            return false;
        }
        loop {
            let cur = self.active_streams.load(Ordering::Acquire);
            if self.max_streams > 0 && cur >= self.max_streams {
                return false;
            }
            if self
                .active_streams
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if self.is_closed() || self.is_draining() {
                    self.active_streams.fetch_sub(1, Ordering::AcqRel);
                    return false;
                }
                return true;
            }
        }
    }

    fn release_stream_slot(&self) {
        let _ = self
            .active_streams
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(1))
            });
    }

    fn set_bytes_soft_cap(&self, cap: i64) {
        self.bytes_soft_cap.store(cap, Ordering::Release);
    }

    fn sni(&self) -> &str {
        &self.sni
    }

    fn touch(&self) {
        self.last_active_unix_ns
            .store(now_unix_ns(), Ordering::Relaxed);
    }

    fn last_active_unix_ns(&self) -> i64 {
        self.last_active_unix_ns.load(Ordering::Relaxed)
    }
}

/// TCP stream wrapper releasing the pool stream slot on drop and applying
/// optional outer `RecordFragmenter` chunking + outer-wire byte accounting.
struct ShapedH2Stream {
    inner: H2StreamConn,
    transport: Arc<H2Transport>,
    fragmenter: RecordFragmenter,
}

impl Drop for ShapedH2Stream {
    fn drop(&mut self) {
        let _ = self.inner.close_write();
        self.transport.release_stream_slot();
    }
}

impl AsyncRead for ShapedH2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ShapedH2Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.fragmenter.enabled() && buf.len() >= 64 {
            let frags = this.fragmenter.fragment(buf);
            if frags.len() > 1 {
                let mut written = 0usize;
                for frag in frags {
                    match Pin::new(&mut this.inner).poll_write(cx, frag) {
                        Poll::Ready(Ok(0)) => {
                            if written > 0 {
                                return Poll::Ready(Ok(written));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "H2 shaped fragment write zero",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            written += n;
                            this.transport.add_bytes_sent(n);
                            if n < frag.len() {
                                return Poll::Ready(Ok(written));
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            if written > 0 {
                                return Poll::Ready(Ok(written));
                            }
                            return Poll::Ready(Err(e));
                        }
                        Poll::Pending => {
                            if written > 0 {
                                return Poll::Ready(Ok(written));
                            }
                            return Poll::Pending;
                        }
                    }
                }
                return Poll::Ready(Ok(written));
            }
        }

        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.transport.add_bytes_sent(n);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = CLOSE_WRITE_DRAIN_TIMEOUT;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Framed UDP packet connection over a single H2 CONNECT `udp/1` stream.
struct H2UdpPacketConn {
    send: Mutex<h2::SendStream<Bytes>>,
    recv: Mutex<(h2::RecvStream, UdpFrameDecoder, VecDeque<Bytes>)>,
    target_addr: SocketAddr,
    transport: Arc<H2Transport>,
    closed: AtomicBool,
    close_tx: watch::Sender<bool>,
}

/// Ensures cancelling or erroring mid-frame immediately poisons the UDP tunnel
/// so subsequent callers never emit desynchronized length-prefixed bytes.
struct UdpFrameWriteGuard<'a> {
    conn: &'a H2UdpPacketConn,
    partial_sent: bool,
}

impl Drop for UdpFrameWriteGuard<'_> {
    fn drop(&mut self) {
        if self.partial_sent {
            self.conn.closed.store(true, Ordering::Release);
            let _ = self.conn.close_tx.send(true);
        }
    }
}

async fn wait_udp_closed(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

impl Drop for H2UdpPacketConn {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.close_tx.send(true);
        self.transport.release_stream_slot();
    }
}

#[async_trait]
impl AsyncPacketConn for H2UdpPacketConn {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut close_rx = self.close_tx.subscribe();
        if self.closed.load(Ordering::Acquire) || *close_rx.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "udp tunnel closed",
            ));
        }
        let mut guard = tokio::select! {
            biased;
            _ = wait_udp_closed(&mut close_rx) => {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "udp tunnel closed"));
            }
            g = self.recv.lock() => g,
        };
        let (recv, decoder, queue) = &mut *guard;
        loop {
            if self.closed.load(Ordering::Acquire) || *close_rx.borrow() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "udp tunnel closed",
                ));
            }
            if let Some(pkt) = queue.pop_front() {
                if pkt.len() > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "udp datagram ({} bytes) exceeds receive buffer ({} bytes)",
                            pkt.len(),
                            buf.len()
                        ),
                    ));
                }
                buf[..pkt.len()].copy_from_slice(&pkt);
                return Ok((pkt.len(), self.target_addr));
            }
            let next = tokio::select! {
                biased;
                _ = wait_udp_closed(&mut close_rx) => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "udp tunnel closed"));
                }
                chunk = recv.data() => chunk,
            };
            let Some(chunk) = next else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "udp stream EOF",
                ));
            };
            let bytes = chunk.map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
            if !bytes.is_empty() {
                let _ = recv.flow_control().release_capacity(bytes.len());
            }
            let frames = decoder
                .push(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            queue.extend(frames);
        }
    }

    async fn send_to(&self, buf: &[u8], _target: SocketAddr) -> io::Result<usize> {
        let mut close_rx = self.close_tx.subscribe();
        if self.closed.load(Ordering::Acquire) || *close_rx.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "udp tunnel closed",
            ));
        }
        let mut remaining = tamizdat_h2::encode_udp_frame(buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let total_wire = remaining.len();
        let mut send = tokio::select! {
            biased;
            _ = wait_udp_closed(&mut close_rx) => {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "udp tunnel closed"));
            }
            g = self.send.lock() => g,
        };
        if self.closed.load(Ordering::Acquire) || *close_rx.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "udp tunnel closed",
            ));
        }
        let mut frame_guard = UdpFrameWriteGuard {
            conn: self,
            partial_sent: false,
        };
        while !remaining.is_empty() {
            send.reserve_capacity(remaining.len());
            let cap_poll = tokio::select! {
                biased;
                _ = wait_udp_closed(&mut close_rx) => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "udp tunnel closed"));
                }
                res = std::future::poll_fn(|cx| send.poll_capacity(cx)) => res,
            };
            let cap = match cap_poll {
                Some(Ok(n)) if n > 0 => n,
                Some(Ok(_)) => continue,
                Some(Err(e)) => {
                    self.closed.store(true, Ordering::Release);
                    let _ = self.close_tx.send(true);
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, e));
                }
                None => {
                    self.closed.store(true, Ordering::Release);
                    let _ = self.close_tx.send(true);
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "udp stream capacity closed",
                    ));
                }
            };
            let chunk_len = cap.min(remaining.len());
            let chunk = remaining.split_to(chunk_len);
            if let Err(e) = send.send_data(chunk, false) {
                self.closed.store(true, Ordering::Release);
                let _ = self.close_tx.send(true);
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, e));
            }
            frame_guard.partial_sent = !remaining.is_empty();
        }
        frame_guard.partial_sent = false;
        self.transport.add_bytes_sent(total_wire);
        Ok(buf.len())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
    }

    async fn close(&self) -> io::Result<()> {
        let was_closed = self.closed.swap(true, Ordering::AcqRel);
        let _ = self.close_tx.send(true);
        if !was_closed {
            let mut send = self.send.lock().await;
            let _ = send.send_data(Bytes::new(), true);
        }
        Ok(())
    }
}

pub fn randomized_bytes_soft_cap(base: i64) -> i64 {
    if base <= 0 {
        return 0;
    }
    base + rand::thread_rng().gen_range(0..=1536)
}

pub(crate) fn is_outer_dead_error(e: &H2TunnelError) -> bool {
    e.is_outer_dead()
}

pub(crate) fn is_outer_dead_client_error(e: &ClientError) -> bool {
    match e {
        ClientError::H2(h2_err) => h2_err.is_outer_dead(),
        ClientError::Io(io_err) => matches!(
            io_err.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::TimedOut
                | io::ErrorKind::NotConnected
                | io::ErrorKind::WriteZero
        ),
        ClientError::Closed => true,
        _ => false,
    }
}

pub(crate) fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

/// Certificate verifier matching Go's `InsecureSkipVerify: true` (server
/// authenticity is bound cryptographically via the SessionID HMAC + static key).
#[derive(Debug)]
struct AcceptAnyServerCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

/// Configure OS-level TCP keepalive idle interval on `stream` without pulling
/// extra crate dependencies (supports Windows MSVC, Linux gnu/musl, macOS/iOS).
#[cfg(unix)]
fn apply_tcp_keepalive(stream: &TcpStream, idle: Duration) -> io::Result<()> {
    use std::ffi::{c_int, c_void};
    use std::os::fd::AsRawFd;

    extern "C" {
        fn setsockopt(
            socket: c_int,
            level: c_int,
            name: c_int,
            value: *const c_void,
            option_len: u32,
        ) -> c_int;
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const SOL_SOCKET: c_int = 0xffff;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const SO_KEEPALIVE: c_int = 0x0008;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const IPPROTO_TCP: c_int = 6;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const TCP_KEEPIDLE_OPT: c_int = 0x10; // TCP_KEEPALIVE on Darwin/iOS
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const TCP_KEEPINTVL_OPT: c_int = 0x101;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const TCP_KEEPCNT_OPT: c_int = 0x102;

    #[cfg(target_os = "linux")]
    const SOL_SOCKET: c_int = 1;
    #[cfg(target_os = "linux")]
    const SO_KEEPALIVE: c_int = 9;
    #[cfg(target_os = "linux")]
    const IPPROTO_TCP: c_int = 6;
    #[cfg(target_os = "linux")]
    const TCP_KEEPIDLE_OPT: c_int = 4;
    #[cfg(target_os = "linux")]
    const TCP_KEEPINTVL_OPT: c_int = 5;
    #[cfg(target_os = "linux")]
    const TCP_KEEPCNT_OPT: c_int = 6;

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
    {
        let fd = stream.as_raw_fd();
        let enable: c_int = 1;
        let idle_secs: c_int = idle.as_secs().clamp(1, i32::MAX as u64) as c_int;
        let intvl_secs: c_int = 75;
        let cnt: c_int = 8;

        let set = |level: c_int, opt: c_int, val: &c_int| -> io::Result<()> {
            let rc = unsafe {
                setsockopt(
                    fd,
                    level,
                    opt,
                    (val as *const c_int).cast::<c_void>(),
                    std::mem::size_of::<c_int>() as u32,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };

        set(SOL_SOCKET, SO_KEEPALIVE, &enable)?;
        set(IPPROTO_TCP, TCP_KEEPIDLE_OPT, &idle_secs)?;
        let _ = set(IPPROTO_TCP, TCP_KEEPINTVL_OPT, &intvl_secs);
        let _ = set(IPPROTO_TCP, TCP_KEEPCNT_OPT, &cnt);
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
    {
        let _ = (stream, idle);
        Ok(())
    }
}

#[cfg(windows)]
fn apply_tcp_keepalive(stream: &TcpStream, idle: Duration) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawSocket;

    #[repr(C)]
    struct TcpKeepalive {
        onoff: u32,
        keepalivetime: u32,
        keepaliveinterval: u32,
    }

    const SIO_KEEPALIVE_VALS: u32 = 0x9800_0004;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
            lp_completion_routine: *mut c_void,
        ) -> i32;
    }

    let ka = TcpKeepalive {
        onoff: 1,
        keepalivetime: idle.as_millis().clamp(1_000, u32::MAX as u128) as u32,
        keepaliveinterval: 75_000,
    };
    let mut returned: u32 = 0;
    let rc = unsafe {
        WSAIoctl(
            stream.as_raw_socket() as usize,
            SIO_KEEPALIVE_VALS,
            (&ka as *const TcpKeepalive).cast::<c_void>(),
            std::mem::size_of::<TcpKeepalive>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(unix, windows)))]
fn apply_tcp_keepalive(_stream: &TcpStream, _idle: Duration) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use tamizdat_core::dpi::geneva::Strategy;
    use tamizdat_h2::server::{self, ServerRequest};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn shaped_h2_stream_drains_pending_on_poll_read_without_flush() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);

        // Server accepts one CONNECT stream and echoes 256 bytes back once received.
        let server_task = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
            let mut handlers = Vec::new();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                handlers.push(tokio::spawn(async move {
                    assert_eq!(req.method(), http::Method::CONNECT);
                    let mut recv = req.into_body();
                    let mut send = respond
                        .send_response(server::connect_ok_response(), false)
                        .unwrap();
                    let mut collected = Vec::new();
                    while collected.len() < 256 {
                        let chunk = recv.data().await.unwrap().unwrap();
                        let _ = recv.flow_control().release_capacity(chunk.len());
                        collected.extend_from_slice(&chunk);
                    }
                    send.send_data(Bytes::from(collected), true).unwrap();
                }));
            }
            for h in handlers {
                let _ = h.await;
            }
        });

        let transport = H2Transport::connect_over(
            Box::new(client_io),
            "127.0.0.1:443",
            "ok.ru",
            16,
            true, // enable RecordFragmenter so >=64B writes queue pending_chunks
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        assert!(transport.reserve_stream_slot());
        let mut stream = transport.open_tcp_stream("example.com:80").await.unwrap();

        let payload: Vec<u8> = (0..256).map(|i| (i as u8).wrapping_mul(31)).collect();
        // Deliberately write_all >= 64B and read_exact WITHOUT calling flush().
        stream.write_all(&payload).await.unwrap();

        let mut echoed = vec![0u8; 256];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
            .await
            .expect("ShapedH2Stream::poll_read deadlocked waiting on undrained pending_chunks")
            .unwrap();
        assert_eq!(echoed, payload);

        drop(stream);
        drop(transport);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn shaped_h2_stream_split_concurrent_reader_does_not_deadlock() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);

        let server_task = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
            let mut handlers = Vec::new();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                handlers.push(tokio::spawn(async move {
                    let mut recv = req.into_body();
                    let mut send = respond
                        .send_response(server::connect_ok_response(), false)
                        .unwrap();
                    let mut collected = Vec::new();
                    while collected.len() < 517 {
                        let chunk = recv.data().await.unwrap().unwrap();
                        let _ = recv.flow_control().release_capacity(chunk.len());
                        collected.extend_from_slice(&chunk);
                    }
                    send.send_data(Bytes::from(collected), true).unwrap();
                }));
            }
            for h in handlers {
                let _ = h.await;
            }
        });

        let transport = H2Transport::connect_over(
            Box::new(client_io),
            "127.0.0.1:443",
            "ok.ru",
            16,
            true,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        assert!(transport.reserve_stream_slot());
        let stream = transport.open_tcp_stream("example.com:443").await.unwrap();
        let (mut rd, mut wr) = tokio::io::split(stream);

        // Mirror netstack.rs: reader task is already parked in poll_read BEFORE
        // the writer sends a single >=64B request without calling flush().
        let reader_task = tokio::spawn(async move {
            let mut echoed = vec![0u8; 517];
            rd.read_exact(&mut echoed).await.unwrap();
            echoed
        });
        tokio::task::yield_now().await;

        let payload: Vec<u8> = (0..517).map(|i| (i as u8).wrapping_mul(17)).collect();
        wr.write_all(&payload).await.unwrap();

        let echoed = tokio::time::timeout(Duration::from_secs(2), reader_task)
            .await
            .expect("split ShapedH2Stream deadlocked when reader was parked before write_all")
            .unwrap();
        assert_eq!(echoed, payload);

        drop(wr);
        drop(transport);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn concurrent_h2_connect_and_bundle_fetch_succeed_without_race() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);

        let server_task = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
            let mut handles = Vec::new();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                handles.push(tokio::spawn(async move {
                    if matches!(
                        server::classify_request(&req),
                        Ok(ServerRequest::ConfigBundle { .. })
                    ) {
                        let body = Bytes::from_static(br#"{"v":1,"sni":[]}"#);
                        let resp = server::config_bundle_response(Some("\"e1\""), Some(60));
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(body, true).unwrap();
                    } else {
                        let mut recv = req.into_body();
                        let mut send = respond
                            .send_response(server::connect_ok_response(), false)
                            .unwrap();
                        if let Some(Ok(chunk)) = recv.data().await {
                            let _ = recv.flow_control().release_capacity(chunk.len());
                            send.send_data(chunk, true).unwrap();
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        });

        let transport = H2Transport::connect_over(
            Box::new(client_io),
            "127.0.0.1:443",
            "ok.ru",
            16,
            false,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        // Fire 6 concurrent pairs of CONNECT + bundle fetch on the same H2Transport.
        for _ in 0..6 {
            assert!(transport.reserve_stream_slot());
            let (tcp_res, bundle_res) = tokio::join!(
                transport.open_tcp_stream("1.1.1.1:443"),
                transport.fetch_config_bundle(None),
            );
            let mut stream = tcp_res.expect("concurrent open_tcp_stream failed");
            let bundle = bundle_res.expect("concurrent fetch_config_bundle failed");
            match bundle {
                ConfigBundleFetch::Ok { body, etag, .. } => {
                    assert_eq!(body.as_ref(), br#"{"v":1,"sni":[]}"#);
                    assert_eq!(etag.as_deref(), Some("\"e1\""));
                }
                other => panic!("unexpected bundle response: {other:?}"),
            }
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut out = [0u8; 4];
            stream.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"ping");
        }

        drop(transport);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn geneva_bandit_switches_strategy_after_tls_handshake_failure() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap().to_string();
        // Immediately close accepted sockets to force a TLS handshake error.
        let srv = tokio::spawn(async move {
            if let Ok((sock, _)) = ln.accept().await {
                drop(sock);
            }
        });

        let bandit = Arc::new(GenevaBandit::greedy());
        assert_eq!(bandit.pick(&addr), Strategy::SniSplit);

        let identity = ServerIdentity {
            server_pub: [0x11; 32],
            short_id: [0x22; 8],
        };
        let opts = DialOptions {
            wire_version: 2,
            tcp_fragmentation: true,
            connect_timeout: Duration::from_secs(2),
            bandit: Some(Arc::clone(&bandit)),
            raw_dialer: None,
            ..DialOptions::default()
        };
        let cache = SessionIdCache::new();
        let res = dial_authenticated_with_options(&addr, "ok.ru", &identity, &opts, &cache).await;
        assert!(res.is_err());

        // Because SniSplit recorded a loss (score 1/3 < 1/2), greedy bandit must rotate away.
        assert_ne!(bandit.pick(&addr), Strategy::SniSplit);
        let _ = srv.await;
    }

    #[test]
    fn is_outer_dead_error_recognizes_h2_04_formats() {
        let dead_cases = [
            H2TunnelError::Stream("connection error received: not a result of an error".into()),
            H2TunnelError::Stream("unexpected end of file".into()),
            H2TunnelError::Stream("connection aborted".into()),
            H2TunnelError::Stream("timed out".into()),
            H2TunnelError::Stream("stream ID overflowed".into()),
            H2TunnelError::Stream("received GOAWAY".into()),
            H2TunnelError::Stream("connection closed".into()),
            H2TunnelError::Stream("unexpected EOF".into()),
            H2TunnelError::Stream("broken pipe".into()),
            H2TunnelError::Stream("connection reset by peer".into()),
            H2TunnelError::StreamClosed,
            H2TunnelError::GoAway("connection error received: not a result of an error".into()),
            H2TunnelError::ConnectionClosed("transport died".into()),
        ];
        for err in &dead_cases {
            assert!(
                is_outer_dead_error(err),
                "expected outer-dead classification for {err:?}"
            );
        }

        let live_cases = [
            H2TunnelError::PaymentRequired,
            H2TunnelError::ConnectRejected(502),
            H2TunnelError::HttpStatus(404),
            H2TunnelError::Stream("stream error received: stream no longer needed".into()),
            H2TunnelError::InvalidAuthority,
        ];
        for err in &live_cases {
            assert!(
                !is_outer_dead_error(err),
                "did not expect outer-dead classification for {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn h2_udp_packet_conn_close_wakes_parked_recv_from_and_checks_buf_size() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let srv = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
            let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(server::connect_ok_response(), false)
                .unwrap();
            let _recv = req.into_body();
            // Send one 10-byte datagram, then stay open without sending EOF.
            let frame = tamizdat_h2::encode_udp_frame(b"0123456789").unwrap();
            send.send_data(frame, false).unwrap();
            while let Some(Ok(_)) = h2_srv.accept().await {}
        });

        let transport = H2Transport::connect_over(
            Box::new(client_io),
            "127.0.0.1:443",
            "ok.ru",
            16,
            false,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(transport.reserve_stream_slot());
        let udp: Arc<dyn AsyncPacketConn> =
            Arc::from(transport.open_udp_tunnel("8.8.8.8:53").await.unwrap());

        // Buffer smaller than 10-byte datagram must return InvalidInput instead of silent truncation.
        let mut tiny = [0u8; 4];
        let small_err = udp.recv_from(&mut tiny).await.unwrap_err();
        assert_eq!(small_err.kind(), io::ErrorKind::InvalidInput);

        // Now park recv_from on an idle stream and call close() from another task.
        let udp_reader = Arc::clone(&udp);
        let reader_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            udp_reader.recv_from(&mut buf).await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        udp.close().await.unwrap();

        let err = tokio::time::timeout(Duration::from_secs(1), reader_task)
            .await
            .expect("H2UdpPacketConn::close() did not wake parked recv_from()")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        drop(udp);
        transport.close();
        let _ = srv.await;
    }

    #[tokio::test]
    async fn h2_transport_mark_draining_forces_close_after_drain_timeout() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok(_)) = h2_srv.accept().await {}
        });

        let transport = H2Transport::connect_over(
            Box::new(client_io),
            "127.0.0.1:443",
            "ok.ru",
            16,
            false,
            Duration::from_millis(50),
        )
        .await
        .unwrap();
        assert!(!transport.is_draining());
        assert!(!transport.is_closed());

        transport.mark_draining();
        assert!(transport.is_draining());

        tokio::time::timeout(Duration::from_secs(1), async {
            while !transport.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("drain_timeout did not force-close draining H2Transport");

        let _ = tokio::time::timeout(Duration::from_secs(1), srv).await;
    }
}
