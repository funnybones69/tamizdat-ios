//! VK TURN client — singleflight credential acquisition, anti-storm backoff,
//! TURN UDP/TCP allocation, 400-packet warm-up (`VK_TURN_WARM`), KCP session
//! pool, and 7-byte mux stream dialing.
//! 1:1 port of Go `internal/transport/vkturn/client.go`.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use parking_lot::Mutex;
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};
use tokio::sync::broadcast;

use crate::fragpoc::UdpFramedPacketConn;
use crate::turn_client::{TurnClient, TurnClientConfig, TurnTransport};
use crate::vkcreds::{self, FileCaptchaSolver};

use super::credstore::{
    cred_backoff_duration, cred_expiry, hash_digest, load_persistent_creds, save_persistent_creds,
    PersistentCreds, CREDENTIAL_ACQUIRE_TIMEOUT,
};
use super::kcp_conn::KcpStream;
use super::mux::{
    read_raw_frame, write_raw_frame, MuxSession, MuxStream, FRAME_HELLO, FRAME_HELLO_OK,
};
use super::{
    clamp_max_frame_payload, clamp_worker_count, duration_or_default, Credentials, VkTurnError,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_SESSION_TIMEOUT, SHORT_ID_LEN, UDP_DESTINATION_PREFIX,
};

pub type AcquireCredsFn = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<Credentials, String>> + Send>> + Send + Sync,
>;

#[derive(Clone)]
pub struct ClientConfig {
    pub server_addr: String,
    pub short_id: [u8; SHORT_ID_LEN],
    pub vk_hashes: Vec<String>,
    pub vk_app_id: String,
    pub vk_app_secret: String,
    pub user_agent: String,
    pub device_id: String,
    pub sni: String,
    pub workers: usize,
    pub use_udp: bool,
    pub turn_host: String,
    pub turn_port: String,
    pub direct: bool,
    pub credentials: Option<Credentials>,
    pub max_frame_payload: usize,
    pub connect_timeout: Duration,
    pub session_timeout: Duration,
    pub cred_cache_path: Option<PathBuf>,
    pub captcha_dir: Option<PathBuf>,
    /// Test injection seam for credential acquisition.
    pub acquire_override: Option<AcquireCredsFn>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_addr: String::new(),
            short_id: [0u8; SHORT_ID_LEN],
            vk_hashes: Vec::new(),
            vk_app_id: String::new(),
            vk_app_secret: String::new(),
            user_agent: String::new(),
            device_id: String::new(),
            sni: "calls.okcdn.ru".into(),
            workers: 0,
            use_udp: false,
            turn_host: String::new(),
            turn_port: String::new(),
            direct: false,
            credentials: None,
            max_frame_payload: 0,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            session_timeout: DEFAULT_SESSION_TIMEOUT,
            cred_cache_path: None,
            captcha_dir: None,
            acquire_override: None,
        }
    }
}

struct ClientState {
    sessions: Vec<Arc<MuxSession>>,
    rr: usize,
    closed: bool,
    creds: Option<Credentials>,
    creds_expiry: Option<SystemTime>,
    cred_inflight: Option<broadcast::Sender<Result<Credentials, String>>>,
    cred_backoff: Option<SystemTime>,
    cred_fails: usize,
    last_cred_err: Option<String>,
}

pub struct Client {
    config: ClientConfig,
    workers: usize,
    max_frame_payload: usize,
    connect_timeout: Duration,
    _session_timeout: Duration,
    state: Mutex<ClientState>,
}

impl Client {
    pub fn new(mut config: ClientConfig) -> Result<Arc<Self>, VkTurnError> {
        if config.server_addr.is_empty() {
            return Err(VkTurnError::Config("ServerAddr is required".into()));
        }
        if config.short_id == [0u8; SHORT_ID_LEN] {
            return Err(VkTurnError::Config("ShortID is required".into()));
        }
        if config.sni.is_empty() {
            config.sni = "calls.okcdn.ru".into();
        }
        let workers = clamp_worker_count(config.workers);
        let max_frame_payload = clamp_max_frame_payload(config.max_frame_payload);
        let connect_timeout = duration_or_default(config.connect_timeout, DEFAULT_CONNECT_TIMEOUT);
        let session_timeout = duration_or_default(config.session_timeout, DEFAULT_SESSION_TIMEOUT);

        let mut initial_creds = None;
        let mut initial_expiry = None;
        if let Some(ref path) = config.cred_cache_path {
            if let Ok(pc) = load_persistent_creds(path) {
                initial_expiry = pc.expires_at_system_time();
                initial_creds = Some(pc.to_credentials());
                tracing::info!("[vkturn] loaded cached credentials from disk");
            }
        }

        Ok(Arc::new(Self {
            config,
            workers,
            max_frame_payload,
            connect_timeout,
            _session_timeout: session_timeout,
            state: Mutex::new(ClientState {
                sessions: Vec::new(),
                rr: 0,
                closed: false,
                creds: initial_creds,
                creds_expiry: initial_expiry,
                cred_inflight: None,
                cred_backoff: None,
                cred_fails: 0,
                last_cred_err: None,
            }),
        }))
    }

    pub async fn dial_stream(self: &Arc<Self>, address: &str) -> Result<MuxStream, VkTurnError> {
        if address.is_empty() {
            return Err(VkTurnError::Config("empty destination".into()));
        }
        let sess = self.pick_session().await?;
        let (stream, open_rx) = sess.open_stream(address).await?;
        match tokio::time::timeout(self.connect_timeout, open_rx).await {
            Ok(Ok(Ok(()))) => Ok(stream),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(VkTurnError::Closed),
            Err(_) => Err(VkTurnError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "vkturn stream open timeout",
            ))),
        }
    }

    pub async fn dial_udp_packet(
        self: &Arc<Self>,
        address: &str,
    ) -> Result<UdpFramedPacketConn, VkTurnError> {
        if address.is_empty() {
            return Err(VkTurnError::Config("empty UDP destination".into()));
        }
        let dest = format!("{UDP_DESTINATION_PREFIX}{address}");
        let stream = self.dial_stream(&dest).await?;
        Ok(UdpFramedPacketConn::from_stream_and_addr(
            Box::new(stream),
            address,
        ))
    }

    pub fn close(&self) {
        let sessions = {
            let mut st = self.state.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            std::mem::take(&mut st.sessions)
        };
        for sess in sessions {
            sess.close();
        }
    }

    async fn pick_session(self: &Arc<Self>) -> Result<Arc<MuxSession>, VkTurnError> {
        self.ensure_sessions().await?;
        let mut st = self.state.lock();
        if st.closed {
            return Err(VkTurnError::Closed);
        }
        st.sessions.retain(|s| !s.is_closed());
        if st.sessions.is_empty() {
            return Err(VkTurnError::NoSession);
        }
        let idx = st.rr % st.sessions.len();
        st.rr = st.rr.wrapping_add(1);
        Ok(Arc::clone(&st.sessions[idx]))
    }

    async fn ensure_sessions(self: &Arc<Self>) -> Result<(), VkTurnError> {
        let need = {
            let mut st = self.state.lock();
            if st.closed {
                return Err(VkTurnError::Closed);
            }
            st.sessions.retain(|s| !s.is_closed());
            self.workers.saturating_sub(st.sessions.len())
        };
        if need == 0 {
            return Ok(());
        }
        let mut last_err = None;
        for i in 0..need {
            match self.connect_session(i).await {
                Ok(sess) => {
                    let mut st = self.state.lock();
                    if st.closed {
                        drop(st);
                        sess.close();
                        return Err(VkTurnError::Closed);
                    }
                    st.sessions.push(sess);
                }
                Err(err) => {
                    last_err = Some(err);
                    if !self.active_sessions().is_empty() {
                        return Ok(());
                    }
                }
            }
        }
        if self.active_sessions().is_empty() {
            if let Some(err) = last_err {
                return Err(err);
            }
        }
        Ok(())
    }

    fn active_sessions(&self) -> Vec<Arc<MuxSession>> {
        let mut st = self.state.lock();
        st.sessions.retain(|s| !s.is_closed());
        st.sessions.clone()
    }

    async fn connect_session(self: &Arc<Self>, idx: usize) -> Result<Arc<MuxSession>, VkTurnError> {
        let mut conn: KcpStream = if self.config.direct
            || (self.config.vk_hashes.is_empty() && self.config.credentials.is_none())
        {
            self.direct_kcp().await?
        } else {
            self.turn_kcp(idx).await?
        };

        tokio::time::timeout(self.connect_timeout, async {
            write_raw_frame(&mut conn, FRAME_HELLO, 0, &self.config.short_id).await?;
            let fr = read_raw_frame(&mut conn).await?;
            if fr.typ != FRAME_HELLO_OK {
                return Err(VkTurnError::AuthFailed);
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            VkTurnError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "vkturn hello timeout",
            ))
        })??;

        Ok(MuxSession::new(
            conn,
            self.max_frame_payload,
            false,
            self.config.short_id,
            None,
        ))
    }

    async fn direct_kcp(&self) -> Result<KcpStream, VkTurnError> {
        let peer: SocketAddr = tokio::net::lookup_host(&self.config.server_addr)
            .await?
            .next()
            .ok_or_else(|| {
                VkTurnError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    "cannot resolve server addr",
                ))
            })?;
        let stream = tokio::time::timeout(self.connect_timeout, KcpStream::connect_udp(peer))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct KCP dial timeout"))??;
        Ok(stream)
    }

    async fn turn_kcp(self: &Arc<Self>, idx: usize) -> Result<KcpStream, VkTurnError> {
        let creds = self.get_credentials().await?;
        if creds.turn_urls.is_empty() {
            return Err(VkTurnError::Config("no TURN urls".into()));
        }
        let mut turn_addr = creds.turn_urls[idx % creds.turn_urls.len()].clone();
        if let Some((h, p)) = turn_addr.rsplit_once(':') {
            let host = if self.config.turn_host.is_empty() {
                h
            } else {
                &self.config.turn_host
            };
            let port = if self.config.turn_port.is_empty() {
                p
            } else {
                &self.config.turn_port
            };
            turn_addr = format!("{host}:{port}");
        }

        let tc = TurnClient::connect(TurnClientConfig {
            server_addr: turn_addr,
            username: creds.user.clone(),
            password: creds.pass.clone(),
            transport: if self.config.use_udp {
                TurnTransport::Udp
            } else {
                TurnTransport::Tcp
            },
            timeout: self.connect_timeout,
        })
        .await?;

        let relayed = tc.allocate().await?;
        tracing::info!("[vkturn] TURN relay allocated: {relayed} (idx={idx})");

        let peer: SocketAddr = tokio::net::lookup_host(&self.config.server_addr)
            .await?
            .next()
            .ok_or_else(|| {
                VkTurnError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    "resolve vkturn peer failed",
                ))
            })?;

        let relay = Arc::new(tc.relay_conn());

        // VK TURN relay drops sparse datagrams; warm up with 400 dense padding
        // packets when VK_TURN_WARM is set (feat/vks-transport parity).
        if std::env::var("VK_TURN_WARM")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
        {
            let mut warm = vec![0u8; 1200];
            for (i, b) in warm.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(7);
            }
            let mut sent = 0usize;
            for _ in 0..400 {
                if relay.send_datagram(&warm, peer).await.is_ok() {
                    sent += 1;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            tracing::info!(
                "[vkturn] warm-up: sent {sent}/400 padding packets to {}",
                self.config.server_addr
            );
        }

        tracing::info!(
            "[vkturn] starting KCP session to {} via relay",
            self.config.server_addr
        );
        let kcp_stream = KcpStream::connect_over_packet_conn(relay, peer);

        // Periodic 10s STUN Binding keepalive.
        let tc_ka = Arc::clone(&tc);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(10));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if tc_ka.send_binding_request().await.is_err() {
                    break;
                }
            }
        });

        Ok(kcp_stream)
    }

    pub async fn get_credentials(self: &Arc<Self>) -> Result<Credentials, VkTurnError> {
        if let Some(ref static_creds) = self.config.credentials {
            return Ok(static_creds.clone());
        }

        let wait_rx: broadcast::Receiver<Result<Credentials, String>>;
        let is_leader: Option<broadcast::Sender<Result<Credentials, String>>>;
        {
            let mut st = self.state.lock();
            let now = SystemTime::now();

            // 1. Fresh in-memory cache hit.
            if let (Some(creds), Some(exp)) = (&st.creds, st.creds_expiry) {
                if now < exp {
                    return Ok(creds.clone());
                }
            }

            // 2. Backoff window.
            if let Some(backoff_until) = st.cred_backoff {
                if now < backoff_until {
                    if let Some(creds) = &st.creds {
                        return Ok(creds.clone());
                    }
                    let wait = backoff_until.duration_since(now).unwrap_or_default();
                    let err_msg = st
                        .last_cred_err
                        .clone()
                        .unwrap_or_else(|| "acquisition failed".into());
                    return Err(VkTurnError::Config(format!(
                        "credential acquisition backing off {}s: {err_msg}",
                        wait.as_secs()
                    )));
                }
            }

            // 3. Join existing in-flight acquisition (singleflight).
            if let Some(ref tx) = st.cred_inflight {
                wait_rx = tx.subscribe();
                is_leader = None;
            } else {
                // 4. Re-read disk cache before contacting VK.
                if let Some(ref path) = self.config.cred_cache_path {
                    if let Ok(pc) = load_persistent_creds(path) {
                        if let Some(exp) = pc.expires_at_system_time() {
                            if now < exp {
                                let creds = pc.to_credentials();
                                st.creds = Some(creds.clone());
                                st.creds_expiry = Some(exp);
                                st.cred_fails = 0;
                                st.cred_backoff = None;
                                st.last_cred_err = None;
                                tracing::info!("[vkturn] adopted seeded credentials from cache");
                                return Ok(creds);
                            }
                        }
                    }
                }
                let (tx, rx) = broadcast::channel(1);
                st.cred_inflight = Some(tx.clone());
                wait_rx = rx;
                is_leader = Some(tx);
            }
        }

        if let Some(tx) = is_leader {
            let client = Arc::clone(self);
            tokio::spawn(async move {
                let res =
                    tokio::time::timeout(CREDENTIAL_ACQUIRE_TIMEOUT, client.acquire_from_vk())
                        .await
                        .unwrap_or_else(|_| Err("credential acquire timeout".into()));

                {
                    let mut st = client.state.lock();
                    st.cred_inflight = None;
                    match &res {
                        Ok(creds) => {
                            st.cred_fails = 0;
                            st.last_cred_err = None;
                            st.cred_backoff = None;
                            let exp = cred_expiry(creds, SystemTime::now());
                            st.creds = Some(creds.clone());
                            st.creds_expiry = Some(exp);
                            if let Some(ref path) = client.config.cred_cache_path {
                                let digest = client
                                    .config
                                    .vk_hashes
                                    .first()
                                    .map(|h| hash_digest(h))
                                    .unwrap_or_default();
                                let pc = PersistentCreds::from_credentials(creds, digest, exp);
                                if let Err(e) = save_persistent_creds(path, &pc) {
                                    tracing::warn!("[vkturn] persist credentials failed: {e}");
                                }
                            }
                        }
                        Err(err) => {
                            st.cred_fails += 1;
                            let backoff = cred_backoff_duration(st.cred_fails);
                            st.last_cred_err = Some(err.clone());
                            st.cred_backoff = Some(SystemTime::now() + backoff);
                            tracing::warn!(
                                fails = st.cred_fails,
                                backoff_secs = backoff.as_secs(),
                                "[vkturn] credential acquisition failed: {err}"
                            );
                        }
                    }
                }
                let _ = tx.send(res);
            });
        }

        let mut rx = wait_rx;
        match rx.recv().await {
            Ok(Ok(creds)) => Ok(creds),
            Ok(Err(e)) => Err(VkTurnError::Config(e)),
            Err(_) => Err(VkTurnError::Closed),
        }
    }

    async fn acquire_from_vk(&self) -> Result<Credentials, String> {
        if let Some(ref ov) = self.config.acquire_override {
            return ov().await;
        }
        if self.config.vk_hashes.is_empty() {
            return Err("vkturn: VKHashes is required when direct=false".into());
        }
        let mut cfg = vkcreds::Config {
            app_id: self.config.vk_app_id.clone(),
            app_secret: self.config.vk_app_secret.clone(),
            user_agent: self.config.user_agent.clone(),
            device_id: self.config.device_id.clone(),
            max_retries: 1,
            ..Default::default()
        };
        if self.config.vk_hashes.len() > 1 {
            cfg.secondary_hash = self.config.vk_hashes[1].clone();
        }
        if let Some(ref dir) = self.config.captcha_dir {
            cfg.captcha_solver = Some(Arc::new(FileCaptchaSolver::new(dir.clone())));
        }

        let mut last_err = String::from("no hashes tried");
        for hash in &self.config.vk_hashes {
            match vkcreds::get_credentials(&cfg, hash).await {
                Ok(vc) => {
                    return Ok(Credentials {
                        user: vc.user,
                        pass: vc.pass,
                        turn_urls: vc.turn_urls,
                        lifetime: vc.lifetime,
                        fetched: SystemTime::now(),
                    });
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        Err(last_err)
    }
}

#[derive(Clone)]
pub struct VkTurnDialer(pub Arc<Client>);

#[async_trait]
impl AsyncDialer for VkTurnDialer {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        let s = self.0.dial_stream(addr).await?;
        Ok(Box::new(s))
    }

    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        let p = self.0.dial_udp_packet(addr).await?;
        Ok(Box::new(p))
    }
}
