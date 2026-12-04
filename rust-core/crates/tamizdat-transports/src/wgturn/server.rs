//! DTLS + WireGuard inbound server (`GETCONF`/`READY`/`WAKEUP` protocol,
//! per-device IP & key allocation, downlink token-bucket pacing, and
//! `ShortIdAuthenticator` / `OutboundBridge` integration) — 1:1 port of Go
//! `internal/wgturn/server.go` and `internal/wgturn/conn.go`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tamizdat_core::traits::{ShortIdAuthenticator, TrafficAccounting};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use webrtc_util::conn::{Conn as WebrtcConn, Listener as WebrtcListener};

use super::dtls_conn::listen_dtls;
use super::keys::{generate_keypair, load_or_generate_keys, WgKeys};
use super::outbound_bridge::{ClientIdentityLookup, OutboundBridge, OutboundResolver};
use super::usertun::{UserTun, UserTunConfig};
use super::wireguard::{WgDevice, WgPeerConfig};

pub const WG_MTU: usize = 1280;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(90);
const GETCONF_WAIT_TIME: Duration = Duration::from_secs(5 * 60);
const READY_WAIT_TIME: Duration = Duration::from_secs(10 * 60);
const DEFAULT_DNS: &str = "1.1.1.1";
const DEFAULT_KEEPALIVE: u16 = 25;
const PACER_BURST_BYTES: f64 = 4096.0;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientIdentity {
    pub short_id_hex: String,
    pub user_id: String,
    pub user_name: String,
    pub session_id: String,
}

#[derive(Debug, Clone)]
pub struct Flow {
    pub network: String,
    pub source_ip: String,
    pub dest_host: String,
    pub dest_port: u16,
    pub identity: ClientIdentity,
}

/// Validates a GETCONF request; returns `Ok(identity)` or `Err(deny_reason)`.
pub type AuthenticatorFn = Arc<dyn Fn(&str, &str) -> Result<ClientIdentity, String> + Send + Sync>;

/// Chooses an outbound tag for a decapsulated wgturn flow (`""` = default, `"block"` = drop).
pub type FlowRouterFn = Arc<dyn Fn(Flow) -> String + Send + Sync>;

#[derive(Clone)]
pub struct Config {
    pub listen_addr: String,
    pub wg_port: u16,
    pub password: String,
    pub config_dir: PathBuf,
    pub wg_subnet: String,
    pub wg_server_ip: String,
    /// Per-session server→client pacing in bytes/sec (0 disables).
    pub downlink_bytes_per_sec: f64,
    pub authenticate: Option<AuthenticatorFn>,
    pub shortid_auth: Option<Arc<dyn ShortIdAuthenticator>>,
    pub outbounds: Option<Arc<dyn OutboundResolver>>,
    pub outbound_tag: String,
    pub flow_router: Option<FlowRouterFn>,
    pub accounting: Option<Arc<dyn TrafficAccounting>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:56000".into(),
            wg_port: 56001,
            password: String::new(),
            config_dir: PathBuf::from("/etc/tamizdat/wgturn"),
            wg_subnet: "10.66.66.0/24".into(),
            wg_server_ip: "10.66.66.1".into(),
            downlink_bytes_per_sec: 0.0,
            authenticate: None,
            shortid_auth: None,
            outbounds: None,
            outbound_tag: String::new(),
            flow_router: None,
            accounting: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientDevice {
    device_id: String,
    ip: String,
    priv_key: String,
    pub_key: String,
}

pub struct Server {
    cfg: Config,
    keys: WgKeys,
    devices: Mutex<HashMap<String, ClientDevice>>,
    identities_by_ip: Mutex<HashMap<String, ClientIdentity>>,
    wg_dev: Mutex<Option<Arc<WgDevice>>>,
    user_tun: Mutex<Option<Arc<UserTun>>>,
    bridge: Mutex<Option<Arc<OutboundBridge>>>,
    stop_tx: Mutex<Option<watch::Sender<bool>>>,
    active_conns: AtomicI32,
    total_conns: AtomicI64,
}

impl Server {
    pub fn new(mut cfg: Config) -> io::Result<Arc<Self>> {
        if cfg.config_dir.as_os_str().is_empty() {
            cfg.config_dir = PathBuf::from("/etc/tamizdat/wgturn");
        }
        if cfg.wg_subnet.is_empty() {
            cfg.wg_subnet = "10.66.66.0/24".into();
        }
        if cfg.wg_server_ip.is_empty() {
            cfg.wg_server_ip = "10.66.66.1".into();
        }
        if cfg.wg_port == 0 {
            cfg.wg_port = 56001;
        }
        let keys = load_or_generate_keys(&cfg.config_dir)?;
        let srv = Arc::new(Self {
            cfg,
            keys,
            devices: Mutex::new(HashMap::new()),
            identities_by_ip: Mutex::new(HashMap::new()),
            wg_dev: Mutex::new(None),
            user_tun: Mutex::new(None),
            bridge: Mutex::new(None),
            stop_tx: Mutex::new(None),
            active_conns: AtomicI32::new(0),
            total_conns: AtomicI64::new(0),
        });
        srv.load_devices();
        Ok(srv)
    }

    pub fn server_public_key(&self) -> &str {
        &self.keys.server_public
    }

    pub fn active_conns(&self) -> i32 {
        self.active_conns.load(Ordering::Relaxed)
    }

    pub fn total_conns(&self) -> i64 {
        self.total_conns.load(Ordering::Relaxed)
    }

    /// Bring up userspace WireGuard (`boringtun`) + `smoltcp` `UserTun` +
    /// `OutboundBridge` + DTLS listener, blocking until `shutdown` fires.
    pub async fn start(self: &Arc<Self>, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
        let server_ip: IpAddr = self.cfg.wg_server_ip.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("parse wg_server_ip: {e}"),
            )
        })?;

        let (wg_to_tun_tx, wg_to_tun_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (tun_to_wg_tx, tun_to_wg_rx) = mpsc::channel::<Vec<u8>>(1024);

        let tnet = UserTun::spawn(
            UserTunConfig {
                local_ips: vec![server_ip],
                mtu: WG_MTU,
                any_ip: true,
            },
            wg_to_tun_rx,
            tun_to_wg_tx,
        );
        let wg_bind = format!("127.0.0.1:{}", self.cfg.wg_port);
        let wg_dev = WgDevice::bind(
            &self.keys.server_private,
            &wg_bind,
            wg_to_tun_tx,
            tun_to_wg_rx,
        )
        .await?;

        // Restore persisted peers.
        {
            let devs = self.devices.lock();
            for dev in devs.values() {
                if let Ok(cidr) = format!("{}/32", dev.ip).parse() {
                    let _ = wg_dev.add_peer(WgPeerConfig {
                        public_key_b64: dev.pub_key.clone(),
                        allowed_ips: vec![cidr],
                        endpoint: None,
                        persistent_keepalive: None,
                    });
                }
            }
        }

        if let Some(ref resolver) = self.cfg.outbounds {
            let bridge = OutboundBridge::start(
                Arc::clone(&tnet),
                Arc::clone(resolver),
                self.cfg.outbound_tag.clone(),
                Some(Arc::clone(self) as Arc<dyn ClientIdentityLookup>),
                self.cfg.flow_router.clone(),
                self.cfg.accounting.clone(),
            );
            *self.bridge.lock() = Some(bridge);
            tracing::info!(
                tag = %self.cfg.outbound_tag,
                "[wgturn] outbound bridge mode active"
            );
        }

        *self.wg_dev.lock() = Some(Arc::clone(&wg_dev));
        *self.user_tun.lock() = Some(tnet);

        let listen_addr: SocketAddr = tokio::net::lookup_host(&self.cfg.listen_addr)
            .await?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid listen_addr"))?;
        let listener = listen_dtls(listen_addr).await?;
        let actual_listen = listener.addr().await.unwrap_or(listen_addr);
        let actual_wg_port = wg_dev.local_addr().port();

        let (internal_stop_tx, internal_stop_rx) = watch::channel(false);
        *self.stop_tx.lock() = Some(internal_stop_tx);

        tracing::info!(
            listen = %actual_listen,
            wg_port = actual_wg_port,
            "[wgturn] DTLS listening"
        );

        let mut int_stop = internal_stop_rx.clone();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = int_stop.changed() => break,
                accepted = listener.accept() => {
                    let Ok((dtls_conn, _peer_addr)) = accepted else { continue };
                    let srv = Arc::clone(self);
                    let conn_stop = internal_stop_rx.clone();
                    tokio::spawn(async move {
                        srv.handle_conn(dtls_conn, actual_wg_port, conn_stop).await;
                    });
                }
            }
        }
        let _ = listener.close().await;
        self.shutdown();
        Ok(())
    }

    pub fn shutdown(&self) {
        if let Some(tx) = self.stop_tx.lock().take() {
            let _ = tx.send(true);
        }
        if let Some(bridge) = self.bridge.lock().take() {
            bridge.close();
        }
        if let Some(wg) = self.wg_dev.lock().take() {
            wg.close();
        }
        if let Some(tun) = self.user_tun.lock().take() {
            tun.close();
        }
    }

    pub async fn handle_conn(
        self: &Arc<Self>,
        client_conn: Arc<dyn WebrtcConn + Send + Sync>,
        wg_port: u16,
        stop_rx: watch::Receiver<bool>,
    ) {
        self.total_conns.fetch_add(1, Ordering::Relaxed);
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        let _active_guard = ActiveConnGuard(&self.active_conns);

        let mut buf = vec![0u8; 1600];
        let Ok(Ok(mut n)) =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, client_conn.recv(&mut buf)).await
        else {
            let _ = client_conn.close().await;
            return;
        };

        let mut _session_guard: Option<ShortIdSessionGuard> = None;
        let mut first_packet = buf[..n].to_vec();
        if let Ok(first_str) = std::str::from_utf8(&first_packet) {
            if let Some(rest) = first_str.strip_prefix("GETCONF:") {
                let parts: Vec<&str> = rest.trim().split('|').collect();
                let client_port = parts.first().copied().unwrap_or("9000");
                let device_id = parts.get(1).copied().unwrap_or("unknown");
                let password = parts.get(2).copied().unwrap_or("");

                let identity = match self.authenticate_client(device_id, password) {
                    Ok(id) => id,
                    Err(reason) => {
                        let _ = client_conn
                            .send(format!("DENIED:{reason}").as_bytes())
                            .await;
                        tracing::info!(reason, device_id, "[wgturn] denied");
                        let _ = client_conn.close().await;
                        return;
                    }
                };

                if let Some(ref sid_auth) = self.cfg.shortid_auth {
                    if !identity.user_id.is_empty() && !identity.session_id.is_empty() {
                        _session_guard = Some(ShortIdSessionGuard {
                            auth: Arc::clone(sid_auth),
                            user_id: identity.user_id.clone(),
                            session_id: identity.session_id.clone(),
                        });
                    }
                }

                let dev_opt = self.get_or_register_device(device_id);
                let Some(dev) = dev_opt else {
                    let _ = client_conn.send(b"NOCONF").await;
                    let _ = client_conn.close().await;
                    return;
                };

                self.set_identity_for_ip(&dev.ip, identity);
                let conf = build_client_config(
                    &self.keys.server_public,
                    &dev.priv_key,
                    &dev.ip,
                    client_port,
                );
                if client_conn.send(conf.as_bytes()).await.is_err() {
                    let _ = client_conn.close().await;
                    return;
                }

                // Wait for next message (READY or first WG packet).
                let Ok(Ok(nn)) =
                    tokio::time::timeout(GETCONF_WAIT_TIME, client_conn.recv(&mut buf)).await
                else {
                    let _ = client_conn.close().await;
                    return;
                };
                n = nn;
                first_packet = buf[..n].to_vec();
            }
        }

        if first_packet == b"READY" {
            if client_conn.send(b"READY_OK").await.is_err() {
                let _ = client_conn.close().await;
                return;
            }
            let Ok(Ok(nn)) =
                tokio::time::timeout(READY_WAIT_TIME, client_conn.recv(&mut buf)).await
            else {
                let _ = client_conn.close().await;
                return;
            };
            first_packet = buf[..nn].to_vec();
        }

        // Open per-connection UDP socket toward internal WireGuard port.
        let wg_sock = match UdpSocket::bind("127.0.0.1:0").await {
            Ok(s) => Arc::new(s),
            Err(_) => {
                let _ = client_conn.close().await;
                return;
            }
        };
        let wg_target = format!("127.0.0.1:{wg_port}");
        if wg_sock.connect(&wg_target).await.is_err() {
            let _ = client_conn.close().await;
            return;
        }
        if first_packet != b"WAKEUP" && wg_sock.send(&first_packet).await.is_err() {
            let _ = client_conn.close().await;
            return;
        }

        let (conn_stop_tx, conn_stop_rx) = watch::channel(false);

        // WAKEUP keepalive task (5s).
        let ka_conn = Arc::clone(&client_conn);
        let mut ka_stop = conn_stop_rx.clone();
        let ka_stop_tx = conn_stop_tx.clone();
        let ka_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(KEEPALIVE_INTERVAL);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ka_stop.changed() => return,
                    _ = ticker.tick() => {
                        if ka_conn.send(b"WAKEUP").await.is_err() {
                            let _ = ka_stop_tx.send(true);
                            return;
                        }
                    }
                }
            }
        });

        // Client DTLS -> WireGuard UDP.
        let c2w_conn = Arc::clone(&client_conn);
        let c2w_wg = Arc::clone(&wg_sock);
        let mut c2w_stop = conn_stop_rx.clone();
        let c2w_stop_tx = conn_stop_tx.clone();
        let c2w_task = tokio::spawn(async move {
            let mut b = vec![0u8; 1600];
            loop {
                tokio::select! {
                    _ = c2w_stop.changed() => return,
                    res = tokio::time::timeout(READ_TIMEOUT, c2w_conn.recv(&mut b)) => {
                        match res {
                            Ok(Ok(nn)) if nn > 0 => {
                                if nn == 6 && &b[..6] == b"WAKEUP" {
                                    continue;
                                }
                                if c2w_wg.send(&b[..nn]).await.is_err() {
                                    let _ = c2w_stop_tx.send(true);
                                    return;
                                }
                            }
                            _ => {
                                let _ = c2w_stop_tx.send(true);
                                return;
                            }
                        }
                    }
                }
            }
        });

        // WireGuard UDP -> Client DTLS (with optional downlink pacing).
        let w2c_conn = Arc::clone(&client_conn);
        let w2c_wg = Arc::clone(&wg_sock);
        let mut w2c_stop = conn_stop_rx;
        let w2c_stop_tx = conn_stop_tx.clone();
        let rate_bps = self.cfg.downlink_bytes_per_sec;
        let w2c_task = tokio::spawn(async move {
            let mut pacer = if rate_bps > 0.0 {
                Some(TokenBucketPacer::new(rate_bps, PACER_BURST_BYTES))
            } else {
                None
            };
            let mut b = vec![0u8; 1600];
            loop {
                tokio::select! {
                    _ = w2c_stop.changed() => return,
                    res = tokio::time::timeout(READ_TIMEOUT, w2c_wg.recv(&mut b)) => {
                        match res {
                            Ok(Ok(nn)) if nn > 0 => {
                                if let Some(ref mut p) = pacer {
                                    p.wait_n(nn).await;
                                }
                                if w2c_conn.send(&b[..nn]).await.is_err() {
                                    let _ = w2c_stop_tx.send(true);
                                    return;
                                }
                            }
                            Err(_) => continue,
                            _ => {
                                let _ = w2c_stop_tx.send(true);
                                return;
                            }
                        }
                    }
                }
            }
        });

        let mut ext_stop = stop_rx.clone();
        let ext_tx = conn_stop_tx.clone();
        tokio::select! {
            _ = ext_stop.changed() => {
                let _ = ext_tx.send(true);
            }
            _ = async {
                let _ = tokio::join!(ka_task, c2w_task, w2c_task);
            } => {}
        }
        let _ = client_conn.close().await;
    }

    pub fn authenticate_client(
        &self,
        device_id: &str,
        password: &str,
    ) -> Result<ClientIdentity, String> {
        if !self.cfg.password.is_empty() && password == self.cfg.password {
            return Ok(ClientIdentity::default());
        }
        if let Some(ref auth) = self.cfg.authenticate {
            return auth(device_id, password);
        }
        if let Some(ref sid_auth) = self.cfg.shortid_auth {
            if let Some((user_id, user_name, session_id)) =
                sid_auth.authenticate_shortid(password, "turn")
            {
                return Ok(ClientIdentity {
                    short_id_hex: password.to_owned(),
                    user_id,
                    user_name,
                    session_id,
                });
            }
        }
        Err("wrong_password".into())
    }

    fn get_or_register_device(&self, device_id: &str) -> Option<ClientDevice> {
        let mut devs = self.devices.lock();
        if let Some(existing) = devs.get(device_id) {
            return Some(existing.clone());
        }
        let ip = self.next_ip_locked(&devs)?;
        let (priv_key, pub_key) = generate_keypair();
        let dev = ClientDevice {
            device_id: device_id.to_owned(),
            ip: ip.clone(),
            priv_key,
            pub_key: pub_key.clone(),
        };
        devs.insert(device_id.to_owned(), dev.clone());
        self.save_devices_locked(&devs);
        if let Some(ref wg) = *self.wg_dev.lock() {
            if let Ok(cidr) = format!("{ip}/32").parse() {
                let _ = wg.add_peer(WgPeerConfig {
                    public_key_b64: pub_key,
                    allowed_ips: vec![cidr],
                    endpoint: None,
                    persistent_keepalive: None,
                });
            }
        }
        tracing::info!(device_id, ip, "[wgturn] registered new device");
        Some(dev)
    }

    fn next_ip_locked(&self, devs: &HashMap<String, ClientDevice>) -> Option<String> {
        let used: HashSet<&str> = devs.values().map(|d| d.ip.as_str()).collect();
        let prefix = split_ip_prefix(&self.cfg.wg_server_ip);
        for i in 2..=250u8 {
            let ip = format!("{prefix}.{i}");
            if !used.contains(ip.as_str()) {
                return Some(ip);
            }
        }
        None
    }

    pub fn set_identity_for_ip(&self, ip: &str, identity: ClientIdentity) {
        if ip.trim().is_empty() {
            return;
        }
        self.identities_by_ip.lock().insert(ip.to_owned(), identity);
    }

    fn devices_file(&self) -> PathBuf {
        self.cfg.config_dir.join("devices.json")
    }

    fn load_devices(&self) {
        let Ok(data) = fs::read(self.devices_file()) else {
            return;
        };
        let Ok(list) = serde_json::from_slice::<Vec<ClientDevice>>(&data) else {
            return;
        };
        let mut devs = self.devices.lock();
        for d in list {
            devs.insert(d.device_id.clone(), d);
        }
    }

    fn save_devices_locked(&self, devs: &HashMap<String, ClientDevice>) {
        let list: Vec<&ClientDevice> = devs.values().collect();
        if let Ok(data) = serde_json::to_vec_pretty(&list) {
            let _ = fs::create_dir_all(&self.cfg.config_dir);
            let path = self.devices_file();
            let _ = fs::write(&path, data);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

impl ClientIdentityLookup for Server {
    fn identity_for_ip(&self, ip: &str) -> Option<ClientIdentity> {
        self.identities_by_ip.lock().get(ip).cloned()
    }
}

struct ActiveConnGuard<'a>(&'a AtomicI32);
impl Drop for ActiveConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ShortIdSessionGuard {
    auth: Arc<dyn ShortIdAuthenticator>,
    user_id: String,
    session_id: String,
}

impl Drop for ShortIdSessionGuard {
    fn drop(&mut self) {
        self.auth.end_session(&self.user_id, &self.session_id);
    }
}

/// Generate the WireGuard client config sent over GETCONF — exact format match
/// with Go `internal/wgturn/conn.go`.
pub fn build_client_config(
    server_public: &str,
    client_private: &str,
    client_ip: &str,
    client_port: &str,
) -> String {
    format!(
        "[Interface]\n\
PrivateKey = {client_private}\n\
Address = {client_ip}/32\n\
DNS = {DEFAULT_DNS}\n\
MTU = {WG_MTU}\n\
\n\
[Peer]\n\
PublicKey = {server_public}\n\
AllowedIPs = 0.0.0.0/0\n\
Endpoint = 127.0.0.1:{client_port}\n\
PersistentKeepalive = {DEFAULT_KEEPALIVE}"
    )
}

fn split_ip_prefix(ip: &str) -> &str {
    ip.rsplit_once('.').map(|(prefix, _)| prefix).unwrap_or(ip)
}

/// Smooth token-bucket pacer matching Go `rate.NewLimiter(rate.Limit(bps), 4096)`.
pub struct TokenBucketPacer {
    rate_bps: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucketPacer {
    pub fn new(rate_bps: f64, burst: f64) -> Self {
        let burst = burst.max(1500.0);
        Self {
            rate_bps,
            burst,
            tokens: burst,
            last: Instant::now(),
        }
    }

    pub async fn wait_n(&mut self, bytes: usize) {
        if self.rate_bps <= 0.0 {
            return;
        }
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate_bps).min(self.burst);
        let need = bytes as f64;
        if self.tokens >= need {
            self.tokens -= need;
            return;
        }
        let deficit = need - self.tokens;
        self.tokens = 0.0;
        let wait_secs = deficit / self.rate_bps;
        if wait_secs > 0.0 {
            tokio::time::sleep(Duration::from_secs_f64(wait_secs)).await;
            self.last = Instant::now();
        }
    }
}
