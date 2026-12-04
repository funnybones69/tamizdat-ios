//! Hot-swappable upstream router (`Main` H2 / `Vks` Native & OLC) and flow
//! cancellation tracker for iOS NetworkExtension memory-pressure protection.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use parking_lot::Mutex;
use tamizdat_client::{Client, ClientConfig, NotificationHook};
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};
use tamizdat_h2::client::H2ClientConfig;
use tamizdat_tun::tunengine::{FlowRequest, RequestProxyClient};
use tamizdat_vks::client::ClientConfig as VksClientConfig;
use tamizdat_vks::ladder::{parse_specs, run_ladder};
use tamizdat_vks::nativeconn::{native_dial_ladder, shutdown_native_sessions};
use tamizdat_vks::watch::derive_wire_key;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::config::{ParsedTunnelConfig, UpstreamMode};
use crate::logging::{append_flow_log, append_log};

const MODE_MAIN: u8 = 0;
const MODE_VKS: u8 = 1;

/// Tracked live TCP/UDP flow counters + nuclear close broadcast.
pub struct FlowRegistry {
    active_tcp: AtomicU64,
    active_udp: AtomicU64,
    total_flows: AtomicU64,
    close_gen: AtomicU64,
    close_tx: watch::Sender<u64>,
}

impl Default for FlowRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowRegistry {
    pub fn new() -> Self {
        let (close_tx, _rx) = watch::channel(0u64);
        Self {
            active_tcp: AtomicU64::new(0),
            active_udp: AtomicU64::new(0),
            total_flows: AtomicU64::new(0),
            close_gen: AtomicU64::new(0),
            close_tx,
        }
    }

    pub fn active_tcp(&self) -> u64 {
        self.active_tcp.load(Ordering::Relaxed)
    }

    pub fn active_udp(&self) -> u64 {
        self.active_udp.load(Ordering::Relaxed)
    }

    pub fn total_flows(&self) -> u64 {
        self.total_flows.load(Ordering::Relaxed)
    }

    pub fn current_generation(&self) -> u64 {
        self.close_gen.load(Ordering::Acquire)
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.close_tx.subscribe()
    }

    /// Triggers cancellation of all currently active flows and returns the snapshot
    /// count of active flows signalled to close.
    pub fn close_all(&self, reason: &str) -> u64 {
        let count = self.active_tcp() + self.active_udp();
        let next = self.close_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.close_tx.send(next);
        if count > 0 {
            append_log(&format!(
                "info: close_all_flows ({reason}): signalled {count} active flows"
            ));
        }
        count
    }

    fn track_tcp(self: &Arc<Self>, inner: Box<dyn AsyncStream>) -> Box<dyn AsyncStream> {
        self.active_tcp.fetch_add(1, Ordering::Relaxed);
        self.total_flows.fetch_add(1, Ordering::Relaxed);
        let gen = self.current_generation();
        let mut rx_rd = self.subscribe();
        let read_cancel_fut = Mutex::new(Box::pin(async move {
            let _ = rx_rd.wait_for(|&g| g > gen).await;
        }) as Pin<Box<dyn Future<Output = ()> + Send>>);
        let mut rx_wr = self.subscribe();
        let write_cancel_fut = Mutex::new(Box::pin(async move {
            let _ = rx_wr.wait_for(|&g| g > gen).await;
        }) as Pin<Box<dyn Future<Output = ()> + Send>>);
        Box::new(TrackedStream {
            inner,
            reg: Arc::clone(self),
            my_gen: gen,
            read_cancel_fut,
            write_cancel_fut,
        })
    }

    fn track_udp(self: &Arc<Self>, inner: Box<dyn AsyncPacketConn>) -> Box<dyn AsyncPacketConn> {
        self.active_udp.fetch_add(1, Ordering::Relaxed);
        self.total_flows.fetch_add(1, Ordering::Relaxed);
        let gen = self.current_generation();
        let rx = self.subscribe();
        Box::new(TrackedPacketConn {
            inner,
            reg: Arc::clone(self),
            my_gen: gen,
            close_rx: rx,
        })
    }
}

struct TrackedStream {
    inner: Box<dyn AsyncStream>,
    reg: Arc<FlowRegistry>,
    my_gen: u64,
    read_cancel_fut: Mutex<Pin<Box<dyn Future<Output = ()> + Send>>>,
    write_cancel_fut: Mutex<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl TrackedStream {
    fn poll_read_cancelled(&mut self, cx: &mut Context<'_>) -> bool {
        if self.reg.current_generation() > self.my_gen {
            return true;
        }
        self.read_cancel_fut.get_mut().as_mut().poll(cx).is_ready()
    }

    fn poll_write_cancelled(&mut self, cx: &mut Context<'_>) -> bool {
        if self.reg.current_generation() > self.my_gen {
            return true;
        }
        self.write_cancel_fut.get_mut().as_mut().poll(cx).is_ready()
    }
}

impl Drop for TrackedStream {
    fn drop(&mut self) {
        self.reg.active_tcp.fetch_sub(1, Ordering::Relaxed);
    }
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.poll_read_cancelled(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "flow closed",
            )));
        }
        Pin::new(self.inner.as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.poll_write_cancelled(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "flow closed",
            )));
        }
        Pin::new(self.inner.as_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_write_cancelled(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "flow closed",
            )));
        }
        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}

struct TrackedPacketConn {
    inner: Box<dyn AsyncPacketConn>,
    reg: Arc<FlowRegistry>,
    my_gen: u64,
    close_rx: watch::Receiver<u64>,
}

impl Drop for TrackedPacketConn {
    fn drop(&mut self) {
        self.reg.active_udp.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait]
impl AsyncPacketConn for TrackedPacketConn {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        if self.reg.current_generation() > self.my_gen {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "flow closed",
            ));
        }
        self.inner.send_to(buf, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if self.reg.current_generation() > self.my_gen {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "flow closed",
            ));
        }
        let mut rx = self.close_rx.clone();
        let target_gen = self.my_gen;
        tokio::select! {
            biased;
            _ = async move {
                while *rx.borrow_and_update() <= target_gen {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            } => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "flow closed")),
            res = self.inner.recv_from(buf) => res,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}

/// Running legacy OLC VKS ladder state.
struct VksOlcState {
    stop_tx: watch::Sender<bool>,
    addr: String,
}

/// Active VKS native client record.
struct VksNativeState {
    client: Arc<Client>,
    short_id_hex: String,
    specs: String,
}

/// Hot-swappable upstream manager shared by `smoltcp` `NativeDialer`, `PingProber`,
/// and `upload_vks_creds`.
pub struct SwitchableUpstream {
    mode: AtomicU8,
    h2_client: Mutex<Option<Arc<Client>>>,
    active_config: Mutex<Option<ParsedTunnelConfig>>,
    vks_native: Mutex<Option<VksNativeState>>,
    vks_olc: Mutex<Option<VksOlcState>>,
    vks_carrier_ready_at_nanos: AtomicI64,
    notification_hook: Mutex<Option<NotificationHook>>,
    flows: Arc<FlowRegistry>,
}

impl SwitchableUpstream {
    pub fn new(notification_hook: Option<NotificationHook>) -> Arc<Self> {
        Arc::new(Self {
            mode: AtomicU8::new(MODE_MAIN),
            h2_client: Mutex::new(None),
            active_config: Mutex::new(None),
            vks_native: Mutex::new(None),
            vks_olc: Mutex::new(None),
            vks_carrier_ready_at_nanos: AtomicI64::new(0),
            notification_hook: Mutex::new(notification_hook),
            flows: Arc::new(FlowRegistry::new()),
        })
    }

    pub fn flows(&self) -> &Arc<FlowRegistry> {
        &self.flows
    }

    pub fn set_notification_hook(&self, hook: Option<NotificationHook>) {
        *self.notification_hook.lock() = hook;
    }

    pub fn upstream_mode(&self) -> UpstreamMode {
        match self.mode.load(Ordering::Acquire) {
            MODE_VKS => UpstreamMode::Vks,
            _ => UpstreamMode::Main,
        }
    }

    pub fn set_upstream_mode(&self, mode: UpstreamMode) {
        let raw = match mode {
            UpstreamMode::Main => MODE_MAIN,
            UpstreamMode::Vks => MODE_VKS,
        };
        self.mode.store(raw, Ordering::Release);
        append_log(&format!("info: upstream mode = {}", mode.as_str()));
    }

    pub fn vks_native_running(&self) -> bool {
        self.vks_native.lock().is_some()
    }

    pub fn vks_olc_running(&self) -> bool {
        self.vks_olc.lock().is_some()
    }

    pub fn vks_running(&self) -> bool {
        self.vks_native_running() || self.vks_olc_running()
    }

    pub fn within_vks_warmup(&self, grace: Duration) -> bool {
        let ready = self.vks_carrier_ready_at_nanos.load(Ordering::Relaxed);
        if ready <= 0 {
            return false;
        }
        let elapsed = now_unix_nanos().saturating_sub(ready);
        Duration::from_nanos(elapsed as u64) < grace
    }

    pub fn active_h2_client(&self) -> Option<Arc<Client>> {
        self.h2_client.lock().clone()
    }

    /// Rebuilds the H2 client from `parsed` with iOS low-memory / battery defaults,
    /// closes stale flows first, and atomically publishes the new client.
    pub fn apply_h2_config(&self, parsed: &ParsedTunnelConfig) -> Result<(), String> {
        let mut cfg = ClientConfig::from_parsed_url(&parsed.parsed_url)
            .map_err(|e| format!("h2 config: {e}"))?;

        // iOS battery + 50 MiB jetsam defaults (mirroring socksstub.go:444-572),
        // with 2 MiB conn / 512 KiB stream / 32 KiB frame H2 windows so high-bitrate
        // video stays smooth while keeping total RSS far below 50 MiB.
        let mut h2_cfg = H2ClientConfig::low_memory();
        h2_cfg.initial_connection_window_size = 2 << 20;
        h2_cfg.initial_stream_window_size = 512 << 10;
        h2_cfg.max_frame_size = 32 << 10;
        cfg.h2_config = h2_cfg;
        cfg.tcp_keepalive = Some(Duration::from_secs(5 * 60));
        cfg.max_streams_per_conn = 500;
        cfg.idle_timeout = Duration::from_secs(30);
        cfg.disable_default_security = true;
        cfg.tcp_fragmentation = true;
        // Outer TLS already uses Geneva TCP ClientHello fragmentation + browser JA3/JA4.
        // Splitting inner H2 writes into 2-4 DATA frames breaks server single-read SNI
        // sniffing and adds per-GET frame overhead on image-heavy mobile feeds.
        cfg.record_fragmentation = false;
        cfg.cover_traffic_enabled = false;
        cfg.pool_variant = parsed.pool_variant.clone();
        cfg.strict_single_h2 = cfg.pool_variant == "v1";
        cfg.disable_rtt_probe = parsed.upstream_mode != UpstreamMode::Main;
        if let Some(fp) = &parsed.fingerprint_override {
            cfg.fingerprint = fp.clone();
        } else if cfg.fingerprint.trim().is_empty() || cfg.fingerprint.eq_ignore_ascii_case("mix") {
            cfg.fingerprint = "ios".to_string();
        }
        cfg.on_notification = self.notification_hook.lock().clone();

        let new_client = Client::new(cfg).map_err(|e| format!("Client::new: {e}"))?;

        self.set_upstream_mode(parsed.upstream_mode);
        let old = {
            let mut active = self.active_config.lock();
            *active = Some(parsed.clone());
            drop(active);

            let mut slot = self.h2_client.lock();
            self.flows.close_all("h2 client replaced");
            slot.replace(new_client)
        };
        if let Some(old_client) = old {
            old_client.close();
        }
        append_log(&format!(
            "info: H2 client armed server={} sni={} variant={}",
            parsed.parsed_url.server_addr, parsed.parsed_url.server_name, parsed.pool_variant
        ));
        Ok(())
    }

    /// Arms/re-arms the native VKS room transport using the active profile's server
    /// public key & SNI plus the provided room specs.
    pub fn start_vks_native(
        &self,
        specs: &str,
        short_id_hex: &str,
        wake_dns: &str,
        wake_zone: &str,
    ) -> Result<(), String> {
        let base_cfg = self
            .active_config
            .lock()
            .clone()
            .ok_or_else(|| "no active proxy profile for native VKS".to_string())?;

        let cfgs = parse_specs(specs).map_err(|e| e.to_string())?;
        if cfgs.is_empty() {
            return Err("need at least one VKS room spec".to_string());
        }

        let sid_bytes = hex::decode(short_id_hex.trim())
            .map_err(|_| "short_id_hex: 16 hex chars required".to_string())?;
        if sid_bytes.len() != 8 {
            return Err("short_id_hex: 16 hex chars required".to_string());
        }
        let mut short_id = [0u8; 8];
        short_id.copy_from_slice(&sid_bytes);

        let ladder: Vec<VksClientConfig> = cfgs
            .iter()
            .cloned()
            .map(|c| VksClientConfig {
                config: c,
                short_id_hex: short_id_hex.trim().to_string(),
                wake_dns_server: wake_dns.trim().to_string(),
                wake_zone: wake_zone.trim().to_string(),
                ..Default::default()
            })
            .collect();

        let ladder_arc = Arc::new(ladder);
        let raw_dialer: tamizdat_client::RawDialHook = Arc::new(move |_addr: String| {
            let l = Arc::clone(&ladder_arc);
            Box::pin(async move {
                let conn = native_dial_ladder(&l)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Ok(Box::new(conn) as Box<dyn AsyncStream>)
            })
        });

        let mut client_cfg = ClientConfig::from_parsed_url(&base_cfg.parsed_url)
            .map_err(|e| format!("vks native config: {e}"))?;
        client_cfg.server_addr = "vks-dc:443".to_string();
        client_cfg.master_short_id = short_id;
        client_cfg.h2_config = H2ClientConfig::low_memory();
        client_cfg.strict_single_h2 = true;
        client_cfg.disable_rtt_probe = true;
        client_cfg.min_transports = 1;
        client_cfg.max_transports = 1;
        client_cfg.rotation_overlap_allowance = 0;
        client_cfg.disable_default_security = true;
        client_cfg.tcp_fragmentation = true;
        client_cfg.record_fragmentation = true;
        client_cfg.cover_traffic_enabled = false;
        client_cfg.bundle_enabled = false;
        if client_cfg.fingerprint.trim().is_empty()
            || client_cfg.fingerprint.eq_ignore_ascii_case("mix")
        {
            client_cfg.fingerprint = "ios".to_string();
        }
        client_cfg.raw_dialer = Some(raw_dialer);
        client_cfg.on_notification = self.notification_hook.lock().clone();

        let new_client =
            Client::new(client_cfg).map_err(|e| format!("vks native Client::new: {e}"))?;

        let (old_client, should_shutdown_sessions) = {
            let mut slot = self.vks_native.lock();
            let prev = slot.replace(VksNativeState {
                client: new_client,
                short_id_hex: short_id_hex.trim().to_string(),
                specs: specs.trim().to_string(),
            });
            self.vks_carrier_ready_at_nanos
                .store(now_unix_nanos(), Ordering::Relaxed);
            match prev {
                Some(p) => {
                    let changed = p.short_id_hex != short_id_hex.trim() || p.specs != specs.trim();
                    (Some(p.client), changed)
                }
                None => (None, false),
            }
        };

        if let Some(old) = old_client {
            old.close();
        }
        if should_shutdown_sessions {
            shutdown_native_sessions();
        }
        append_log(&format!(
            "info: [vks-native] armed provider={} shortid={}",
            cfgs[0].provider,
            short_id_hex.trim()
        ));
        Ok(())
    }

    /// Starts the legacy OLC VKS failover ladder on `127.0.0.1:<listen_port>`.
    pub fn start_vks_olc(
        &self,
        handle: &tokio::runtime::Handle,
        specs: &str,
        short_id_hex: &str,
        wake_dns: &str,
        wake_zone: &str,
        listen_port: u16,
    ) -> Result<String, String> {
        let specs_trimmed = specs.trim();
        let short_trimmed = short_id_hex.trim();
        if specs_trimmed.is_empty() || short_trimmed.is_empty() {
            return Err("specs and short_id_hex are required".to_string());
        }
        let port = if listen_port == 0 {
            18_444
        } else {
            listen_port
        };
        let cfgs = parse_specs(specs_trimmed).map_err(|e| e.to_string())?;
        let wire_key = derive_wire_key(short_trimmed);
        let addr = format!("127.0.0.1:{port}");

        let ladder: Vec<VksClientConfig> = cfgs
            .into_iter()
            .map(|mut c| {
                c.key_hex = wire_key.clone();
                c.low_memory_smux = true;
                VksClientConfig {
                    config: c,
                    short_id_hex: short_trimmed.to_string(),
                    listen_addr: addr.clone(),
                    wake_dns_server: wake_dns.trim().to_string(),
                    wake_zone: wake_zone.trim().to_string(),
                    ..Default::default()
                }
            })
            .collect();

        let (stop_tx, stop_rx) = watch::channel(false);
        {
            let mut slot = self.vks_olc.lock();
            if let Some(old) = slot.take() {
                let _ = old.stop_tx.send(true);
            }
            *slot = Some(VksOlcState {
                stop_tx,
                addr: addr.clone(),
            });
            self.vks_carrier_ready_at_nanos
                .store(now_unix_nanos(), Ordering::Relaxed);
        }

        let addr_log = addr.clone();
        handle.spawn(async move {
            append_log(&format!("info: [vks-olc] starting ladder on {addr_log}"));
            let res = run_ladder(ladder, Duration::from_secs(2), 0, stop_rx).await;
            match res {
                Ok(()) => append_log("info: [vks-olc] stopped"),
                Err(e) => append_log(&format!("error: [vks-olc] exited: {e}")),
            }
        });
        Ok(addr)
    }

    /// Stops both native and OLC VKS transports and tears down cached room sessions.
    pub fn stop_vks(&self) {
        let old_native = self.vks_native.lock().take();
        let old_olc = self.vks_olc.lock().take();
        self.vks_carrier_ready_at_nanos.store(0, Ordering::Relaxed);

        if let Some(n) = old_native {
            n.client.close();
            self.flows.close_all("vks native stopped");
        }
        if let Some(o) = old_olc {
            let _ = o.stop_tx.send(true);
            self.flows.close_all("vks olc stopped");
        }
        shutdown_native_sessions();
    }

    /// Stops all upstream clients (H2 + VKS) and closes every active flow.
    pub fn shutdown_all(&self) {
        self.stop_vks();
        if let Some(h2) = self.h2_client.lock().take() {
            h2.close();
        }
        self.flows.close_all("tunnel stopped");
    }

    /// Untracked TCP dial through whichever carrier is currently selected.
    /// Used by `PingProber` and `upload_vks_creds`.
    pub async fn dial_tcp_direct(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        match self.upstream_mode() {
            UpstreamMode::Main => {
                let client = self.h2_client.lock().clone().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotConnected, "H2 client not configured")
                })?;
                client.dial_tcp(addr).await
            }
            UpstreamMode::Vks => {
                let native = {
                    self.vks_native
                        .lock()
                        .as_ref()
                        .map(|s| Arc::clone(&s.client))
                };
                if let Some(native) = native {
                    return native.dial_tcp(addr).await;
                }
                let olc_addr = { self.vks_olc.lock().as_ref().map(|s| s.addr.clone()) };
                if let Some(olc_addr) = olc_addr {
                    return dial_via_socks5(&olc_addr, addr).await;
                }
                // Never silently fall back to H2 when VKS whitelist mode is active.
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "VKS whitelist carrier not running",
                ))
            }
        }
    }

    async fn dial_udp_direct(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        match self.upstream_mode() {
            UpstreamMode::Main => {
                let client = self.h2_client.lock().clone().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotConnected, "H2 client not configured")
                })?;
                client.dial_udp(addr).await
            }
            UpstreamMode::Vks => {
                let native = {
                    self.vks_native
                        .lock()
                        .as_ref()
                        .map(|s| Arc::clone(&s.client))
                };
                if let Some(native) = native {
                    return native.dial_udp(addr).await;
                }
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "VKS carrier has no native UDP session active",
                ))
            }
        }
    }
}

#[async_trait]
impl RequestProxyClient for SwitchableUpstream {
    async fn dial_request(&self, req: &FlowRequest) -> io::Result<Box<dyn AsyncStream>> {
        let addr = req.address();
        append_flow_log(&format!("flow tcp dial -> {addr}"));
        let stream = self.dial_tcp_direct(&addr).await?;
        Ok(self.flows.track_tcp(stream))
    }

    async fn dial_packet_request(&self, req: &FlowRequest) -> io::Result<Box<dyn AsyncPacketConn>> {
        let addr = req.address();
        append_flow_log(&format!("flow udp dial -> {addr}"));
        let pkt = self.dial_udp_direct(&addr).await?;
        Ok(self.flows.track_udp(pkt))
    }

    async fn close(&self) -> io::Result<()> {
        self.shutdown_all();
        Ok(())
    }
}

/// Opens a SOCKS5 CONNECT stream through a local OLC VKS listener (`vks.go:dialViaSocks5`).
async fn dial_via_socks5(proxy_addr: &str, dest: &str) -> io::Result<Box<dyn AsyncStream>> {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "vks socks5 connect timeout"))??;
    let _ = stream.set_nodelay(true);

    // Greeting: VER=5, NMETHODS=1, NOAUTH.
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut sel = [0u8; 2];
    stream.read_exact(&mut sel).await?;
    if sel != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("vks socks5 auth rejected: {sel:02x?}"),
        ));
    }

    let (host, port) = split_host_port(dest)?;
    let mut req = Vec::with_capacity(4 + host.len() + 2);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // CONNECT
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vks socks5 host too long",
                ));
            }
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("vks socks5 connect failed (rep={})", hdr[1]),
        ));
    }
    let skip_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            usize::from(l[0]) + 2
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vks socks5 bad atyp {atyp}"),
            ));
        }
    };
    let mut discard = vec![0u8; skip_len];
    stream.read_exact(&mut discard).await?;
    Ok(Box::new(stream))
}

fn split_host_port(addr: &str) -> io::Result<(&str, u16)> {
    let (host, port_str) = if let Some(rest) = addr.strip_prefix('[') {
        rest.split_once("]:")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad bracketed addr"))?
    } else {
        addr.rsplit_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing port"))?
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
    Ok((host, port))
}

fn now_unix_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tracked_stream_wakes_immediately_on_close_all() {
        let reg = Arc::new(FlowRegistry::new());
        let (client_io, _peer_io) = tokio::io::duplex(4096);
        let mut tracked = reg.track_tcp(Box::new(client_io));
        assert_eq!(reg.active_tcp(), 1);

        let reg_close = Arc::clone(&reg);
        let closer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let closed = reg_close.close_all("memory pressure critical");
            assert_eq!(closed, 1);
        });

        // Stream is completely idle (_peer_io writes nothing); poll_read must wake
        // immediately via the registered watch waker when close_all() fires.
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_millis(500), tracked.read(&mut buf))
            .await
            .expect("idle TrackedStream failed to wake on close_all");
        let err = res.expect_err("expected ConnectionAborted on close_all");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);

        drop(tracked);
        assert_eq!(reg.active_tcp(), 0);
        closer.await.unwrap();
    }
}
