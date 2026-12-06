//! Multi-transport dialer dispatch for `tamizdat-client`.
//!
//! Unifies Tamizdat client transports behind a single reusable
//! [`TransportDialer`] (implementing both [`tamizdat_core::AsyncDialer`] and
//! [`tamizdat_routing::outbounds::TamizdatClient`]):
//! - `h2`: authenticated TLS 1.3 + HTTP/2 connection pool (`Client`)
//! - `vksnative`: TLS 1.3 + HTTP/2 tunnel carried over a VKS Telemost video room (`tamizdat_vks::nativeconn`)
//! - `vks`: legacy olcRTC VKS room ladder (`tamizdat_vks::ladder::run_ladder`) bridged via local SOCKS5

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tamizdat_core::{AsyncDialer, AsyncPacketConn, AsyncStream};
use tamizdat_routing::outbounds::{ClientFactory, RttSnapshot, TamizdatClient};
use tamizdat_vks::client::ClientConfig as VksClientConfig;
use tamizdat_vks::ladder::{parse_specs, run_ladder};
use tamizdat_vks::nativeconn::{native_dial, native_dial_ladder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, OnceCell};

use crate::client::{Client, ClientConfig};
use crate::dial::{ClientError, RawDialHook};

/// Supported client transport modes matching Go `cmd/tamizdat-client/main.go`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode {
    #[default]
    H2,
    Vks,
    VksNative,
}

impl TransportMode {
    pub fn parse(raw: &str) -> Result<Self, ClientError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "h2" => Ok(Self::H2),
            "vks" => Ok(Self::Vks),
            "vksnative" => Ok(Self::VksNative),
            other => Err(ClientError::Config(format!(
                "--transport must be h2, vks, or vksnative (got {other:?})"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H2 => "h2",
            Self::Vks => "vks",
            Self::VksNative => "vksnative",
        }
    }
}

/// Configuration for `-transport vks` and `-transport vksnative`.
#[derive(Clone, Default)]
pub struct VksTransportConfig {
    /// Comma-separated `provider:roomURL` specs (`telemost:...`).
    pub spec: String,
    /// 16-hex-char master short ID.
    pub short_id_hex: String,
    /// Deprecated provider token field (no-op; retained for struct compat).
    pub provider_token: String,
    /// Legacy olcRTC 64-hex wire key (used by `-transport vks`).
    pub key_hex: String,
    /// Optional path to persist a stable olcRTC device ID.
    pub device_id_path: String,
    /// Frame-binding channel ID isolating deployments sharing a room.
    pub channel_id: String,
    /// On-demand wake beacon DNS server (`host:53`).
    pub wake_dns_server: String,
    /// On-demand wake beacon authoritative DNS zone (e.g. `w.example.com`).
    pub wake_zone: String,
    /// Optional explicit VKS carrier override (`vp8channel`, `datachannel`).
    pub transport_override: String,
    /// Optional DNS server override for VKS signaling lookups.
    pub dns_server: String,
    /// Optional local SOCKS5 address when running standalone `-transport vks` ladder.
    pub listen_addr: String,
}

/// Unified multi-transport client configuration consumed by [`build_transport_dialer`].
#[derive(Clone, Default)]
pub struct TransportConfig {
    pub mode: TransportMode,
    pub h2: ClientConfig,
    pub vks: VksTransportConfig,
}

/// Parses a `VksTransportConfig` into per-room `tamizdat_vks::client::ClientConfig` ladder entries.
pub fn build_vks_ladder_configs(
    cfg: &VksTransportConfig,
) -> Result<Vec<VksClientConfig>, ClientError> {
    if cfg.short_id_hex.trim().is_empty() {
        return Err(ClientError::Config(
            "--shortid is required for VKS transport".into(),
        ));
    }
    if cfg.spec.trim().is_empty() {
        return Err(ClientError::Config(
            "--vks provider:roomURL is required for VKS transport".into(),
        ));
    }
    let mut specs =
        parse_specs(&cfg.spec).map_err(|e| ClientError::Config(format!("--vks: {e}")))?;
    if specs.is_empty() {
        return Err(ClientError::Config(
            "--vks: need at least one provider:room spec".into(),
        ));
    }
    let mut out = Vec::with_capacity(specs.len());
    for s in specs.drain(..) {
        let mut vks_inner = s;
        if !cfg.key_hex.is_empty() {
            vks_inner.key_hex = cfg.key_hex.clone();
        }
        if !cfg.provider_token.is_empty() {
            vks_inner.provider_token = cfg.provider_token.clone();
        }
        if !cfg.channel_id.is_empty() {
            vks_inner.channel_id = cfg.channel_id.clone();
        }
        if !cfg.transport_override.is_empty() {
            vks_inner.transport = cfg.transport_override.clone();
        }
        if !cfg.dns_server.is_empty() {
            vks_inner.dns_server = cfg.dns_server.clone();
        }
        out.push(VksClientConfig {
            config: vks_inner,
            short_id_hex: cfg.short_id_hex.clone(),
            listen_addr: cfg.listen_addr.clone(),
            device_id_path: cfg.device_id_path.clone(),
            wake_dns_server: cfg.wake_dns_server.clone(),
            wake_zone: cfg.wake_zone.clone(),
        });
    }
    Ok(out)
}

/// Runs the standalone `-transport vks` failover ladder directly serving SOCKS5 on
/// `cfg.listen_addr` (1:1 parity with Go `cmd/tamizdat-client/main.go` `case "vks"`).
pub async fn run_vks_ladder(
    cfg: &VksTransportConfig,
    retry_delay: Duration,
    max_cycles: usize,
    shutdown: watch::Receiver<bool>,
) -> Result<(), ClientError> {
    let ladder = build_vks_ladder_configs(cfg)?;
    run_ladder(ladder, retry_delay, max_cycles, shutdown)
        .await
        .map_err(|e| ClientError::Config(format!("vks ladder: {e}")))
}

/// Lazily spawned local SOCKS5 bridge backing `-transport vks` when used through
/// [`AsyncDialer`] / [`build_transport_dialer`].
struct VksSocksDialer {
    ladder: Vec<VksClientConfig>,
    socks_addr: OnceCell<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    closed: AtomicBool,
}

impl VksSocksDialer {
    fn new(ladder: Vec<VksClientConfig>) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            ladder,
            socks_addr: OnceCell::new(),
            shutdown_tx,
            task: Mutex::new(None),
            closed: AtomicBool::new(false),
        }
    }

    async fn ensure_started(&self) -> io::Result<SocketAddr> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vks dialer is closed",
            ));
        }
        let addr = self
            .socks_addr
            .get_or_try_init(|| async {
                let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let local_addr = probe.local_addr()?;
                drop(probe);

                let mut cfgs = self.ladder.clone();
                for c in &mut cfgs {
                    c.listen_addr = local_addr.to_string();
                }
                let rx = self.shutdown_tx.subscribe();
                let handle = tokio::spawn(async move {
                    if let Err(err) = run_ladder(cfgs, Duration::from_secs(2), 0, rx).await {
                        tracing::warn!(error = %err, "vks ladder dialer exited");
                    }
                });
                *self.task.lock().unwrap() = Some(handle);

                // Wait briefly until the OLC SOCKS5 listener binds (up to 10s).
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                while tokio::time::Instant::now() < deadline {
                    if self.closed.load(Ordering::Acquire) {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "vks dialer closed during startup",
                        ));
                    }
                    if let Ok(probe_conn) = TcpStream::connect(local_addr).await {
                        drop(probe_conn);
                        return Ok(local_addr);
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("vks local SOCKS5 listener on {local_addr} did not become ready"),
                ))
            })
            .await?;
        Ok(*addr)
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.task.lock().unwrap().take() {
            h.abort();
        }
    }
}

impl Drop for VksSocksDialer {
    fn drop(&mut self) {
        self.close();
    }
}

async fn socks5_connect(proxy: SocketAddr, target: &str) -> io::Result<TcpStream> {
    let (host, port) = split_host_port(target)?;
    let mut stream = TcpStream::connect(proxy).await?;
    let _ = stream.set_nodelay(true);

    // Greeting: VER=5, NMETHODS=1, NO AUTH (0x00)
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("vks socks5 greeting rejected: {method_resp:?}"),
        ));
    }

    // CONNECT request
    let mut req = Vec::with_capacity(6 + host.len() + 2);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if host.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target hostname exceeds 255 bytes",
            ));
        }
        req.push(0x03);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;

    // Reply header: VER REP RSV ATYP
    let mut rep = [0u8; 4];
    stream.read_exact(&mut rep).await?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("vks socks5 connect failed: rep=0x{:02x}", rep[1]),
        ));
    }
    let skip_len = match rep[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vks socks5 unknown reply atyp 0x{atyp:02x}"),
            ));
        }
    };
    let mut discard = vec![0u8; skip_len];
    stream.read_exact(&mut discard).await?;
    Ok(stream)
}

fn split_host_port(addr: &str) -> io::Result<(String, u16)> {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid bracketed host:port {addr:?}"),
            ));
        };
        let port: u16 = port_part
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("bad port: {e}")))?;
        let _: Ipv6Addr = host.parse().unwrap_or(Ipv6Addr::UNSPECIFIED);
        return Ok((host.to_owned(), port));
    }
    let Some((host, port_part)) = trimmed.rsplit_once(':') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("address must be host:port: {addr:?}"),
        ));
    };
    let port: u16 = port_part
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("bad port: {e}")))?;
    let _ = host.parse::<Ipv4Addr>();
    Ok((host.to_owned(), port))
}

enum DialerBackend {
    H2(Arc<Client>),
    VksNative(Arc<Client>),
    Vks(VksSocksDialer),
}

/// Reusable multi-transport dialer built by [`build_transport_dialer`].
///
/// Implements [`AsyncDialer`] and [`TamizdatClient`] so `tamizdat-client`,
/// `tamizdat-server` (outbound chaining), and `tamizdat-tun` can all share one
/// unified transport constructor.
pub struct TransportDialer {
    mode: TransportMode,
    server_summary: String,
    sni_summary: String,
    backend: DialerBackend,
}

impl TransportDialer {
    pub const fn mode(&self) -> TransportMode {
        self.mode
    }

    pub fn server_summary(&self) -> &str {
        &self.server_summary
    }

    pub fn sni_summary(&self) -> &str {
        &self.sni_summary
    }

    /// Access the underlying H2 [`Client`] when running in `h2` or `vksnative` mode.
    pub fn as_h2_client(&self) -> Option<&Arc<Client>> {
        match &self.backend {
            DialerBackend::H2(c) | DialerBackend::VksNative(c) => Some(c),
            _ => None,
        }
    }

    /// Gracefully close the underlying transport pool / sessions.
    pub fn close(&self) {
        match &self.backend {
            DialerBackend::H2(c) | DialerBackend::VksNative(c) => c.close(),
            DialerBackend::Vks(c) => c.close(),
        }
    }
}

impl Drop for TransportDialer {
    fn drop(&mut self) {
        self.close();
    }
}

#[async_trait]
impl AsyncDialer for TransportDialer {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        match &self.backend {
            DialerBackend::H2(c) | DialerBackend::VksNative(c) => {
                AsyncDialer::dial_tcp(c.as_ref(), addr).await
            }
            DialerBackend::Vks(c) => {
                let proxy = c.ensure_started().await?;
                let stream = socks5_connect(proxy, addr).await?;
                Ok(Box::new(stream))
            }
        }
    }

    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        match &self.backend {
            DialerBackend::H2(c) | DialerBackend::VksNative(c) => {
                AsyncDialer::dial_udp(c.as_ref(), addr).await
            }
            DialerBackend::Vks(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "vks legacy olcRTC dialer supports TCP CONNECT only (use vksnative for full UDP)",
            )),
        }
    }
}

#[async_trait]
impl TamizdatClient for TransportDialer {
    async fn dial_tcp(&self, target: &str) -> io::Result<Box<dyn AsyncStream>> {
        <Self as AsyncDialer>::dial_tcp(self, target).await
    }

    async fn dial_udp(&self, target: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        <Self as AsyncDialer>::dial_udp(self, target).await
    }

    async fn close(&self) -> io::Result<()> {
        TransportDialer::close(self);
        Ok(())
    }

    fn rtt_probe_snapshot(&self) -> RttSnapshot {
        match &self.backend {
            DialerBackend::H2(c) | DialerBackend::VksNative(c) => {
                let snap = c.rtt_probe_snapshot();
                RttSnapshot {
                    p50_ms: snap.p50_ms,
                    last_ms: snap.last_ms,
                    count: snap.count,
                    consec_fails: snap.consec_fails,
                }
            }
            _ => RttSnapshot::default(),
        }
    }
}

/// Construct a reusable [`TransportDialer`] (`AsyncDialer` + `TamizdatClient`) for any
/// supported Tamizdat client transport (`h2`, `vks`, `vksnative`).
pub fn build_transport_dialer(cfg: TransportConfig) -> Result<Arc<TransportDialer>, ClientError> {
    match cfg.mode {
        TransportMode::H2 => {
            let client = Client::new(cfg.h2)?;
            let server_summary = client.config().server_addr.clone();
            let sni_summary = client.config().primary_sni.clone();
            Ok(Arc::new(TransportDialer {
                mode: TransportMode::H2,
                server_summary,
                sni_summary,
                backend: DialerBackend::H2(client),
            }))
        }
        TransportMode::VksNative => {
            let ladder = build_vks_ladder_configs(&cfg.vks)?;
            let mut h2_cfg = cfg.h2;
            if h2_cfg.public_key == [0u8; 32] {
                return Err(ClientError::Config(
                    "--pubkey is required for --transport vksnative".into(),
                ));
            }
            if h2_cfg.master_short_id == [0u8; 8] {
                let sid_bytes = hex::decode(cfg.vks.short_id_hex.trim())
                    .map_err(|e| ClientError::Config(format!("--shortid hex: {e}")))?;
                h2_cfg.master_short_id = sid_bytes
                    .try_into()
                    .map_err(|_| ClientError::Config("--shortid must be 16 hex chars".into()))?;
            }
            // Match Go cmd/tamizdat-client/main.go:230-247:
            // placeholder server_addr + pool size 1 so concurrent TLS handshakes never interleave
            // on the shared room datachannel/video lane.
            h2_cfg.server_addr = "vks-dc:443".into();
            if h2_cfg.primary_sni.is_empty()
                && h2_cfg.server_name.is_empty()
                && h2_cfg.server_names.is_empty()
            {
                h2_cfg.primary_sni = "yandex.ru".into();
                h2_cfg.server_name = "yandex.ru".into();
            }
            h2_cfg.strict_single_h2 = true;
            h2_cfg.rotation_overlap_allowance = 0;
            h2_cfg.min_transports = 1;
            h2_cfg.max_transports = 1;
            // Native VKS already rides inside DTLS/SRTP/VP8 over Telemost SFU; disable
            // DPI fragmentation, cover traffic, bundle fetches, and RTT probes so every
            // byte of the KCP/VP8 lane goes to real traffic (matching iOS upstream.rs).
            h2_cfg.disable_default_security = true;
            h2_cfg.tcp_fragmentation = false;
            h2_cfg.record_fragmentation = false;
            h2_cfg.cover_traffic_enabled = false;
            h2_cfg.disable_rtt_probe = true;
            h2_cfg.bundle_enabled = false;
            let specs_arc = Arc::new(ladder);
            let raw_dialer: RawDialHook = Arc::new(move |_addr: String| {
                let specs = Arc::clone(&specs_arc);
                Box::pin(async move {
                    let conn = if specs.len() == 1 {
                        native_dial(specs[0].clone()).await
                    } else {
                        native_dial_ladder(&specs).await
                    }
                    .map_err(io::Error::other)?;
                    Ok(Box::new(conn) as Box<dyn AsyncStream>)
                })
            });
            h2_cfg.raw_dialer = Some(raw_dialer);

            let client = Client::new(h2_cfg)?;
            let sni_summary = client.config().primary_sni.clone();
            Ok(Arc::new(TransportDialer {
                mode: TransportMode::VksNative,
                server_summary: format!("vks-dc:{}", cfg.vks.spec),
                sni_summary,
                backend: DialerBackend::VksNative(client),
            }))
        }
        TransportMode::Vks => {
            let ladder = build_vks_ladder_configs(&cfg.vks)?;
            let summary = format!("vks:{}", cfg.vks.spec);
            Ok(Arc::new(TransportDialer {
                mode: TransportMode::Vks,
                server_summary: summary,
                sni_summary: String::new(),
                backend: DialerBackend::Vks(VksSocksDialer::new(ladder)),
            }))
        }
    }
}

/// Ready-to-inject [`tamizdat_routing::outbounds::ClientFactory`] for outbound chaining in
/// `tamizdat-server` and `tamizdat-tun`.
pub fn tamizdat_client_factory() -> ClientFactory {
    Arc::new(|parsed| {
        let mut cfg = ClientConfig::from_parsed_url(&parsed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        // Inter-server chained outbounds must not spam config/1 fetches or synthetic cover
        // streams, while retaining DPI fragmentation settings.
        cfg.disable_default_security = true;
        cfg.tcp_fragmentation = true;
        cfg.record_fragmentation = true;
        cfg.bundle_enabled = false;
        cfg.cover_traffic_enabled = false;
        let client = Client::new(cfg).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(client as Arc<dyn TamizdatClient>)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vks_native_disables_dpi_fragmentation_and_background_chatter() {
        let dialer = build_transport_dialer(TransportConfig {
            mode: TransportMode::VksNative,
            h2: ClientConfig {
                public_key: [7u8; 32],
                enable_background_tasks: false,
                ..ClientConfig::default()
            },
            vks: VksTransportConfig {
                spec: "telemost:https://telemost.yandex.ru/j/1234567890".into(),
                short_id_hex: "0123456789abcdef".into(),
                ..VksTransportConfig::default()
            },
        })
        .expect("build vksnative dialer");

        let cfg = dialer
            .as_h2_client()
            .expect("vksnative wraps h2 client")
            .config();
        assert!(cfg.disable_default_security);
        assert!(!cfg.tcp_fragmentation);
        assert!(!cfg.record_fragmentation);
        assert!(!cfg.cover_traffic_enabled);
        assert!(cfg.disable_rtt_probe);
        assert!(!cfg.bundle_enabled);
        assert!(cfg.strict_single_h2);
        assert_eq!(cfg.min_transports, 1);
        assert_eq!(cfg.max_transports, 1);
    }
}
