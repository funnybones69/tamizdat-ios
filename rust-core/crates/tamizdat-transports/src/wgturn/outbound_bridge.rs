//! Outbound bridge ferrying TCP/UDP flows decapsulated by `UserTun` into
//! `tamizdat_core::traits::{AsyncDialer, TrafficAccounting}` with per-flow
//! routing and user identity attribution — 1:1 port of Go
//! `internal/wgturn/outbound_bridge.go`.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, TrafficAccounting};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use super::server::{ClientIdentity, Flow, FlowRouterFn};
use super::usertun::{TcpFlow, UdpFlow, UserTun};

const BRIDGE_UDP_IDLE: Duration = Duration::from_secs(60);
const BRIDGE_FLOW_LOG_EVERY: Duration = Duration::from_secs(5);

/// Resolves an outbound tag into an `AsyncDialer` plus its canonical resolved tag.
pub trait OutboundResolver: Send + Sync {
    fn resolve(&self, tag: &str) -> Option<(Arc<dyn AsyncDialer>, String)>;
}

/// Maps a WireGuard client IP (`10.66.66.x`) to its authenticated Tamizdat identity.
pub trait ClientIdentityLookup: Send + Sync {
    fn identity_for_ip(&self, ip: &str) -> Option<ClientIdentity>;
}

pub struct OutboundBridge {
    resolver: Arc<dyn OutboundResolver>,
    default_tag: String,
    identity: Option<Arc<dyn ClientIdentityLookup>>,
    router: Option<FlowRouterFn>,
    accounting: Option<Arc<dyn TrafficAccounting>>,
    stop_tx: watch::Sender<bool>,
    closed: AtomicBool,
    active_flows: AtomicI64,
    last_flow_log_ns: AtomicI64,
    flow_log_drop: AtomicI64,
}

impl OutboundBridge {
    pub fn start(
        tnet: Arc<UserTun>,
        resolver: Arc<dyn OutboundResolver>,
        default_tag: String,
        identity: Option<Arc<dyn ClientIdentityLookup>>,
        router: Option<FlowRouterFn>,
        accounting: Option<Arc<dyn TrafficAccounting>>,
    ) -> Arc<Self> {
        let (stop_tx, stop_rx) = watch::channel(false);
        let bridge = Arc::new(Self {
            resolver,
            default_tag,
            identity,
            router,
            accounting,
            stop_tx,
            closed: AtomicBool::new(false),
            active_flows: AtomicI64::new(0),
            last_flow_log_ns: AtomicI64::new(0),
            flow_log_drop: AtomicI64::new(0),
        });

        // TCP accept loop.
        {
            let b = Arc::clone(&bridge);
            let t = Arc::clone(&tnet);
            let mut rx = stop_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => return,
                        maybe_flow = t.accept_tcp() => {
                            let Some(flow) = maybe_flow else { return };
                            if b.closed.load(Ordering::Acquire) {
                                return;
                            }
                            let b_flow = Arc::clone(&b);
                            let rx_flow = rx.clone();
                            tokio::spawn(async move {
                                b_flow.pump_tcp(flow, rx_flow).await;
                            });
                        }
                    }
                }
            });
        }

        // UDP accept loop.
        {
            let b = Arc::clone(&bridge);
            let t = Arc::clone(&tnet);
            let mut rx = stop_rx;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => return,
                        maybe_flow = t.accept_udp() => {
                            let Some(flow) = maybe_flow else { return };
                            if b.closed.load(Ordering::Acquire) {
                                return;
                            }
                            let b_flow = Arc::clone(&b);
                            let rx_flow = rx.clone();
                            tokio::spawn(async move {
                                b_flow.pump_udp(flow, rx_flow).await;
                            });
                        }
                    }
                }
            });
        }

        bridge
    }

    pub fn active_flows(&self) -> i64 {
        self.active_flows.load(Ordering::Relaxed)
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.stop_tx.send(true);
        }
    }

    fn log_flow_open(&self, network: &str, dest: &str, resolved: &str) {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as i64;
        let last_ns = self.last_flow_log_ns.load(Ordering::Relaxed);
        if last_ns != 0 && (now_ns - last_ns) < BRIDGE_FLOW_LOG_EVERY.as_nanos() as i64 {
            self.flow_log_drop.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self
            .last_flow_log_ns
            .compare_exchange(last_ns, now_ns, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            self.flow_log_drop.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let suppressed = self.flow_log_drop.swap(0, Ordering::AcqRel);
        if suppressed > 0 {
            tracing::info!(
                network,
                dest,
                via = resolved,
                suppressed,
                "[wgturn-bridge] flow open"
            );
        } else {
            tracing::info!(network, dest, via = resolved, "[wgturn-bridge] flow open");
        }
    }

    fn resolve_flow(
        &self,
        network: &str,
        source_ip: &str,
        dest_host: &str,
        dest_port: u16,
    ) -> Option<(Arc<dyn AsyncDialer>, String, ClientIdentity)> {
        let identity = self
            .identity
            .as_ref()
            .and_then(|lu| lu.identity_for_ip(source_ip))
            .unwrap_or_default();
        let mut tag = self.default_tag.clone();
        if let Some(router) = &self.router {
            let picked = router(Flow {
                network: network.to_owned(),
                source_ip: source_ip.to_owned(),
                dest_host: dest_host.to_owned(),
                dest_port,
                identity: identity.clone(),
            });
            if !picked.is_empty() {
                tag = picked;
            }
        }
        if tag == "block" {
            return None;
        }
        let (dialer, resolved) = self.resolver.resolve(&tag)?;
        Some((dialer, resolved, identity))
    }

    fn account_flow(&self, outbound_tag: &str, identity: &ClientIdentity, up: i64, down: i64) {
        if up == 0 && down == 0 {
            return;
        }
        let Some(acc) = &self.accounting else {
            return;
        };
        if !outbound_tag.is_empty() {
            acc.add_outbound(outbound_tag, up, down);
        }
        if !identity.user_id.is_empty() {
            acc.add_user(&identity.user_id, &identity.session_id, up, down);
        }
    }

    async fn pump_tcp(&self, flow: TcpFlow, mut stop_rx: watch::Receiver<bool>) {
        self.active_flows.fetch_add(1, Ordering::Relaxed);
        let _guard = ActiveFlowGuard(&self.active_flows);

        let src_ip = flow.source.ip().to_string();
        let dst_host = flow.dest.ip().to_string();
        let dst_port = flow.dest.port();
        let dest = flow.dest.to_string();

        let Some((dialer, resolved, identity)) =
            self.resolve_flow("tcp", &src_ip, &dst_host, dst_port)
        else {
            tracing::debug!(%dest, "[wgturn-bridge] tcp flow blocked/unresolved");
            return;
        };

        let Ok(Ok(upstream)) =
            tokio::time::timeout(Duration::from_secs(15), dialer.dial_tcp(&dest)).await
        else {
            tracing::debug!(%dest, via = %resolved, "[wgturn-bridge] tcp dial failed");
            return;
        };
        self.log_flow_open("tcp", &dest, &resolved);

        let (mut g_r, mut g_w) = tokio::io::split(flow.stream);
        let (mut u_r, mut u_w) = tokio::io::split(upstream);

        let mut up_bytes = 0i64;
        let mut down_bytes = 0i64;

        let copy_up = async {
            let mut buf = [0u8; 16 * 1024];
            let mut total = 0i64;
            loop {
                match g_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if u_w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        total += n as i64;
                    }
                }
            }
            let _ = u_w.shutdown().await;
            total
        };
        let copy_down = async {
            let mut buf = [0u8; 16 * 1024];
            let mut total = 0i64;
            loop {
                match u_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if g_w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        total += n as i64;
                    }
                }
            }
            let _ = g_w.shutdown().await;
            total
        };

        tokio::select! {
            _ = stop_rx.changed() => {}
            (u, d) = async { tokio::join!(copy_up, copy_down) } => {
                up_bytes = u;
                down_bytes = d;
            }
        }
        self.account_flow(&resolved, &identity, up_bytes, down_bytes);
    }

    async fn pump_udp(&self, flow: UdpFlow, mut stop_rx: watch::Receiver<bool>) {
        self.active_flows.fetch_add(1, Ordering::Relaxed);
        let _guard = ActiveFlowGuard(&self.active_flows);

        let src_ip = flow.source.ip().to_string();
        let dst_host = flow.dest.ip().to_string();
        let dst_port = flow.dest.port();
        let dest = flow.dest.to_string();

        let Some((dialer, resolved, identity)) =
            self.resolve_flow("udp", &src_ip, &dst_host, dst_port)
        else {
            tracing::debug!(%dest, "[wgturn-bridge] udp flow blocked/unresolved");
            return;
        };

        let Ok(Ok(upstream)) =
            tokio::time::timeout(Duration::from_secs(15), dialer.dial_udp(&dest)).await
        else {
            tracing::debug!(%dest, via = %resolved, "[wgturn-bridge] udp dial failed");
            return;
        };
        self.log_flow_open("udp", &dest, &resolved);

        let mut g_buf = [0u8; 2048];
        let mut u_buf = [0u8; 2048];
        let mut up_bytes = 0i64;
        let mut down_bytes = 0i64;

        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(BRIDGE_UDP_IDLE) => break,
                res = flow.conn.recv_from(&mut g_buf) => {
                    match res {
                        Ok((n, _)) if n > 0 => {
                            if upstream.send_to(&g_buf[..n], flow.dest).await.is_err() {
                                break;
                            }
                            up_bytes += n as i64;
                        }
                        _ => break,
                    }
                }
                res = upstream.recv_from(&mut u_buf) => {
                    match res {
                        Ok((n, _)) if n > 0 => {
                            if flow.conn.send_to(&u_buf[..n], flow.source).await.is_err() {
                                break;
                            }
                            down_bytes += n as i64;
                        }
                        _ => break,
                    }
                }
            }
        }
        let _ = flow.conn.close().await;
        let _ = upstream.close().await;
        self.account_flow(&resolved, &identity, up_bytes, down_bytes);
    }
}

struct ActiveFlowGuard<'a>(&'a AtomicI64);
impl Drop for ActiveFlowGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
