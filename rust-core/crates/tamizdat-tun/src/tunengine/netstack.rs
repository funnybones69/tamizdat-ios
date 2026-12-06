//! Userspace L3->L4 TCP/IP netstack built on `smoltcp` (`Medium::Ip`, `any_ip`).
//!
//! Bridges raw IPv4/IPv6 packets from any [`TunDevice`] to [`NativeDialer`] TCP
//! streams and UDP packet associations, with zero cgo/gVisor overhead.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, State as TcpState};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{
    HardwareAddress, Icmpv4DstUnreachable, Icmpv4Message, Icmpv4Packet, IpAddress, IpCidr,
    IpEndpoint, IpListenEndpoint, IpProtocol, IpVersion, Ipv4Address, Ipv4Packet, Ipv4Repr,
    TcpPacket, UdpPacket, UdpRepr,
};
use tamizdat_core::telemetry::global_telemetry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;
use tracing::debug;

use super::dialer_native::NativeDialer;
use super::options::{FlowMetadata, NetworkKind, Options, TunDevice};

const DEFAULT_TCP_BUFFER: usize = 256 * 1024;
const LOW_MEMORY_TCP_BUFFER: usize = 32 * 1024;
const DEFAULT_TCP_CHUNK_SIZE: usize = 32 * 1024;
const LOW_MEMORY_TCP_CHUNK_SIZE: usize = 16 * 1024;
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DNS_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_LANE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DNS_TXID_STALE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_SOCKET_IDLE_TIMEOUT: SmolDuration = SmolDuration::from_secs(120);
const TCP_SOCKET_KEEPALIVE: SmolDuration = SmolDuration::from_secs(30);
const TCP_HANDSHAKE_STALE_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_FLOW_HARD_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const UPSTREAM_CHAN_CAP: usize = 32;
const DOWNSTREAM_CHAN_CAP: usize = 32;
const LOW_MEM_UPSTREAM_CHAN_CAP: usize = 16;
const LOW_MEM_DOWNSTREAM_CHAN_CAP: usize = 8;

fn is_low_memory_host() -> bool {
    if let Ok(raw) = std::env::var("TAMIZDAT_LOW_MEMORY") {
        let v = raw.trim().to_ascii_lowercase();
        if matches!(v.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(v.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/meminfo") {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        return kb < 768 * 1024;
                    }
                }
            }
        }
    }
    false
}
const NON_DNS_UDP_RECV_BUF: usize = 4096;
const POLL_DELAY_MIN: Duration = Duration::from_millis(1);
const POLL_DELAY_ACTIVE_MAX: Duration = Duration::from_millis(250);
const POLL_DELAY_IDLE_MAX: Duration = Duration::from_millis(500);
const TCP_HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

static LAST_DNS_RTT_MS: AtomicU64 = AtomicU64::new(0);
static LAST_TCP_DIAL_MS: AtomicU64 = AtomicU64::new(0);

/// Most recent DNS round-trip latency observed on multiplexed port-53 lanes (ms, 0 = none yet).
pub fn last_dns_rtt_ms() -> u64 {
    LAST_DNS_RTT_MS.load(Ordering::Relaxed)
}

/// Most recent TCP upstream dial duration observed by the netstack (ms, 0 = none yet).
pub fn last_tcp_dial_ms() -> u64 {
    LAST_TCP_DIAL_MS.load(Ordering::Relaxed)
}

/// Bidirectional in-memory TUN device for unit/integration testing of the
/// `smoltcp` netstack without kernel privileges.
pub struct VirtualTun {
    name: String,
    mtu: usize,
    rx_from_peer: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    tx_to_peer: mpsc::Sender<Vec<u8>>,
    closed: AtomicBool,
    close_tx: watch::Sender<bool>,
}

/// Host/peer handle for injecting IP packets into [`VirtualTun`] and reading
/// synthesized replies emitted by `smoltcp`.
pub struct VirtualTunPeer {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
}

impl VirtualTun {
    pub fn pair(name: impl Into<String>, mtu: usize) -> (Arc<Self>, VirtualTunPeer) {
        let (peer_to_tun_tx, peer_to_tun_rx) = mpsc::channel(256);
        let (tun_to_peer_tx, tun_to_peer_rx) = mpsc::channel(256);
        let (close_tx, _close_rx) = watch::channel(false);
        let dev = Arc::new(Self {
            name: name.into(),
            mtu,
            rx_from_peer: tokio::sync::Mutex::new(peer_to_tun_rx),
            tx_to_peer: tun_to_peer_tx,
            closed: AtomicBool::new(false),
            close_tx,
        });
        let peer = VirtualTunPeer {
            tx: peer_to_tun_tx,
            rx: tun_to_peer_rx,
        };
        (dev, peer)
    }
}

#[async_trait]
impl TunDevice for VirtualTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "virtual"
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual TUN closed",
            ));
        }
        let mut close_rx = self.close_tx.subscribe();
        let mut rx = self.rx_from_peer.lock().await;
        let pkt = tokio::select! {
            biased;
            _ = wait_shutdown(&mut close_rx) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "virtual TUN closed",
                ));
            }
            maybe_pkt = rx.recv() => {
                match maybe_pkt {
                    Some(pkt) => pkt,
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "virtual TUN peer dropped",
                        ));
                    }
                }
            }
        };
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok(n)
    }

    async fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual TUN closed",
            ));
        }
        let mut close_rx = self.close_tx.subscribe();
        tokio::select! {
            biased;
            _ = wait_shutdown(&mut close_rx) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "virtual TUN closed",
                ));
            }
            res = self.tx_to_peer.send(pkt.to_vec()) => {
                res.map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "virtual TUN peer closed"))?;
            }
        }
        Ok(pkt.len())
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.close_tx.send(true);
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Queue-backed `smoltcp::phy::Device` operating at L3 (`Medium::Ip`).
struct QueuePhy {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl QueuePhy {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct QueueRxToken(Vec<u8>);

impl RxToken for QueueRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct QueueTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for QueueTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for QueuePhy {
    type RxToken<'a> = QueueRxToken;
    type TxToken<'a> = QueueTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((QueueRxToken(pkt), QueueTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src: SocketAddr,
    dst: SocketAddr,
}

enum StackEvent {
    TcpAbort { key: FlowKey },
    UdpReply { key: FlowKey, payload: Vec<u8> },
    UdpClosed { key: FlowKey },
    DnsLaneClosed { dst: SocketAddr, lane_id: u64 },
}

struct TcpFlowState {
    handle: SocketHandle,
    to_upstream: Option<mpsc::Sender<Vec<u8>>>,
    from_upstream: mpsc::Receiver<Vec<u8>>,
    downstream_buf: Vec<u8>,
    downstream_off: usize,
    abort_tx: watch::Sender<bool>,
    upstream_eof: bool,
    local_eof_sent: bool,
    aborted: bool,
    created_at: Instant,
    last_active: Instant,
}

struct UdpFlowState {
    to_upstream: mpsc::Sender<Vec<u8>>,
    last_active: Instant,
}

struct DnsLaneState {
    lane_id: u64,
    to_upstream: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    last_active: Instant,
}

/// Running `smoltcp` userspace netstack bound to a [`TunDevice`] and [`NativeDialer`].
pub struct NetstackHandle {
    shutdown_tx: watch::Sender<bool>,
    stopped: Arc<AtomicBool>,
    task: JoinHandle<io::Result<()>>,
}

impl NetstackHandle {
    /// Spawn the `smoltcp` packet pump bridging `device` <-> `dialer`.
    pub fn spawn(device: Arc<dyn TunDevice>, dialer: Arc<NativeDialer>, opts: &Options) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let stopped = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(run_netstack_loop(
            device,
            dialer,
            opts.clone(),
            shutdown_rx,
            Arc::clone(&stopped),
        ));
        Self {
            shutdown_tx,
            stopped,
            task,
        }
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    pub async fn stop(self) -> io::Result<()> {
        self.stopped.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        match self.task.await {
            Ok(res) => res,
            Err(e) => Err(io::Error::other(format!("netstack task join: {e}"))),
        }
    }
}

async fn run_netstack_loop(
    device: Arc<dyn TunDevice>,
    dialer: Arc<NativeDialer>,
    opts: Options,
    mut shutdown_rx: watch::Receiver<bool>,
    stopped: Arc<AtomicBool>,
) -> io::Result<()> {
    let mtu = opts.mtu.max(576);
    let low_mem = is_low_memory_host();
    let default_buf = if low_mem {
        LOW_MEMORY_TCP_BUFFER
    } else {
        DEFAULT_TCP_BUFFER
    };
    let tcp_rx_size = if opts.tcp_receive_buffer_size > 0 {
        opts.tcp_receive_buffer_size
    } else {
        default_buf
    };
    let tcp_tx_size = if opts.tcp_send_buffer_size > 0 {
        opts.tcp_send_buffer_size
    } else {
        default_buf
    };
    let up_chan_cap = if low_mem {
        LOW_MEM_UPSTREAM_CHAN_CAP
    } else {
        UPSTREAM_CHAN_CAP
    };
    let down_chan_cap = if low_mem {
        LOW_MEM_DOWNSTREAM_CHAN_CAP
    } else {
        DOWNSTREAM_CHAN_CAP
    };
    let tcp_chunk_size = if low_mem {
        LOW_MEMORY_TCP_CHUNK_SIZE
    } else {
        DEFAULT_TCP_CHUNK_SIZE
    };
    let udp_idle_timeout = if opts.udp_idle_timeout.is_zero() {
        DEFAULT_UDP_IDLE_TIMEOUT
    } else {
        opts.udp_idle_timeout
    };

    let epoch = Instant::now();
    let smol_now = |e: Instant| SmolInstant::from_micros(e.elapsed().as_micros() as i64);

    let mut phy = QueuePhy::new(mtu);
    let iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    let mut iface = Interface::new(iface_cfg, &mut phy, smol_now(epoch));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

    let mut sockets = SocketSet::new(Vec::new());
    let mut tcp_flows: HashMap<FlowKey, TcpFlowState> = HashMap::new();
    let mut udp_flows: HashMap<FlowKey, UdpFlowState> = HashMap::new();
    let mut dns_lanes: HashMap<SocketAddr, DnsLaneState> = HashMap::new();
    let mut next_dns_lane_id: u64 = 1;
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);

    let (ev_tx, mut ev_rx) = mpsc::channel::<StackEvent>(1024);
    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(512);
    let (flow_shutdown_tx, flow_shutdown_rx) = watch::channel(false);
    let tcp_wake = Arc::new(Notify::new());

    // Reader task pumping raw IP packets from the OS/virtual TUN device.
    let reader_dev = Arc::clone(&device);
    let reader_stopped = Arc::clone(&stopped);
    let reader_task = tokio::spawn(async move {
        let mut buf = vec![0u8; mtu.max(65_535) + 64];
        while !reader_stopped.load(Ordering::Acquire) {
            match reader_dev.read_packet(&mut buf).await {
                Ok(0) => continue,
                Ok(n) => {
                    if in_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut gc_tick = tokio::time::interval(Duration::from_secs(5));
    gc_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if stopped.load(Ordering::Acquire) || *shutdown_rx.borrow() {
            break;
        }
        let max_poll_delay = if tcp_flows.is_empty() {
            POLL_DELAY_IDLE_MAX
        } else {
            POLL_DELAY_ACTIVE_MAX
        };
        let next_poll_delay = match iface.poll_delay(smol_now(epoch), &sockets) {
            Some(d) => Duration::from_micros(d.total_micros()).clamp(POLL_DELAY_MIN, max_poll_delay),
            None => max_poll_delay,
        };
        let poll_sleep = tokio::time::sleep(next_poll_delay);
        tokio::pin!(poll_sleep);

        tokio::select! {
            _ = wait_shutdown(&mut shutdown_rx) => break,
            maybe_pkt = in_rx.recv() => {
                let Some(pkt) = maybe_pkt else {
                    break;
                };
                let cfg = InboundFlowConfig {
                    dialer: &dialer,
                    ev_tx: &ev_tx,
                    tcp_wake: &tcp_wake,
                    shutdown_rx: &flow_shutdown_rx,
                    tcp_rx_size,
                    tcp_tx_size,
                    up_chan_cap,
                    down_chan_cap,
                    tcp_chunk_size,
                    udp_idle_timeout,
                    drop_quic: opts.drop_quic,
                    debug_log: opts.debug,
                };
                let mut saw_new_syn = handle_inbound_packet(
                    pkt,
                    &mut phy,
                    &mut sockets,
                    &mut tcp_flows,
                    &mut udp_flows,
                    &mut dns_lanes,
                    &mut next_dns_lane_id,
                    &cfg,
                );
                let mut batch = 1usize;
                while !saw_new_syn && batch < 64 {
                    match in_rx.try_recv() {
                        Ok(next_pkt) => {
                            saw_new_syn = handle_inbound_packet(
                                next_pkt,
                                &mut phy,
                                &mut sockets,
                                &mut tcp_flows,
                                &mut udp_flows,
                                &mut dns_lanes,
                                &mut next_dns_lane_id,
                                &cfg,
                            );
                            batch += 1;
                        }
                        Err(_) => break,
                    }
                }
            }
            maybe_ev = ev_rx.recv() => {
                if let Some(ev) = maybe_ev {
                    handle_stack_event(
                        ev,
                        &device,
                        &mut sockets,
                        &mut tcp_flows,
                        &mut udp_flows,
                        &mut dns_lanes,
                    )
                    .await;
                }
            }
            _ = tcp_wake.notified() => {}
            _ = &mut poll_sleep => {}
            _ = gc_tick.tick() => {
                let now = Instant::now();
                let before = udp_flows.len();
                udp_flows.retain(|key, flow| {
                    let limit = if key.dst.port() == 53 {
                        udp_idle_timeout.min(DNS_UDP_IDLE_TIMEOUT)
                    } else {
                        udp_idle_timeout
                    };
                    now.saturating_duration_since(flow.last_active) < limit
                });
                let evicted = before.saturating_sub(udp_flows.len());
                if evicted > 0 {
                    global_telemetry()
                        .tunnels_udp_closed
                        .fetch_add(evicted as i64, Ordering::Relaxed);
                }
                let dns_before = dns_lanes.len();
                dns_lanes.retain(|_, lane| {
                    now.saturating_duration_since(lane.last_active) < DNS_LANE_IDLE_TIMEOUT
                });
                let dns_evicted = dns_before.saturating_sub(dns_lanes.len());
                if dns_evicted > 0 {
                    global_telemetry()
                        .tunnels_udp_closed
                        .fetch_add(dns_evicted as i64, Ordering::Relaxed);
                }

                // Reap stuck smoltcp sockets: `TcpState::Listen` never triggers
                // smoltcp's built-in timeout, so incomplete SYNs would otherwise
                // retain rx/tx buffers forever. Also enforce a hard idle bound.
                let mut stale_tcp = Vec::new();
                for (&key, flow) in tcp_flows.iter_mut() {
                    let sock = sockets.get_mut::<TcpSocket>(flow.handle);
                    let st = sock.state();
                    let stuck_handshake = matches!(st, TcpState::Listen | TcpState::SynReceived)
                        && now.saturating_duration_since(flow.created_at)
                            >= TCP_HANDSHAKE_STALE_TIMEOUT;
                    let hard_idle = now.saturating_duration_since(flow.last_active)
                        >= TCP_FLOW_HARD_IDLE_TIMEOUT;
                    if stuck_handshake || hard_idle {
                        flow.aborted = true;
                        flow.to_upstream = None;
                        flow.downstream_buf.clear();
                        flow.downstream_off = 0;
                        let _ = flow.abort_tx.send(true);
                        sock.abort();
                        stale_tcp.push(key);
                    }
                }
                for key in stale_tcp {
                    if let Some(flow) = tcp_flows.remove(&key) {
                        sockets.remove(flow.handle);
                        global_telemetry()
                            .tunnels_tcp_closed
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                if tcp_flows.capacity() > 256 && tcp_flows.len() * 4 < tcp_flows.capacity() {
                    tcp_flows.shrink_to_fit();
                }
                if udp_flows.capacity() > 256 && udp_flows.len() * 4 < udp_flows.capacity() {
                    udp_flows.shrink_to_fit();
                }
                if dns_lanes.capacity() > 64 && dns_lanes.len() * 4 < dns_lanes.capacity() {
                    dns_lanes.shrink_to_fit();
                }
            }
        }

        // Drain any already-queued events before polling smoltcp so bursts batch cleanly.
        while let Ok(ev) = ev_rx.try_recv() {
            handle_stack_event(
                ev,
                &device,
                &mut sockets,
                &mut tcp_flows,
                &mut udp_flows,
                &mut dns_lanes,
            )
            .await;
        }

        let now = smol_now(epoch);
        iface.poll(now, &mut phy, &mut sockets);

        // Pump bidirectional bytes between smoltcp TCP sockets and upstream tasks.
        let mut finished_keys = Vec::new();
        for (&key, flow) in tcp_flows.iter_mut() {
            let sock = sockets.get_mut::<TcpSocket>(flow.handle);

            // Stack -> Upstream (client sent bytes into TUN); apply TCP window backpressure
            // when `to_upstream` is temporarily full instead of aborting the connection.
            while sock.can_recv() {
                let Some(tx) = flow.to_upstream.as_ref() else {
                    break;
                };
                if tx.capacity() == 0 {
                    break;
                }
                let mut chunk = Vec::new();
                let res = sock.recv(|data| {
                    let take = data.len().min(tcp_chunk_size);
                    chunk.extend_from_slice(&data[..take]);
                    (take, ())
                });
                if res.is_err() || chunk.is_empty() {
                    break;
                }
                global_telemetry()
                    .bytes_client_to_target
                    .fetch_add(chunk.len() as i64, Ordering::Relaxed);
                flow.last_active = Instant::now();
                if tx.try_send(chunk).is_err() {
                    flow.aborted = true;
                    flow.to_upstream = None;
                    let _ = flow.abort_tx.send(true);
                    flow.downstream_buf.clear();
                    flow.downstream_off = 0;
                    sock.abort();
                    break;
                }
            }

            // Upstream -> Stack (downstream bytes toward client) with bounded per-flow backpressure
            while sock.can_send() {
                if flow.downstream_off >= flow.downstream_buf.len() {
                    flow.downstream_buf.clear();
                    flow.downstream_off = 0;
                    match flow.from_upstream.try_recv() {
                        Ok(chunk) => {
                            if chunk.is_empty() {
                                continue;
                            }
                            flow.downstream_buf = chunk;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.upstream_eof = true;
                            break;
                        }
                    }
                }
                match sock.send_slice(&flow.downstream_buf[flow.downstream_off..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        flow.downstream_off += n;
                        if flow.downstream_off >= flow.downstream_buf.len() {
                            flow.downstream_buf.clear();
                            flow.downstream_off = 0;
                        }
                        global_telemetry()
                            .bytes_target_to_client
                            .fetch_add(n as i64, Ordering::Relaxed);
                        flow.last_active = Instant::now();
                    }
                    Err(_) => break,
                }
            }

            if !flow.upstream_eof && flow.downstream_off >= flow.downstream_buf.len() {
                match flow.from_upstream.try_recv() {
                    Ok(chunk) if !chunk.is_empty() => {
                        flow.downstream_buf = chunk;
                        flow.downstream_off = 0;
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        flow.upstream_eof = true;
                    }
                    Ok(_) | Err(mpsc::error::TryRecvError::Empty) => {}
                }
            }

            if flow.upstream_eof
                && flow.downstream_off >= flow.downstream_buf.len()
                && sock.may_send()
            {
                sock.close();
            }

            // Propagate local TCP FIN (half-close) to upstream by dropping `to_upstream`
            // once all already-received bytes have been drained.
            if !flow.local_eof_sent
                && !sock.can_recv()
                && matches!(
                    sock.state(),
                    TcpState::CloseWait | TcpState::Closed | TcpState::TimeWait
                )
            {
                flow.local_eof_sent = true;
                flow.to_upstream = None;
            }

            if matches!(sock.state(), TcpState::Closed | TcpState::TimeWait) {
                finished_keys.push(key);
            }
        }

        for key in finished_keys {
            if let Some(flow) = tcp_flows.remove(&key) {
                let _ = flow.abort_tx.send(true);
                sockets.remove(flow.handle);
                global_telemetry()
                    .tunnels_tcp_closed
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        // Second poll flushes newly queued TCP payloads, ACKs, FINs, and RSTs into phy.tx_queue.
        iface.poll(smol_now(epoch), &mut phy, &mut sockets);
        if !phy.tx_queue.is_empty() {
            tx_batch.clear();
            tx_batch.extend(phy.tx_queue.drain(..));
            let _ = device.write_packets(&tx_batch).await;
        }
    }

    let _ = flow_shutdown_tx.send(true);
    for (_, flow) in tcp_flows.drain() {
        let _ = flow.abort_tx.send(true);
    }
    let closed_udp = udp_flows.len() + dns_lanes.len();
    udp_flows.clear();
    dns_lanes.clear();
    if closed_udp > 0 {
        global_telemetry()
            .tunnels_udp_closed
            .fetch_add(closed_udp as i64, Ordering::Relaxed);
    }
    stopped.store(true, Ordering::SeqCst);
    device.close();
    reader_task.abort();
    Ok(())
}

struct InboundFlowConfig<'a> {
    dialer: &'a Arc<NativeDialer>,
    ev_tx: &'a mpsc::Sender<StackEvent>,
    tcp_wake: &'a Arc<Notify>,
    shutdown_rx: &'a watch::Receiver<bool>,
    tcp_rx_size: usize,
    tcp_tx_size: usize,
    up_chan_cap: usize,
    down_chan_cap: usize,
    tcp_chunk_size: usize,
    udp_idle_timeout: Duration,
    drop_quic: bool,
    debug_log: bool,
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_packet(
    pkt: Vec<u8>,
    phy: &mut QueuePhy,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowKey, TcpFlowState>,
    udp_flows: &mut HashMap<FlowKey, UdpFlowState>,
    dns_lanes: &mut HashMap<SocketAddr, DnsLaneState>,
    next_dns_lane_id: &mut u64,
    cfg: &InboundFlowConfig<'_>,
) -> bool {
    let dialer = cfg.dialer;
    let ev_tx = cfg.ev_tx;
    let tcp_wake = cfg.tcp_wake;
    let tcp_rx_size = cfg.tcp_rx_size;
    let tcp_tx_size = cfg.tcp_tx_size;
    let udp_idle_timeout = cfg.udp_idle_timeout;
    let drop_quic = cfg.drop_quic;
    let debug_log = cfg.debug_log;
    let Ok(version) = IpVersion::of_packet(&pkt) else {
        return false;
    };
    if version != IpVersion::Ipv4 {
        // IPv6 destinations are rejected in v1 (matching Go dialer_native).
        return false;
    }
    let Ok(ip_pkt) = Ipv4Packet::new_checked(&pkt) else {
        return false;
    };
    let src_ip = IpAddr::V4(ip_pkt.src_addr());
    let dst_ip = IpAddr::V4(ip_pkt.dst_addr());

    match ip_pkt.next_header() {
        IpProtocol::Tcp => {
            let Ok(tcp_pkt) = TcpPacket::new_checked(ip_pkt.payload()) else {
                return false;
            };
            let src_port = tcp_pkt.src_port();
            let dst_port = tcp_pkt.dst_port();
            let key = FlowKey {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
            };
            let mut opened_new_syn = false;
            if tcp_pkt.syn() && !tcp_pkt.ack() && !tcp_flows.contains_key(&key) {
                let rx_buf = tcp::SocketBuffer::new(vec![0u8; tcp_rx_size]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; tcp_tx_size]);
                let mut sock = TcpSocket::new(rx_buf, tx_buf);
                sock.set_nagle_enabled(false);
                sock.set_ack_delay(None);
                sock.set_timeout(Some(TCP_SOCKET_IDLE_TIMEOUT));
                sock.set_keep_alive(Some(TCP_SOCKET_KEEPALIVE));
                let listen_ep = IpListenEndpoint {
                    addr: Some(IpAddress::Ipv4(ip_pkt.dst_addr())),
                    port: dst_port,
                };
                if sock.listen(listen_ep).is_err() {
                    return false;
                }
                opened_new_syn = true;
                let handle = sockets.add(sock);
                let (to_up_tx, mut to_up_rx) = mpsc::channel::<Vec<u8>>(cfg.up_chan_cap);
                let (from_up_tx, from_up_rx) = mpsc::channel::<Vec<u8>>(cfg.down_chan_cap);
                let (abort_tx, mut abort_rx) = watch::channel(false);
                let now = Instant::now();
                tcp_flows.insert(
                    key,
                    TcpFlowState {
                        handle,
                        to_upstream: Some(to_up_tx),
                        from_upstream: from_up_rx,
                        downstream_buf: Vec::new(),
                        downstream_off: 0,
                        abort_tx,
                        upstream_eof: false,
                        local_eof_sent: false,
                        aborted: false,
                        created_at: now,
                        last_active: now,
                    },
                );
                global_telemetry()
                    .tunnels_tcp_opened
                    .fetch_add(1, Ordering::Relaxed);

                let meta = FlowMetadata {
                    network: NetworkKind::Tcp,
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                };
                let dialer = Arc::clone(dialer);
                let ev_tx = ev_tx.clone();
                let tcp_wake = Arc::clone(tcp_wake);
                let read_chunk_size = cfg.tcp_chunk_size;
                tokio::spawn(async move {
                    let dial_started = Instant::now();
                    let stream = tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut abort_rx) => return,
                        res = dialer.dial_tcp(&meta, None) => match res {
                            Ok(s) => {
                                LAST_TCP_DIAL_MS.store(
                                    dial_started.elapsed().as_millis().max(1) as u64,
                                    Ordering::Relaxed,
                                );
                                s
                            }
                            Err(err) => {
                                if debug_log {
                                    debug!(
                                        "netstack TCP dial {} failed: {}",
                                        meta.destination_string(),
                                        err
                                    );
                                }
                                let _ = ev_tx.send(StackEvent::TcpAbort { key }).await;
                                return;
                            }
                        },
                    };
                    let (mut rd, mut wr) = tokio::io::split(stream);
                    let ev_tx_rd = ev_tx.clone();
                    let wake_rd = Arc::clone(&tcp_wake);
                    let mut read_task = tokio::spawn(async move {
                        let mut buf = vec![0u8; read_chunk_size];
                        loop {
                            match rd.read(&mut buf).await {
                                Ok(0) => {
                                    drop(from_up_tx);
                                    wake_rd.notify_one();
                                    break;
                                }
                                Ok(n) => {
                                    if from_up_tx.send(buf[..n].to_vec()).await.is_err() {
                                        break;
                                    }
                                    wake_rd.notify_one();
                                }
                                Err(_) => {
                                    let _ = ev_tx_rd.send(StackEvent::TcpAbort { key }).await;
                                    break;
                                }
                            }
                        }
                    });
                    loop {
                        tokio::select! {
                            biased;
                            _ = wait_shutdown(&mut abort_rx) => {
                                read_task.abort();
                                return;
                            }
                            maybe_chunk = to_up_rx.recv() => {
                                let Some(chunk) = maybe_chunk else {
                                    break;
                                };
                                if wr.write_all(&chunk).await.is_err() || wr.flush().await.is_err() {
                                    read_task.abort();
                                    let _ = ev_tx.send(StackEvent::TcpAbort { key }).await;
                                    return;
                                }
                            }
                        }
                    }
                    let _ = wr.shutdown().await;
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut abort_rx) => {
                            read_task.abort();
                        }
                        _ = &mut read_task => {}
                        _ = tokio::time::sleep(TCP_HALF_CLOSE_DRAIN_TIMEOUT) => {
                            read_task.abort();
                        }
                    }
                });
            }
            phy.rx_queue.push_back(pkt);
            opened_new_syn
        }
        IpProtocol::Udp => {
            let Ok(udp_pkt) = UdpPacket::new_checked(ip_pkt.payload()) else {
                return false;
            };
            let src_port = udp_pkt.src_port();
            let dst_port = udp_pkt.dst_port();
            // Local fast-reject for QUIC UDP/443: reply with ICMP Port Unreachable
            // immediately so Cronet/URLSession fall back to TCP in 0 ms without
            // opening an H2 stream or waiting for QUIC handshake timeout.
            if drop_quic && dst_port == 443 {
                if let Some(icmp) = build_ipv4_icmp_port_unreachable(&pkt) {
                    phy.tx_queue.push_back(icmp);
                }
                return false;
            }
            let payload = udp_pkt.payload().to_vec();
            let src_addr = SocketAddr::new(src_ip, src_port);
            let dst_addr = SocketAddr::new(dst_ip, dst_port);
            // Multiplex port-53 DNS queries over one warm, long-lived UDP tunnel
            // per resolver (matching Go socksstub's `pcs[dst]` map) so consecutive
            // queries pay 0 extra H2 CONNECT round-trips.
            if dst_port == 53 && payload.len() >= 12 {
                if let Some(lane) = dns_lanes.get_mut(&dst_addr) {
                    if lane.to_upstream.try_send((src_addr, payload.clone())).is_ok() {
                        lane.last_active = Instant::now();
                        return false;
                    }
                    if dns_lanes.remove(&dst_addr).is_some() {
                        global_telemetry()
                            .tunnels_udp_closed
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                let lane_id = *next_dns_lane_id;
                *next_dns_lane_id = next_dns_lane_id.wrapping_add(1).max(1);
                let (to_up_tx, mut to_up_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(64);
                let _ = to_up_tx.try_send((src_addr, payload));
                dns_lanes.insert(
                    dst_addr,
                    DnsLaneState {
                        lane_id,
                        to_upstream: to_up_tx,
                        last_active: Instant::now(),
                    },
                );
                global_telemetry()
                    .tunnels_udp_opened
                    .fetch_add(1, Ordering::Relaxed);

                let meta = FlowMetadata {
                    network: NetworkKind::Udp,
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                };
                let dialer = Arc::clone(dialer);
                let ev_tx = ev_tx.clone();
                let mut lane_shutdown_rx = cfg.shutdown_rx.clone();
                tokio::spawn(async move {
                    let pc = tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut lane_shutdown_rx) => {
                            let _ = ev_tx
                                .send(StackEvent::DnsLaneClosed {
                                    dst: dst_addr,
                                    lane_id,
                                })
                                .await;
                            return;
                        }
                        res = dialer.dial_udp(&meta) => match res {
                            Ok(pc) => pc,
                            Err(err) => {
                                if debug_log {
                                    debug!(
                                        "netstack DNS lane dial {} failed: {}",
                                        meta.destination_string(),
                                        err
                                    );
                                }
                                let _ = ev_tx
                                    .send(StackEvent::DnsLaneClosed {
                                        dst: dst_addr,
                                        lane_id,
                                    })
                                    .await;
                                return;
                            }
                        },
                    };
                    let mut recv_buf = vec![0u8; 4096];
                    let mut pending: HashMap<u16, (SocketAddr, u16, Instant)> = HashMap::new();
                    let mut next_txid: u16 = 1;
                    loop {
                        tokio::select! {
                            biased;
                            _ = wait_shutdown(&mut lane_shutdown_rx) => break,
                            maybe_item = to_up_rx.recv() => {
                                let Some((client_src, mut dgram)) = maybe_item else { break; };
                                if dgram.len() < 2 {
                                    continue;
                                }
                                let now = Instant::now();
                                if pending.len() > 128 {
                                    pending.retain(|_, (_, _, at)| {
                                        now.saturating_duration_since(*at) < DNS_TXID_STALE_TIMEOUT
                                    });
                                }
                                let orig_txid = u16::from_be_bytes([dgram[0], dgram[1]]);
                                let wire_txid = if !pending.contains_key(&orig_txid) {
                                    orig_txid
                                } else {
                                    let mut candidate = next_txid;
                                    for _ in 0..65_535u32 {
                                        if !pending.contains_key(&candidate) {
                                            break;
                                        }
                                        candidate = candidate.wrapping_add(1);
                                    }
                                    next_txid = candidate.wrapping_add(1);
                                    let bytes = candidate.to_be_bytes();
                                    dgram[0] = bytes[0];
                                    dgram[1] = bytes[1];
                                    candidate
                                };
                                pending.insert(wire_txid, (client_src, orig_txid, now));
                                global_telemetry()
                                    .bytes_client_to_target
                                    .fetch_add(dgram.len() as i64, Ordering::Relaxed);
                                if pc.send_to(&dgram, dst_addr).await.is_err() {
                                    break;
                                }
                            }
                            res = tokio::time::timeout(DNS_LANE_IDLE_TIMEOUT, pc.recv_from(&mut recv_buf)) => {
                                match res {
                                    Ok(Ok((n, _peer))) => {
                                        if n < 2 {
                                            continue;
                                        }
                                        global_telemetry()
                                            .bytes_target_to_client
                                            .fetch_add(n as i64, Ordering::Relaxed);
                                        let wire_txid = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
                                        if let Some((client_src, orig_txid, sent_at)) = pending.remove(&wire_txid) {
                                            LAST_DNS_RTT_MS.store(
                                                sent_at.elapsed().as_millis().max(1) as u64,
                                                Ordering::Relaxed,
                                            );
                                            let mut resp = recv_buf[..n].to_vec();
                                            let orig_bytes = orig_txid.to_be_bytes();
                                            resp[0] = orig_bytes[0];
                                            resp[1] = orig_bytes[1];
                                            let reply_key = FlowKey {
                                                src: client_src,
                                                dst: dst_addr,
                                            };
                                            if ev_tx
                                                .send(StackEvent::UdpReply {
                                                    key: reply_key,
                                                    payload: resp,
                                                })
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                    let _ = pc.close().await;
                    let _ = ev_tx
                        .send(StackEvent::DnsLaneClosed {
                            dst: dst_addr,
                            lane_id,
                        })
                        .await;
                });
                return false;
            }
            let key = FlowKey {
                src: src_addr,
                dst: dst_addr,
            };
            if let Some(flow) = udp_flows.get_mut(&key) {
                flow.last_active = Instant::now();
                let _ = flow.to_upstream.try_send(payload);
                return false;
            }
            let (to_up_tx, mut to_up_rx) = mpsc::channel::<Vec<u8>>(64);
            let _ = to_up_tx.try_send(payload);
            udp_flows.insert(
                key,
                UdpFlowState {
                    to_upstream: to_up_tx,
                    last_active: Instant::now(),
                },
            );
            global_telemetry()
                .tunnels_udp_opened
                .fetch_add(1, Ordering::Relaxed);

            let meta = FlowMetadata {
                network: NetworkKind::Udp,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
            };
            let dialer = Arc::clone(dialer);
            let ev_tx = ev_tx.clone();
            let mut udp_shutdown_rx = cfg.shutdown_rx.clone();
            tokio::spawn(async move {
                let pc = tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut udp_shutdown_rx) => {
                        let _ = ev_tx.send(StackEvent::UdpClosed { key }).await;
                        return;
                    }
                    res = dialer.dial_udp(&meta) => match res {
                        Ok(pc) => pc,
                        Err(err) => {
                            if debug_log {
                                debug!(
                                    "netstack UDP dial {} failed: {}",
                                    meta.destination_string(),
                                    err
                                );
                            }
                            let _ = ev_tx.send(StackEvent::UdpClosed { key }).await;
                            return;
                        }
                    },
                };
                let dst_addr = meta.destination_addr();
                let effective_udp_idle = if dst_port == 53 {
                    udp_idle_timeout.min(DNS_UDP_IDLE_TIMEOUT)
                } else {
                    udp_idle_timeout
                };
                let mut recv_buf = vec![0u8; NON_DNS_UDP_RECV_BUF];
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut udp_shutdown_rx) => break,
                        maybe_dgram = to_up_rx.recv() => {
                            let Some(dgram) = maybe_dgram else { break; };
                            global_telemetry().bytes_client_to_target.fetch_add(dgram.len() as i64, Ordering::Relaxed);
                            if pc.send_to(&dgram, dst_addr).await.is_err() {
                                break;
                            }
                        }
                        res = tokio::time::timeout(effective_udp_idle, pc.recv_from(&mut recv_buf)) => {
                            match res {
                                Ok(Ok((n, _peer))) => {
                                    global_telemetry().bytes_target_to_client.fetch_add(n as i64, Ordering::Relaxed);
                                    if ev_tx.send(StackEvent::UdpReply { key, payload: recv_buf[..n].to_vec() }).await.is_err() {
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }
                    }
                }
                let _ = pc.close().await;
                let _ = ev_tx.send(StackEvent::UdpClosed { key }).await;
            });
            false
        }
        _ => false,
    }
}

async fn handle_stack_event(
    ev: StackEvent,
    device: &Arc<dyn TunDevice>,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowKey, TcpFlowState>,
    udp_flows: &mut HashMap<FlowKey, UdpFlowState>,
    dns_lanes: &mut HashMap<SocketAddr, DnsLaneState>,
) {
    match ev {
        StackEvent::TcpAbort { key } => {
            if let Some(flow) = tcp_flows.get_mut(&key) {
                if !flow.aborted {
                    flow.aborted = true;
                    flow.to_upstream = None;
                    flow.downstream_buf.clear();
                    flow.downstream_off = 0;
                    let _ = flow.abort_tx.send(true);
                    // Leave the aborted socket in `SocketSet` so the next `iface.poll`
                    // actually emits a TCP RST packet into the TUN before `Closed` cleanup.
                    let sock = sockets.get_mut::<TcpSocket>(flow.handle);
                    sock.abort();
                }
            }
        }
        StackEvent::UdpReply { key, payload } => {
            if let (IpAddr::V4(client_ip), IpAddr::V4(remote_ip)) = (key.src.ip(), key.dst.ip()) {
                if let Some(flow) = udp_flows.get_mut(&key) {
                    flow.last_active = Instant::now();
                }
                if let Some(lane) = dns_lanes.get_mut(&key.dst) {
                    lane.last_active = Instant::now();
                }
                if let Some(pkt) = build_ipv4_udp_packet(
                    remote_ip,
                    key.dst.port(),
                    client_ip,
                    key.src.port(),
                    &payload,
                ) {
                    let _ = device.write_packet(&pkt).await;
                }
            }
        }
        StackEvent::UdpClosed { key } => {
            if udp_flows.remove(&key).is_some() {
                global_telemetry()
                    .tunnels_udp_closed
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        StackEvent::DnsLaneClosed { dst, lane_id } => {
            let should_remove = dns_lanes
                .get(&dst)
                .map(|lane| lane.lane_id == lane_id)
                .unwrap_or(false);
            if should_remove {
                dns_lanes.remove(&dst);
                global_telemetry()
                    .tunnels_udp_closed
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Build a checksum-valid IPv4 ICMPv4 Destination Unreachable (Port Unreachable,
/// type=3 code=3) reply for a rejected IPv4 datagram (e.g. local QUIC UDP/443 drop).
/// Follows RFC 792 verbatim: 8-byte ICMP header + original IPv4 header + first 8 bytes
/// of original UDP header/payload without mutating the quoted IPv4 total_len.
pub fn build_ipv4_icmp_port_unreachable(orig_ipv4_pkt: &[u8]) -> Option<Vec<u8>> {
    let orig = Ipv4Packet::new_checked(orig_ipv4_pkt).ok()?;
    let hdr_len = usize::from(orig.header_len());
    let quote_len = orig_ipv4_pkt.len().min(hdr_len + 8);
    if quote_len < hdr_len + 8 {
        return None;
    }
    let icmp_len = 8 + quote_len;
    let total_len = 20 + icmp_len;
    let mut buf = vec![0u8; total_len];
    let ip_repr = Ipv4Repr {
        src_addr: orig.dst_addr(),
        dst_addr: orig.src_addr(),
        next_header: IpProtocol::Icmp,
        payload_len: icmp_len,
        hop_limit: 64,
    };
    let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
    ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
    {
        let mut icmp_pkt = Icmpv4Packet::new_unchecked(ip_pkt.payload_mut());
        icmp_pkt.set_msg_type(Icmpv4Message::DstUnreachable);
        icmp_pkt.set_msg_code(u8::from(Icmpv4DstUnreachable::PortUnreachable));
        icmp_pkt.set_checksum(0);
        icmp_pkt.data_mut()[..quote_len].copy_from_slice(&orig_ipv4_pkt[..quote_len]);
        icmp_pkt.fill_checksum();
    }
    Some(buf)
}

/// Build a checksum-valid IPv4 + UDP packet using `smoltcp::wire`.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut buf = vec![0u8; total_len];
    let src_v4: Ipv4Address = src_ip;
    let dst_v4: Ipv4Address = dst_ip;

    let ip_repr = Ipv4Repr {
        src_addr: src_v4,
        dst_addr: dst_v4,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
    ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());

    let udp_repr = UdpRepr { src_port, dst_port };
    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_repr.emit(
        &mut udp_pkt,
        &IpAddress::Ipv4(src_v4),
        &IpAddress::Ipv4(dst_v4),
        payload.len(),
        |dst| dst.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    Some(buf)
}

/// Build a client-side `smoltcp` TCP/IP endpoint helper for testing round-trip
/// TCP traffic through [`VirtualTunPeer`].
pub struct ClientTestStack {
    phy: QueuePhy,
    iface: Interface,
    sockets: SocketSet<'static>,
    epoch: Instant,
    local_ip: Ipv4Addr,
}

impl ClientTestStack {
    pub fn new(local_ip: Ipv4Addr, mtu: usize) -> Self {
        let epoch = Instant::now();
        let mut phy = QueuePhy::new(mtu);
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut phy,
            SmolInstant::ZERO,
        );
        let addr: Ipv4Address = local_ip;
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(addr), 24));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(addr);
        Self {
            phy,
            iface,
            sockets: SocketSet::new(Vec::new()),
            epoch,
            local_ip,
        }
    }

    pub fn connect_tcp(
        &mut self,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> SocketHandle {
        let sock = TcpSocket::new(
            tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
        );
        let handle = self.sockets.add(sock);
        let cx = self.iface.context();
        let sock = self.sockets.get_mut::<TcpSocket>(handle);
        let remote = IpEndpoint::new(IpAddress::Ipv4(remote_ip), remote_port);
        let local = IpEndpoint::new(IpAddress::Ipv4(self.local_ip), local_port);
        sock.connect(cx, remote, local).expect("connect");
        handle
    }

    pub fn inject(&mut self, pkt: Vec<u8>) {
        self.phy.rx_queue.push_back(pkt);
    }

    pub fn poll(&mut self) -> Vec<Vec<u8>> {
        let now = SmolInstant::from_micros(self.epoch.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
        self.phy.tx_queue.drain(..).collect()
    }

    pub fn tcp_mut(&mut self, handle: SocketHandle) -> &mut TcpSocket<'static> {
        self.sockets.get_mut::<TcpSocket>(handle)
    }
}

#[cfg(test)]
mod icmp_tests {
    use super::*;

    #[test]
    fn build_ipv4_icmp_port_unreachable_swaps_addrs_and_sets_type3_code3() {
        let udp = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 1),
            54321,
            Ipv4Addr::new(142, 251, 150, 119),
            443,
            b"quic-initial",
        )
        .expect("udp pkt");
        let icmp_raw = build_ipv4_icmp_port_unreachable(&udp).expect("icmp pkt");
        let ip = Ipv4Packet::new_checked(&icmp_raw).expect("valid ipv4");
        assert_eq!(ip.src_addr(), Ipv4Address::new(142, 251, 150, 119));
        assert_eq!(ip.dst_addr(), Ipv4Address::new(198, 18, 0, 1));
        assert_eq!(ip.next_header(), IpProtocol::Icmp);
        assert!(ip.verify_checksum());
        let icmp = Icmpv4Packet::new_checked(ip.payload()).expect("valid icmpv4");
        assert!(icmp.verify_checksum());
        assert_eq!(icmp.msg_type(), Icmpv4Message::DstUnreachable);
        assert_eq!(
            icmp.msg_code(),
            u8::from(Icmpv4DstUnreachable::PortUnreachable)
        );
        assert_eq!(&ip.payload()[4..8], &[0, 0, 0, 0]);
        assert_eq!(icmp.data(), &udp[..28]);
    }

    #[tokio::test]
    async fn dns_lane_multiplexes_multiple_src_ports_and_handles_txid_collision() {
        use std::sync::atomic::AtomicUsize;
        use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};

        struct EchoPacketConn {
            tx: mpsc::Sender<Vec<u8>>,
            rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
            target: SocketAddr,
        }

        #[async_trait]
        impl AsyncPacketConn for EchoPacketConn {
            async fn send_to(&self, buf: &[u8], _addr: SocketAddr) -> io::Result<usize> {
                let mut reply = buf.to_vec();
                reply.push(0xAB);
                let _ = self.tx.send(reply).await;
                Ok(buf.len())
            }

            async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
                let mut rx = self.rx.lock().await;
                let Some(pkt) = rx.recv().await else {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed"));
                };
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok((n, self.target))
            }

            fn local_addr(&self) -> io::Result<SocketAddr> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
            }

            async fn close(&self) -> io::Result<()> {
                Ok(())
            }
        }

        struct CountingDnsDialer {
            udp_dials: AtomicUsize,
        }

        #[async_trait]
        impl AsyncDialer for CountingDnsDialer {
            async fn dial_tcp(&self, _addr: &str) -> io::Result<Box<dyn AsyncStream>> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "no tcp"))
            }

            async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
                self.udp_dials.fetch_add(1, Ordering::SeqCst);
                let (tx, rx) = mpsc::channel(32);
                Ok(Box::new(EchoPacketConn {
                    tx,
                    rx: tokio::sync::Mutex::new(rx),
                    target: addr.parse().unwrap(),
                }))
            }
        }

        let (tun, mut peer) = VirtualTun::pair("utun-dns-test", 1280);
        let counting = Arc::new(CountingDnsDialer {
            udp_dials: AtomicUsize::new(0),
        });
        let opts = Options {
            mtu: 1280,
            ..Options::default()
        };
        let dialer = NativeDialer::from_async_dialer(
            Arc::clone(&counting) as Arc<dyn AsyncDialer>,
            &opts,
        );
        let handle = NetstackHandle::spawn(tun, dialer, &opts);

        let client_ip = Ipv4Addr::new(198, 18, 0, 1);
        let dns_ip = Ipv4Addr::new(1, 0, 0, 1);
        // Send 3 DNS queries from 3 distinct client ports, two sharing the same txid 0x1234.
        let queries = [
            (51_001u16, 0x1234u16, b"query-one-xx"),
            (51_002u16, 0x1234u16, b"query-two-yy"),
            (51_003u16, 0x5678u16, b"query-thr-zz"),
        ];
        for (port, txid, body) in queries {
            let mut payload = txid.to_be_bytes().to_vec();
            payload.extend_from_slice(body);
            let pkt = build_ipv4_udp_packet(client_ip, port, dns_ip, 53, &payload).unwrap();
            peer.tx.send(pkt).await.unwrap();
        }

        let mut received: HashMap<u16, Vec<u8>> = HashMap::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while received.len() < 3 && Instant::now() < deadline {
            if let Ok(Some(raw)) =
                tokio::time::timeout(Duration::from_millis(200), peer.rx.recv()).await
            {
                let ip = Ipv4Packet::new_checked(&raw).unwrap();
                if ip.next_header() == IpProtocol::Udp {
                    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
                    received.insert(udp.dst_port(), udp.payload().to_vec());
                }
            }
        }

        assert_eq!(received.len(), 3, "expected all 3 DNS replies");
        assert_eq!(
            counting.udp_dials.load(Ordering::SeqCst),
            1,
            "all 3 DNS queries must share one warm UDP tunnel"
        );
        for (port, txid, body) in queries {
            let resp = received.get(&port).expect("reply for port");
            assert_eq!(&resp[..2], &txid.to_be_bytes());
            assert_eq!(&resp[2..2 + body.len()], body);
            assert_eq!(*resp.last().unwrap(), 0xAB);
        }

        handle.stop().await.unwrap();
    }

    #[tokio::test]
    async fn udp_and_dns_dials_cancel_promptly_on_netstack_shutdown() {
        use std::sync::atomic::AtomicUsize;
        use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};

        struct DropSignal(Arc<AtomicUsize>, Arc<Notify>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
                self.1.notify_waiters();
            }
        }

        struct HangingUdpDialer {
            started: Arc<AtomicUsize>,
            started_notify: Arc<Notify>,
            cancelled: Arc<AtomicUsize>,
            cancelled_notify: Arc<Notify>,
        }

        #[async_trait]
        impl AsyncDialer for HangingUdpDialer {
            async fn dial_tcp(&self, _addr: &str) -> io::Result<Box<dyn AsyncStream>> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "no tcp"))
            }

            async fn dial_udp(&self, _addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
                let _guard = DropSignal(
                    Arc::clone(&self.cancelled),
                    Arc::clone(&self.cancelled_notify),
                );
                self.started.fetch_add(1, Ordering::SeqCst);
                self.started_notify.notify_waiters();
                // Simulate a stalled 32s upstream UDP dial.
                tokio::time::sleep(Duration::from_secs(32)).await;
                Err(io::Error::new(io::ErrorKind::TimedOut, "stalled"))
            }
        }

        let started = Arc::new(AtomicUsize::new(0));
        let started_notify = Arc::new(Notify::new());
        let cancelled = Arc::new(AtomicUsize::new(0));
        let cancelled_notify = Arc::new(Notify::new());

        let (tun, peer) = VirtualTun::pair("utun-cancel-test", 1280);
        let hanging = Arc::new(HangingUdpDialer {
            started: Arc::clone(&started),
            started_notify: Arc::clone(&started_notify),
            cancelled: Arc::clone(&cancelled),
            cancelled_notify: Arc::clone(&cancelled_notify),
        });
        let opts = Options {
            mtu: 1280,
            dial_attempt_timeout: Duration::from_secs(30),
            ..Options::default()
        };
        let dialer = NativeDialer::from_async_dialer(
            Arc::clone(&hanging) as Arc<dyn AsyncDialer>,
            &opts,
        );
        let handle = NetstackHandle::spawn(tun, dialer, &opts);

        let client_ip = Ipv4Addr::new(198, 18, 0, 1);
        // 1) DNS lane dial (port 53, >=12 byte payload)
        let dns_pkt = build_ipv4_udp_packet(
            client_ip,
            52_001,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00",
        )
        .unwrap();
        // 2) Non-DNS UDP flow dial (port 9999)
        let udp_pkt = build_ipv4_udp_packet(
            client_ip,
            52_002,
            Ipv4Addr::new(8, 8, 4, 4),
            9999,
            b"hello-udp",
        )
        .unwrap();
        peer.tx.send(dns_pkt).await.unwrap();
        peer.tx.send(udp_pkt).await.unwrap();

        // Wait for both UDP dials to enter `dial_udp`.
        let wait_started = tokio::time::timeout(Duration::from_secs(2), async {
            while started.load(Ordering::SeqCst) < 2 {
                started_notify.notified().await;
            }
        })
        .await;
        assert!(wait_started.is_ok(), "both UDP dials should have started");
        assert_eq!(cancelled.load(Ordering::SeqCst), 0);

        // Shut down netstack and verify both in-flight UDP dials cancel promptly (<500ms).
        let stop_started = Instant::now();
        handle.stop().await.unwrap();

        let wait_cancelled = tokio::time::timeout(Duration::from_millis(500), async {
            while cancelled.load(Ordering::SeqCst) < 2 {
                cancelled_notify.notified().await;
            }
        })
        .await;
        assert!(
            wait_cancelled.is_ok(),
            "in-flight DNS + UDP dials must cancel promptly on shutdown (cancelled={})",
            cancelled.load(Ordering::SeqCst)
        );
        assert!(
            stop_started.elapsed() < Duration::from_secs(1),
            "shutdown should not block on stalled UDP dials"
        );
    }
}
