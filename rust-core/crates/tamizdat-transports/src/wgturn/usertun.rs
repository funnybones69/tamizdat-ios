//! Pure-Rust userspace IP/TCP/UDP netstack powered by `smoltcp` — replaces
//! Go's gVisor `userTun` (`internal/wgturn/usertun.go`) and supports both:
//! * **Router / promiscuous mode (`any_ip = true`)** for `wgturn::OutboundBridge`
//!   (accepts arbitrary destination TCP SYNs and UDP flows arriving from WG).
//! * **Client dial mode** for `wgturnclient::AttachWireGuardUserspace`
//!   (originates outbound TCP/UDP connections through the WireGuard tunnel).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, IpProtocol, Ipv4Address,
    Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket,
};
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify};

const TCP_RX_BUF: usize = 256 * 1024;
const TCP_TX_BUF: usize = 256 * 1024;
const UDP_META_SLOTS: usize = 64;
const UDP_PAYLOAD_BUF: usize = 64 * 1024;
const MAX_ACCEPTED_TCP: usize = 256;

#[derive(Debug, Clone)]
pub struct UserTunConfig {
    pub local_ips: Vec<IpAddr>,
    pub mtu: usize,
    pub any_ip: bool,
}

impl Default for UserTunConfig {
    fn default() -> Self {
        Self {
            local_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 66, 66, 1))],
            mtu: 1280,
            any_ip: true,
        }
    }
}

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

struct VirtRxToken(Vec<u8>);
impl RxToken for VirtRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for VirtTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VirtRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VirtRxToken(pkt), VirtTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Incoming accepted TCP flow from `UserTun` (used by `OutboundBridge`).
pub struct TcpFlow {
    pub source: SocketAddr,
    pub dest: SocketAddr,
    pub stream: NetstackTcpStream,
}

/// Incoming accepted UDP flow from `UserTun` (used by `OutboundBridge`).
pub struct UdpFlow {
    pub source: SocketAddr,
    pub dest: SocketAddr,
    pub conn: NetstackUdpConn,
}

enum StackCmd {
    DialTcp {
        dest: SocketAddr,
        reply: oneshot::Sender<io::Result<NetstackTcpStream>>,
    },
    DialUdp {
        dest: SocketAddr,
        reply: oneshot::Sender<io::Result<NetstackUdpConn>>,
    },
}

struct ActiveTcp {
    handle: SocketHandle,
    /// `(src, dst)` 4-tuple for inbound accepted TCP flows, used to deduplicate
    /// retransmitted SYN packets before handshake completes.
    inbound_tuple: Option<(SocketAddr, SocketAddr)>,
    to_app_tx: mpsc::Sender<Bytes>,
    from_app_rx: mpsc::Receiver<Bytes>,
    pending_tx: Bytes,
    closed_flag: Arc<AtomicBool>,
    connect_reply: Option<oneshot::Sender<io::Result<NetstackTcpStream>>>,
    pending_stream: Option<NetstackTcpStream>,
}

struct ActiveUdp {
    handle: SocketHandle,
    local: SocketAddr,
    remote: SocketAddr,
    to_app_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    from_app_rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    closed_flag: Arc<AtomicBool>,
}

pub struct UserTun {
    cmd_tx: mpsc::Sender<StackCmd>,
    tcp_accept_rx: tokio::sync::Mutex<mpsc::Receiver<TcpFlow>>,
    udp_accept_rx: tokio::sync::Mutex<mpsc::Receiver<UdpFlow>>,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
}

impl UserTun {
    /// Start the `smoltcp` userspace stack consuming raw IP packets from
    /// `from_tun_rx` and emitting raw IP packets into `to_tun_tx`.
    pub fn spawn(
        cfg: UserTunConfig,
        mut from_tun_rx: mpsc::Receiver<Vec<u8>>,
        to_tun_tx: mpsc::Sender<Vec<u8>>,
    ) -> Arc<Self> {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<StackCmd>(128);
        let (tcp_accept_tx, tcp_accept_rx) = mpsc::channel::<TcpFlow>(MAX_ACCEPTED_TCP);
        let (udp_accept_tx, udp_accept_rx) = mpsc::channel::<UdpFlow>(128);
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());

        let closed_bg = Arc::clone(&closed);
        let notify_bg = Arc::clone(&close_notify);
        tokio::spawn(async move {
            let mut dev = VirtualIpDevice::new(cfg.mtu.max(576));
            let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
            iface_cfg.random_seed = rand::random();
            let mut iface = Interface::new(iface_cfg, &mut dev, SmolInstant::now());
            iface.set_any_ip(cfg.any_ip);
            iface.update_ip_addrs(|addrs| {
                for &ip in &cfg.local_ips {
                    let cidr = match ip {
                        IpAddr::V4(v4) => IpCidr::new(IpAddress::Ipv4(v4), 24),
                        IpAddr::V6(v6) => IpCidr::new(IpAddress::Ipv6(v6), 64),
                    };
                    let _ = addrs.push(cidr);
                }
            });
            let _ = iface.routes_mut().add_default_ipv4_route(
                cfg.local_ips
                    .iter()
                    .find_map(|ip| match ip {
                        IpAddr::V4(v4) => Some(*v4),
                        _ => None,
                    })
                    .unwrap_or(Ipv4Address::new(10, 66, 66, 1)),
            );

            let mut sockets = SocketSet::new(vec![]);
            let mut tcp_flows: Vec<ActiveTcp> = Vec::new();
            let mut udp_flows: HashMap<(SocketAddr, SocketAddr), ActiveUdp> = HashMap::new();
            let mut ephem_port: u16 = 40000;
            let local_v4 = cfg
                .local_ips
                .iter()
                .find_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(*v4),
                    _ => None,
                })
                .unwrap_or(Ipv4Addr::new(10, 66, 66, 2));

            let mut tick = tokio::time::interval(Duration::from_millis(5));
            loop {
                tokio::select! {
                    _ = notify_bg.notified() => break,
                    maybe_pkt = from_tun_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break };
                        if cfg.any_ip {
                            maybe_accept_inbound(
                                &pkt,
                                &mut sockets,
                                &mut tcp_flows,
                                &mut udp_flows,
                                &tcp_accept_tx,
                                &udp_accept_tx,
                            );
                        }
                        dev.rx_queue.push_back(pkt);
                    }
                    maybe_cmd = cmd_rx.recv() => {
                        let Some(cmd) = maybe_cmd else { break };
                        match cmd {
                            StackCmd::DialTcp { dest, reply } => {
                                ephem_port = ephem_port.wrapping_add(1).max(40000);
                                let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF]);
                                let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF]);
                                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                                let remote_ep = to_smol_endpoint(dest);
                                let local_ep = IpListenEndpoint {
                                    addr: Some(IpAddress::Ipv4(local_v4)),
                                    port: ephem_port,
                                };
                                match sock.connect(iface.context(), remote_ep, local_ep) {
                                    Ok(()) => {
                                        let handle = sockets.add(sock);
                                        let (to_app_tx, to_app_rx) = mpsc::channel(256);
                                        let (from_app_tx, from_app_rx) = mpsc::channel(256);
                                        let closed_flag = Arc::new(AtomicBool::new(false));
                                        let stream = NetstackTcpStream::new(
                                            to_app_rx,
                                            from_app_tx,
                                            Arc::clone(&closed_flag),
                                        );
                                        tcp_flows.push(ActiveTcp {
                                            handle,
                                            inbound_tuple: None,
                                            to_app_tx,
                                            from_app_rx,
                                            pending_tx: Bytes::new(),
                                            closed_flag,
                                            connect_reply: Some(reply),
                                            pending_stream: Some(stream),
                                        });
                                    }
                                    Err(e) => {
                                        let _ = reply.send(Err(io::Error::other(format!("smoltcp connect: {e:?}"))));
                                    }
                                }
                            }
                            StackCmd::DialUdp { dest, reply } => {
                                ephem_port = ephem_port.wrapping_add(1).max(40000);
                                let local_addr = SocketAddr::new(IpAddr::V4(local_v4), ephem_port);
                                let rx_buf = udp::PacketBuffer::new(
                                    vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
                                    vec![0u8; UDP_PAYLOAD_BUF],
                                );
                                let tx_buf = udp::PacketBuffer::new(
                                    vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
                                    vec![0u8; UDP_PAYLOAD_BUF],
                                );
                                let mut sock = udp::Socket::new(rx_buf, tx_buf);
                                if let Err(e) = sock.bind(to_smol_endpoint(local_addr)) {
                                    let _ = reply.send(Err(io::Error::other(format!("smoltcp udp bind: {e:?}"))));
                                } else {
                                    let handle = sockets.add(sock);
                                    let (to_app_tx, to_app_rx) = mpsc::channel(128);
                                    let (from_app_tx, from_app_rx) = mpsc::channel(128);
                                    let closed_flag = Arc::new(AtomicBool::new(false));
                                    let conn = NetstackUdpConn::new(
                                        local_addr,
                                        dest,
                                        to_app_rx,
                                        from_app_tx,
                                        Arc::clone(&closed_flag),
                                    );
                                    udp_flows.insert(
                                        (local_addr, dest),
                                        ActiveUdp {
                                            handle,
                                            local: local_addr,
                                            remote: dest,
                                            to_app_tx,
                                            from_app_rx,
                                            closed_flag,
                                        },
                                    );
                                    let _ = reply.send(Ok(conn));
                                }
                            }
                        }
                    }
                    _ = tick.tick() => {}
                }

                // Drive smoltcp state machine.
                let now = SmolInstant::now();
                let _ = iface.poll(now, &mut dev, &mut sockets);

                // Pump active TCP sockets.
                let mut idx = 0;
                while idx < tcp_flows.len() {
                    let remove = pump_tcp_flow(&mut sockets, &mut tcp_flows[idx]);
                    if remove {
                        let flow = tcp_flows.swap_remove(idx);
                        flow.closed_flag.store(true, Ordering::Release);
                        sockets.remove(flow.handle);
                    } else {
                        idx += 1;
                    }
                }

                // Pump active UDP sockets.
                let mut dead_udp = Vec::new();
                for (key, flow) in udp_flows.iter_mut() {
                    if pump_udp_flow(&mut sockets, flow) {
                        dead_udp.push(*key);
                    }
                }
                for key in dead_udp {
                    if let Some(flow) = udp_flows.remove(&key) {
                        flow.closed_flag.store(true, Ordering::Release);
                        sockets.remove(flow.handle);
                    }
                }

                // Second poll after app writes so outgoing segments emit immediately.
                let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
                while let Some(pkt) = dev.tx_queue.pop_front() {
                    if to_tun_tx.try_send(pkt).is_err() && to_tun_tx.is_closed() {
                        closed_bg.store(true, Ordering::Release);
                        return;
                    }
                }
            }
            closed_bg.store(true, Ordering::Release);
        });

        Arc::new(Self {
            cmd_tx,
            tcp_accept_rx: tokio::sync::Mutex::new(tcp_accept_rx),
            udp_accept_rx: tokio::sync::Mutex::new(udp_accept_rx),
            closed,
            close_notify,
        })
    }

    pub async fn accept_tcp(&self) -> Option<TcpFlow> {
        self.tcp_accept_rx.lock().await.recv().await
    }

    pub async fn accept_udp(&self) -> Option<UdpFlow> {
        self.udp_accept_rx.lock().await.recv().await
    }

    pub async fn dial_tcp_addr(&self, dest: SocketAddr) -> io::Result<NetstackTcpStream> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCmd::DialTcp { dest, reply: tx })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "usertun closed"))?;
        tokio::time::timeout(Duration::from_secs(15), rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "usertun tcp connect timeout"))?
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "usertun closed"))?
    }

    pub async fn dial_udp_addr(&self, dest: SocketAddr) -> io::Result<NetstackUdpConn> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCmd::DialUdp { dest, reply: tx })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "usertun closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "usertun closed"))?
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.close_notify.notify_waiters();
        }
    }
}

#[async_trait]
impl AsyncDialer for UserTun {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        let dest: SocketAddr = tokio::net::lookup_host(addr)
            .await?
            .find(|a| a.is_ipv4())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("resolve {addr}")))?;
        let s = self.dial_tcp_addr(dest).await?;
        Ok(Box::new(s))
    }

    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        let dest: SocketAddr = tokio::net::lookup_host(addr)
            .await?
            .find(|a| a.is_ipv4())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("resolve {addr}")))?;
        let c = self.dial_udp_addr(dest).await?;
        Ok(Box::new(c))
    }
}

fn maybe_accept_inbound(
    pkt: &[u8],
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut Vec<ActiveTcp>,
    udp_flows: &mut HashMap<(SocketAddr, SocketAddr), ActiveUdp>,
    tcp_accept_tx: &mpsc::Sender<TcpFlow>,
    udp_accept_tx: &mpsc::Sender<UdpFlow>,
) {
    let Some((src_ip, dst_ip, proto, payload)) = parse_ip_l4(pkt) else {
        return;
    };
    match proto {
        IpProtocol::Tcp => {
            if tcp_flows.len() >= MAX_ACCEPTED_TCP {
                return;
            }
            let Ok(tcp_pkt) = TcpPacket::new_checked(payload) else {
                return;
            };
            if !tcp_pkt.syn() || tcp_pkt.ack() {
                return;
            }
            let src = SocketAddr::new(src_ip, tcp_pkt.src_port());
            let dst = SocketAddr::new(dst_ip, tcp_pkt.dst_port());
            // Deduplicate retransmitted SYNs for an already tracked 4-tuple.
            if tcp_flows
                .iter()
                .any(|f| f.inbound_tuple == Some((src, dst)))
            {
                return;
            }
            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF]);
            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
            if sock.listen(to_smol_endpoint(dst)).is_err() {
                return;
            }
            let handle = sockets.add(sock);
            let (to_app_tx, to_app_rx) = mpsc::channel(256);
            let (from_app_tx, from_app_rx) = mpsc::channel(256);
            let closed_flag = Arc::new(AtomicBool::new(false));
            let stream = NetstackTcpStream::new(to_app_rx, from_app_tx, Arc::clone(&closed_flag));
            if tcp_accept_tx
                .try_send(TcpFlow {
                    source: src,
                    dest: dst,
                    stream,
                })
                .is_ok()
            {
                tcp_flows.push(ActiveTcp {
                    handle,
                    inbound_tuple: Some((src, dst)),
                    to_app_tx,
                    from_app_rx,
                    pending_tx: Bytes::new(),
                    closed_flag,
                    connect_reply: None,
                    pending_stream: None,
                });
            } else {
                sockets.remove(handle);
            }
        }
        IpProtocol::Udp => {
            let Ok(udp_pkt) = UdpPacket::new_checked(payload) else {
                return;
            };
            let src = SocketAddr::new(src_ip, udp_pkt.src_port());
            let dst = SocketAddr::new(dst_ip, udp_pkt.dst_port());
            let key = (dst, src);
            if udp_flows.contains_key(&key) {
                return;
            }
            let rx_buf = udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
                vec![0u8; UDP_PAYLOAD_BUF],
            );
            let tx_buf = udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
                vec![0u8; UDP_PAYLOAD_BUF],
            );
            let mut sock = udp::Socket::new(rx_buf, tx_buf);
            if sock.bind(to_smol_endpoint(dst)).is_err() {
                return;
            }
            let handle = sockets.add(sock);
            let (to_app_tx, to_app_rx) = mpsc::channel(128);
            let (from_app_tx, from_app_rx) = mpsc::channel(128);
            let closed_flag = Arc::new(AtomicBool::new(false));
            let conn =
                NetstackUdpConn::new(dst, src, to_app_rx, from_app_tx, Arc::clone(&closed_flag));
            if udp_accept_tx
                .try_send(UdpFlow {
                    source: src,
                    dest: dst,
                    conn,
                })
                .is_ok()
            {
                udp_flows.insert(
                    key,
                    ActiveUdp {
                        handle,
                        local: dst,
                        remote: src,
                        to_app_tx,
                        from_app_rx,
                        closed_flag,
                    },
                );
            } else {
                sockets.remove(handle);
            }
        }
        _ => {}
    }
}

fn pump_tcp_flow(sockets: &mut SocketSet<'static>, flow: &mut ActiveTcp) -> bool {
    let sock = sockets.get_mut::<tcp::Socket>(flow.handle);

    if let Some(reply) = flow.connect_reply.take() {
        match sock.state() {
            tcp::State::Established => {
                if let Some(st) = flow.pending_stream.take() {
                    let _ = reply.send(Ok(st));
                }
            }
            tcp::State::Closed | tcp::State::TimeWait => {
                let _ = reply.send(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "tcp connect failed",
                )));
                return true;
            }
            _ => {
                flow.connect_reply = Some(reply);
            }
        }
    }

    // Drain socket recv -> app channel.
    if sock.can_recv() {
        let mut tmp = [0u8; 8192];
        while sock.can_recv() {
            match sock.recv_slice(&mut tmp) {
                Ok(n) if n > 0 => {
                    if flow
                        .to_app_tx
                        .try_send(Bytes::copy_from_slice(&tmp[..n]))
                        .is_err()
                    {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    // Pump app channel -> socket send.
    while sock.can_send() {
        if flow.pending_tx.is_empty() {
            match flow.from_app_rx.try_recv() {
                Ok(chunk) => flow.pending_tx = chunk,
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    sock.close();
                    break;
                }
            }
        }
        if !flow.pending_tx.is_empty() {
            match sock.send_slice(&flow.pending_tx) {
                Ok(n) if n > 0 => {
                    let _ = flow.pending_tx.split_to(n);
                }
                _ => break,
            }
        }
    }

    if flow.closed_flag.load(Ordering::Acquire) {
        sock.close();
    }

    matches!(sock.state(), tcp::State::Closed)
}

fn pump_udp_flow(sockets: &mut SocketSet<'static>, flow: &mut ActiveUdp) -> bool {
    if flow.closed_flag.load(Ordering::Acquire) {
        return true;
    }
    let sock = sockets.get_mut::<udp::Socket>(flow.handle);
    while sock.can_recv() {
        if let Ok((data, meta)) = sock.recv() {
            let src = from_smol_endpoint(meta.endpoint);
            if flow.to_app_tx.try_send((data.to_vec(), src)).is_err() {
                break;
            }
        } else {
            break;
        }
    }
    while sock.can_send() {
        match flow.from_app_rx.try_recv() {
            Ok((data, target)) => {
                let dst = if target.port() == 0 {
                    flow.remote
                } else {
                    target
                };
                let _ = sock.send_slice(&data, to_smol_endpoint(dst));
            }
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => return true,
        }
    }
    let _ = flow.local;
    false
}

fn parse_ip_l4(pkt: &[u8]) -> Option<(IpAddr, IpAddr, IpProtocol, &[u8])> {
    let ver = pkt.first()? >> 4;
    match ver {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            Some((
                IpAddr::V4(ip.src_addr()),
                IpAddr::V4(ip.dst_addr()),
                ip.next_header(),
                ip.payload(),
            ))
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            Some((
                IpAddr::V6(ip.src_addr()),
                IpAddr::V6(ip.dst_addr()),
                ip.next_header(),
                ip.payload(),
            ))
        }
        _ => None,
    }
}

fn to_smol_endpoint(addr: SocketAddr) -> IpEndpoint {
    let ip = match addr.ip() {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    };
    IpEndpoint::new(ip, addr.port())
}

fn from_smol_endpoint(ep: IpEndpoint) -> SocketAddr {
    let ip = match ep.addr {
        IpAddress::Ipv4(v4) => IpAddr::V4(v4),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6),
    };
    SocketAddr::new(ip, ep.port)
}

type SendBytesFut = Pin<
    Box<dyn std::future::Future<Output = Result<(), mpsc::error::SendError<Bytes>>> + Send + Sync>,
>;

pub struct NetstackTcpStream {
    rx: mpsc::Receiver<Bytes>,
    tx: Option<mpsc::Sender<Bytes>>,
    read_buf: Bytes,
    closed: Arc<AtomicBool>,
    pending_send: Option<(SendBytesFut, usize)>,
}

impl NetstackTcpStream {
    fn new(rx: mpsc::Receiver<Bytes>, tx: mpsc::Sender<Bytes>, closed: Arc<AtomicBool>) -> Self {
        Self {
            rx,
            tx: Some(tx),
            read_buf: Bytes::new(),
            closed,
            pending_send: None,
        }
    }
}

impl Drop for NetstackTcpStream {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.tx = None;
    }
}

impl AsyncRead for NetstackTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..n]);
            let _ = self.read_buf.split_to(n);
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk.slice(n..);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => {
                if self.closed.load(Ordering::Acquire) {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl AsyncWrite for NetstackTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "netstack stream closed",
            )));
        }
        if let Some((fut, len)) = &mut self.pending_send {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let n = *len;
                    self.pending_send = None;
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(_)) => {
                    self.pending_send = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "netstack stream closed",
                    )));
                }
            }
        }
        let Some(tx) = self.tx.as_ref() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "netstack stream closed",
            )));
        };
        let chunk = Bytes::copy_from_slice(data);
        match tx.try_send(chunk) {
            Ok(()) => Poll::Ready(Ok(data.len())),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "netstack stream closed",
            ))),
            Err(mpsc::error::TrySendError::Full(chunk)) => {
                let tx_c = tx.clone();
                let len = chunk.len();
                let mut fut: SendBytesFut = Box::pin(async move { tx_c.send(chunk).await });
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(len)),
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "netstack stream closed",
                    ))),
                    Poll::Pending => {
                        self.pending_send = Some((fut, len));
                        Poll::Pending
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some((fut, _)) = &mut self.pending_send {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => self.pending_send = None,
                Poll::Ready(Err(_)) => {
                    self.pending_send = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "netstack stream closed",
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx = None;
        Poll::Ready(Ok(()))
    }
}

pub struct NetstackUdpConn {
    local: SocketAddr,
    remote: SocketAddr,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    closed: Arc<AtomicBool>,
}

impl NetstackUdpConn {
    fn new(
        local: SocketAddr,
        remote: SocketAddr,
        rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
        tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
        closed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            local,
            remote,
            rx: tokio::sync::Mutex::new(rx),
            tx,
            closed,
        }
    }
}

#[async_trait]
impl AsyncPacketConn for NetstackUdpConn {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        let (pkt, src) = rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "udp flow closed"))?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok((n, src))
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        let dst = if target.port() == 0 {
            self.remote
        } else {
            target
        };
        self.tx
            .send((buf.to_vec(), dst))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "udp flow closed"))?;
        Ok(buf.len())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    async fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maybe_accept_inbound_deduplicates_retransmitted_tcp_syn() {
        // Minimal 40-byte IPv4 + TCP SYN packet (10.66.66.2:50000 -> 1.1.1.1:443).
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 66, 66, 2]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50; // data offset = 5 (20 bytes)
        pkt[33] = 0x02; // SYN

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp_flows = Vec::new();
        let mut udp_flows = HashMap::new();
        let (tcp_tx, mut tcp_rx) = mpsc::channel(8);
        let (udp_tx, _udp_rx) = mpsc::channel(8);

        maybe_accept_inbound(
            &pkt,
            &mut sockets,
            &mut tcp_flows,
            &mut udp_flows,
            &tcp_tx,
            &udp_tx,
        );
        // Retransmitted identical SYN must NOT spawn a second listener or flow.
        maybe_accept_inbound(
            &pkt,
            &mut sockets,
            &mut tcp_flows,
            &mut udp_flows,
            &tcp_tx,
            &udp_tx,
        );

        assert_eq!(tcp_flows.len(), 1);
        assert!(tcp_rx.try_recv().is_ok());
        assert!(tcp_rx.try_recv().is_err());
    }
}
