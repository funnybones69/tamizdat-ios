//! Async KCP stream and listener built on `kcp::Kcp` (wire-compatible with
//! `xtaci/kcp-go/v5`: 24-byte KCP header, stream mode, `nodelay(1, 10, 2, 1)`,
//! `wndsize(4096, 4096)`, `mtu=1350`).

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use kcp::Kcp;
use parking_lot::Mutex;
use rand::Rng;
use tamizdat_core::traits::AsyncPacketConn;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};

const KCP_TICK_INTERVAL: Duration = Duration::from_millis(10);
const KCP_MTU: usize = 1350;
const KCP_WND_SIZE: u16 = 4096;

struct ChannelOutput {
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl Write for ChannelOutput {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = self.tx.send(buf.to_vec());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn new_configured_kcp(conv: u32, tx: mpsc::UnboundedSender<Vec<u8>>) -> Kcp<ChannelOutput> {
    let mut k = Kcp::new_stream(conv, ChannelOutput { tx });
    k.set_nodelay(true, 10, 2, true);
    k.set_wndsize(KCP_WND_SIZE, KCP_WND_SIZE);
    let _ = k.set_mtu(KCP_MTU);
    k
}

struct KcpCore {
    kcp: Mutex<Kcp<ChannelOutput>>,
    start: Instant,
    closed: AtomicBool,
    close_notify: Notify,
}

impl KcpCore {
    fn elapsed_ms(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }
}

pub struct KcpStream {
    core: Arc<KcpCore>,
    read_rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    wake_tx: mpsc::UnboundedSender<()>,
}

impl KcpStream {
    /// Dial a direct KCP-over-UDP session to `peer_addr`.
    pub async fn connect_udp(peer_addr: SocketAddr) -> io::Result<Self> {
        let bind_addr = if peer_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
        sock.connect(peer_addr).await?;
        let conv = rand::thread_rng().gen_range(1..u32::MAX);

        let (pkt_out_tx, mut pkt_out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (pkt_in_tx, pkt_in_rx) = mpsc::channel::<Vec<u8>>(512);
        let stream = Self::from_datagram_channels(conv, pkt_out_tx, pkt_in_rx);

        let sock_w = Arc::clone(&sock);
        let core_w = Arc::clone(&stream.core);
        tokio::spawn(async move {
            loop {
                let closed = core_w.close_notify.notified();
                tokio::pin!(closed);
                closed.as_mut().enable();
                if core_w.closed.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    _ = closed => break,
                    maybe_pkt = pkt_out_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break };
                        if sock_w.send(&pkt).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let core_r = Arc::clone(&stream.core);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let closed = core_r.close_notify.notified();
                tokio::pin!(closed);
                closed.as_mut().enable();
                if core_r.closed.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    _ = closed => break,
                    res = sock.recv(&mut buf) => match res {
                        Ok(n) if n > 0 => {
                            if pkt_in_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        });

        Ok(stream)
    }

    /// Build a KCP session riding on top of an [`AsyncPacketConn`] (e.g. a TURN relay).
    pub fn connect_over_packet_conn(
        relay: Arc<dyn AsyncPacketConn>,
        peer_addr: SocketAddr,
    ) -> Self {
        let conv = rand::thread_rng().gen_range(1..u32::MAX);
        let (pkt_out_tx, mut pkt_out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (pkt_in_tx, pkt_in_rx) = mpsc::channel::<Vec<u8>>(512);
        let stream = Self::from_datagram_channels(conv, pkt_out_tx, pkt_in_rx);

        let relay_w = Arc::clone(&relay);
        let core_w = Arc::clone(&stream.core);
        tokio::spawn(async move {
            loop {
                let closed = core_w.close_notify.notified();
                tokio::pin!(closed);
                closed.as_mut().enable();
                if core_w.closed.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    _ = closed => break,
                    maybe_pkt = pkt_out_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break };
                        if relay_w.send_to(&pkt, peer_addr).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let core_r = Arc::clone(&stream.core);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let closed = core_r.close_notify.notified();
                tokio::pin!(closed);
                closed.as_mut().enable();
                if core_r.closed.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    _ = closed => break,
                    res = relay.recv_from(&mut buf) => match res {
                        Ok((n, _src)) if n > 0 => {
                            if pkt_in_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        });

        stream
    }

    pub(crate) fn from_datagram_channels(
        conv: u32,
        pkt_out_tx: mpsc::UnboundedSender<Vec<u8>>,
        mut pkt_in_rx: mpsc::Receiver<Vec<u8>>,
    ) -> Self {
        let core = Arc::new(KcpCore {
            kcp: Mutex::new(new_configured_kcp(conv, pkt_out_tx)),
            start: Instant::now(),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
        });
        let (read_tx, read_rx) = mpsc::channel::<Bytes>(512);
        let (wake_tx, mut wake_rx) = mpsc::unbounded_channel::<()>();

        let core_loop = Arc::clone(&core);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(KCP_TICK_INTERVAL);
            let mut recv_buf = vec![0u8; 65_536];
            loop {
                tokio::select! {
                    _ = core_loop.close_notify.notified() => break,
                    maybe_pkt = pkt_in_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break };
                        let mut drained = Vec::new();
                        {
                            let mut k = core_loop.kcp.lock();
                            let _ = k.input(&pkt);
                            let now = core_loop.elapsed_ms();
                            let _ = k.update(now);
                            while let Ok(n) = k.recv(&mut recv_buf) {
                                if n > 0 {
                                    drained.push(Bytes::copy_from_slice(&recv_buf[..n]));
                                }
                            }
                            let _ = k.flush();
                        }
                        for chunk in drained {
                            if read_tx.send(chunk).await.is_err() {
                                core_loop.closed.store(true, Ordering::Release);
                                return;
                            }
                        }
                    }
                    Some(()) = wake_rx.recv() => {
                        let mut k = core_loop.kcp.lock();
                        let now = core_loop.elapsed_ms();
                        let _ = k.update(now);
                        let _ = k.flush();
                    }
                    _ = tick.tick() => {
                        let mut drained = Vec::new();
                        {
                            let mut k = core_loop.kcp.lock();
                            let now = core_loop.elapsed_ms();
                            let _ = k.update(now);
                            while let Ok(n) = k.recv(&mut recv_buf) {
                                if n > 0 {
                                    drained.push(Bytes::copy_from_slice(&recv_buf[..n]));
                                }
                            }
                        }
                        for chunk in drained {
                            if read_tx.send(chunk).await.is_err() {
                                core_loop.closed.store(true, Ordering::Release);
                                return;
                            }
                        }
                    }
                }
            }
            core_loop.closed.store(true, Ordering::Release);
        });

        Self {
            core,
            read_rx,
            read_buf: Bytes::new(),
            wake_tx,
        }
    }
}

impl Drop for KcpStream {
    fn drop(&mut self) {
        self.core.closed.store(true, Ordering::Release);
        self.core.close_notify.notify_waiters();
    }
}

impl AsyncRead for KcpStream {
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
        match self.read_rx.poll_recv(cx) {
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
                if self.core.closed.load(Ordering::Acquire) {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.core.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "kcp closed")));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = data.len().min(32 * 1024);
        let written = {
            let mut k = self.core.kcp.lock();
            k.send(&data[..chunk_len])
                .map_err(|e| io::Error::other(format!("kcp send: {e}")))?
        };
        let _ = self.wake_tx.send(());
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.wake_tx.send(());
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.core.closed.store(true, Ordering::Release);
        self.core.close_notify.notify_waiters();
        Poll::Ready(Ok(()))
    }
}

/// UDP-backed KCP listener accepting incoming sessions keyed by `(peer_addr, conv)`.
pub struct KcpListener {
    local_addr: SocketAddr,
    accept_rx: tokio::sync::Mutex<mpsc::Receiver<(KcpStream, SocketAddr)>>,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
}

impl KcpListener {
    pub async fn bind(addr: &str) -> io::Result<Self> {
        let sock = Arc::new(UdpSocket::bind(addr).await?);
        let local_addr = sock.local_addr()?;
        let (accept_tx, accept_rx) = mpsc::channel::<(KcpStream, SocketAddr)>(128);
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());

        let closed_r = Arc::clone(&closed);
        let notify_r = Arc::clone(&close_notify);
        tokio::spawn(async move {
            let mut sessions: HashMap<(SocketAddr, u32), mpsc::Sender<Vec<u8>>> = HashMap::new();
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = notify_r.notified() => break,
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, src)) = res else { break };
                        // KCP header is 24 bytes minimum; non-KCP padding packets (e.g.
                        // VK_TURN_WARM) are ignored cleanly.
                        if n < 24 {
                            continue;
                        }
                        let conv = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                        let cmd = buf[4];
                        // KCP commands are 81=PUSH, 82=ACK, 83=WASK, 84=WINS.
                        if !(81..=84).contains(&cmd) {
                            continue;
                        }
                        let key = (src, conv);
                        let pkt = buf[..n].to_vec();
                        if let Some(tx) = sessions.get(&key) {
                            if tx.try_send(pkt).is_err() && tx.is_closed() {
                                sessions.remove(&key);
                            }
                            continue;
                        }
                        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(512);
                        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                        let sock_w = Arc::clone(&sock);
                        tokio::spawn(async move {
                            while let Some(out) = out_rx.recv().await {
                                if sock_w.send_to(&out, src).await.is_err() {
                                    break;
                                }
                            }
                        });
                        let _ = in_tx.try_send(pkt);
                        sessions.insert(key, in_tx);
                        let stream = KcpStream::from_datagram_channels(conv, out_tx, in_rx);
                        if accept_tx.send((stream, src)).await.is_err() {
                            break;
                        }
                    }
                }
            }
            closed_r.store(true, Ordering::Release);
        });

        Ok(Self {
            local_addr,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            closed,
            close_notify,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept(&self) -> io::Result<(KcpStream, SocketAddr)> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "kcp listener closed"))
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.close_notify.notify_waiters();
    }
}

impl Drop for KcpListener {
    fn drop(&mut self) {
        self.close();
    }
}
