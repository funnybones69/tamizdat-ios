//! Userspace WireGuard engine powered by Cloudflare `boringtun` (Noise_IKpsk2,
//! 100% wire-compatible with Go `wireguard-go` and kernel WireGuard).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use ipnet::IpNet;
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};
use x25519_dalek::{PublicKey, StaticSecret};

use super::keys::b64_to_bytes;

const MAX_WG_PKT: usize = 65_536;
const TIMER_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub struct WgPeerConfig {
    pub public_key_b64: String,
    pub allowed_ips: Vec<IpNet>,
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive: Option<u16>,
}

struct PeerSlot {
    public_key: [u8; 32],
    allowed_ips: Vec<IpNet>,
    endpoint: Option<SocketAddr>,
    tunn: Tunn,
}

impl PeerSlot {
    fn allows_ip(&self, ip: IpAddr) -> bool {
        self.allowed_ips.iter().any(|net| net.contains(&ip))
    }
}

/// Userspace multi-peer WireGuard device listening on UDP and bridging plaintext
/// IP packets via bounded channels (typically connected to [`super::UserTun`]).
pub struct WgDevice {
    static_private: [u8; 32],
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    peers: Arc<Mutex<Vec<PeerSlot>>>,
    next_index: AtomicU32,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
}

impl WgDevice {
    /// Bind UDP socket on `listen_addr` (e.g. `"127.0.0.1:56001"` or `"127.0.0.1:0"`),
    /// feeding decapsulated plaintext IP packets into `tun_tx` and encapsulating
    /// outbound plaintext IP packets read from `tun_rx`.
    pub async fn bind(
        server_private_b64: &str,
        listen_addr: &str,
        tun_tx: mpsc::Sender<Vec<u8>>,
        mut tun_rx: mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<Arc<Self>> {
        let static_private = b64_to_bytes(server_private_b64)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let socket = Arc::new(UdpSocket::bind(listen_addr).await?);
        let local_addr = socket.local_addr()?;
        let peers = Arc::new(Mutex::new(Vec::<PeerSlot>::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());

        let dev = Arc::new(Self {
            static_private,
            socket: Arc::clone(&socket),
            local_addr,
            peers: Arc::clone(&peers),
            next_index: AtomicU32::new(1),
            closed: Arc::clone(&closed),
            close_notify: Arc::clone(&close_notify),
        });

        // Inbound UDP -> boringtun decapsulate -> TUN.
        {
            let sock = Arc::clone(&socket);
            let peers = Arc::clone(&peers);
            let closed = Arc::clone(&closed);
            let notify = Arc::clone(&close_notify);
            tokio::spawn(async move {
                let mut rx_buf = vec![0u8; MAX_WG_PKT];
                let mut dst_buf = vec![0u8; MAX_WG_PKT];
                let mut peer_by_addr: HashMap<SocketAddr, usize> = HashMap::new();
                loop {
                    tokio::select! {
                        _ = notify.notified() => break,
                        res = sock.recv_from(&mut rx_buf) => {
                            let Ok((n, src)) = res else { break };
                            if n == 0 {
                                continue;
                            }
                            let pkt = &rx_buf[..n];
                            let mut responses: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
                            let mut to_tun: Vec<Vec<u8>> = Vec::new();

                            {
                                let mut guard = peers.lock();
                                // Fast path: try cached peer for src addr first, else scan all peers.
                                let candidate_indices: Vec<usize> = match peer_by_addr.get(&src) {
                                    Some(&idx) if idx < guard.len() => {
                                        let mut v = Vec::with_capacity(guard.len());
                                        v.push(idx);
                                        for i in 0..guard.len() {
                                            if i != idx {
                                                v.push(i);
                                            }
                                        }
                                        v
                                    }
                                    _ => (0..guard.len()).collect(),
                                };

                                for idx in candidate_indices {
                                    let slot = &mut guard[idx];
                                    match slot.tunn.decapsulate(Some(src.ip()), pkt, &mut dst_buf) {
                                        TunnResult::Done => {
                                            slot.endpoint = Some(src);
                                            peer_by_addr.insert(src, idx);
                                            break;
                                        }
                                        TunnResult::Err(_) => continue,
                                        TunnResult::WriteToNetwork(resp) => {
                                            slot.endpoint = Some(src);
                                            peer_by_addr.insert(src, idx);
                                            responses.push((resp.to_vec(), src));
                                            // Drain queued follow-up packets (e.g. handshake cookie/data).
                                            loop {
                                                match slot.tunn.decapsulate(None, &[], &mut dst_buf) {
                                                    TunnResult::WriteToNetwork(more) => {
                                                        responses.push((more.to_vec(), src));
                                                    }
                                                    TunnResult::WriteToTunnelV4(ip_pkt, _)
                                                    | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                                                        if extract_src_ip(ip_pkt)
                                                            .is_some_and(|ip| slot.allows_ip(ip))
                                                        {
                                                            to_tun.push(ip_pkt.to_vec());
                                                        }
                                                    }
                                                    _ => break,
                                                }
                                            }
                                            break;
                                        }
                                        TunnResult::WriteToTunnelV4(ip_pkt, _)
                                        | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                                            slot.endpoint = Some(src);
                                            peer_by_addr.insert(src, idx);
                                            if extract_src_ip(ip_pkt)
                                                .is_some_and(|ip| slot.allows_ip(ip))
                                            {
                                                to_tun.push(ip_pkt.to_vec());
                                            }
                                            break;
                                        }
                                    }
                                }
                            }

                            for (resp, dst) in responses {
                                let _ = sock.send_to(&resp, dst).await;
                            }
                            for ip_pkt in to_tun {
                                if tun_tx.send(ip_pkt).await.is_err() {
                                    closed.store(true, Ordering::Release);
                                    return;
                                }
                            }
                        }
                    }
                }
                closed.store(true, Ordering::Release);
            });
        }

        // Outbound TUN -> boringtun encapsulate -> UDP.
        {
            let sock = Arc::clone(&socket);
            let peers = Arc::clone(&peers);
            let notify = Arc::clone(&close_notify);
            tokio::spawn(async move {
                let mut dst_buf = vec![0u8; MAX_WG_PKT];
                loop {
                    tokio::select! {
                        _ = notify.notified() => break,
                        maybe_pkt = tun_rx.recv() => {
                            let Some(pkt) = maybe_pkt else { break };
                            let Some(dst_ip) = extract_dst_ip(&pkt) else {
                                continue;
                            };
                            let mut outbound: Option<(Vec<u8>, SocketAddr)> = None;
                            {
                                let mut guard = peers.lock();
                                for slot in guard.iter_mut() {
                                    if slot.allows_ip(dst_ip) {
                                        if let Some(ep) = slot.endpoint {
                                            if let TunnResult::WriteToNetwork(enc) =
                                                slot.tunn.encapsulate(&pkt, &mut dst_buf)
                                            {
                                                outbound = Some((enc.to_vec(), ep));
                                            }
                                        }
                                        break;
                                    }
                                }
                            }
                            if let Some((enc, ep)) = outbound {
                                let _ = sock.send_to(&enc, ep).await;
                            }
                        }
                    }
                }
            });
        }

        // Periodic boringtun timers (keepalive, handshake retransmit, rekey).
        {
            let sock = Arc::clone(&socket);
            let peers = Arc::clone(&peers);
            let notify = Arc::clone(&close_notify);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(TIMER_INTERVAL);
                let mut dst_buf = vec![0u8; MAX_WG_PKT];
                loop {
                    tokio::select! {
                        _ = notify.notified() => break,
                        _ = ticker.tick() => {
                            let mut to_send: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
                            {
                                let mut guard = peers.lock();
                                for slot in guard.iter_mut() {
                                    let Some(ep) = slot.endpoint else { continue };
                                    if let TunnResult::WriteToNetwork(pkt) =
                                        slot.tunn.update_timers(&mut dst_buf)
                                    {
                                        to_send.push((pkt.to_vec(), ep));
                                    }
                                }
                            }
                            for (pkt, ep) in to_send {
                                let _ = sock.send_to(&pkt, ep).await;
                            }
                        }
                    }
                }
            });
        }

        Ok(dev)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn add_peer(&self, cfg: WgPeerConfig) -> io::Result<()> {
        let pub_bytes = b64_to_bytes(&cfg.public_key_b64)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let index = self.next_index.fetch_add(1, Ordering::Relaxed);
        let tunn = Tunn::new(
            StaticSecret::from(self.static_private),
            PublicKey::from(pub_bytes),
            None,
            cfg.persistent_keepalive,
            index,
            None,
        );
        let mut guard = self.peers.lock();
        if let Some(existing) = guard.iter_mut().find(|p| p.public_key == pub_bytes) {
            existing.allowed_ips = cfg.allowed_ips;
            if cfg.endpoint.is_some() {
                existing.endpoint = cfg.endpoint;
            }
            return Ok(());
        }
        guard.push(PeerSlot {
            public_key: pub_bytes,
            allowed_ips: cfg.allowed_ips,
            endpoint: cfg.endpoint,
            tunn,
        });
        Ok(())
    }

    /// Initiate handshake immediately for all peers that have a known endpoint.
    pub async fn initiate_handshakes(&self) {
        let mut out = Vec::new();
        let mut dst_buf = vec![0u8; MAX_WG_PKT];
        {
            let mut guard = self.peers.lock();
            for slot in guard.iter_mut() {
                let Some(ep) = slot.endpoint else { continue };
                if let TunnResult::WriteToNetwork(pkt) =
                    slot.tunn.format_handshake_initiation(&mut dst_buf, false)
                {
                    out.push((pkt.to_vec(), ep));
                }
            }
        }
        for (pkt, ep) in out {
            let _ = self.socket.send_to(&pkt, ep).await;
        }
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.close_notify.notify_waiters();
        }
    }
}

impl Drop for WgDevice {
    fn drop(&mut self) {
        self.close();
    }
}

pub(crate) fn extract_src_ip(pkt: &[u8]) -> Option<IpAddr> {
    let ver = pkt.first()? >> 4;
    match ver {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[12], pkt[13], pkt[14], pkt[15],
        ))),
        6 if pkt.len() >= 40 => {
            let bytes: [u8; 16] = pkt[8..24].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

pub(crate) fn extract_dst_ip(pkt: &[u8]) -> Option<IpAddr> {
    let ver = pkt.first()? >> 4;
    match ver {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        ))),
        6 if pkt.len() >= 40 => {
            let bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wgturn::keys::generate_keypair;

    #[tokio::test]
    async fn boringtun_handshake_and_ip_packet_roundtrip() {
        let (srv_priv, srv_pub) = generate_keypair();
        let (cli_priv, cli_pub) = generate_keypair();

        let (srv_tun_tx, mut srv_tun_rx) = mpsc::channel(32);
        let (srv_out_tx, srv_out_rx) = mpsc::channel(32);
        let srv = WgDevice::bind(&srv_priv, "127.0.0.1:0", srv_tun_tx, srv_out_rx)
            .await
            .unwrap();
        srv.add_peer(WgPeerConfig {
            public_key_b64: cli_pub,
            allowed_ips: vec!["10.66.66.2/32".parse().unwrap()],
            endpoint: None,
            persistent_keepalive: None,
        })
        .unwrap();

        let (cli_tun_tx, mut cli_tun_rx) = mpsc::channel(32);
        let (cli_out_tx, cli_out_rx) = mpsc::channel(32);
        let cli = WgDevice::bind(&cli_priv, "127.0.0.1:0", cli_tun_tx, cli_out_rx)
            .await
            .unwrap();
        cli.add_peer(WgPeerConfig {
            public_key_b64: srv_pub,
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            endpoint: Some(srv.local_addr()),
            persistent_keepalive: Some(25),
        })
        .unwrap();

        cli.initiate_handshakes().await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Craft a minimal valid IPv4 packet 10.66.66.2 -> 10.66.66.1.
        let mut ip_pkt = vec![0u8; 28];
        ip_pkt[0] = 0x45;
        ip_pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        ip_pkt[8] = 64;
        ip_pkt[9] = 17;
        ip_pkt[12..16].copy_from_slice(&[10, 66, 66, 2]);
        ip_pkt[16..20].copy_from_slice(&[10, 66, 66, 1]);
        ip_pkt[20..28].copy_from_slice(b"PING1234");

        cli_out_tx.send(ip_pkt.clone()).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), srv_tun_rx.recv())
            .await
            .expect("timeout")
            .expect("packet");
        assert_eq!(received, ip_pkt);

        // Send reply back 10.66.66.1 -> 10.66.66.2.
        let mut reply = ip_pkt.clone();
        reply[12..16].copy_from_slice(&[10, 66, 66, 1]);
        reply[16..20].copy_from_slice(&[10, 66, 66, 2]);
        srv_out_tx.send(reply.clone()).await.unwrap();
        let got_reply = tokio::time::timeout(Duration::from_secs(2), cli_tun_rx.recv())
            .await
            .expect("reply timeout")
            .expect("reply");
        assert_eq!(got_reply, reply);

        // Cryptokey routing: spoofed source IP (10.66.66.99 not in 10.66.66.2/32)
        // must be silently dropped and never reach server TUN.
        let mut spoofed = ip_pkt.clone();
        spoofed[12..16].copy_from_slice(&[10, 66, 66, 99]);
        cli_out_tx.send(spoofed).await.unwrap();
        let leaked = tokio::time::timeout(Duration::from_millis(150), srv_tun_rx.recv()).await;
        assert!(leaked.is_err(), "spoofed source IP must be dropped");

        // Legitimate packet still passes right after spoofed packet.
        cli_out_tx.send(ip_pkt.clone()).await.unwrap();
        let after = tokio::time::timeout(Duration::from_secs(2), srv_tun_rx.recv())
            .await
            .expect("timeout after spoof")
            .expect("packet");
        assert_eq!(after, ip_pkt);

        cli.close();
        srv.close();
    }
}
