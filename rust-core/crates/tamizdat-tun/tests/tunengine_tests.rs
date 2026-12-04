//! Tests for `tunengine`: `dialer_native` guards, pacing/cooldown/recovery,
//! `tamizdat_tun_dialer` expvar JSON contract, and live `smoltcp` TCP + UDP
//! packet round-trips over `VirtualTun`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Serialize tests that register a process-global `CURRENT_DIALER` expvar handle.
fn global_dialer_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

use async_trait::async_trait;
use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};
use tamizdat_tun::tunengine::{
    build_ipv4_udp_packet, current_dialer_expvar_json, is_junk_destination, is_private_destination,
    is_retryable_dial_error, ClientTestStack, Engine, FlowMetadata, NativeDialer, NetworkKind,
    Options, VirtualTun,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

struct EchoPacketConn {
    tx: mpsc::Sender<Vec<u8>>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    remote: SocketAddr,
}

#[async_trait]
impl AsyncPacketConn for EchoPacketConn {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        let Some(pkt) = rx.recv().await else {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
        };
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok((n, self.remote))
    }

    async fn send_to(&self, buf: &[u8], _target: SocketAddr) -> io::Result<usize> {
        let mut reply = b"echo:".to_vec();
        reply.extend_from_slice(buf);
        self.tx
            .send(reply)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
        Ok(buf.len())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 40000)))
    }

    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

struct MockDialer {
    tcp_calls: AtomicUsize,
    udp_calls: AtomicUsize,
    fail_first_n: AtomicUsize,
    hard_fail: bool,
}

impl MockDialer {
    fn echo() -> Arc<Self> {
        Arc::new(Self {
            tcp_calls: AtomicUsize::new(0),
            udp_calls: AtomicUsize::new(0),
            fail_first_n: AtomicUsize::new(0),
            hard_fail: false,
        })
    }

    fn flaky(transient_failures: usize) -> Arc<Self> {
        Arc::new(Self {
            tcp_calls: AtomicUsize::new(0),
            udp_calls: AtomicUsize::new(0),
            fail_first_n: AtomicUsize::new(transient_failures),
            hard_fail: false,
        })
    }

    fn hard_failing() -> Arc<Self> {
        Arc::new(Self {
            tcp_calls: AtomicUsize::new(0),
            udp_calls: AtomicUsize::new(0),
            fail_first_n: AtomicUsize::new(0),
            hard_fail: true,
        })
    }
}

#[async_trait]
impl AsyncDialer for MockDialer {
    async fn dial_tcp(&self, _addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        let call = self.tcp_calls.fetch_add(1, Ordering::SeqCst);
        if self.hard_fail {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "connection refused",
            ));
        }
        let fail_n = self.fail_first_n.load(Ordering::SeqCst);
        if call < fail_n {
            return Err(io::Error::other("scheduler backpressure"));
        }
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = server.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if server.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = server.shutdown().await;
        });
        Ok(Box::new(client))
    }

    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        self.udp_calls.fetch_add(1, Ordering::SeqCst);
        let remote: SocketAddr = addr
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([1, 1, 1, 1], 53)));
        let (tx, rx) = mpsc::channel(16);
        Ok(Box::new(EchoPacketConn {
            tx,
            rx: tokio::sync::Mutex::new(rx),
            remote,
        }))
    }
}

#[test]
fn destination_classifiers_match_go_semantics() {
    assert!(is_junk_destination(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(is_junk_destination(IpAddr::V4(Ipv4Addr::BROADCAST)));
    assert!(is_junk_destination(IpAddr::V4(Ipv4Addr::new(
        169, 254, 1, 1
    ))));
    assert!(is_junk_destination(IpAddr::V4(Ipv4Addr::new(
        224, 0, 0, 251
    ))));
    assert!(is_junk_destination(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(is_junk_destination(IpAddr::V6("fe80::1".parse().unwrap())));
    assert!(is_junk_destination(IpAddr::V6("ff02::fb".parse().unwrap())));
    assert!(!is_junk_destination(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

    assert!(is_private_destination(IpAddr::V4(Ipv4Addr::new(
        10, 0, 0, 1
    ))));
    assert!(is_private_destination(IpAddr::V4(Ipv4Addr::new(
        172, 16, 5, 1
    ))));
    assert!(is_private_destination(IpAddr::V4(Ipv4Addr::new(
        192, 168, 1, 1
    ))));
    assert!(is_private_destination(IpAddr::V6(
        "fc00::1".parse().unwrap()
    )));
    assert!(!is_private_destination(IpAddr::V4(Ipv4Addr::new(
        8, 8, 8, 8
    ))));

    assert!(is_retryable_dial_error(&io::Error::other(
        "scheduler backpressure"
    )));
    assert!(is_retryable_dial_error(&io::Error::other(
        "GOAWAY received"
    )));
    assert!(is_retryable_dial_error(&io::Error::new(
        io::ErrorKind::TimedOut,
        "i/o timeout"
    )));
    assert!(!is_retryable_dial_error(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "blocked by rule"
    )));
}

#[tokio::test]
async fn dialer_native_guards_and_expvar_json_parity() {
    let _guard = global_dialer_lock().lock().await;
    let mock = MockDialer::echo();
    let blocked_ep = SocketAddr::from(([93, 184, 216, 34], 443));
    let opts = Options {
        drop_private_destinations: true,
        drop_non_dns_udp: true,
        drop_quic: true,
        blocked_endpoints: vec![blocked_ep],
        dial_concurrency: 8,
        dial_active_concurrency: 16,
        debug: true,
        ..Options::default()
    };
    let dialer = NativeDialer::from_async_dialer(mock.clone(), &opts);

    let mk = |net, ip, port| FlowMetadata {
        network: net,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        src_port: 50000,
        dst_ip: ip,
        dst_port: port,
    };

    // Junk TCP dropped
    assert!(dialer
        .dial_tcp(
            &mk(
                NetworkKind::Tcp,
                IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2)),
                80
            ),
            None
        )
        .await
        .is_err());
    // Blocked outer endpoint dropped
    assert!(dialer
        .dial_tcp(&mk(NetworkKind::Tcp, blocked_ep.ip(), 443), None)
        .await
        .is_err());
    // Private RFC1918 dropped in emergency mode
    assert!(dialer
        .dial_tcp(
            &mk(
                NetworkKind::Tcp,
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                80
            ),
            None
        )
        .await
        .is_err());
    // IPv6 dropped
    assert!(dialer
        .dial_tcp(
            &mk(
                NetworkKind::Tcp,
                IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
                443
            ),
            None
        )
        .await
        .is_err());
    // Non-DNS UDP dropped (port 123 & QUIC 443), DNS UDP port 53 allowed
    assert!(dialer
        .dial_udp(&mk(
            NetworkKind::Udp,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            443
        ))
        .await
        .is_err());
    assert!(dialer
        .dial_udp(&mk(
            NetworkKind::Udp,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53
        ))
        .await
        .is_ok());

    // Public TCP succeeds
    let stream = dialer
        .dial_tcp(
            &mk(NetworkKind::Tcp, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80),
            None,
        )
        .await
        .expect("public TCP should pass");

    // Verify exact `tamizdat_tun_dialer` expvar JSON contract keys
    let snap = current_dialer_expvar_json();
    assert_eq!(snap["active"], true);
    assert_eq!(snap["debug"], true);
    assert_eq!(snap["active_conns"], 1);
    assert_eq!(snap["open_slots_enabled"], true);
    assert_eq!(snap["open_slots_capacity"], 8);
    assert_eq!(snap["active_slots_enabled"], true);
    assert_eq!(snap["active_slots_in_use"], 1);
    assert_eq!(snap["active_slots_capacity"], 16);
    assert_eq!(snap["ipv6_dropped_total"], 1);
    assert_eq!(snap["udp_dropped_total"], 4); // junk + endpoint + private + non-DNS UDP
    assert_eq!(snap["recovery_active"], false);
    assert_eq!(snap["recovery_remaining_ms"], 0);
    assert_eq!(snap["dial_retries_total"], 0);
    assert_eq!(snap["active_evictions_total"], 0);
    assert_eq!(snap["noisy_throttles_total"], 0);

    drop(stream);
    assert_eq!(dialer.snapshot_json()["active_conns"], 0);
    dialer.stop();
    assert_eq!(current_dialer_expvar_json()["active"], false);
}

#[tokio::test]
async fn dialer_native_retries_transient_and_trips_recovery_backoff() {
    let _guard = global_dialer_lock().lock().await;
    let flaky = MockDialer::flaky(2);
    let dialer = NativeDialer::from_async_dialer(flaky.clone(), &Options::default());
    let meta = FlowMetadata {
        network: NetworkKind::Tcp,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        src_port: 51000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        dst_port: 443,
    };
    let _conn = dialer
        .dial_tcp(&meta, None)
        .await
        .expect("should succeed on 3rd attempt");
    assert_eq!(flaky.tcp_calls.load(Ordering::SeqCst), 3);
    assert_eq!(dialer.snapshot_json()["dial_retries_total"], 2);
    dialer.stop();

    // Recovery backoff after threshold consecutive failures
    let failing = MockDialer::hard_failing();
    let opts = Options {
        dial_target_cooldown: Some(Duration::from_millis(50)),
        dial_recovery_threshold: 2,
        dial_recovery_backoff: Duration::from_millis(200),
        ..Options::default()
    };
    let d2 = NativeDialer::from_async_dialer(failing, &opts);
    assert!(d2.dial_tcp(&meta, None).await.is_err());
    assert!(d2.dial_tcp(&meta, None).await.is_err());
    let snap = d2.snapshot_json();
    assert_eq!(snap["recovery_active"], true);
    // Immediate dial with tiny deadline should hit recovery backoff timeout
    let err = d2
        .dial_tcp(&meta, Some(Instant::now() + Duration::from_millis(10)))
        .await
        .err()
        .expect("should fail during recovery window");
    assert!(err.to_string().contains("recovery backoff"));
    d2.stop();
}

#[tokio::test]
async fn smoltcp_virtual_tun_tcp_and_udp_packet_roundtrip() {
    let _guard = global_dialer_lock().lock().await;
    let (vdev, mut peer) = VirtualTun::pair("vtun0", 1500);
    let opts = Options {
        name: "vtun0".to_string(),
        mtu: 1500,
        udp_idle_timeout: Duration::from_secs(10),
        ..Options::default()
    };
    let engine = Engine::with_device(vdev);
    let session = engine
        .start_with_dialer(&opts, MockDialer::echo())
        .expect("start virtual engine");

    // 1) UDP round-trip through smoltcp netstack -> MockDialer EchoPacketConn -> IPv4/UDP reply
    let client_ip = Ipv4Addr::new(10, 255, 0, 2);
    let remote_ip = Ipv4Addr::new(1, 1, 1, 1);
    let udp_req = build_ipv4_udp_packet(client_ip, 53000, remote_ip, 53, b"hello-udp")
        .expect("build udp pkt");
    peer.tx
        .send(udp_req)
        .await
        .expect("send udp into virtual tun");

    let udp_reply_raw = tokio::time::timeout(Duration::from_secs(3), peer.rx.recv())
        .await
        .expect("udp reply timeout")
        .expect("udp reply packet");
    let ip_pkt = Ipv4Packet::new_checked(&udp_reply_raw).expect("valid IPv4 reply");
    assert_eq!(ip_pkt.src_addr(), remote_ip);
    assert_eq!(ip_pkt.dst_addr(), client_ip);
    let udp_pkt = UdpPacket::new_checked(ip_pkt.payload()).expect("valid UDP reply");
    assert_eq!(udp_pkt.src_port(), 53);
    assert_eq!(udp_pkt.dst_port(), 53000);
    assert_eq!(udp_pkt.payload(), b"echo:hello-udp");

    // 2) Full TCP 3-way handshake + payload echo through smoltcp ClientTestStack <-> NetstackHandle
    let mut client_stack = ClientTestStack::new(client_ip, 1500);
    let sock_handle = client_stack.connect_tcp(42000, Ipv4Addr::new(8, 8, 8, 8), 80);

    let mut sent_payload = false;
    let mut received = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && received.len() < b"ping-smoltcp".len() {
        for pkt in client_stack.poll() {
            let _ = peer.tx.send(pkt).await;
        }
        while let Ok(Some(in_pkt)) =
            tokio::time::timeout(Duration::from_millis(25), peer.rx.recv()).await
        {
            client_stack.inject(in_pkt);
        }
        for pkt in client_stack.poll() {
            let _ = peer.tx.send(pkt).await;
        }
        let sock = client_stack.tcp_mut(sock_handle);
        if !sent_payload && sock.can_send() {
            sock.send_slice(b"ping-smoltcp").expect("send tcp payload");
            sent_payload = true;
        }
        if sock.can_recv() {
            let _ = sock.recv(|data| {
                received.extend_from_slice(data);
                (data.len(), ())
            });
        }
    }
    assert_eq!(received, b"ping-smoltcp");

    // 3) TCP half-close propagation: client closes write side -> server reads until EOF,
    // then replies with "eof-ack" and closes. Verifies `local_eof_sent` drops `to_upstream`.
    struct HalfCloseDialer;
    #[async_trait]
    impl AsyncDialer for HalfCloseDialer {
        async fn dial_tcp(&self, _addr: &str) -> io::Result<Box<dyn AsyncStream>> {
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut all = Vec::new();
                let _ = server.read_to_end(&mut all).await;
                let mut reply = b"eof:".to_vec();
                reply.extend_from_slice(&all);
                let _ = server.write_all(&reply).await;
                let _ = server.shutdown().await;
            });
            Ok(Box::new(client))
        }
        async fn dial_udp(&self, _addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "tcp only"))
        }
    }

    session.stop().await.expect("stop session");
    engine.close();

    let (vdev2, mut peer2) = VirtualTun::pair("vtun1", 1500);
    let eng2 = Engine::with_device(vdev2);
    let sess2 = eng2
        .start_with_dialer(&opts, Arc::new(HalfCloseDialer))
        .expect("start half-close engine");
    let mut cs2 = ClientTestStack::new(client_ip, 1500);
    let h2 = cs2.connect_tcp(42001, Ipv4Addr::new(8, 8, 4, 4), 80);
    let mut sent_and_closed = false;
    let mut hc_reply = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && hc_reply.len() < b"eof:half".len() {
        for pkt in cs2.poll() {
            let _ = peer2.tx.send(pkt).await;
        }
        while let Ok(Some(in_pkt)) =
            tokio::time::timeout(Duration::from_millis(25), peer2.rx.recv()).await
        {
            cs2.inject(in_pkt);
        }
        for pkt in cs2.poll() {
            let _ = peer2.tx.send(pkt).await;
        }
        let sock = cs2.tcp_mut(h2);
        if !sent_and_closed && sock.can_send() {
            sock.send_slice(b"half").expect("send half-close payload");
            sock.close();
            sent_and_closed = true;
        }
        if sock.can_recv() {
            let _ = sock.recv(|data| {
                hc_reply.extend_from_slice(data);
                (data.len(), ())
            });
        }
    }
    assert_eq!(hc_reply, b"eof:half");

    sess2.stop().await.expect("stop half-close session");
    eng2.close();
}

#[tokio::test]
async fn failed_tcp_dial_emits_tcp_rst_packet() {
    let _guard = global_dialer_lock().lock().await;
    let (vdev, mut peer) = VirtualTun::pair("vtun-rst", 1500);
    let opts = Options {
        name: "vtun-rst".to_string(),
        mtu: 1500,
        ..Options::default()
    };
    let engine = Engine::with_device(vdev);
    let session = engine
        .start_with_dialer(&opts, MockDialer::hard_failing())
        .expect("start failing engine");

    let client_ip = Ipv4Addr::new(10, 255, 0, 2);
    let mut client_stack = ClientTestStack::new(client_ip, 1500);
    let _sock = client_stack.connect_tcp(43000, Ipv4Addr::new(8, 8, 8, 8), 443);

    let mut saw_rst = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !saw_rst {
        for pkt in client_stack.poll() {
            let _ = peer.tx.send(pkt).await;
        }
        while let Ok(Some(in_pkt)) =
            tokio::time::timeout(Duration::from_millis(25), peer.rx.recv()).await
        {
            if let Ok(ip) = Ipv4Packet::new_checked(&in_pkt) {
                if ip.next_header() == IpProtocol::Tcp {
                    if let Ok(tcp) = TcpPacket::new_checked(ip.payload()) {
                        if tcp.rst() {
                            saw_rst = true;
                        }
                    }
                }
            }
            client_stack.inject(in_pkt);
        }
    }

    assert!(saw_rst, "expected TCP RST packet on upstream dial failure");
    session.stop().await.expect("stop rst session");
    engine.close();
}
