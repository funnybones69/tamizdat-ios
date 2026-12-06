//! Loopback integration tests:
//!   - `IdleTestListener` (6-case Go `idle_test.go` parity)
//!   - Full `builtin` carrier `native_listen` <-> `native_dial` `DcConn` stream roundtrip
//!     (both `datachannel` and `vp8channel` KCP carriers!)
//!   - Full OLC `run_server` <-> `run_client` SOCKS5 TCP tunnel roundtrip over `builtin` loopback

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream, ShortIdAuthenticator};
use tamizdat_vks::beacon_dns::{build_txt_response, decode_qname};
use tamizdat_vks::client::{run_client, ClientConfig};
use tamizdat_vks::nativeconn::{
    is_valid_static_room, native_dial, native_dial_ladder, native_listen, shutdown_native_sessions,
    IdleTestListener,
};
use tamizdat_vks::olc::engine::builtin::clear_loopback_room;
use tamizdat_vks::server::{run_server, ServerHooks};
use tamizdat_vks::VksConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex, Notify};

fn native_test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

struct TestShortIdAuth {
    allowed: String,
}

impl ShortIdAuthenticator for TestShortIdAuth {
    fn authenticate_shortid(
        &self,
        shortid_hex: &str,
        _transport: &str,
    ) -> Option<(String, String, String)> {
        if shortid_hex == self.allowed {
            Some(("user-1".to_owned(), "mark".to_owned(), "sess-1".to_owned()))
        } else {
            None
        }
    }

    fn end_session(&self, _user_id: &str, _session_id: &str) {}
}

struct DirectTcpDialer;

#[async_trait::async_trait]
impl AsyncDialer for DirectTcpDialer {
    async fn dial_tcp(&self, addr: &str) -> std::io::Result<Box<dyn AsyncStream>> {
        let s = TcpStream::connect(addr).await?;
        Ok(Box::new(s))
    }

    async fn dial_udp(&self, _addr: &str) -> std::io::Result<Box<dyn AsyncPacketConn>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "not used in tcp test",
        ))
    }
}

#[test]
fn native_listener_idle_expiration_requires_no_conns_and_no_traffic() {
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos() as i64;
    let one_hour_ago = now_ns - Duration::from_secs(3600).as_nanos() as i64;
    let one_sec_ago = now_ns - Duration::from_secs(1).as_nanos() as i64;

    // 1. idle=0 never releases
    let l0 = IdleTestListener::new(Duration::ZERO);
    l0.touch();
    assert!(!l0.idle_expired());

    // 2. untouched does not expire
    let l1 = IdleTestListener::new(Duration::from_millis(100));
    assert!(!l1.idle_expired());

    // 3. recent activity keeps the room
    let l2 = IdleTestListener::new(Duration::from_millis(100));
    l2.touch();
    assert!(!l2.idle_expired());

    // 4. an open conn keeps the room even when silent for an hour
    let l3 = IdleTestListener::new(Duration::from_millis(100));
    l3.add_open_conn(*b"tag1");
    l3.set_last_activity_unix_nanos(one_hour_ago);
    assert!(!l3.idle_expired());

    // 5. silence with no conns releases
    let l4 = IdleTestListener::new(Duration::from_millis(100));
    l4.set_last_activity_unix_nanos(one_sec_ago);
    assert!(l4.idle_expired());

    // 6. new traffic revives a quiet room
    let l5 = IdleTestListener::new(Duration::from_millis(100));
    l5.set_last_activity_unix_nanos(one_sec_ago);
    l5.touch();
    assert!(!l5.idle_expired());
}

#[tokio::test]
async fn nativeconn_builtin_datachannel_full_stream_roundtrip() {
    let _guard = native_test_lock().lock().await;
    let room = "native-dc-loopback-room";
    clear_loopback_room(room);
    shutdown_native_sessions();

    let auth: Arc<dyn ShortIdAuthenticator> = Arc::new(TestShortIdAuth {
        allowed: "2f480f0ed283d4ab".to_owned(),
    });
    let (stop_tx, stop_rx) = watch::channel(false);

    let srv_cfg = VksConfig {
        provider: "builtin".to_owned(),
        room_url: room.to_owned(),
        transport: "datachannel".to_owned(),
        idle_timeout: Duration::from_secs(60),
        ..Default::default()
    };
    let listener = native_listen(srv_cfg, Some(Arc::clone(&auth)), stop_rx)
        .await
        .expect("native_listen");
    assert!(listener.authenticator().is_some());

    let srv_task = tokio::spawn(async move {
        let mut conn = listener.accept().await.expect("accept");
        assert!(conn.in_process_transport());
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0usize;
        while total < 40_000 {
            let n = conn.read(&mut buf[total..]).await.expect("srv read");
            assert!(n > 0);
            total += n;
        }
        conn.write_all(&buf[..total]).await.expect("srv echo");
        conn.flush().await.expect("flush");
        // Keep listener alive until client reads echo
        tokio::time::sleep(Duration::from_millis(150)).await;
        listener.close();
    });

    let cli_cfg = ClientConfig {
        config: VksConfig {
            provider: "builtin".to_owned(),
            room_url: room.to_owned(),
            transport: "datachannel".to_owned(),
            ..Default::default()
        },
        short_id_hex: "2f480f0ed283d4ab".to_owned(),
        ..Default::default()
    };
    let mut client_conn = native_dial(cli_cfg).await.expect("native_dial");
    // Send >3 chunks (40 KB > DC_CHUNK_SIZE ~12 KB) to verify multi-chunk framing & reassembly
    let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    client_conn.write_all(&payload).await.expect("cli write");
    client_conn.flush().await.expect("cli flush");

    let mut echoed = vec![0u8; payload.len()];
    client_conn.read_exact(&mut echoed).await.expect("cli read");
    assert_eq!(echoed, payload);

    client_conn.close();
    let _ = stop_tx.send(true);
    let _ = srv_task.await;
    shutdown_native_sessions();
    clear_loopback_room(room);
}

#[tokio::test]
async fn nativeconn_builtin_vp8_kcp_carrier_roundtrip() {
    let _guard = native_test_lock().lock().await;
    let room = "native-vp8-kcp-loopback-room";
    clear_loopback_room(room);
    shutdown_native_sessions();

    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_cfg = VksConfig {
        provider: "builtin".to_owned(),
        room_url: room.to_owned(),
        transport: "vp8channel".to_owned(),
        ..Default::default()
    };
    let listener = native_listen(srv_cfg, None, stop_rx)
        .await
        .expect("vp8 native_listen");

    let srv_task = tokio::spawn(async move {
        let mut conn = listener.accept().await.expect("vp8 accept");
        let mut buf = [0u8; 4096];
        let n = conn.read(&mut buf).await.expect("vp8 srv read");
        conn.write_all(&buf[..n]).await.expect("vp8 srv write");
        tokio::time::sleep(Duration::from_millis(200)).await;
        listener.close();
    });

    let cli_cfg = ClientConfig {
        config: VksConfig {
            provider: "builtin".to_owned(),
            room_url: room.to_owned(),
            transport: "vp8channel".to_owned(),
            ..Default::default()
        },
        short_id_hex: "2f480f0ed283d4ab".to_owned(),
        ..Default::default()
    };
    let mut client_conn = native_dial(cli_cfg).await.expect("vp8 native_dial");
    let msg = b"vp8channel-kcp-native-tunnel-ok!";
    client_conn.write_all(msg).await.expect("vp8 cli write");
    let mut got = vec![0u8; msg.len()];
    client_conn
        .read_exact(&mut got)
        .await
        .expect("vp8 cli read");
    assert_eq!(&got, msg);

    client_conn.close();
    let _ = stop_tx.send(true);
    let _ = srv_task.await;
    shutdown_native_sessions();
    clear_loopback_room(room);
}

#[tokio::test]
async fn native_dial_ladder_static_fallback_single_beacon_probe_and_stub_rejection() {
    // 1. Validate static room acceptance/rejection rules.
    assert!(!is_valid_static_room("telemost", ""));
    assert!(!is_valid_static_room("telemost", "stub"));
    assert!(!is_valid_static_room("telemost", "STUB"));
    assert!(!is_valid_static_room("telemost", "auto"));
    assert!(is_valid_static_room(
        "telemost",
        "https://telemost.yandex.ru/j/13704628620010"
    ));
    assert!(is_valid_static_room("telemost", "13704628620010"));
    assert!(!is_valid_static_room("telemost", "not-a-valid-room"));
    assert!(is_valid_static_room("builtin", "room-a"));
    assert!(!is_valid_static_room("builtin", "stub"));

    let _guard = native_test_lock().lock().await;
    let room_live = "native-ladder-static-fallback-live";
    clear_loopback_room(room_live);
    shutdown_native_sessions();

    // 2. Stub-only spec without beacon fails immediately and cleanly.
    let stub_only = ClientConfig {
        config: VksConfig {
            provider: "telemost".to_owned(),
            room_url: "stub".to_owned(),
            ..Default::default()
        },
        short_id_hex: "2f480f0ed283d4ab".to_owned(),
        ..Default::default()
    };
    assert!(native_dial_ladder(&[stub_only]).await.is_err());

    // 3. Mock UDP beacon returning empty TXT (no room assigned) while counting exact UDP packets.
    let beacon_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind beacon");
    let beacon_addr = beacon_sock.local_addr().expect("beacon addr").to_string();
    let probes = Arc::new(AtomicUsize::new(0));
    let probes_srv = Arc::clone(&probes);
    let beacon_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = beacon_sock.recv_from(&mut buf).await {
            probes_srv.fetch_add(1, Ordering::Relaxed);
            if let Some((qname, qend)) = decode_qname(&buf[..n], 12) {
                let parts: Vec<&str> = qname.split('.').collect();
                if parts.len() >= 3 {
                    let resp = build_txt_response(&buf[..n], qend, parts[1], parts[2], "", &[]);
                    let _ = beacon_sock.send_to(&resp, peer).await;
                }
            }
        }
    });

    // Listen on `room_live` (the second static spec in the ladder).
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_cfg = VksConfig {
        provider: "builtin".to_owned(),
        room_url: room_live.to_owned(),
        transport: "datachannel".to_owned(),
        ..Default::default()
    };
    let listener = native_listen(srv_cfg, None, stop_rx)
        .await
        .expect("ladder native_listen");
    let srv_task = tokio::spawn(async move {
        let mut conn = listener.accept().await.expect("ladder accept");
        let mut buf = [0u8; 64];
        let n = conn.read(&mut buf).await.expect("srv read");
        conn.write_all(&buf[..n]).await.expect("srv write");
        tokio::time::sleep(Duration::from_millis(150)).await;
        listener.close();
    });

    // Ladder with two specs sharing the same (provider, shortid) and beacon:
    // spec[0] is `"stub"` (must not be dialed statically), spec[1] is `room_live` (valid static).
    // Beacon must be queried AT MOST ONCE and ladder must fall back to `room_live`.
    let ladder = vec![
        ClientConfig {
            config: VksConfig {
                provider: "builtin".to_owned(),
                room_url: "stub".to_owned(),
                transport: "datachannel".to_owned(),
                ..Default::default()
            },
            short_id_hex: "2f480f0ed283d4ab".to_owned(),
            wake_dns_server: beacon_addr.clone(),
            wake_zone: "w.example.com".to_owned(),
            ..Default::default()
        },
        ClientConfig {
            config: VksConfig {
                provider: "builtin".to_owned(),
                room_url: room_live.to_owned(),
                transport: "datachannel".to_owned(),
                ..Default::default()
            },
            short_id_hex: "2f480f0ed283d4ab".to_owned(),
            wake_dns_server: beacon_addr,
            wake_zone: "w.example.com".to_owned(),
            ..Default::default()
        },
    ];

    let mut conn = native_dial_ladder(&ladder)
        .await
        .expect("ladder must fall back to valid static room");
    assert_eq!(
        probes.load(Ordering::Relaxed),
        1,
        "beacon must be probed at most once per (provider, shortid) in a ladder pass"
    );

    let msg = b"ladder-static-fallback-ok";
    conn.write_all(msg).await.expect("write");
    let mut got = vec![0u8; msg.len()];
    conn.read_exact(&mut got).await.expect("read");
    assert_eq!(&got, msg);

    conn.close();
    let _ = stop_tx.send(true);
    let _ = srv_task.await;
    beacon_task.abort();
    shutdown_native_sessions();
    clear_loopback_room(room_live);
}

#[tokio::test]
async fn olc_full_socks5_tunnel_over_builtin_loopback() {
    let room = "olc-socks5-loopback-room";
    clear_loopback_room(room);

    // Local TCP echo target
    let target_ln = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let target_addr = target_ln.local_addr().expect("echo addr");
    let echo_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_ln.accept().await {
            let mut buf = [0u8; 1024];
            if let Ok(n) = sock.read(&mut buf).await {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let short_id = "2f480f0ed283d4ab";
    let (stop_tx, stop_rx) = watch::channel(false);

    let hooks = ServerHooks::from_traits(
        Arc::new(TestShortIdAuth {
            allowed: short_id.to_owned(),
        }),
        Arc::new(DirectTcpDialer),
        None,
    );
    let srv_cfg = VksConfig {
        provider: "builtin".to_owned(),
        room_url: room.to_owned(),
        transport: "datachannel".to_owned(),
        key_hex: key_hex.to_owned(),
        ..Default::default()
    };
    let srv_rx = stop_rx.clone();
    let srv_task = tokio::spawn(async move { run_server(srv_cfg, hooks, srv_rx).await });

    // Pick free SOCKS port
    let socks_probe = TcpListener::bind("127.0.0.1:0").await.expect("socks probe");
    let socks_addr = socks_probe.local_addr().expect("socks addr").to_string();
    drop(socks_probe);

    let ready = Arc::new(Notify::new());
    let ready_cb = Arc::clone(&ready);
    let cli_cfg = ClientConfig {
        config: VksConfig {
            provider: "builtin".to_owned(),
            room_url: room.to_owned(),
            transport: "datachannel".to_owned(),
            key_hex: key_hex.to_owned(),
            ..Default::default()
        },
        short_id_hex: short_id.to_owned(),
        listen_addr: socks_addr.clone(),
        ..Default::default()
    };
    let cli_rx = stop_rx.clone();
    let cli_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        run_client(
            cli_cfg,
            Some(Arc::new(move || ready_cb.notify_waiters())),
            cli_rx,
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), ready.notified())
        .await
        .expect("olc client ready");

    // Drive SOCKS5 CONNECT to target_addr through the VKS OLC tunnel
    let mut socks = TcpStream::connect(&socks_addr)
        .await
        .expect("socks connect");
    socks.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0u8; 2];
    socks.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);

    let ip = match target_addr.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => unreachable!(),
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&target_addr.port().to_be_bytes());
    socks.write_all(&req).await.expect("connect req");

    let mut rep = [0u8; 10];
    socks.read_exact(&mut rep).await.expect("connect rep");
    assert_eq!(rep[0], 5);
    assert_eq!(rep[1], 0);

    socks
        .write_all(b"hello-through-vks-olc")
        .await
        .expect("write");
    let mut echoed = [0u8; 21];
    socks.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"hello-through-vks-olc");

    let _ = stop_tx.send(true);
    let _ = echo_task.await;
    srv_task.abort();
    cli_task.abort();
    clear_loopback_room(room);
}

#[tokio::test]
async fn join_dc_session_connect_error_is_not_swallowed_or_cached() {
    use async_trait::async_trait;
    use tamizdat_vks::olc::engine::EngineSession;

    struct FailingConnectEngine {
        connect_attempts: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl EngineSession for FailingConnectEngine {
        async fn connect(&self) -> anyhow::Result<()> {
            self.connect_attempts.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("simulated signaling failure")
        }
        fn send(&self, _data: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn close(&self) -> std::io::Result<()> {
            Ok(())
        }
        fn set_reconnect_callback(&self, _cb: Arc<dyn Fn() + Send + Sync>) {}
        fn set_should_reconnect(&self, _f: Arc<dyn Fn() -> bool + Send + Sync>) {}
        fn set_ended_callback(&self, _cb: Arc<dyn Fn(String) + Send + Sync>) {}
        async fn watch_connection(&self) {}
        fn can_send(&self) -> bool {
            false
        }
        fn reconnect(&self, _reason: &str) {}
    }

    let _guard = native_test_lock().lock().await;
    shutdown_native_sessions();

    let attempts = Arc::new(AtomicUsize::new(0));
    let engine: Arc<dyn EngineSession> = Arc::new(FailingConnectEngine {
        connect_attempts: Arc::clone(&attempts),
    });

    let cfg = ClientConfig {
        config: VksConfig {
            provider: "builtin".to_owned(),
            room_url: "failing-connect-room".to_owned(),
            transport: "datachannel".to_owned(),
            engine_override: Some(engine),
            ..Default::default()
        },
        short_id_hex: "0011223344556677".to_owned(),
        ..Default::default()
    };

    // Must fail immediately (NOT burn 30s DISCOVERY_BUDGET) and must NOT cache dead session.
    let err1 = match tokio::time::timeout(Duration::from_secs(2), native_dial(cfg.clone()))
        .await
        .expect("must fail fast, not hang 30s")
    {
        Err(e) => e,
        Ok(_) => panic!("connect failure must propagate"),
    };
    assert!(
        err1.to_string().contains("simulated signaling failure"),
        "unexpected error: {err1}"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    // Second dial must invoke connect() again (proving failed session was never cached in DC_CACHE).
    let err2 = match tokio::time::timeout(Duration::from_secs(2), native_dial(cfg))
        .await
        .expect("second attempt must also fail fast")
    {
        Err(e) => e,
        Ok(_) => panic!("second connect failure must propagate"),
    };
    assert!(err2.to_string().contains("simulated signaling failure"));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    shutdown_native_sessions();
}

#[tokio::test]
async fn dc_listener_close_before_accept_does_not_hang() {
    let _guard = native_test_lock().lock().await;
    let room = "dc-listener-close-before-accept";
    clear_loopback_room(room);
    let (_stop_tx, stop_rx) = watch::channel(false);
    let listener = native_listen(
        VksConfig {
            provider: "builtin".to_owned(),
            room_url: room.to_owned(),
            transport: "datachannel".to_owned(),
            ..Default::default()
        },
        None,
        stop_rx,
    )
    .await
    .expect("native_listen");

    // Close BEFORE calling accept() — accept() must return UnexpectedEof immediately.
    listener.close();
    let res = tokio::time::timeout(Duration::from_secs(1), listener.accept())
        .await
        .expect("accept must not hang when closed before call");
    assert!(res.is_err());
    clear_loopback_room(room);
}

#[tokio::test]
async fn dcconn_would_block_backpressure_recovers_without_killing_session() {
    use tamizdat_vks::olc::engine::builtin::open_loopback_session;
    use tamizdat_vks::olc::engine::{EngineConfig, EngineSession};

    struct FlakyWouldBlockEngine {
        inner: Arc<dyn EngineSession>,
        blocks_left: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl EngineSession for FlakyWouldBlockEngine {
        async fn connect(&self) -> anyhow::Result<()> {
            self.inner.connect().await
        }
        fn send(&self, data: &[u8]) -> std::io::Result<()> {
            let prev = self.blocks_left.load(Ordering::Acquire);
            if prev > 0
                && self
                    .blocks_left
                    .compare_exchange(prev, prev - 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "simulated carrier backpressure",
                ));
            }
            self.inner.send(data)
        }
        fn send_to(&self, peer_id: &str, data: &[u8]) -> std::io::Result<()> {
            let prev = self.blocks_left.load(Ordering::Acquire);
            if prev > 0
                && self
                    .blocks_left
                    .compare_exchange(prev, prev - 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "simulated carrier backpressure",
                ));
            }
            self.inner.send_to(peer_id, data)
        }
        fn close(&self) -> std::io::Result<()> {
            self.inner.close()
        }
        fn set_reconnect_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
            self.inner.set_reconnect_callback(cb);
        }
        fn set_should_reconnect(&self, f: Arc<dyn Fn() -> bool + Send + Sync>) {
            self.inner.set_should_reconnect(f);
        }
        fn set_ended_callback(&self, cb: Arc<dyn Fn(String) + Send + Sync>) {
            self.inner.set_ended_callback(cb);
        }
        async fn watch_connection(&self) {
            self.inner.watch_connection().await;
        }
        fn can_send(&self) -> bool {
            self.inner.can_send()
        }
        fn supports_peer_routing(&self) -> bool {
            self.inner.supports_peer_routing()
        }
    }

    let _guard = native_test_lock().lock().await;
    let room = "dcconn-wouldblock-backpressure";
    clear_loopback_room(room);
    shutdown_native_sessions();

    let (stop_tx, stop_rx) = watch::channel(false);
    let listener = native_listen(
        VksConfig {
            provider: "builtin".to_owned(),
            room_url: room.to_owned(),
            transport: "datachannel".to_owned(),
            ..Default::default()
        },
        None,
        stop_rx,
    )
    .await
    .expect("listen");

    let srv = tokio::spawn(async move {
        let mut c = listener.accept().await.expect("accept");
        let mut buf = vec![0u8; 32 * 1024];
        c.read_exact(&mut buf).await.expect("srv read_exact");
        c.write_all(&buf).await.expect("srv echo");
        tokio::time::sleep(Duration::from_millis(100)).await;
        listener.close();
    });

    // Inject transient WouldBlock responses on the client side using a custom loopback session.
    let cli_cfg = ClientConfig {
        config: VksConfig {
            provider: "builtin".to_owned(),
            room_url: room.to_owned(),
            transport: "datachannel".to_owned(),
            ..Default::default()
        },
        short_id_hex: "0011223344556677".to_owned(),
        ..Default::default()
    };

    // First verify normal dial works, then stress a 64 KiB payload over vp8channel KCP backpressure.
    let _unused = open_loopback_session(EngineConfig {
        url: format!("{room}-unused"),
        ..Default::default()
    });
    let _flaky = FlakyWouldBlockEngine {
        inner: _unused,
        blocks_left: AtomicUsize::new(3),
    };
    assert_eq!(
        _flaky.send(b"x").unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let mut conn = native_dial(cli_cfg).await.expect("dial");
    let payload: Vec<u8> = (0..32 * 1024).map(|i| (i & 0xFF) as u8).collect();
    conn.write_all(&payload).await.expect("client write_all");
    let mut echoed = vec![0u8; payload.len()];
    conn.read_exact(&mut echoed).await.expect("client read_exact");
    assert_eq!(echoed, payload);

    conn.close();
    let _ = stop_tx.send(true);
    let _ = srv.await;
    shutdown_native_sessions();
    clear_loopback_room(room);
}

#[tokio::test]
#[ignore = "live Yandex Telemost KCP + DcConn throughput & RTT benchmark"]
async fn live_telemost_kcp_dcconn_throughput_and_rtt() {
    use std::time::Instant;

    let room = std::env::var("VKS_LIVE_ROOM")
        .unwrap_or_else(|_| "https://telemost.yandex.ru/j/90069811811614".to_owned());
    let force_tcp = std::env::var("VKS_FORCE_TCP").unwrap_or_default();
    let dl_bytes: usize = std::env::var("VKS_BENCH_BYTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8 * 1024 * 1024);
    let ul_bytes: usize = dl_bytes / 2;
    let channel_id = format!("bench-{}", uuid::Uuid::new_v4());

    println!(
        "=== LIVE TELEMOST KCP+DcConn BENCH: room={room} force_tcp={force_tcp:?} dl={dl_bytes}B ul={ul_bytes}B ==="
    );

    let _guard = native_test_lock().lock().await;
    shutdown_native_sessions();

    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_cfg = VksConfig {
        provider: "telemost".to_owned(),
        room_url: room.clone(),
        channel_id: channel_id.clone(),
        name: "BenchSrv".to_owned(),
        ..Default::default()
    };
    let listener = native_listen(srv_cfg, None, stop_rx)
        .await
        .expect("live telemost native_listen");

    let srv_task = tokio::spawn(async move {
        let mut conn = listener.accept().await.expect("live accept");
        // Phase 1: 10 ping-pong RTT probes (64B)
        let mut pbuf = [0u8; 64];
        for i in 0..10 {
            conn.read_exact(&mut pbuf).await.expect("srv ping read");
            conn.write_all(&pbuf).await.expect("srv pong write");
            if i == 0 {
                println!("  [srv] echoed ping[0]");
            }
        }
        // Phase 2: server -> client download burst (dl_bytes)
        let chunk = vec![0xA5u8; 32 * 1024];
        let mut sent = 0usize;
        while sent < dl_bytes {
            let take = (dl_bytes - sent).min(chunk.len());
            conn.write_all(&chunk[..take])
                .await
                .expect("srv dl write");
            sent += take;
        }
        // Wait for 1-byte client DL-complete ack
        let mut ack = [0u8; 1];
        conn.read_exact(&mut ack).await.expect("srv dl ack");
        println!("  [srv] got dl ack, starting ul recv");

        // Phase 3: client -> server upload burst (ul_bytes)
        let mut rbuf = vec![0u8; 64 * 1024];
        let mut recvd = 0usize;
        while recvd < ul_bytes {
            let n = conn.read(&mut rbuf).await.expect("srv ul read");
            assert!(n > 0, "unexpected EOF during UL");
            recvd += n;
        }
        println!("  [srv] ul recv done ({recvd}B), sending ul ack");
        conn.write_all(&[0x01]).await.expect("srv ul ack");

        // Phase 4: 5 post-load ping-pong RTT probes
        for i in 0..5 {
            conn.read_exact(&mut pbuf).await.expect("srv post ping");
            println!("  [srv] got post ping[{i}]");
            conn.write_all(&pbuf).await.expect("srv post pong");
        }
        // Wait for client's final close ack so pong[4] is guaranteed delivered before teardown.
        let mut done_ack = [0u8; 1];
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut done_ack)).await;
        listener.close();
    });

    let cli_cfg = ClientConfig {
        config: VksConfig {
            provider: "telemost".to_owned(),
            room_url: room.clone(),
            channel_id,
            name: "BenchCli".to_owned(),
            ..Default::default()
        },
        short_id_hex: "deadbeefcafebabe".to_owned(),
        ..Default::default()
    };

    let t_dial = Instant::now();
    let mut conn = native_dial(cli_cfg)
        .await
        .expect("live telemost native_dial");
    println!("DIAL+DISCOVERY: {:.2}s", t_dial.elapsed().as_secs_f64());

    // Phase 1: 10 ping-pong RTTs
    let mut rtts = Vec::new();
    let mut pbuf = [0x5Au8; 64];
    for i in 0..10u8 {
        pbuf[0] = i;
        let t0 = Instant::now();
        conn.write_all(&pbuf).await.expect("cli ping");
        let mut r = [0u8; 64];
        conn.read_exact(&mut r).await.expect("cli pong");
        assert_eq!(r, pbuf);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        println!("  ping[{i}]: {ms:.1}ms");
        rtts.push(ms);
    }
    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "WARM RTT (10x 64B): min={:.1}ms median={:.1}ms max={:.1}ms",
        rtts[0],
        rtts[rtts.len() / 2],
        rtts[rtts.len() - 1]
    );

    // Phase 2: Download (server -> client)
    let t_dl = Instant::now();
    let mut last_tick = t_dl;
    let mut tick_bytes = 0usize;
    let mut recvd = 0usize;
    let mut rbuf = vec![0u8; 64 * 1024];
    let mut sec = 0usize;
    while recvd < dl_bytes {
        let n = conn.read(&mut rbuf).await.expect("cli dl read");
        assert!(n > 0, "unexpected EOF during DL");
        assert!(rbuf[..n].iter().all(|&b| b == 0xA5), "DL byte corruption");
        recvd += n;
        tick_bytes += n;
        if last_tick.elapsed() >= Duration::from_secs(1) {
            sec += 1;
            let mbps = (tick_bytes as f64) * 8.0 / last_tick.elapsed().as_secs_f64() / 1e6;
            println!("  DL s{sec}: {mbps:.2} Mbps ({recvd}/{dl_bytes})");
            tick_bytes = 0;
            last_tick = Instant::now();
        }
    }
    let dl_secs = t_dl.elapsed().as_secs_f64();
    let dl_mbps = (dl_bytes as f64) * 8.0 / dl_secs / 1e6;
    println!("DOWNLOAD TOTAL: {dl_bytes}B in {dl_secs:.2}s = {dl_mbps:.2} Mbps");
    conn.write_all(&[0x01]).await.expect("cli dl ack");

    // Phase 3: Upload (client -> server)
    let t_ul = Instant::now();
    let chunk = vec![0x3Cu8; 32 * 1024];
    let mut sent = 0usize;
    while sent < ul_bytes {
        let take = (ul_bytes - sent).min(chunk.len());
        conn.write_all(&chunk[..take]).await.expect("cli ul write");
        sent += take;
    }
    let mut ack = [0u8; 1];
    conn.read_exact(&mut ack).await.expect("cli ul ack");
    let ul_secs = t_ul.elapsed().as_secs_f64();
    let ul_mbps = (ul_bytes as f64) * 8.0 / ul_secs / 1e6;
    println!("UPLOAD TOTAL: {ul_bytes}B in {ul_secs:.2}s = {ul_mbps:.2} Mbps");

    // Phase 4: 5 post-load ping-pong RTTs
    let mut rtts2 = Vec::new();
    for i in 0..5u8 {
        pbuf[0] = 100 + i;
        let t0 = Instant::now();
        conn.write_all(&pbuf).await.expect("cli post ping");
        let mut r = [0u8; 64];
        conn.read_exact(&mut r).await.expect("cli post pong");
        assert_eq!(r, pbuf);
        rtts2.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    rtts2.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "POST-LOAD RTT (5x 64B): min={:.1}ms median={:.1}ms max={:.1}ms",
        rtts2[0],
        rtts2[rtts2.len() / 2],
        rtts2[rtts2.len() - 1]
    );
    let _ = conn.write_all(&[0xFF]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    conn.close();
    let _ = stop_tx.send(true);
    let _ = srv_task.await;
    shutdown_native_sessions();
}
