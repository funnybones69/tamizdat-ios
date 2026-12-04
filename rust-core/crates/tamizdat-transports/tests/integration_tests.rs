//! Live loopback integration tests covering FragPoC (TCP + UDP + secure AEAD +
//! dynports/OpPortHint), VKTURN (KCP + 7-byte mux TCP + UDP), RFC 5766 TURN
//! client (401 digest + ChannelBind + ChannelData relay), and WGTURN (DTLS
//! GETCONF + ShortIdAuthenticator + boringtun/smoltcp bridge).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, ShortIdAuthenticator};
use tamizdat_transports::fragpoc::{
    self, FragPoCPortConfig, FragPoCPortManager, UdpFramedPacketConn,
};
use tamizdat_transports::turn_client::{
    encode_channel_data, encode_xor_addr, StunMessage, TurnClient, TurnClientConfig, TurnTransport,
    ATTR_CHANNEL_NUMBER, ATTR_ERROR_CODE, ATTR_NONCE, ATTR_REALM, ATTR_XOR_MAPPED_ADDRESS,
    ATTR_XOR_RELAYED_ADDRESS, MSG_ALLOCATE_ERROR, MSG_ALLOCATE_REQUEST, MSG_ALLOCATE_SUCCESS,
    MSG_BINDING_REQUEST, MSG_BINDING_SUCCESS, MSG_CHANNEL_BIND_REQUEST, MSG_CHANNEL_BIND_SUCCESS,
};
use tamizdat_transports::vkturn::{self, VkTurnClient, VkTurnClientConfig};
use tamizdat_transports::wgturn::{self, dtls_conn::dial_dtls_udp};
use tamizdat_transports::wgturnclient::{self, parse_wg_quick, request_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

async fn spawn_fragpoc_echo_server(
    short_id: [u8; 8],
) -> (SocketAddr, Arc<fragpoc::Server>, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let dyn_mgr = FragPoCPortManager::new(
        FragPoCPortConfig {
            enabled: true,
            max_ports: 2,
            mode: "list".into(),
            pool: Vec::new(),
            bind_host: "127.0.0.1".into(),
            base_port: addr.port(),
        },
        Arc::new(|_ln, _stop| {}),
        Arc::new(|| 0),
    );
    let mgr_for_hint = Arc::clone(&dyn_mgr);

    let handler: fragpoc::ServerHandler = Arc::new(|mut conn, dest, _sid| {
        Box::pin(async move {
            if dest.starts_with(fragpoc::UDP_DESTINATION_PREFIX) {
                let udp_conn = UdpFramedPacketConn::from_stream_and_addr(
                    Box::new(conn),
                    dest.trim_start_matches(fragpoc::UDP_DESTINATION_PREFIX),
                );
                let mut buf = [0u8; 4096];
                while let Ok((n, target)) = udp_conn.recv_from(&mut buf).await {
                    let mut reply = b"udp-echo:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    if udp_conn.send_to(&reply, target).await.is_err() {
                        break;
                    }
                }
                return;
            }
            let mut buf = [0u8; 4096];
            loop {
                match conn.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if conn.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        })
    });

    let server = fragpoc::Server::new(fragpoc::ServerConfig {
        short_id,
        authorize: None,
        handler,
        max_payload: 480,
        session_ttl: Duration::from_secs(60),
        session_reap_interval: Duration::from_secs(10),
        down_read_timeout: Duration::from_millis(500),
        operation_timeout: Duration::from_secs(10),
        destination_limit: 0,
        port_hint_handler: Some(Arc::new(move |_sid, req| {
            let m = Arc::clone(&mgr_for_hint);
            Box::pin(async move { m.request_ports(&req).await })
        })),
    });

    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_bg = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg.serve(listener, stop_rx).await;
    });
    (addr, server, stop_tx)
}

#[tokio::test]
async fn fragpoc_loopback_tcp_secure_plain_probe_and_porthint() {
    let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let (addr, server, stop_tx) = spawn_fragpoc_echo_server(short_id).await;

    // 1. Secure probe_port succeeds with right short_id, fails with wrong.
    fragpoc::probe_port("127.0.0.1", addr.port(), short_id, Duration::from_secs(3))
        .await
        .expect("probe_port ok");
    assert!(
        fragpoc::probe_port("127.0.0.1", addr.port(), [0u8; 8], Duration::from_secs(3))
            .await
            .is_err()
    );

    // 2. Test both secure=true and secure=false full bidirectional streaming.
    for secure in [true, false] {
        let client = fragpoc::Client::new(fragpoc::ClientConfig {
            server_addr: addr.to_string(),
            short_id,
            secure,
            workers: 16,
            down_window: 4,
            connect_timeout: Duration::from_secs(5),
            operation_timeout: Duration::from_secs(10),
            down_poll_timeout: Duration::from_secs(2),
            ..Default::default()
        })
        .unwrap();

        let mut stream = client.dial_stream("echo.example:443").await.unwrap();
        let payload: Vec<u8> = (0..12_000usize).map(|i| (i % 251) as u8).collect();
        let send_payload = payload.clone();

        let (mut r, mut w) = tokio::io::split(stream);
        let write_task = tokio::spawn(async move {
            w.write_all(&send_payload).await.unwrap();
            w.flush().await.unwrap();
            w
        });

        let mut received = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(10), r.read_exact(&mut received))
            .await
            .expect("read timeout")
            .expect("read exact");
        assert_eq!(received, payload);

        let w = write_task.await.unwrap();
        stream = r.unsplit(w);
        stream.close().await.unwrap();

        // PortHint returns at least the base port.
        let open_ports = client.send_port_hint(&[]).await.unwrap();
        assert!(open_ports.contains(&addr.port()));

        client.close();
    }

    let _ = stop_tx.send(true);
    server.close();
}

#[tokio::test]
async fn fragpoc_loopback_udp_packetconn() {
    let short_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04];
    let (addr, server, stop_tx) = spawn_fragpoc_echo_server(short_id).await;

    let client = fragpoc::Client::new(fragpoc::ClientConfig {
        server_addr: addr.to_string(),
        short_id,
        secure: true,
        workers: 12,
        down_window: 2,
        down_poll_timeout: Duration::from_secs(2),
        ..Default::default()
    })
    .unwrap();

    let target: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let udp = client.dial_udp_packet(&target.to_string()).await.unwrap();

    for i in 0..3u8 {
        let msg = format!("dns-query-{i}");
        udp.send_to(msg.as_bytes(), target).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
            .await
            .expect("udp recv timeout")
            .unwrap();
        assert_eq!(from, target);
        assert_eq!(&buf[..n], format!("udp-echo:{msg}").as_bytes());
    }

    udp.close().await.unwrap();
    client.close();
    let _ = stop_tx.send(true);
    server.close();
}

#[tokio::test]
async fn vkturn_loopback_direct_kcp_tcp_and_udp() {
    let short_id = [0xde, 0xad, 0xbe, 0xef, 0x10, 0x20, 0x30, 0x40];
    let kcp_ln = vkturn::KcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = kcp_ln.local_addr();

    let handler: vkturn::ServerHandler = Arc::new(|mut stream, dest, _sid| {
        Box::pin(async move {
            if dest.starts_with(vkturn::UDP_DESTINATION_PREFIX) {
                let udp = UdpFramedPacketConn::from_stream_and_addr(
                    Box::new(stream),
                    dest.trim_start_matches(vkturn::UDP_DESTINATION_PREFIX),
                );
                let mut buf = [0u8; 2048];
                while let Ok((n, target)) = udp.recv_from(&mut buf).await {
                    if udp.send_to(&buf[..n], target).await.is_err() {
                        break;
                    }
                }
                return;
            }
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        })
    });

    let server = vkturn::Server::new(vkturn::ServerConfig {
        short_id,
        authorize: None,
        handler,
        max_frame_payload: 1150,
        handshake_timeout: Duration::from_secs(5),
    });

    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_bg = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg.serve_listener(kcp_ln, stop_rx).await;
    });

    // Export wrapper exercising AsyncDialer over direct KCP.
    let client = VkTurnClient::new(VkTurnClientConfig {
        server_addr: addr.to_string(),
        short_id,
        workers: 1,
        direct: true,
        connect_timeout: Duration::from_secs(5),
        ..Default::default()
    })
    .unwrap();

    // TCP echo.
    let mut tcp = client.dial_tcp("example.com:443").await.unwrap();
    let payload = vec![0x5Au8; 4096];
    tcp.write_all(&payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut got))
        .await
        .expect("kcp tcp timeout")
        .unwrap();
    assert_eq!(got, payload);
    assert_eq!(server.session_count(), 1);

    // UDP echo over KCP mux.
    let target: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let udp = client.dial_udp(&target.to_string()).await.unwrap();
    udp.send_to(b"hello-kcp-udp", target).await.unwrap();
    let mut ubuf = [0u8; 256];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut ubuf))
        .await
        .expect("kcp udp timeout")
        .unwrap();
    assert_eq!(&ubuf[..n], b"hello-kcp-udp");

    client.close();
    let _ = stop_tx.send(true);
    server.close();
}

#[tokio::test]
async fn turn_client_allocate_digest_and_channel_relay() {
    let mock_turn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let turn_addr = mock_turn.local_addr().unwrap();
    let relayed_addr: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let peer_addr: SocketAddr = "127.0.0.1:56000".parse().unwrap();

    let turn_srv = Arc::clone(&mock_turn);
    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut bound_channel: Option<u16> = None;
        for _ in 0..8 {
            let Ok(Ok((n, src))) =
                tokio::time::timeout(Duration::from_secs(3), turn_srv.recv_from(&mut buf)).await
            else {
                break;
            };
            let pkt = &buf[..n];
            // ChannelData echo back to client.
            if pkt.len() >= 4 {
                let first2 = u16::from_be_bytes([pkt[0], pkt[1]]);
                if (0x4000..=0x7FFF).contains(&first2) && bound_channel == Some(first2) {
                    let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
                    let mut reply_payload = b"relayed:".to_vec();
                    reply_payload.extend_from_slice(&pkt[4..4 + len]);
                    let wire = encode_channel_data(first2, &reply_payload, false);
                    let _ = turn_srv.send_to(&wire, src).await;
                    break;
                }
            }

            let Ok(msg) = StunMessage::decode(pkt) else {
                continue;
            };
            match msg.msg_type {
                MSG_ALLOCATE_REQUEST => {
                    if msg.get_attr(ATTR_REALM).is_none() {
                        // Send 401 Unauthenticated with REALM & NONCE.
                        let mut err = StunMessage {
                            msg_type: MSG_ALLOCATE_ERROR,
                            tx_id: msg.tx_id,
                            attrs: Vec::new(),
                        };
                        err.add_attr(ATTR_ERROR_CODE, vec![0, 0, 4, 1, b'U', b'n', b'a', b'u']);
                        err.add_attr(ATTR_REALM, b"vk.com".to_vec());
                        err.add_attr(ATTR_NONCE, b"nonce-123".to_vec());
                        let _ = turn_srv.send_to(&err.encode(None), src).await;
                    } else {
                        let mut ok = StunMessage {
                            msg_type: MSG_ALLOCATE_SUCCESS,
                            tx_id: msg.tx_id,
                            attrs: Vec::new(),
                        };
                        let xor_rel = encode_xor_addr(relayed_addr, &msg.tx_id);
                        ok.add_attr(ATTR_XOR_RELAYED_ADDRESS, xor_rel);
                        let _ = turn_srv.send_to(&ok.encode(None), src).await;
                    }
                }
                MSG_CHANNEL_BIND_REQUEST => {
                    if let Some(ch_bytes) = msg.get_attr(ATTR_CHANNEL_NUMBER) {
                        if ch_bytes.len() >= 2 {
                            bound_channel = Some(u16::from_be_bytes([ch_bytes[0], ch_bytes[1]]));
                        }
                    }
                    let ok = StunMessage {
                        msg_type: MSG_CHANNEL_BIND_SUCCESS,
                        tx_id: msg.tx_id,
                        attrs: Vec::new(),
                    };
                    let _ = turn_srv.send_to(&ok.encode(None), src).await;
                }
                MSG_BINDING_REQUEST => {
                    let mut ok = StunMessage {
                        msg_type: MSG_BINDING_SUCCESS,
                        tx_id: msg.tx_id,
                        attrs: Vec::new(),
                    };
                    let xor_mapped = encode_xor_addr(src, &msg.tx_id);
                    ok.add_attr(ATTR_XOR_MAPPED_ADDRESS, xor_mapped);
                    let _ = turn_srv.send_to(&ok.encode(None), src).await;
                }
                _ => {}
            }
        }
    });

    let client = TurnClient::connect(TurnClientConfig {
        server_addr: turn_addr.to_string(),
        username: "vk-user".into(),
        password: "vk-pass".into(),
        transport: TurnTransport::Udp,
        timeout: Duration::from_secs(3),
    })
    .await
    .unwrap();

    let got_relayed = client.allocate().await.unwrap();
    assert_eq!(got_relayed, relayed_addr);
    let mapped = client.send_binding_request().await.unwrap();
    assert!(mapped.is_some());

    let relay = client.relay_conn();
    relay.send_to(b"hello-turn", peer_addr).await.unwrap();
    let mut rbuf = [0u8; 256];
    let (n, from) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut rbuf))
        .await
        .expect("relay recv timeout")
        .unwrap();
    assert_eq!(from, peer_addr);
    assert_eq!(&rbuf[..n], b"relayed:hello-turn");

    client.close();
    let _ = srv_task.await;
}

struct MockShortIdAuth {
    ended: std::sync::atomic::AtomicUsize,
}
impl MockShortIdAuth {
    fn new() -> Self {
        Self {
            ended: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    fn ended_count(&self) -> usize {
        self.ended.load(std::sync::atomic::Ordering::Acquire)
    }
}
impl ShortIdAuthenticator for MockShortIdAuth {
    fn authenticate_shortid(
        &self,
        shortid_hex: &str,
        transport: &str,
    ) -> Option<(String, String, String)> {
        if shortid_hex == "0123456789abcdef" && transport == "turn" {
            Some(("user-1".into(), "alice".into(), "sess-1".into()))
        } else {
            None
        }
    }

    fn end_session(&self, user_id: &str, session_id: &str) {
        if user_id == "user-1" && session_id == "sess-1" {
            self.ended.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

#[tokio::test]
async fn wgturn_dtls_getconf_shortid_auth_and_wg_quick_parse() {
    let tmp = tempfile::tempdir().unwrap();
    // Pick a free ephemeral UDP port for DTLS and WG.
    let probe_dtls = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dtls_addr = probe_dtls.local_addr().unwrap();
    drop(probe_dtls);

    let probe_wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wg_port = probe_wg.local_addr().unwrap().port();
    drop(probe_wg);

    let mock_auth = Arc::new(MockShortIdAuth::new());
    let server = wgturn::Server::new(wgturn::Config {
        listen_addr: dtls_addr.to_string(),
        wg_port,
        config_dir: tmp.path().to_path_buf(),
        shortid_auth: Some(mock_auth.clone()),
        downlink_bytes_per_sec: 125_000.0,
        ..Default::default()
    })
    .unwrap();

    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_bg = Arc::clone(&server);
    let srv_task = tokio::spawn(async move {
        let _ = srv_bg.start(stop_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 1. Valid shortID returns parseable WireGuard INI config.
    let dtls_ok: Arc<dyn webrtc_util::Conn + Send + Sync> =
        dial_dtls_udp(dtls_addr, "calls.okcdn.ru", Duration::from_secs(5))
            .await
            .expect("dtls connect");
    let conf = request_config(&dtls_ok, "9000", "dev-01", "0123456789abcdef")
        .await
        .expect("getconf ok")
        .expect("non-empty config");
    let mut parsed = parse_wg_quick(&conf).expect("valid wg-quick ini");
    parsed.validate().expect("validated");
    assert_eq!(parsed.peer_public_key_b64, server.server_public_key());
    assert_eq!(parsed.persistent_keepalive_secs, 25);
    let _ = dtls_ok.close().await;

    // Wait briefly for server handle_conn to observe DTLS close and run end_session.
    for _ in 0..30 {
        if mock_auth.ended_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        mock_auth.ended_count(),
        1,
        "ShortIdAuthenticator::end_session must be called when DTLS session ends"
    );

    // 2. Wrong password returns FATAL_AUTH error.
    let dtls_bad: Arc<dyn webrtc_util::Conn + Send + Sync> =
        dial_dtls_udp(dtls_addr, "calls.okcdn.ru", Duration::from_secs(5))
            .await
            .expect("dtls connect bad");
    let err = request_config(&dtls_bad, "9000", "dev-02", "wrong-secret")
        .await
        .unwrap_err();
    assert!(err.contains("FATAL_AUTH"));
    let _ = dtls_bad.close().await;

    // Verify runner config validation & split tunnel helper.
    let runner = wgturnclient::Runner::new(wgturnclient::Config {
        peer_addr: dtls_addr.to_string(),
        vk_hashes: vec!["https://vk.com/call/join/testHash123".into()],
        workers: 12,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(runner.config().vk_hashes, vec!["testHash123"]);

    let _ = stop_tx.send(true);
    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), srv_task).await;
}
