//! Live multi-transport integration tests for `tamizdat-client`:
//! - `fragpoc`: `build_transport_dialer(FragPoc)` + `serve_socks5` -> live `fragpoc::Server` (secure AEAD) -> TCP echo
//! - `vkturn`: `build_transport_dialer(VkTurn, direct=true)` + `serve_socks5` -> live `vkturn::Server` (KCP) -> TCP echo
//! - `vksnative`: `build_transport_dialer(VksNative)` + `serve_socks5` -> live `vks::native_listen` (builtin) + pre-TLS auth + TLS 1.3 + `tamizdat-h2` -> TCP echo
//! - `vks`: `build_transport_dialer(Vks)` -> live `vks::server::run_server` (builtin) -> TCP echo
//! - `tamizdat_client_factory`: verifies `tamizdat-routing` outbound chaining factory integration

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tamizdat_auth::{
    derive_server_psk, generate_keypair, verify_session_id_exact, SessionId, VERSION_V2,
};
use tamizdat_client::{
    build_transport_dialer, serve_socks5, tamizdat_client_factory, ClientConfig,
    FragpocTransportConfig, Socks5Config, TransportConfig, TransportMode, VkTurnTransportConfig,
    VksTransportConfig,
};
use tamizdat_core::configurl;
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream, ShortIdAuthenticator};
use tamizdat_h2::{server as h2_server, H2StreamConn, H2TunnelError};
use tamizdat_tlshand::{
    extract_session_id, extract_x25519_from_key_share, parse_record_header, TLS_RECORD_HEADER_LEN,
};
use tamizdat_transports::fragpoc::{Server as FragpocServer, ServerConfig as FragpocServerConfig};
use tamizdat_transports::vkturn::{
    KcpListener, Server as VkTurnServer, ServerConfig as VkTurnServerConfig,
};
use tamizdat_vks::nativeconn::{native_listen, shutdown_native_sessions};
use tamizdat_vks::olc::engine::builtin::clear_loopback_room;
use tamizdat_vks::server::{run_server as run_vks_server, ServerHooks as VksServerHooks};
use tamizdat_vks::VksConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

/// Local TCP echo server returning `(addr, task_handle)`.
async fn spawn_echo_target() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

/// Performs a SOCKS5 NO-AUTH TCP CONNECT to `target` via `proxy_addr` and checks echo.
async fn socks5_roundtrip_echo(proxy_addr: SocketAddr, target: SocketAddr, payload: &[u8]) {
    let mut s = TcpStream::connect(proxy_addr)
        .await
        .expect("connect socks5");
    // Greeting: VER=5, NMETHODS=1, NOAUTH=0
    s.write_all(&[0x05, 0x01, 0x00]).await.expect("greeting");
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).await.expect("greeting resp");
    assert_eq!(resp, [0x05, 0x00]);

    // CONNECT to IPv4 target
    let SocketAddr::V4(v4) = target else {
        panic!("expected IPv4 target");
    };
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).await.expect("connect req");

    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.expect("connect rep");
    assert_eq!(rep[0], 0x05);
    assert_eq!(rep[1], 0x00, "SOCKS5 CONNECT failed: rep={rep:?}");

    s.write_all(payload).await.expect("write payload");
    s.flush().await.expect("flush payload");
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .expect("read echoed");
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn fragpoc_live_loopback_via_build_transport_dialer_and_socks5() {
    let (echo_addr, echo_task) = spawn_echo_target().await;
    let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    let fp_listener = TcpListener::bind("127.0.0.1:0").await.expect("fp bind");
    let fp_addr = fp_listener.local_addr().expect("fp addr");

    let handler = Arc::new(move |mut stream, dest: String, _sid| {
        Box::pin(async move {
            if let Ok(mut target) = TcpStream::connect(&dest).await {
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
            }
        }) as Pin<Box<dyn std::future::Future<Output = ()> + Send>>
    });
    let server = FragpocServer::new(FragpocServerConfig {
        short_id,
        authorize: None,
        handler,
        max_payload: 480,
        session_ttl: Duration::from_secs(30),
        session_reap_interval: Duration::from_secs(5),
        down_read_timeout: Duration::from_secs(2),
        operation_timeout: Duration::from_secs(10),
        destination_limit: 4096,
        port_hint_handler: None,
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_ref = Arc::clone(&server);
    let srv_task = tokio::spawn(async move {
        let _ = srv_ref.serve(fp_listener, stop_rx).await;
    });

    let dialer = build_transport_dialer(TransportConfig {
        mode: TransportMode::FragPoc,
        fragpoc: FragpocTransportConfig {
            server_addr: fp_addr.to_string(),
            short_id,
            secure: true,
            max_payload: 480,
            workers: 16,
            ..FragpocTransportConfig::default()
        },
        ..TransportConfig::default()
    })
    .expect("build fragpoc dialer");
    assert_eq!(dialer.mode(), TransportMode::FragPoc);

    let socks_ln = TcpListener::bind("127.0.0.1:0").await.expect("socks bind");
    let socks_addr = socks_ln.local_addr().expect("socks addr");
    let socks_task = tokio::spawn(serve_socks5(
        socks_ln,
        dialer.clone() as Arc<dyn AsyncDialer>,
        Socks5Config::default(),
    ));

    socks5_roundtrip_echo(
        socks_addr,
        echo_addr,
        b"fragpoc-secure-aead-socks5-roundtrip!",
    )
    .await;

    socks_task.abort();
    dialer.close();
    let _ = stop_tx.send(true);
    server.close();
    srv_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn vkturn_direct_live_loopback_via_build_transport_dialer_and_socks5() {
    let (echo_addr, echo_task) = spawn_echo_target().await;
    let short_id = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02];

    let kcp_ln = KcpListener::bind("127.0.0.1:0").await.expect("kcp bind");
    let kcp_addr = kcp_ln.local_addr();

    let handler = Arc::new(move |mut stream, dest: String, _sid| {
        Box::pin(async move {
            if let Ok(mut target) = TcpStream::connect(&dest).await {
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
            }
        }) as Pin<Box<dyn std::future::Future<Output = ()> + Send>>
    });
    let server = VkTurnServer::new(VkTurnServerConfig {
        short_id,
        authorize: None,
        handler,
        max_frame_payload: 1150,
        handshake_timeout: Duration::from_secs(10),
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_ref = Arc::clone(&server);
    let srv_task = tokio::spawn(async move {
        let _ = srv_ref.serve_listener(kcp_ln, stop_rx).await;
    });

    let dialer = build_transport_dialer(TransportConfig {
        mode: TransportMode::VkTurn,
        vkturn: VkTurnTransportConfig {
            server_addr: kcp_addr.to_string(),
            short_id,
            direct: true,
            workers: 2,
            max_frame_payload: 1150,
            connect_timeout: Duration::from_secs(10),
            ..VkTurnTransportConfig::default()
        },
        ..TransportConfig::default()
    })
    .expect("build vkturn dialer");
    assert_eq!(dialer.mode(), TransportMode::VkTurn);

    let socks_ln = TcpListener::bind("127.0.0.1:0").await.expect("socks bind");
    let socks_addr = socks_ln.local_addr().expect("socks addr");
    let socks_task = tokio::spawn(serve_socks5(
        socks_ln,
        dialer.clone() as Arc<dyn AsyncDialer>,
        Socks5Config::default(),
    ));

    socks5_roundtrip_echo(socks_addr, echo_addr, b"vkturn-direct-kcp-mux-socks5-ok!").await;

    socks_task.abort();
    dialer.close();
    let _ = stop_tx.send(true);
    srv_task.abort();
    echo_task.abort();
}

/// Replays peeked ClientHello bytes into `tokio-rustls` over any `AsyncStream` (used for `vksnative` test).
struct GenericPrefixStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for GenericPrefixStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let n = buf.remaining().min(this.prefix.len() - this.offset);
            buf.put_slice(&this.prefix[this.offset..this.offset + n]);
            this.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GenericPrefixStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn vksnative_builtin_live_loopback_via_build_transport_dialer_and_socks5() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let room = "client-multi-transport-vksnative-room";
    clear_loopback_room(room);
    shutdown_native_sessions();

    let (echo_addr, echo_task) = spawn_echo_target().await;
    let kp = generate_keypair();
    let (server_priv, server_pub) = (kp.private, kp.public);
    let short_id = [0x2f, 0x48, 0x0f, 0x0e, 0xd2, 0x83, 0xd4, 0xab];
    let short_id_hex = hex::encode(short_id);

    let cert = generate_simple_self_signed(vec!["yandex.ru".into()]).expect("cert");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls13")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .expect("single cert");
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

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
    .expect("native_listen");

    let srv_task = tokio::spawn(async move {
        if let Ok(mut dc_conn) = listener.accept().await {
            let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
            dc_conn.read_exact(&mut hdr).await.expect("tls hdr");
            let (_, rec_len) = parse_record_header(&hdr).expect("parse hdr");
            let mut record = vec![0u8; TLS_RECORD_HEADER_LEN + rec_len];
            record[..TLS_RECORD_HEADER_LEN].copy_from_slice(&hdr);
            dc_conn
                .read_exact(&mut record[TLS_RECORD_HEADER_LEN..])
                .await
                .expect("tls body");

            let eph_pub = extract_x25519_from_key_share(&record).expect("key share");
            let raw_sid = extract_session_id(&record).expect("session id");
            let sid = SessionId::from_wire(&raw_sid).expect("wire sid");
            let psk = derive_server_psk(&server_priv, &eph_pub, &short_id).expect("psk");
            assert!(verify_session_id_exact(
                &sid, &psk, &eph_pub, &short_id, VERSION_V2
            ));

            let prefixed = GenericPrefixStream {
                prefix: record,
                offset: 0,
                inner: dc_conn,
            };
            let tls = acceptor.accept(prefixed).await.expect("tls accept");
            let _ = h2_server::serve(tls, move |req, mut respond| async move {
                let target_addr = req
                    .uri()
                    .authority()
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                let send = respond
                    .send_response(h2_server::connect_ok_response(), false)
                    .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                let mut h2_stream = H2StreamConn::new(req.into_body(), send);
                tokio::spawn(async move {
                    if let Ok(mut upstream) = TcpStream::connect(&target_addr).await {
                        let _ = tokio::io::copy_bidirectional(&mut h2_stream, &mut upstream).await;
                    }
                });
                Ok(())
            })
            .await;
        }
        listener.close();
    });

    let dialer = build_transport_dialer(TransportConfig {
        mode: TransportMode::VksNative,
        h2: ClientConfig {
            public_key: server_pub,
            master_short_id: short_id,
            server_name: "yandex.ru".into(),
            primary_sni: "yandex.ru".into(),
            tcp_fragmentation: false,
            record_fragmentation: false,
            cover_traffic_enabled: false,
            bundle_enabled: false,
            disable_default_security: true,
            enable_background_tasks: false,
            ..ClientConfig::default()
        },
        vks: VksTransportConfig {
            spec: format!("builtin:{room}"),
            short_id_hex,
            transport_override: "datachannel".into(),
            ..VksTransportConfig::default()
        },
        ..TransportConfig::default()
    })
    .expect("build vksnative dialer");
    assert_eq!(dialer.mode(), TransportMode::VksNative);

    let socks_ln = TcpListener::bind("127.0.0.1:0").await.expect("socks bind");
    let socks_addr = socks_ln.local_addr().expect("socks addr");
    let socks_task = tokio::spawn(serve_socks5(
        socks_ln,
        dialer.clone() as Arc<dyn AsyncDialer>,
        Socks5Config::default(),
    ));

    socks5_roundtrip_echo(
        socks_addr,
        echo_addr,
        b"vksnative-tls13-h2-over-builtin-dc-ok!",
    )
    .await;

    socks_task.abort();
    dialer.close();
    let _ = stop_tx.send(true);
    srv_task.abort();
    echo_task.abort();
    shutdown_native_sessions();
    clear_loopback_room(room);
}

struct StaticShortIdAuth {
    allowed: String,
}

impl ShortIdAuthenticator for StaticShortIdAuth {
    fn authenticate_shortid(
        &self,
        shortid_hex: &str,
        _transport: &str,
    ) -> Option<(String, String, String)> {
        (shortid_hex == self.allowed).then(|| ("u1".into(), "test".into(), "s1".into()))
    }
    fn end_session(&self, _user_id: &str, _session_id: &str) {}
}

struct DirectDialer;

#[async_trait::async_trait]
impl AsyncDialer for DirectDialer {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        Ok(Box::new(TcpStream::connect(addr).await?))
    }
    async fn dial_udp(&self, _addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "tcp only"))
    }
}

#[tokio::test]
async fn vks_olc_builtin_live_loopback_via_build_transport_dialer() {
    let room = "client-multi-transport-vks-olc-room";
    clear_loopback_room(room);
    let (echo_addr, echo_task) = spawn_echo_target().await;

    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let short_id_hex = "2f480f0ed283d4ab";
    let (stop_tx, stop_rx) = watch::channel(false);

    let hooks = VksServerHooks::from_traits(
        Arc::new(StaticShortIdAuth {
            allowed: short_id_hex.into(),
        }),
        Arc::new(DirectDialer),
        None,
    );
    let srv_cfg = VksConfig {
        provider: "builtin".into(),
        room_url: room.into(),
        transport: "datachannel".into(),
        key_hex: key_hex.into(),
        ..Default::default()
    };
    let srv_task = tokio::spawn(async move { run_vks_server(srv_cfg, hooks, stop_rx).await });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let dialer = build_transport_dialer(TransportConfig {
        mode: TransportMode::Vks,
        vks: VksTransportConfig {
            spec: format!("builtin:{room}"),
            short_id_hex: short_id_hex.into(),
            key_hex: key_hex.into(),
            transport_override: "datachannel".into(),
            ..VksTransportConfig::default()
        },
        ..TransportConfig::default()
    })
    .expect("build vks dialer");
    assert_eq!(dialer.mode(), TransportMode::Vks);

    let mut conn = tokio::time::timeout(
        Duration::from_secs(10),
        dialer.dial_tcp(&echo_addr.to_string()),
    )
    .await
    .expect("vks dial timeout")
    .expect("vks dial_tcp");

    let msg = b"vks-olc-builtin-asyncdialer-bridge-ok!";
    conn.write_all(msg).await.expect("write");
    let mut got = vec![0u8; msg.len()];
    conn.read_exact(&mut got).await.expect("read");
    assert_eq!(&got, msg);

    drop(conn);
    dialer.close();
    let _ = stop_tx.send(true);
    srv_task.abort();
    echo_task.abort();
    clear_loopback_room(room);
}

#[tokio::test]
async fn tamizdat_routing_client_factory_constructs_client() {
    let server_pub = generate_keypair().public;
    let uri = format!(
        "tamizdat://d1b122782219759f@127.0.0.1:8443?pbk={}&sni=yandex.ru,vk.com&fp=chrome",
        hex::encode(server_pub)
    );
    let parsed = configurl::parse(&uri).expect("parse uri");
    let factory = tamizdat_client_factory();
    let client = factory(parsed).expect("factory builds TamizdatClient");
    assert_eq!(client.rtt_probe_snapshot().last_ms, -1);
    client.close().await.expect("close");
    let _ = Bytes::new();
}
