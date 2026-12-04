//! End-to-end live loopback integration test:
//! Real TCP + ClientHello fragmentation + vendored `rustls` `session_id_hook`
//! -> pre-TLS SessionID/key_share verification (`tamizdat-tlshand` + `tamizdat-auth`)
//! -> real `tokio-rustls` TLS 1.3 handshake (`ALPN: h2`)
//! -> `tamizdat-h2::server::serve` (TCP echo + UDP echo + `config/1` bundle push + ETag 304)
//! -> `tamizdat-client::Client` (`AsyncDialer`, `BundleCache`, `ConnPool::resize`, `Notification`).

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tamizdat_auth::{
    derive_server_psk, generate_keypair, verify_session_id_exact, SessionId, VERSION_V2,
};
use tamizdat_client::{Client, ClientConfig};
use tamizdat_core::bundle::{ConfigBundle, NotificationEntry, SniEntry};
use tamizdat_core::AsyncDialer;
use tamizdat_h2::{encode_udp_frame, server, H2StreamConn, H2TunnelError, UdpFrameDecoder};
use tamizdat_tlshand::{
    extract_session_id, extract_sni, extract_x25519_from_key_share, parse_record_header,
    TLS_RECORD_HEADER_LEN,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// Replays the peeked ClientHello bytes into `tokio-rustls` before delegating to TCP.
struct PrefixStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: TcpStream,
}

impl AsyncRead for PrefixStream {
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

impl AsyncWrite for PrefixStream {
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

async fn spawn_mock_tamizdat_server(
    server_priv: [u8; 32],
    expected_short_id: [u8; 8],
    bundle: ConfigBundle,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = generate_simple_self_signed(vec!["yandex.ru".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bundle_wire = Arc::new(bundle.marshal_for_wire().unwrap());
    let bundle_etag = Arc::new(bundle.etag());

    let handle = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let bundle_wire = Arc::clone(&bundle_wire);
            let bundle_etag = Arc::clone(&bundle_etag);
            tokio::spawn(async move {
                // Pre-TLS ClientHello read & SessionID v2 verification.
                let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
                if tcp.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let (_, rec_len) = parse_record_header(&hdr).unwrap();
                let mut record = vec![0u8; TLS_RECORD_HEADER_LEN + rec_len];
                record[..TLS_RECORD_HEADER_LEN].copy_from_slice(&hdr);
                if tcp
                    .read_exact(&mut record[TLS_RECORD_HEADER_LEN..])
                    .await
                    .is_err()
                {
                    return;
                }

                assert_eq!(extract_sni(&record).as_deref(), Some("yandex.ru"));
                let eph_pub = extract_x25519_from_key_share(&record).unwrap();
                let raw_sid = extract_session_id(&record).unwrap();
                let sid = SessionId::from_wire(&raw_sid).unwrap();
                let psk = derive_server_psk(&server_priv, &eph_pub, &expected_short_id).unwrap();
                assert!(verify_session_id_exact(
                    &sid,
                    &psk,
                    &eph_pub,
                    &expected_short_id,
                    VERSION_V2
                ));

                let prefixed = PrefixStream {
                    prefix: record,
                    offset: 0,
                    inner: tcp,
                };
                let tls = acceptor.accept(prefixed).await.unwrap();
                let _ = server::serve(tls, move |req, mut respond| {
                    let bundle_wire = Arc::clone(&bundle_wire);
                    let bundle_etag = Arc::clone(&bundle_etag);
                    async move {
                        match server::classify_request(&req)? {
                            server::ServerRequest::Tcp { authority } => {
                                let send = respond
                                    .send_response(server::connect_ok_response(), false)
                                    .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                let mut conn = H2StreamConn::new(req.into_body(), send);
                                let mut data = Vec::new();
                                conn.read_to_end(&mut data).await.unwrap();
                                conn.write_all(format!("echo:{authority}:").as_bytes())
                                    .await
                                    .unwrap();
                                conn.write_all(&data).await.unwrap();
                                conn.close_write().unwrap();
                            }
                            server::ServerRequest::Udp { .. } => {
                                let mut send = respond
                                    .send_response(server::connect_ok_response(), false)
                                    .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                let mut recv = req.into_body();
                                let mut dec = UdpFrameDecoder::new();
                                if let Some(Ok(chunk)) = recv.data().await {
                                    for frame in dec.push(&chunk)? {
                                        let mut out = b"pong:".to_vec();
                                        out.extend_from_slice(&frame);
                                        send.send_data(encode_udp_frame(&out)?, true)
                                            .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                    }
                                }
                            }
                            server::ServerRequest::ConfigBundle { .. } => {
                                let inm = req
                                    .headers()
                                    .get("if-none-match")
                                    .and_then(|v| v.to_str().ok());
                                if inm == Some(bundle_etag.as_str()) {
                                    respond
                                        .send_response(
                                            server::not_modified_response(Some(&bundle_etag)),
                                            true,
                                        )
                                        .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                } else {
                                    let mut send = respond
                                        .send_response(
                                            server::config_bundle_response(
                                                Some(&bundle_etag),
                                                Some(3600),
                                            ),
                                            false,
                                        )
                                        .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                    send.send_data(Bytes::copy_from_slice(&bundle_wire), true)
                                        .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                                }
                            }
                        }
                        Ok(())
                    }
                })
                .await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn client_live_loopback_tls_h2_tcp_udp_and_bundle_cache() {
    let server_kp = generate_keypair();
    let short_id = *b"loop2026";
    let cache_dir = tempfile::tempdir().unwrap();
    let seen_notif: Arc<Mutex<Option<NotificationEntry>>> = Arc::new(Mutex::new(None));
    let notif_sink = Arc::clone(&seen_notif);

    let bundle = ConfigBundle {
        version: 1,
        ttl_seconds: Some(3600),
        sni_pool: Some(vec![SniEntry {
            sni: "yandex.ru".into(),
            weight: 100,
        }]),
        min_transports: Some(1),
        max_transports: Some(2),
        notification: Some(NotificationEntry {
            code: "admin_broadcast".into(),
            title: "Hello".into(),
            body: "Live test".into(),
            locale: "en".into(),
        }),
        ..Default::default()
    };

    let (addr, srv) = spawn_mock_tamizdat_server(server_kp.private, short_id, bundle).await;

    let cfg = ClientConfig {
        server_addr: addr.to_string(),
        server_name: "yandex.ru".into(),
        primary_sni: "yandex.ru".into(),
        server_names: vec!["yandex.ru".into()],
        public_key: server_kp.public,
        master_short_id: short_id,
        tcp_fragmentation: true,
        record_fragmentation: true,
        cover_traffic_enabled: false,
        bundle_enabled: true,
        bundle_cache_dir: Some(cache_dir.path().to_path_buf()),
        enable_background_tasks: false,
        disable_default_security: true,
        on_notification: Some(Arc::new(move |n| {
            *notif_sink.lock().unwrap() = Some(n);
        })),
        ..ClientConfig::default()
    };

    let client = Client::new(cfg).unwrap();

    // 1. TCP tunnel through real TLS 1.3 (with ClientHello fragmentation!) + H2 CONNECT.
    let mut tcp = client.dial_tcp("target.internal:443").await.unwrap();
    tcp.write_all(b"hello-live-rust").await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut out = Vec::new();
    tcp.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"echo:target.internal:443:hello-live-rust");
    drop(tcp);

    // 2. UDP tunnel through real H2 CONNECT udp/1.
    let udp = client.dial_udp("8.8.8.8:53").await.unwrap();
    udp.send_to(b"query", "8.8.8.8:53".parse().unwrap())
        .await
        .unwrap();
    let mut ubuf = [0u8; 64];
    let (n, _) = udp.recv_from(&mut ubuf).await.unwrap();
    assert_eq!(&ubuf[..n], b"pong:query");
    udp.close().await.unwrap();

    // 3. Explicit bundle fetch -> resizes pool to (1, 2), persists to BundleCache,
    //    and triggers notification callback. Second fetch hits 304 Not Modified cleanly.
    client.fetch_and_apply_bundle().await.unwrap();
    assert_eq!(client.pool().bounds(), (1, 2));
    client.fetch_and_apply_bundle().await.unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    let notif = seen_notif
        .lock()
        .unwrap()
        .clone()
        .expect("notification fired");
    assert_eq!(notif.code, "admin_broadcast");

    client.close();
    srv.abort();
}
