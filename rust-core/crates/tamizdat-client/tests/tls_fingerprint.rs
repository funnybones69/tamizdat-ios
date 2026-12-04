//! Browser TLS 1.3 ClientHello JA3/JA4 mimicry & mobile H2/ClientConfig knob tests.
//!
//! Verifies:
//! 1. Raw wire ClientHello bytes for `Chrome`, `Safari`, `IOS`, `Firefox`, `Edge`:
//!    - RFC 8701 GREASE present & pairwise-distinct on Chrome/Safari/IOS/Edge, absent on Firefox.
//!    - Authentic browser cipher suites, supported_groups, signature_algorithms, ALPN (`h2`, `http/1.1`),
//!      safe extension sets (no unsolicited `compress_certificate`), and 517-byte RFC 7685 padding.
//!    - Per-handshake extension shuffling on Chrome & Edge; canonical order on Safari/IOS/Firefox.
//!    - Tamizdat v2 `session_id` HMAC & `tamizdat-tlshand` X25519 `key_share` extraction pass.
//! 2. Live TLS 1.3 + H2 CONNECT TCP echo roundtrip for all 5 browser profiles against:
//!    - Rust `rustls` + `tamizdat-tlshand` + `tamizdat-h2` server (with `H2ClientConfig::low_memory()`
//!      and `tcp_keepalive = Some(5 min)`).
//!    - Live Go reference `C:\tmp\tamizdat-go-ref\tamizdat-server.exe` (when present on host).
//! 3. Mobile `ClientConfig` knobs (`h2_config`, `tcp_keepalive`, `strict_single_h2`, `disable_rtt_probe`).

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tamizdat_auth::{
    derive_server_psk, generate_keypair, verify_session_id_exact, SessionId, VERSION_V2,
};
use tamizdat_client::dial::build_tls_client_config;
use tamizdat_client::{
    dial_authenticated_with_options, Client, ClientConfig, DialOptions, H2Transport,
    ServerIdentity, SessionIdCache,
};
use tamizdat_core::bundle::ConfigBundle;
use tamizdat_core::dpi::fingerprint::FingerprintId;
use tamizdat_h2::client::{H2Client, H2ClientConfig};
use tamizdat_h2::{server, ConnectRequest, H2StreamConn, H2TunnelError};
use tamizdat_tlshand::{
    extract_session_id, extract_sni, extract_x25519_from_key_share, parse_record_header,
    TLS_RECORD_HEADER_LEN,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SCT: u16 = 0x0012;
const EXT_PADDING: u16 = 0x0015;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

#[derive(Debug)]
struct ParsedClientHello {
    record_len: usize,
    handshake_len: usize,
    session_id: Vec<u8>,
    cipher_suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
    supported_groups: Vec<u16>,
    supported_versions: Vec<u16>,
    signature_algorithms: Vec<u16>,
    key_shares: Vec<(u16, Vec<u8>)>,
    alpn: Vec<String>,
}

fn parse_client_hello_record(rec: &[u8]) -> ParsedClientHello {
    assert!(rec.len() >= 9, "record too short: {}", rec.len());
    assert_eq!(rec[0], 0x16, "expected Handshake record (0x16)");
    let rec_payload_len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
    assert_eq!(rec.len(), 5 + rec_payload_len, "single TLS record expected");
    let hs = &rec[5..];
    assert_eq!(hs[0], 0x01, "expected ClientHello (0x01)");
    let hs_body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    assert_eq!(hs.len(), 4 + hs_body_len);
    let body = &hs[4..];

    assert_eq!(&body[0..2], &[0x03, 0x03], "legacy_version must be 0x0303");
    let mut pos = 34; // version(2) + random(32)
    let sid_len = body[pos] as usize;
    pos += 1;
    let session_id = body[pos..pos + sid_len].to_vec();
    pos += sid_len;

    let cs_bytes = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    assert_eq!(cs_bytes % 2, 0);
    let mut cipher_suites = Vec::with_capacity(cs_bytes / 2);
    for &[hi, lo] in body[pos..pos + cs_bytes].as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes([hi, lo]));
    }
    pos += cs_bytes;

    let comp_len = body[pos] as usize;
    pos += 1;
    assert_eq!(&body[pos..pos + comp_len], &[0x00]);
    pos += comp_len;

    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    assert_eq!(pos + ext_total, body.len());

    let mut exts_raw = &body[pos..pos + ext_total];
    let mut extensions = Vec::new();
    let mut supported_groups = Vec::new();
    let mut supported_versions = Vec::new();
    let mut signature_algorithms = Vec::new();
    let mut key_shares = Vec::new();
    let mut alpn = Vec::new();

    while !exts_raw.is_empty() {
        let typ = u16::from_be_bytes([exts_raw[0], exts_raw[1]]);
        let len = u16::from_be_bytes([exts_raw[2], exts_raw[3]]) as usize;
        let data = exts_raw[4..4 + len].to_vec();
        exts_raw = &exts_raw[4 + len..];

        match typ {
            EXT_SUPPORTED_GROUPS => {
                let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                for &[hi, lo] in data[2..2 + list_len].as_chunks::<2>().0 {
                    supported_groups.push(u16::from_be_bytes([hi, lo]));
                }
            }
            EXT_SUPPORTED_VERSIONS => {
                let list_len = data[0] as usize;
                for &[hi, lo] in data[1..1 + list_len].as_chunks::<2>().0 {
                    supported_versions.push(u16::from_be_bytes([hi, lo]));
                }
            }
            EXT_SIGNATURE_ALGORITHMS => {
                let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                for &[hi, lo] in data[2..2 + list_len].as_chunks::<2>().0 {
                    signature_algorithms.push(u16::from_be_bytes([hi, lo]));
                }
            }
            EXT_KEY_SHARE => {
                let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                let mut cur = &data[2..2 + list_len];
                while !cur.is_empty() {
                    let g = u16::from_be_bytes([cur[0], cur[1]]);
                    let kl = u16::from_be_bytes([cur[2], cur[3]]) as usize;
                    key_shares.push((g, cur[4..4 + kl].to_vec()));
                    cur = &cur[4 + kl..];
                }
            }
            EXT_ALPN => {
                let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                let mut cur = &data[2..2 + list_len];
                while !cur.is_empty() {
                    let pl = cur[0] as usize;
                    alpn.push(String::from_utf8(cur[1..1 + pl].to_vec()).unwrap());
                    cur = &cur[1 + pl..];
                }
            }
            _ => {}
        }

        extensions.push((typ, data));
    }

    ParsedClientHello {
        record_len: rec.len(),
        handshake_len: hs.len(),
        session_id,
        cipher_suites,
        extensions,
        supported_groups,
        supported_versions,
        signature_algorithms,
        key_shares,
        alpn,
    }
}

fn capture_client_hello(
    fp: Option<FingerprintId>,
    identity: &ServerIdentity,
    sni: &str,
) -> Vec<u8> {
    let cfg = build_tls_client_config(identity, 2, Some([1, 2, 3, 4, 5, 6, 0, 1]), fp).unwrap();
    let server_name = ServerName::try_from(sni.to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), server_name).unwrap();
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    out
}

#[test]
fn all_five_browser_profiles_wire_signatures_and_tamizdat_auth() {
    let kp = generate_keypair();
    let (server_priv, server_pub) = (kp.private, kp.public);
    let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let identity = ServerIdentity {
        server_pub,
        short_id,
    };

    let cases = [
        (FingerprintId::ChromeAuto, true, "chrome"),
        (FingerprintId::Safari160, true, "safari"),
        (FingerprintId::Ios14, true, "ios"),
        (FingerprintId::Firefox120, false, "firefox"),
        (FingerprintId::Edge106, true, "edge"),
    ];

    for (fp, expect_grease, label) in cases {
        let raw = capture_client_hello(Some(fp), &identity, "yandex.ru");
        let ch = parse_client_hello_record(&raw);

        // Realistic browser 517-byte TLS record (512-byte handshake, avoiding 256..=511 F5 gap).
        assert_eq!(
            ch.record_len, 517,
            "{label}: expected 517-byte ClientHello record, got {}",
            ch.record_len
        );
        assert_eq!(
            ch.handshake_len, 512,
            "{label}: expected 512-byte handshake"
        );
        let (last_ext, last_body) = ch.extensions.last().unwrap();
        assert_eq!(
            *last_ext, EXT_PADDING,
            "{label}: last extension must be Padding"
        );
        assert!(
            last_body.iter().all(|&b| b == 0),
            "{label}: padding body must be all zeroes"
        );

        // No unsafe compress_certificate offered when rustls has no decompressors.
        assert!(
            !ch.extensions
                .iter()
                .any(|(t, _)| *t == EXT_COMPRESS_CERTIFICATE),
            "{label}: must not advertise compress_certificate"
        );

        // Core browser extensions present.
        let ext_types: Vec<u16> = ch.extensions.iter().map(|(t, _)| *t).collect();
        for required in [
            EXT_SERVER_NAME,
            EXT_EXTENDED_MASTER_SECRET,
            EXT_RENEGOTIATION_INFO,
            EXT_SUPPORTED_GROUPS,
            EXT_EC_POINT_FORMATS,
            EXT_ALPN,
            EXT_STATUS_REQUEST,
            EXT_SIGNATURE_ALGORITHMS,
            EXT_PSK_MODES,
            EXT_SUPPORTED_VERSIONS,
            EXT_KEY_SHARE,
        ] {
            assert!(
                ext_types.contains(&required),
                "{label}: missing required extension 0x{required:04x}"
            );
        }

        // No duplicate extension types.
        let unique_exts: HashSet<u16> = ext_types.iter().copied().collect();
        assert_eq!(
            unique_exts.len(),
            ext_types.len(),
            "{label}: duplicate extension type"
        );

        // ALPN offers realistic ["h2", "http/1.1"].
        assert_eq!(ch.alpn, vec!["h2", "http/1.1"], "{label}: ALPN mismatch");

        // Tamizdat pre-TLS extraction & v2 HMAC auth verification.
        assert_eq!(extract_sni(&raw).as_deref(), Some("yandex.ru"));
        let eph_pub = extract_x25519_from_key_share(&raw).expect("X25519 key_share extractable");
        let wire_sid = extract_session_id(&raw).expect("session_id extractable");
        assert_eq!(wire_sid, ch.session_id);
        let sid = SessionId::from_wire(&wire_sid).unwrap();
        let psk = derive_server_psk(&server_priv, &eph_pub, &short_id).unwrap();
        assert!(
            verify_session_id_exact(&sid, &psk, &eph_pub, &short_id, VERSION_V2),
            "{label}: Tamizdat v2 SessionID HMAC failed"
        );

        if expect_grease {
            let g_cipher = ch.cipher_suites[0];
            assert!(is_grease(g_cipher), "{label}: first cipher must be GREASE");

            let (g_ext_front, front_body) = &ch.extensions[0];
            assert!(
                is_grease(*g_ext_front),
                "{label}: first extension must be GREASE"
            );
            assert!(
                front_body.is_empty(),
                "{label}: front GREASE ext must have 0-byte body"
            );

            let (g_ext_back, back_body) = &ch.extensions[ch.extensions.len() - 2];
            assert!(
                is_grease(*g_ext_back),
                "{label}: penultimate extension (before Padding) must be GREASE"
            );
            assert_eq!(
                back_body,
                &[0x00],
                "{label}: back GREASE ext must have [0x00] body"
            );

            let g_group = ch.supported_groups[0];
            assert!(
                is_grease(g_group),
                "{label}: first supported_group must be GREASE"
            );
            assert_eq!(
                ch.key_shares[0].0, g_group,
                "{label}: RFC 8701 key_share GREASE must match supported_groups GREASE"
            );
            assert_eq!(ch.key_shares[0].1, vec![0x00]);
            assert_eq!(
                ch.key_shares[1].0, 0x001d,
                "{label}: second key_share must be X25519"
            );
            assert_eq!(ch.key_shares[1].1.len(), 32);

            let g_ver = ch.supported_versions[0];
            assert!(
                is_grease(g_ver),
                "{label}: first supported_version must be GREASE"
            );
            assert_eq!(&ch.supported_versions[1..], &[0x0304, 0x0303]);

            // All 5 GREASE slots pairwise distinct.
            let g_set: HashSet<u16> = [g_cipher, *g_ext_front, *g_ext_back, g_group, g_ver]
                .into_iter()
                .collect();
            assert_eq!(
                g_set.len(),
                5,
                "{label}: GREASE values must be distinct per slot"
            );
        } else {
            // Firefox: ZERO GREASE anywhere.
            assert!(
                !ch.cipher_suites.iter().any(|&c| is_grease(c)),
                "firefox must not emit GREASE cipher"
            );
            assert!(
                !ext_types.iter().any(|&e| is_grease(e)),
                "firefox must not emit GREASE extension"
            );
            assert!(
                !ch.supported_groups.iter().any(|&g| is_grease(g)),
                "firefox must not emit GREASE group"
            );
            assert!(
                !ch.supported_versions.iter().any(|&v| is_grease(v)),
                "firefox must not emit GREASE version"
            );
            assert_eq!(ch.supported_versions, vec![0x0304, 0x0303]);
            assert_eq!(ch.key_shares.len(), 1);
            assert_eq!(ch.key_shares[0].0, 0x001d);
        }

        // Per-browser distinguishing signatures.
        match fp {
            FingerprintId::ChromeAuto => {
                assert_eq!(&ch.cipher_suites[1..4], &[0x1301, 0x1302, 0x1303]);
                assert!(ext_types.contains(&EXT_SESSION_TICKET));
                assert!(ext_types.contains(&EXT_SCT));
            }
            FingerprintId::Safari160 => {
                assert_eq!(&ch.cipher_suites[1..5], &[0x1301, 0x1302, 0x1303, 0xc02c]);
                assert!(
                    !ext_types.contains(&EXT_SESSION_TICKET),
                    "safari omits session_ticket"
                );
                assert!(ext_types.contains(&EXT_SCT));
                assert!(ch.supported_groups.contains(&0x0019)); // secp521r1
            }
            FingerprintId::Ios14 => {
                assert_eq!(&ch.cipher_suites[1..5], &[0x1301, 0x1302, 0x1303, 0xc02c]);
                assert!(ch.cipher_suites.contains(&0xc024)); // iOS CBC-SHA384 legacy suite
                assert!(ext_types.contains(&EXT_SESSION_TICKET));
                assert_eq!(
                    ext_types[1], EXT_RENEGOTIATION_INFO,
                    "iOS starts with renegotiation_info"
                );
            }
            FingerprintId::Firefox120 => {
                assert_eq!(&ch.cipher_suites[0..3], &[0x1301, 0x1303, 0x1302]); // ChaCha20 before AES-256
                assert!(!ext_types.contains(&EXT_SCT), "firefox omits SCT");
                assert!(ch.supported_groups.contains(&0x0100)); // FFDHE2048
                assert!(ch.supported_groups.contains(&0x0101)); // FFDHE3072
            }
            FingerprintId::Edge106 => {
                assert_eq!(&ch.cipher_suites[1..4], &[0x1301, 0x1302, 0x1303]);
                assert!(ch.signature_algorithms.contains(&0x0201)); // RSA_PKCS1_SHA1
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn chrome_and_edge_shuffle_extensions_while_safari_ios_firefox_are_canonical() {
    let server_pub = generate_keypair().public;
    let identity = ServerIdentity {
        server_pub,
        short_id: [0xaa; 8],
    };

    let middle_order = |fp: FingerprintId| -> Vec<u16> {
        let raw = capture_client_hello(Some(fp), &identity, "example.com");
        let ch = parse_client_hello_record(&raw);
        ch.extensions
            .into_iter()
            .map(|(t, _)| t)
            .filter(|&t| !is_grease(t) && t != EXT_PADDING)
            .collect()
    };

    for shuffled_fp in [FingerprintId::ChromeAuto, FingerprintId::Edge106] {
        let mut distinct = HashSet::new();
        let baseline_set: HashSet<u16> = middle_order(shuffled_fp).into_iter().collect();
        for _ in 0..16 {
            let ord = middle_order(shuffled_fp);
            let set: HashSet<u16> = ord.iter().copied().collect();
            assert_eq!(
                set, baseline_set,
                "{shuffled_fp:?}: extension set must stay invariant"
            );
            distinct.insert(ord);
        }
        assert!(
            distinct.len() >= 4,
            "{shuffled_fp:?}: expected shuffled extension order across handshakes, got only {} distinct",
            distinct.len()
        );
    }

    for canonical_fp in [
        FingerprintId::Safari160,
        FingerprintId::Ios14,
        FingerprintId::Firefox120,
    ] {
        let first = middle_order(canonical_fp);
        for _ in 0..6 {
            assert_eq!(
                middle_order(canonical_fp),
                first,
                "{canonical_fp:?}: extension order must remain canonical"
            );
        }
    }
}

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

async fn spawn_rust_tamizdat_server(
    server_priv: [u8; 32],
    expected_short_id: [u8; 8],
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

    let handle = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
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

                let tls = acceptor
                    .accept(PrefixStream {
                        prefix: record,
                        offset: 0,
                        inner: tcp,
                    })
                    .await
                    .unwrap();
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

                let _ = server::serve(tls, move |req, mut respond| async move {
                    if let server::ServerRequest::Tcp { authority } =
                        server::classify_request(&req)?
                    {
                        let send = respond
                            .send_response(server::connect_ok_response(), false)
                            .map_err(|e| H2TunnelError::Stream(e.to_string()))?;
                        let mut conn = H2StreamConn::new(req.into_body(), send);
                        let mut buf = Vec::new();
                        conn.read_to_end(&mut buf).await.unwrap();
                        conn.write_all(format!("rust-srv:{authority}:").as_bytes())
                            .await
                            .unwrap();
                        conn.write_all(&buf).await.unwrap();
                        conn.close_write().unwrap();
                    }
                    Ok(())
                })
                .await;
            });
        }
    });

    (addr, handle)
}

#[tokio::test]
async fn live_handshake_and_h2_connect_against_rust_server_all_profiles() {
    let kp = generate_keypair();
    let (server_priv, server_pub) = (kp.private, kp.public);
    let short_id = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38];
    let (srv_addr, srv_handle) = spawn_rust_tamizdat_server(server_priv, short_id).await;
    let identity = ServerIdentity {
        server_pub,
        short_id,
    };
    let nonce_cache = SessionIdCache::new();

    for fp in [
        FingerprintId::ChromeAuto,
        FingerprintId::Safari160,
        FingerprintId::Ios14,
        FingerprintId::Firefox120,
        FingerprintId::Edge106,
    ] {
        let opts = DialOptions {
            wire_version: 2,
            tcp_fragmentation: true,
            connect_timeout: Duration::from_secs(5),
            bandit: None,
            raw_dialer: None,
            fingerprint: Some(fp),
            tcp_keepalive: Some(Duration::from_secs(5 * 60)),
        };
        let tls_stream = dial_authenticated_with_options(
            &srv_addr.to_string(),
            "yandex.ru",
            &identity,
            &opts,
            &nonce_cache,
        )
        .await
        .unwrap_or_else(|e| panic!("rust server handshake failed for {fp:?}: {e}"));

        let transport = H2Transport::connect_over_with_config(
            tls_stream,
            srv_addr.to_string(),
            "yandex.ru",
            64,
            false,
            Duration::from_secs(2),
            H2ClientConfig::low_memory(),
        )
        .await
        .unwrap();

        let mut stream = transport.open_tcp_stream("echo.test:443").await.unwrap();
        let msg = format!("hello-from-{fp:?}");
        stream.write_all(msg.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        assert_eq!(
            String::from_utf8(resp).unwrap(),
            format!("rust-srv:echo.test:443:{msg}")
        );
    }

    srv_handle.abort();
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn live_handshake_and_h2_connect_against_go_server_all_profiles() {
    let go_server_bin = Path::new(r"C:\tmp\tamizdat-go-ref\tamizdat-server.exe");
    if !go_server_bin.exists() {
        eprintln!(
            "skipping live Go server interop test: {} not found",
            go_server_bin.display()
        );
        return;
    }

    // Reserve free ports for the Go server and its /debug/vars endpoint.
    let go_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let dbg_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let go_addr = format!("127.0.0.1:{go_port}");
    let dbg_addr = format!("127.0.0.1:{dbg_port}");

    let kp = generate_keypair();
    let (server_priv, server_pub) = (kp.private, kp.public);
    let short_id = [0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48];
    let td = tempfile::tempdir().unwrap();
    let cert = generate_simple_self_signed(vec!["yandex.ru".into()]).unwrap();
    let cert_path = td.path().join("cert.pem");
    let key_path = td.path().join("key.pem");
    let priv_path = td.path().join("priv.hex");
    let sid_path = td.path().join("sid.hex");
    let cover_path = td.path().join("cover.json");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    std::fs::write(&priv_path, hex::encode(server_priv)).unwrap();
    std::fs::write(&sid_path, hex::encode(short_id)).unwrap();
    std::fs::write(
        &cover_path,
        r#"{"version":1,"ttl_seconds":600,"sni_pool":[{"sni":"yandex.ru","weight":100}],"min_transports":1,"max_transports":1}"#,
    )
    .unwrap();

    let child = Command::new(go_server_bin)
        .args([
            "-listen",
            &go_addr,
            "-cert",
            cert_path.to_str().unwrap(),
            "-key",
            key_path.to_str().unwrap(),
            "-privkey-file",
            priv_path.to_str().unwrap(),
            "-shortid-file",
            sid_path.to_str().unwrap(),
            "-domain",
            "yandex.ru",
            "-masq-pool",
            "yandex.ru=yandex.ru:443",
            "-cover-config",
            cover_path.to_str().unwrap(),
            "-server-db",
            "",
            "-no-geodata-update",
            "-disable-cert-padding",
            "-debug",
            "-debug-listen",
            &dbg_addr,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn Go tamizdat-server.exe");
    let _guard = ChildGuard(child);

    // Wait for Go server debug endpoint to come up (avoids burning an auth_fail
    // counter by probing the TLS port with a bare TCP connect).
    let mut ready = false;
    for _ in 0..50 {
        if TcpStream::connect(&dbg_addr).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        ready,
        "Go tamizdat-server.exe did not start listening on {go_addr} / {dbg_addr}"
    );

    let identity = ServerIdentity {
        server_pub,
        short_id,
    };
    let nonce_cache = SessionIdCache::new();

    for fp in [
        FingerprintId::ChromeAuto,
        FingerprintId::Safari160,
        FingerprintId::Ios14,
        FingerprintId::Firefox120,
        FingerprintId::Edge106,
    ] {
        let opts = DialOptions {
            wire_version: 2,
            tcp_fragmentation: false,
            connect_timeout: Duration::from_secs(5),
            bandit: None,
            raw_dialer: None,
            fingerprint: Some(fp),
            tcp_keepalive: Some(Duration::from_secs(5 * 60)),
        };
        let tls_stream =
            dial_authenticated_with_options(&go_addr, "yandex.ru", &identity, &opts, &nonce_cache)
                .await
                .unwrap_or_else(|e| panic!("Go server TLS handshake failed for {fp:?}: {e}"));

        let h2_client = H2Client::connect_with_config(tls_stream, H2ClientConfig::low_memory())
            .await
            .unwrap_or_else(|e| panic!("Go server H2 handshake failed for {fp:?}: {e}"));

        // Full HTTP/2 CONNECT roundtrip against Go's built-in authenticated
        // `tamizdat-config.invalid:443` endpoint (not blocked by CRIT-0 SSRF guard).
        let connected = h2_client
            .open_connect(&go_addr, ConnectRequest::tcp(tamizdat_h2::CONFIG_AUTHORITY))
            .await
            .unwrap_or_else(|e| panic!("Go server H2 CONNECT failed for {fp:?}: {e}"));
        let mut conn = connected.into_stream_conn();
        let mut got = Vec::new();
        conn.read_to_end(&mut got).await.unwrap();
        let _ = conn.close_write();
        let bundle: ConfigBundle = serde_json::from_slice(&got).unwrap_or_else(|e| {
            panic!(
                "Go server H2 CONNECT response not valid ConfigBundle JSON for {fp:?}: {e} (raw={:?})",
                String::from_utf8_lossy(&got)
            )
        });
        assert_eq!(bundle.version, 1, "{fp:?}: unexpected bundle version");
        assert_eq!(
            bundle
                .sni_pool
                .as_ref()
                .and_then(|p| p.first())
                .map(|e| e.sni.as_str()),
            Some("yandex.ru"),
            "{fp:?}: unexpected bundle sni_pool"
        );
    }

    // Verify Go server's /debug/vars recorded 5 authenticated handshakes and 0 auth failures.
    let mut dbg_conn = TcpStream::connect(&dbg_addr).await.unwrap();
    dbg_conn
        .write_all(b"GET /debug/vars HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut raw_vars = Vec::new();
    dbg_conn.read_to_end(&mut raw_vars).await.unwrap();
    let text = String::from_utf8_lossy(&raw_vars);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .expect("HTTP response body from Go /debug/vars");
    let vars: serde_json::Value = serde_json::from_str(body).unwrap();
    let auth_ok = vars
        .get("tamizdat.connect.auth_ok")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let auth_fail = vars
        .get("tamizdat.connect.auth_fail")
        .and_then(|v| v.as_u64())
        .unwrap_or(999);
    assert!(
        auth_ok >= 5 && auth_fail == 0,
        "Go /debug/vars mismatch: auth_ok={auth_ok}, auth_fail={auth_fail}"
    );
}

#[tokio::test]
async fn mobile_client_config_knobs_strict_single_h2_and_disable_rtt_probe() {
    let desktop = ClientConfig::default();
    assert_eq!(desktop.h2_config, H2ClientConfig::default());
    assert_eq!(desktop.tcp_keepalive, None);
    assert!(!desktop.strict_single_h2);
    assert!(!desktop.disable_rtt_probe);

    let server_pub = generate_keypair().public;
    let mut cfg = ClientConfig {
        server_addr: "127.0.0.1:443".into(),
        server_name: "yandex.ru".into(),
        public_key: server_pub,
        master_short_id: [0x99; 8],
        fingerprint: "ios".into(),
        disable_default_security: true,
        enable_background_tasks: false,
        bundle_enabled: false,
        h2_config: H2ClientConfig::low_memory(),
        tcp_keepalive: Some(Duration::from_secs(5 * 60)),
        strict_single_h2: true,
        disable_rtt_probe: true,
        min_transports: 3,
        max_transports: 6,
        bytes_per_transport_soft_cap: 15_000,
        rotation_overlap_allowance: 2,
        ..ClientConfig::default()
    };
    cfg.apply_defaults();
    assert_eq!(cfg.min_transports, 1);
    assert_eq!(cfg.max_transports, 1);
    assert_eq!(cfg.rotation_overlap_allowance, 0);
    assert_eq!(cfg.bytes_per_transport_soft_cap, 0);
    assert_eq!(cfg.pool_variant, "v1-strict");
    assert_eq!(cfg.h2_config, H2ClientConfig::low_memory());
    assert_eq!(cfg.tcp_keepalive, Some(Duration::from_secs(300)));

    let client = Client::new(cfg).unwrap();
    // Server bundle trying to resize pool to (2, 4) must be ignored under strict_single_h2.
    let bundle = ConfigBundle {
        version: 1,
        ttl_seconds: Some(600),
        min_transports: Some(2),
        max_transports: Some(4),
        ..ConfigBundle::default()
    };
    client.apply_bundle(&bundle);
    assert_eq!(client.pool().bounds(), (1, 1));
    assert_eq!(client.rtt_probe_snapshot().count, 0);
    client.close();
}
