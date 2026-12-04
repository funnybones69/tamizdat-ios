//! OLC wire-protocol parity tests: crypto, handshake, control, smux v1/v2, udpwire,
//! vp8channel (incl. commit `e5ee5c2` wall-clock RTP), OLVC framing, names, mobile FFI,
//! and vendored `webrtc-ice` RFC 5766/4571 TURN-over-TCP framing (`StunTcpConn`).

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tamizdat_vks::mobile::{
    vks_runtime_free, vks_runtime_is_running, vks_runtime_new, vks_runtime_state, vks_string_free,
};
use tamizdat_vks::names;
use tamizdat_vks::olc::control::{run_control, ControlConfig};
use tamizdat_vks::olc::crypto::{CryptoError, KeySet, Role, WIRE_OVERHEAD};
use tamizdat_vks::olc::engine::builtin::open_loopback_session;
use tamizdat_vks::olc::engine::EngineConfig;
use tamizdat_vks::olc::handshake::{client_handshake, server_handshake};
use tamizdat_vks::olc::smux::{SmuxConfig, SmuxFrame, SmuxSession, CMD_PSH, CMD_SYN};
use tamizdat_vks::olc::transport::common::{
    binding_token, decode_frame, encode_ack, encode_data, encode_hello, OlvcDataHeader,
    ROLE_CLIENT, ROLE_SERVER,
};
use tamizdat_vks::olc::transport::vp8channel::{
    build_epoch_header as vp8_hdr, encode_datagram_frame, mark_interframe_if_data,
    parse_epoch_header as vp8_parse_hdr, split_datagram_payload, RtpClock, EPOCH_HDR_LEN,
    VP8_KEEPALIVE,
};
use tamizdat_vks::olc::transport::{TransportConfig, TransportOptions};
use tamizdat_vks::olc::udpwire::{self, Endpoint, Frame, FrameType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

#[test]
fn olc_crypto_roundtrip_replay_and_lane_isolation() {
    let psk = [0x42u8; 32];
    let client = KeySet::new(&psk, Role::Client).expect("client keys");
    let server = KeySet::new(&psk, Role::Server).expect("server keys");

    let sealed = client.seal(b"hello olc", b"data").expect("seal");
    assert_eq!(&sealed[..4], b"OLC2");
    assert_eq!(sealed.len(), WIRE_OVERHEAD + 9);

    // Wrong AAD must fail without poisoning replay window
    assert_eq!(
        server.open(&sealed, b"control"),
        Err(CryptoError::Authentication)
    );
    // Correct AAD succeeds
    let pt = server.open(&sealed, b"data").expect("open");
    assert_eq!(pt, b"hello olc");
    // Exact duplicate rejected as replay
    assert_eq!(
        server.open(&sealed, b"data"),
        Err(CryptoError::ReplayDuplicate)
    );

    // Independent lane replay windows: advancing data by 100 must NOT reject in-flight control frame
    let ctrl_in_flight = client.seal(b"ping", b"control").expect("seal ctrl");
    for _ in 0..80 {
        let d = client.seal(b"bulk", b"data").expect("seal bulk");
        server.open(&d, b"data").expect("open bulk");
    }
    assert_eq!(
        server.open(&ctrl_in_flight, b"control").expect("ctrl ok"),
        b"ping"
    );
}

#[tokio::test]
async fn olc_handshake_and_control_liveness() {
    let (mut c_io, mut s_io) = tokio::io::duplex(16 * 1024);
    let mut claims = HashMap::new();
    claims.insert(
        "shortid".to_owned(),
        Value::String("2f480f0ed283d4ab".to_owned()),
    );

    let srv = tokio::spawn(async move {
        let (hello, sid) = server_handshake(
            &mut s_io,
            |_dev, cl| {
                let got = cl
                    .and_then(|m| m.get("shortid"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if got == "2f480f0ed283d4ab" {
                    Ok("sess-42".to_owned())
                } else {
                    Err("bad shortid".to_owned())
                }
            },
            "00112233",
        )
        .await
        .expect("server handshake");
        assert_eq!(hello.device_id, "dev-1");
        assert_eq!(sid, "sess-42");

        let (stop_tx, stop_rx) = watch::channel(false);
        let _tx = stop_tx;
        let _ = run_control(
            s_io,
            ControlConfig {
                interval: Duration::from_millis(40),
                timeout: Duration::from_secs(2),
                failures: 3,
                ..Default::default()
            },
            stop_rx,
        )
        .await;
    });

    let (sid, peer_id) = client_handshake(&mut c_io, "dev-1", Some(claims))
        .await
        .expect("client handshake");
    assert_eq!(sid, "sess-42");
    assert_eq!(peer_id, "00112233");

    let pongs = Arc::new(AtomicUsize::new(0));
    let pongs_c = Arc::clone(&pongs);
    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_handle = tokio::spawn(async move {
        run_control(
            c_io,
            ControlConfig {
                interval: Duration::from_millis(30),
                timeout: Duration::from_secs(2),
                failures: 3,
                on_pong: Some(Arc::new(move |_h| {
                    pongs_c.fetch_add(1, Ordering::Relaxed);
                })),
                ..Default::default()
            },
            stop_rx,
        )
        .await
    });

    for _ in 0..40 {
        if pongs.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(pongs.load(Ordering::Relaxed) >= 2, "expected >=2 pongs");
    let _ = stop_tx.send(true);
    let _ = ctrl_handle.await;
    srv.abort();
}

#[tokio::test]
async fn smux_wire_header_parity_and_multistream_roundtrip() {
    // Verify exact 8-byte little-endian xtaci/smux v2 frame header encoding
    let f = SmuxFrame {
        ver: 2,
        cmd: CMD_PSH,
        sid: 0x0102_0304,
        data: b"abc".to_vec(),
    };
    let enc = f.encode();
    assert_eq!(
        enc,
        vec![2, CMD_PSH, 3, 0, 0x04, 0x03, 0x02, 0x01, b'a', b'b', b'c']
    );
    let hdr: [u8; 8] = enc[..8].try_into().expect("8");
    assert_eq!(
        SmuxFrame::decode_header(&hdr).expect("dec"),
        (2, CMD_PSH, 3, 0x0102_0304)
    );

    let syn = SmuxFrame {
        ver: 1,
        cmd: CMD_SYN,
        sid: 1,
        data: Vec::new(),
    };
    assert_eq!(syn.encode(), vec![1, 0, 0, 0, 1, 0, 0, 0]);

    // Live bidirectional multi-stream test
    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
    let client = SmuxSession::client(c_io, SmuxConfig::tuned(0));
    let server = Arc::new(SmuxSession::server(s_io, SmuxConfig::tuned(0)));

    let srv_ref = Arc::clone(&server);
    let srv_task = tokio::spawn(async move {
        for _ in 0..2 {
            let mut st = srv_ref.accept_stream().await.expect("accept");
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = st.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    st.write_all(&buf[..n]).await.expect("echo");
                }
            });
        }
    });

    let mut s1 = client.open_stream().await.expect("s1");
    let mut s2 = client.open_stream().await.expect("s2");
    assert_eq!(s1.id(), 1);
    assert_eq!(s2.id(), 3);

    s1.write_all(b"stream-one-payload").await.expect("w1");
    s2.write_all(b"stream-two-payload").await.expect("w2");

    let mut b1 = [0u8; 18];
    let mut b2 = [0u8; 18];
    s1.read_exact(&mut b1).await.expect("r1");
    s2.read_exact(&mut b2).await.expect("r2");
    assert_eq!(&b1, b"stream-one-payload");
    assert_eq!(&b2, b"stream-two-payload");

    client.close();
    server.close();
    let _ = srv_task.await;
}

#[test]
fn udpwire_encodes_and_decodes_all_address_types() {
    for host in ["1.1.1.1", "2001:4860:4860::8888", "dns.yandex.ru"] {
        let f = Frame {
            frame_type: FrameType::Packet,
            flow_id: 99,
            endpoint: Endpoint {
                host: host.to_owned(),
                port: 53,
            },
            payload: b"dns-query".to_vec(),
        };
        let raw = udpwire::encode(&f).expect("encode");
        assert_eq!(&raw[..2], b"OU");
        let dec = udpwire::decode(&raw).expect("decode");
        assert_eq!(dec, f);
    }

    let close = Frame {
        frame_type: FrameType::Close,
        flow_id: 7,
        endpoint: Endpoint::default(),
        payload: Vec::new(),
    };
    let raw = udpwire::encode(&close).expect("encode close");
    assert_eq!(udpwire::decode(&raw).expect("decode close"), close);
}

#[test]
fn vp8channel_wire_interframe_and_wall_clock_rtp_commit_e5ee5c2() {
    let tok = binding_token("chan-1", "room-1");
    let hdr = vp8_hdr(tok, 0x1122_3344, 0x5566_7788);
    assert_eq!(&hdr[..20], &VP8_KEEPALIVE);
    assert_eq!(vp8_parse_hdr(&hdr), Some((tok, 0x1122_3344, 0x5566_7788)));

    // Bare keepalive keeps keyframe tag 0x30; data sample flips bit 0 -> interframe 0x31
    let mut keepalive = hdr.to_vec();
    mark_interframe_if_data(&mut keepalive);
    assert_eq!(keepalive[0] & 0x01, 0);

    let mut data_sample = hdr.to_vec();
    data_sample.extend_from_slice(b"kcp-bytes");
    mark_interframe_if_data(&mut data_sample);
    assert_eq!(data_sample[0] & 0x01, 1);
    assert_eq!(data_sample.len(), EPOCH_HDR_LEN + 9);
    // Receiver ignores bit 0 and still parses epoch header cleanly
    assert_eq!(
        vp8_parse_hdr(&data_sample),
        Some((tok, 0x1122_3344, 0x5566_7788))
    );

    // Datagram framing
    let dg = encode_datagram_frame(tok, 1, 2, b"udp-pkt");
    assert_eq!(
        split_datagram_payload(&dg[EPOCH_HDR_LEN..]),
        Some(&b"udp-pkt"[..])
    );

    // Commit e5ee5c2: RtpClock tracks wall-clock integer ticks without drift and never returns 0 after sample 0
    let mut clock = RtpClock::new();
    let t0 = Instant::now();
    assert_eq!(clock.advance(t0), 0);
    // Same instant still advances by 1 tick so SFU never merges two samples
    assert_eq!(clock.advance(t0), 1);
    // After 100ms elapsed from t0 -> target is 9000 ticks -> advance is 8999
    let adv_100ms = clock.advance(t0 + Duration::from_millis(100));
    assert_eq!(adv_100ms, 8_999);
    assert_eq!(clock.ticks(), 9_000);
    // After a 3s pause -> advances immediately to 270_000 on THIS sample (not one sample late!)
    let adv_3s = clock.advance(t0 + Duration::from_secs(3));
    assert_eq!(adv_3s, 270_000 - 9_000);
    assert_eq!(clock.ticks(), 270_000);
}

#[test]
fn olvc_framing_names_and_mobile_ffi_lifecycle() {
    let payload = b"hello olvc framing";
    let crc = crc32fast::hash(payload);
    let data_f = encode_data(
        &OlvcDataHeader {
            role: ROLE_CLIENT,
            binding: 777,
            seq: 1,
            crc,
            total_len: payload.len() as u32,
            frag_idx: 0,
            frag_total: 1,
        },
        payload,
    );
    let dec = decode_frame(&data_f).expect("decode olvc data");
    assert!(dec.accepted_by(ROLE_CLIENT, 777));
    assert!(!dec.accepted_by(ROLE_SERVER, 777));
    assert_eq!(dec.payload, payload);

    let ack_f = encode_ack(ROLE_SERVER, 777, 1, crc, 0);
    assert_eq!(decode_frame(&ack_f).expect("ack").seq, 1);
    let hello_f = encode_hello(ROLE_CLIENT, 777);
    assert_eq!(decode_frame(&hello_f).expect("hello").binding, 777);

    // Names generator + Mobile FFI lifecycle
    for _ in 0..20 {
        assert!(!names::display_name().trim().is_empty());
    }
    unsafe {
        let rt = vks_runtime_new();
        assert_eq!(vks_runtime_is_running(rt), 0);
        let st_ptr = vks_runtime_state(rt);
        let st = CStr::from_ptr(st_ptr).to_str().expect("utf8");
        assert_eq!(st, "stopped");
        vks_string_free(st_ptr);
        vks_runtime_free(rt);
        let _ = CString::new("ok").expect("cstr");
    }
}

#[tokio::test]
async fn stun_tcp_conn_rfc4571_stun_and_channeldata_framing_roundtrip() {
    use webrtc::ice::stun_tcp_conn::{dial_turn_tcp, padded_wire_len, StunTcpConn};
    use webrtc::util::Conn as _;

    // Helper: builds a minimal valid RFC 5389 STUN Binding Request with 4-byte aligned attrs.
    let make_stun = |attr_len: usize| -> Vec<u8> {
        assert_eq!(attr_len % 4, 0);
        let mut msg = vec![0u8; 20 + attr_len];
        msg[0] = 0x00;
        msg[1] = 0x01; // Binding Request
        msg[2..4].copy_from_slice(&(attr_len as u16).to_be_bytes());
        msg[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // Magic cookie
        for (i, b) in msg[8..20].iter_mut().enumerate() {
            *b = 0xA0 + i as u8;
        }
        for (i, b) in msg[20..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7);
        }
        msg
    };
    let make_channel_data = |chan: u16, payload_len: usize| -> Vec<u8> {
        let mut pkt = Vec::with_capacity(4 + payload_len);
        pkt.extend_from_slice(&chan.to_be_bytes());
        pkt.extend_from_slice(&(payload_len as u16).to_be_bytes());
        for i in 0..payload_len {
            pkt.push((i as u8).wrapping_add(0x30));
        }
        pkt
    };

    // 1. Verify exact RFC 5766 §11.5 4-byte padding rule on ChannelData vs STUN.
    assert_eq!(padded_wire_len(&make_stun(0)), 20);
    assert_eq!(padded_wire_len(&make_stun(8)), 28);
    assert_eq!(padded_wire_len(&make_channel_data(0x4000, 1)), 8);
    assert_eq!(padded_wire_len(&make_channel_data(0x4000, 2)), 8);
    assert_eq!(padded_wire_len(&make_channel_data(0x4000, 3)), 8);
    assert_eq!(padded_wire_len(&make_channel_data(0x4000, 4)), 8);
    assert_eq!(padded_wire_len(&make_channel_data(0x4000, 5)), 12);

    // 2. Roundtrip mixed STUN + ChannelData (0, 1, 2, 3, 4, 5, 100 bytes) over tokio::io::duplex.
    let (a_io, b_io) = tokio::io::duplex(16 * 1024);
    let local: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let conn_a = StunTcpConn::new(a_io, local, remote);
    let conn_b = StunTcpConn::new(b_io, remote, local);

    let frames = vec![
        make_stun(0),
        make_channel_data(0x4000, 1),
        make_channel_data(0x4001, 2),
        make_channel_data(0x4002, 3),
        make_channel_data(0x4003, 4),
        make_channel_data(0x4004, 5),
        make_stun(12),
        make_channel_data(0x4005, 100),
        make_channel_data(0x4006, 0),
    ];

    for f in &frames {
        let sent = conn_a.send(f).await.expect("duplex send");
        assert_eq!(sent, f.len());
    }
    let mut rx = vec![0u8; 2048];
    for expected in &frames {
        let (n, peer) = conn_b.recv_from(&mut rx).await.expect("duplex recv_from");
        assert_eq!(peer, local);
        assert_eq!(&rx[..n], expected.as_slice());
    }
    let _ = conn_a.close().await;
    let _ = conn_b.close().await;

    // 3. Roundtrip over live loopback TCP via `dial_turn_tcp`.
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("tcp bind");
    let srv_addr = ln.local_addr().expect("srv addr");
    let srv_task = tokio::spawn(async move {
        let (stream, peer) = ln.accept().await.expect("accept");
        let srv_conn = StunTcpConn::new(stream, srv_addr, peer);
        let mut buf = vec![0u8; 2048];
        for _ in 0..3 {
            let (n, _) = srv_conn.recv_from(&mut buf).await.expect("srv recv");
            srv_conn.send(&buf[..n]).await.expect("srv echo");
        }
    });

    let cli_conn = dial_turn_tcp(srv_addr, Duration::from_secs(3))
        .await
        .expect("dial_turn_tcp");
    let tcp_frames = [
        make_stun(4),
        make_channel_data(0x4010, 3),
        make_channel_data(0x4011, 37),
    ];
    for expected in &tcp_frames {
        cli_conn
            .send_to(expected, srv_addr)
            .await
            .expect("tcp send_to");
        let (n, from) = cli_conn.recv_from(&mut rx).await.expect("tcp recv_from");
        assert_eq!(from, srv_addr);
        assert_eq!(&rx[..n], expected.as_slice());
    }
    let _ = cli_conn.close().await;
    srv_task.await.expect("srv task");
}

#[tokio::test]
async fn ice_gatherer_tcp4_only_skips_udp_turn_and_udp_host_candidates() {
    use webrtc::ice::agent::agent_config::AgentConfig;
    use webrtc::ice::agent::Agent;
    use webrtc::ice::network_type::NetworkType;
    use webrtc::ice::url::Url as IceUrl;

    // Bind a UDP socket (for the UDP TURN URL that MUST be skipped) and a TCP listener
    // (for the TCP TURN URL that MUST be dialed) on loopback.
    let udp_sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp");
    let udp_addr = udp_sock.local_addr().expect("udp addr");
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let udp_hits_task = Arc::clone(&udp_hits);
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while udp_sock.recv_from(&mut buf).await.is_ok() {
            udp_hits_task.fetch_add(1, Ordering::Relaxed);
        }
    });

    let tcp_ln = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let tcp_addr = tcp_ln.local_addr().expect("tcp addr");
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits_task = Arc::clone(&tcp_hits);
    let tcp_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = tcp_ln.accept().await {
            tcp_hits_task.fetch_add(1, Ordering::Relaxed);
            // Close cleanly after observing the TCP TURN dial so gather completes quickly.
            let _ = s.shutdown().await;
        }
    });

    let mut udp_turn =
        IceUrl::parse_url(&format!("turn:{udp_addr}?transport=udp")).expect("parse udp url");
    udp_turn.username = "u".to_owned();
    udp_turn.password = "p".to_owned();

    let mut tcp_turn =
        IceUrl::parse_url(&format!("turn:{tcp_addr}?transport=tcp")).expect("parse tcp url");
    tcp_turn.username = "u".to_owned();
    tcp_turn.password = "p".to_owned();

    let agent = Arc::new(
        Agent::new(AgentConfig {
            network_types: vec![NetworkType::Tcp4],
            urls: vec![udp_turn, tcp_turn],
            ..Default::default()
        })
        .await
        .expect("ice agent"),
    );

    let done = Arc::new(tokio::sync::Notify::new());
    let done_cb = Arc::clone(&done);
    let seen_cands = Arc::new(AtomicUsize::new(0));
    let seen_cb = Arc::clone(&seen_cands);
    agent.on_candidate(Box::new(move |cand| {
        if cand.is_some() {
            seen_cb.fetch_add(1, Ordering::Relaxed);
        } else {
            done_cb.notify_one();
        }
        Box::pin(async {})
    }));

    agent.gather_candidates().expect("gather_candidates");
    tokio::time::timeout(Duration::from_secs(5), done.notified())
        .await
        .expect("Tcp4-only gather must finish quickly without UDP RTO stall");

    assert_eq!(
        udp_hits.load(Ordering::Relaxed),
        0,
        "Tcp4-only gather must NOT send any UDP packets to UDP TURN URL"
    );
    assert_eq!(
        seen_cands.load(Ordering::Relaxed),
        0,
        "Tcp4-only gather must NOT emit UDP host candidates"
    );
    assert_eq!(
        tcp_hits.load(Ordering::Relaxed),
        1,
        "Tcp4-only gather must still dial TCP TURN URL"
    );

    let _ = agent.close().await;
    udp_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn smux_v2_window_flow_control_and_keepalive_timeout_teardown() {
    // 1. Bidirectional transfer 8x larger than max_stream_buffer (16 KiB) proves
    //    reliable CMD_UPD delivery on priority ctrl channel and peer send-window wakeups.
    let small_cfg = SmuxConfig {
        version: 2,
        keepalive_disabled: false,
        keepalive_interval: Duration::from_millis(500),
        keepalive_timeout: Duration::from_secs(5),
        max_frame_size: 4096,
        max_receive_buffer: 64 * 1024,
        max_stream_buffer: 16 * 1024,
    };
    let (c_io, s_io) = tokio::io::duplex(8 * 1024);
    let client = Arc::new(SmuxSession::client(c_io, small_cfg.clone()));
    let server = Arc::new(SmuxSession::server(s_io, small_cfg));

    let total = 128 * 1024usize;
    let payload: Vec<u8> = (0..total).map(|i| ((i * 31) % 251) as u8).collect();
    let expected = payload.clone();

    let srv_ref = Arc::clone(&server);
    let srv_task = tokio::spawn(async move {
        let st = srv_ref.accept_stream().await.expect("accept");
        let (mut r, mut w) = tokio::io::split(st);
        let r_task = tokio::spawn(async move {
            let mut got = vec![0u8; total];
            r.read_exact(&mut got).await.expect("srv read 128k");
            got
        });
        w.write_all(&expected).await.expect("srv write 128k");
        w.flush().await.expect("srv flush");
        let got = r_task.await.expect("r_task");
        assert_eq!(got, expected);
    });

    let c_st = client.open_stream().await.expect("open");
    let (mut cr, mut cw) = tokio::io::split(c_st);
    let payload_w = payload.clone();
    let w_task = tokio::spawn(async move {
        cw.write_all(&payload_w).await.expect("cli write 128k");
        cw.flush().await.expect("cli flush");
    });
    let mut back = vec![0u8; total];
    tokio::time::timeout(Duration::from_secs(5), cr.read_exact(&mut back))
        .await
        .expect("bidirectional >window transfer timed out")
        .expect("cli read 128k");
    w_task.await.expect("w_task");
    assert_eq!(back, payload);
    srv_task.await.expect("srv_task");
    client.close();
    server.close();

    // 2. Keepalive timeout tears down both reader & writer loops and unblocks pending stream reads.
    let (_silent_peer, local_io) = tokio::io::duplex(4096);
    let ka_cfg = SmuxConfig {
        version: 2,
        keepalive_disabled: false,
        keepalive_interval: Duration::from_millis(25),
        keepalive_timeout: Duration::from_millis(80),
        max_frame_size: 4096,
        max_receive_buffer: 64 * 1024,
        max_stream_buffer: 16 * 1024,
    };
    let ka_sess = SmuxSession::client(local_io, ka_cfg);
    let mut ka_stream = ka_sess.open_stream().await.expect("ka open");

    let mut tmp = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_millis(600), ka_stream.read(&mut tmp))
        .await
        .expect("keepalive timeout did not tear down stream read in time");
    assert_eq!(read_res.expect("eof on closed session"), 0);
    assert!(
        ka_sess.is_closed(),
        "session must be marked closed after keepalive timeout"
    );
}

#[tokio::test]
async fn vp8channel_peer_epoch_rebind_updates_kcp_headers() {
    use parking_lot::Mutex;
    use tamizdat_vks::olc::transport::vp8channel::{self, CONTROL_EPOCH_FLAG};

    let room = "vp8-epoch-rebind-test";
    tamizdat_vks::olc::engine::builtin::clear_loopback_room(room);

    let tr = vp8channel::new_transport(TransportConfig {
        provider: "builtin".to_owned(),
        room_url: room.to_owned(),
        channel_id: "chan-vp8-rebind".to_owned(),
        options: TransportOptions::Vp8(vp8channel::Options {
            auto_confirm_targeted: true,
            fps: 60,
            ..Default::default()
        }),
        ..Default::default()
    })
    .await
    .expect("vp8 transport");

    let observer = open_loopback_session(EngineConfig {
        url: room.to_owned(),
        ..Default::default()
    });
    let observed_dsts: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let obs_dsts_cb = Arc::clone(&observed_dsts);
    observer.set_video_sample_handler(Arc::new(move |sample: &[u8]| {
        if let Some((_tok, _src, dst)) = vp8_parse_hdr(sample) {
            obs_dsts_cb.lock().push(dst);
        }
    }));

    tr.connect().await.expect("tr connect");
    observer.connect().await.expect("obs connect");

    let tok = binding_token("chan-vp8-rebind", room);
    let local_ep = u32::from_str_radix(&tr.local_peer_id(), 16).expect("local_ep");
    let server_ep_1: u32 = 0x1111_0001;
    let server_ep_2: u32 = 0x2222_0002;

    // 1. First targeted frame binds client to server_ep_1
    let mut f1 = vp8_hdr(tok, server_ep_1, local_ep).to_vec();
    f1.extend_from_slice(b"init-from-ep1");
    observer
        .write_video_sample("video/VP8", &f1, Duration::from_millis(16))
        .expect("write f1");
    tr.wait_for_peer(Duration::from_millis(200))
        .await
        .expect("bound to ep1");
    tr.send(b"hello-ep1").expect("send ep1");

    // 2. Server restarts with server_ep_2 and sends a targeted frame to local_ep
    let mut f2 = vp8_hdr(tok, server_ep_2, local_ep).to_vec();
    f2.extend_from_slice(b"rebind-from-ep2");
    observer
        .write_video_sample("video/VP8", &f2, Duration::from_millis(16))
        .expect("write f2");

    observed_dsts.lock().clear();
    tr.send(b"hello-ep2").expect("send ep2");
    tr.control_send(b"ctrl-ep2").expect("send ctrl ep2");

    // Wait for both data and control KCP lanes to emit frames addressed to server_ep_2
    let mut saw_data_ep2 = false;
    let mut saw_ctrl_ep2 = false;
    for _ in 0..40 {
        {
            let dsts = observed_dsts.lock();
            if dsts.contains(&server_ep_2) {
                saw_data_ep2 = true;
            }
            if dsts.contains(&(server_ep_2 | CONTROL_EPOCH_FLAG)) {
                saw_ctrl_ep2 = true;
            }
        }
        if saw_data_ep2 && saw_ctrl_ep2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        saw_data_ep2,
        "data_lane header was not rebound to server_ep_2"
    );
    assert!(
        saw_ctrl_ep2,
        "ctrl_lane header was not rebound to server_ep_2"
    );

    let _ = tr.close();
    let _ = observer.close();
    tamizdat_vks::olc::engine::builtin::clear_loopback_room(room);
}

#[tokio::test]
async fn smux_low_memory_config_preserves_desktop_defaults_and_transfers_beyond_window() {
    let desktop = SmuxConfig::default();
    assert_eq!(desktop.max_receive_buffer, 32 * 1024 * 1024);
    assert_eq!(desktop.max_stream_buffer, 4 * 1024 * 1024);

    let mobile = SmuxConfig::low_memory();
    assert_eq!(mobile.version, 2);
    assert_eq!(mobile.max_receive_buffer, 1024 * 1024);
    assert_eq!(mobile.max_stream_buffer, 256 * 1024);

    let mobile_clamped = SmuxConfig::low_memory_tuned(1200);
    assert_eq!(mobile_clamped.max_receive_buffer, 1024 * 1024);
    assert_eq!(mobile_clamped.max_stream_buffer, 256 * 1024);
    assert_eq!(mobile_clamped.keepalive_timeout, Duration::from_secs(30));
    assert!(mobile_clamped.max_frame_size < 1200);

    let mobile_long = SmuxConfig::low_memory_long(1200);
    assert_eq!(mobile_long.max_receive_buffer, 1024 * 1024);
    assert_eq!(mobile_long.max_stream_buffer, 256 * 1024);
    assert_eq!(mobile_long.keepalive_timeout, Duration::from_secs(120));
    assert_eq!(mobile_long.max_frame_size, mobile_clamped.max_frame_size);

    assert!(!tamizdat_vks::VksConfig::default().low_memory_smux);
    assert!(!tamizdat_vks::olc::client::OlcClientConfig::default().low_memory_smux);

    // Transfer >320 KiB (>256 KiB per-stream window) to verify v2 UPD flow control works cleanly.
    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
    let client = SmuxSession::client(c_io, SmuxConfig::low_memory());
    let server = Arc::new(SmuxSession::server(s_io, SmuxConfig::low_memory()));

    let payload: Vec<u8> = (0..(320 * 1024u32)).map(|i| (i % 251) as u8).collect();
    let expected_len = payload.len();

    let srv_ref = Arc::clone(&server);
    let srv_task = tokio::spawn(async move {
        let mut st = srv_ref.accept_stream().await.expect("accept stream");
        let mut buf = vec![0u8; expected_len];
        st.read_exact(&mut buf).await.expect("server read_exact");
        st.write_all(&buf).await.expect("server echo");
        // Keep stream open until client finishes reading the echoed payload.
        let mut eof = [0u8; 1];
        let _ = st.read(&mut eof).await;
    });

    let st = client.open_stream().await.expect("open stream");
    let to_send = payload.clone();
    let writer = tokio::spawn(async move {
        let (mut r, mut w) = tokio::io::split(st);
        let w_task = tokio::spawn(async move {
            w.write_all(&to_send).await.expect("client write_all");
            w
        });
        let mut echoed = vec![0u8; expected_len];
        r.read_exact(&mut echoed).await.expect("client read_exact");
        let mut w = w_task.await.expect("w_task");
        let _ = w.shutdown().await;
        echoed
    });

    let echoed = tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .expect("smux low_memory transfer timed out")
        .expect("writer join");
    assert_eq!(echoed, payload);
    srv_task.await.expect("srv_task");
    client.close();
    server.close();
}
