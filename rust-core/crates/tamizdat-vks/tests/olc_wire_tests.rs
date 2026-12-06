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

#[test]
fn crc32c_go_wire_parity_and_kcp_lane_corruption_drop() {
    use parking_lot::Mutex;
    use tamizdat_vks::olc::transport::common::{crc32c, KcpLane, WIRE_CRC_LEN};
    use tokio::sync::mpsc;

    // RFC 3720 / Go `crc32.Checksum([]byte("123456789"), crc32.MakeTable(crc32.Castagnoli))`
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(b""), 0x0000_0000);

    let (tx_a, mut rx_a) = mpsc::channel::<Vec<u8>>(64);
    let (tx_b, _rx_b) = mpsc::channel::<Vec<u8>>(64);
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_cb = Arc::clone(&received);

    let hdr = vec![0xAAu8; 36];
    let sender = KcpLane::start(tx_a, Arc::new(|_| {}), hdr.clone(), 1000, 512);
    let receiver = KcpLane::start(
        tx_b,
        Arc::new(move |msg| recv_cb.lock().push(msg.to_vec())),
        hdr.clone(),
        1000,
        512,
    );

    sender.send(b"go-parity-kcp-payload").expect("kcp send");
    let frame = rx_a.try_recv().expect("emitted kcp frame");
    assert!(frame.len() > hdr.len() + WIRE_CRC_LEN);
    assert_eq!(&frame[..hdr.len()], hdr.as_slice());

    // Wire layout matches Go kcpconn.go: [epochHdr][kcp_pkt][CRC32C_BE(kcp_pkt)]
    let wire_payload = &frame[hdr.len()..];
    let kcp_body = &wire_payload[..wire_payload.len() - WIRE_CRC_LEN];
    let wire_crc = u32::from_be_bytes(
        wire_payload[wire_payload.len() - WIRE_CRC_LEN..]
            .try_into()
            .expect("4"),
    );
    assert_eq!(wire_crc, crc32c(kcp_body));

    // Flip 1 bit -> receiver must drop without feeding KCP
    let mut corrupted = wire_payload.to_vec();
    corrupted[0] ^= 0x01;
    receiver.deliver(&corrupted);
    assert!(received.lock().is_empty(), "corrupt packet must be dropped");

    // Truncated packet (<4 bytes) must also be dropped
    receiver.deliver(&[1, 2, 3]);
    assert!(received.lock().is_empty());

    // Unmodified wire payload delivers cleanly
    receiver.deliver(wire_payload);
    assert_eq!(
        received.lock().as_slice(),
        &[b"go-parity-kcp-payload".to_vec()]
    );
}

#[test]
fn goolom_srtp_replay_window_and_vp8_max_sample_bytes() {
    use tamizdat_vks::olc::engine::goolom::{
        GoolomSession, RTP_REORDER_WINDOW, SRTP_REPLAY_PROTECTION_WINDOW,
    };
    use tamizdat_vks::olc::transport::vp8channel::{DEFAULT_FPS, KCP_MTU, MAX_SAMPLE_BYTES};
    use tamizdat_vks::olc::transport::MAX_FPS;

    const {
        assert!(SRTP_REPLAY_PROTECTION_WINDOW >= 8_192);
        assert!(RTP_REORDER_WINDOW >= 256);
        assert!(MAX_FPS >= 500);
        assert!(DEFAULT_FPS >= 180);
    }
    assert_eq!(KCP_MTU, 1000, "KCP_MTU must remain 1000 for iOS 0.4.444/Go wire compat");
    assert_eq!(MAX_SAMPLE_BYTES, 11_500);
    // Ensure SettingEngine builder succeeds cleanly for both UDP+TCP and TCP-only modes.
    let _se_default = GoolomSession::build_setting_engine(false);
    let _se_tcp = GoolomSession::build_setting_engine(true);
}

#[test]
fn goolom_rtp_reorder_buffer_and_vp8_assembler_recover_reordering_loss_and_cap() {
    use bytes::Bytes;
    use tamizdat_vks::olc::engine::goolom::{
        RtpReorderBuffer, Vp8FrameAssembler, MAX_ASSEMBLED_FRAME_SIZE,
    };
    use webrtc::rtp::header::Header as RtpHeader;
    use webrtc::rtp::packet::Packet as RtpPacket;

    fn make_vp8_rtp(seq: u16, start: bool, marker: bool, data: &[u8]) -> RtpPacket {
        let mut payload = Vec::with_capacity(1 + data.len());
        // VP8 payload descriptor: S=0x10 for start of partition 0, else 0x00
        payload.push(if start { 0x10 } else { 0x00 });
        payload.extend_from_slice(data);
        RtpPacket {
            header: RtpHeader {
                sequence_number: seq,
                marker,
                ..Default::default()
            },
            payload: Bytes::from(payload),
        }
    }

    let mut reorder = RtpReorderBuffer::new(16, Duration::from_millis(100));
    let mut asm = Vp8FrameAssembler::new(MAX_ASSEMBLED_FRAME_SIZE);
    let mut frames = Vec::new();
    let t0 = Instant::now();

    // Out-of-order 3-packet frame across u16 wraparound: 65535, 1, 0
    for pkt in [
        make_vp8_rtp(65535, true, false, b"AAA"),
        make_vp8_rtp(1, false, true, b"CCC"),
        make_vp8_rtp(0, false, false, b"BBB"),
    ] {
        reorder.push(pkt, t0, |ordered| {
            if let Some(f) = asm.process_rtp(&ordered) {
                frames.push(f);
            }
        });
    }
    assert_eq!(frames, vec![b"AAABBBCCC".to_vec()]);

    // Permanent hole at seq=2 (SFU frame thinning): seq=3 arrives at t0, seq=4 at t0+150ms
    // skips lost seq=2 and delivers clean new frame starting at seq=3..4.
    reorder.push(make_vp8_rtp(3, true, false, b"NEW1"), t0, |ordered| {
        if let Some(f) = asm.process_rtp(&ordered) {
            frames.push(f);
        }
    });
    assert_eq!(frames.len(), 1, "still waiting inside hole_wait");

    reorder.push(
        make_vp8_rtp(4, false, true, b"NEW2"),
        t0 + Duration::from_millis(150),
        |ordered| {
            if let Some(f) = asm.process_rtp(&ordered) {
                frames.push(f);
            }
        },
    );
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[1], b"NEW1NEW2".to_vec());

    // Cap enforcement: missing marker must not grow frame_buf beyond max_frame_size
    let mut small_asm = Vp8FrameAssembler::new(8);
    assert!(small_asm
        .process_rtp(&make_vp8_rtp(10, true, false, b"12345"))
        .is_none());
    assert!(small_asm
        .process_rtp(&make_vp8_rtp(11, false, true, b"67890"))
        .is_none());
    // Subsequent valid frame recovers cleanly (VP8 depacketizer requires >=4-byte RTP payload)
    assert_eq!(
        small_asm.process_rtp(&make_vp8_rtp(12, true, true, b"OKAY")),
        Some(b"OKAY".to_vec())
    );
}

#[tokio::test]
async fn vp8channel_epoch_change_resets_kcp_for_restarted_peer_sn0() {
    use parking_lot::Mutex;
    use tamizdat_vks::olc::transport::common::KcpLane;
    use tamizdat_vks::olc::transport::vp8channel;
    use tokio::sync::mpsc;

    let room = "vp8-epoch-kcp-reset-test";
    tamizdat_vks::olc::engine::builtin::clear_loopback_room(room);

    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_cb = Arc::clone(&received);

    let tr = vp8channel::new_transport(TransportConfig {
        provider: "builtin".to_owned(),
        room_url: room.to_owned(),
        channel_id: "chan-vp8-kcp-reset".to_owned(),
        options: TransportOptions::Vp8(vp8channel::Options {
            auto_confirm_targeted: true,
            fps: 60,
            ..Default::default()
        }),
        on_data: Some(Arc::new(move |data| {
            recv_cb.lock().push(data.to_vec());
        })),
        ..Default::default()
    })
    .await
    .expect("vp8 transport");

    let peer_session = open_loopback_session(EngineConfig {
        url: room.to_owned(),
        ..Default::default()
    });
    tr.connect().await.expect("tr connect");
    peer_session.connect().await.expect("peer connect");

    let tok = binding_token("chan-vp8-kcp-reset", room);
    let client_ep = u32::from_str_radix(&tr.local_peer_id(), 16).expect("client_ep");

    // Server incarnation 1 (epoch 0x1111_0001) sends multiple KCP messages advancing rcv_nxt > 0
    let (tx1, mut rx1) = mpsc::channel::<Vec<u8>>(64);
    let srv1 = KcpLane::start(
        tx1,
        Arc::new(|_| {}),
        vp8_hdr(tok, 0x1111_0001, client_ep).to_vec(),
        1000,
        512,
    );
    srv1.send(b"incarnation-1-msg-0").expect("send 1a");
    srv1.send(b"incarnation-1-msg-1").expect("send 1b");
    while let Ok(pkt) = rx1.try_recv() {
        peer_session
            .write_video_sample("video/VP8", &pkt, Duration::from_millis(16))
            .expect("write srv1");
    }

    // Server restarts -> new incarnation 2 (epoch 0x2222_0002) starts fresh at KCP sn=0
    let (tx2, mut rx2) = mpsc::channel::<Vec<u8>>(64);
    let srv2 = KcpLane::start(
        tx2,
        Arc::new(|_| {}),
        vp8_hdr(tok, 0x2222_0002, client_ep).to_vec(),
        1000,
        512,
    );
    srv2.send(b"incarnation-2-after-restart").expect("send 2");
    while let Ok(pkt) = rx2.try_recv() {
        peer_session
            .write_video_sample("video/VP8", &pkt, Duration::from_millis(16))
            .expect("write srv2");
    }

    let msgs = received.lock().clone();
    assert!(
        msgs.contains(&b"incarnation-1-msg-0".to_vec()),
        "missing msg from incarnation 1: {msgs:?}"
    );
    assert!(
        msgs.contains(&b"incarnation-2-after-restart".to_vec()),
        "restarted peer sn=0 stalled instead of resetting KCP: {msgs:?}"
    );

    let _ = tr.close();
    let _ = peer_session.close();
    tamizdat_vks::olc::engine::builtin::clear_loopback_room(room);
}

#[tokio::test]
async fn stun_tcp_conn_is_cancel_safe_wakes_on_close_and_validates_stun_alignment() {
    use webrtc::ice::stun_tcp_conn::StunTcpConn;
    use webrtc::util::Conn;

    let local: SocketAddr = "127.0.0.1:11111".parse().expect("sa");
    let remote: SocketAddr = "127.0.0.1:22222".parse().expect("sa");

    // 1. Cancel-safety across partial reads: cancel recv() mid-frame, then finish writing frame.
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let conn = Arc::new(StunTcpConn::new(client_io, local, remote));

    // Build a valid 24-byte STUN Binding Request (20B header + 4B attribute)
    let mut stun_pkt = vec![0u8; 24];
    stun_pkt[0..2].copy_from_slice(&[0x00, 0x01]);
    stun_pkt[2..4].copy_from_slice(&4u16.to_be_bytes());
    stun_pkt[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    stun_pkt[8..20].copy_from_slice(&[0x55; 12]);
    stun_pkt[20..24].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    server_io.write_all(&stun_pkt[..10]).await.expect("part1");
    let mut buf = vec![0u8; 1024];
    let timed_out = tokio::time::timeout(Duration::from_millis(40), conn.recv(&mut buf)).await;
    assert!(timed_out.is_err(), "partial frame should still wait");

    // Now write the remaining 14 bytes: next recv() must assemble the intact 24-byte frame!
    server_io.write_all(&stun_pkt[10..]).await.expect("part2");
    let n = tokio::time::timeout(Duration::from_secs(1), conn.recv(&mut buf))
        .await
        .expect("recv after cancel")
        .expect("ok");
    assert_eq!(&buf[..n], stun_pkt.as_slice());

    // 2. Close immediately wakes a blocked recv() without waiting on peer EOF
    let conn_r = Arc::clone(&conn);
    let reader = tokio::spawn(async move {
        let mut b = vec![0u8; 256];
        conn_r.recv(&mut b).await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    conn.close().await.expect("close");
    let res = tokio::time::timeout(Duration::from_secs(1), reader)
        .await
        .expect("close must wake blocked recv")
        .expect("join");
    assert!(res.is_err(), "recv must error after close()");

    // 3. Misaligned STUN body_len (% 4 != 0) must be rejected
    let (c2, mut s2) = tokio::io::duplex(4096);
    let conn2 = StunTcpConn::new(c2, local, remote);
    let mut bad_stun = vec![0u8; 23];
    bad_stun[0..2].copy_from_slice(&[0x00, 0x01]);
    bad_stun[2..4].copy_from_slice(&3u16.to_be_bytes()); // not a multiple of 4!
    bad_stun[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    s2.write_all(&bad_stun).await.expect("write bad stun");
    let mut b2 = vec![0u8; 256];
    let err = conn2.recv(&mut b2).await;
    assert!(err.is_err(), "non-4-byte-aligned STUN body must fail");
}

#[tokio::test]
async fn protect_custom_udp_dns_resolver_handles_compression_and_txid_validation() {
    use std::net::{IpAddr, Ipv4Addr};
    use tamizdat_vks::olc::protect::resolve_via_dns_server;
    use tokio::net::UdpSocket;

    let server = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = server.local_addr().expect("addr");

    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let mut req = [0u8; 512];
            let (n, peer) = server.recv_from(&mut req).await.expect("recv");
            let txid = [req[0], req[1]];
            let (_, qend) = tamizdat_vks::beacon_dns::decode_qname(&req[..n], 12).expect("qname");
            let qtype = u16::from_be_bytes([req[qend], req[qend + 1]]);

            // First emit a spoofed packet with mismatched TXID that client must ignore
            let mut wrong_txid = vec![txid[0].wrapping_add(1), txid[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
            wrong_txid.extend_from_slice(&req[12..qend + 4]);
            let _ = server.send_to(&wrong_txid, peer).await;

            let mut resp = Vec::new();
            resp.extend_from_slice(&txid);
            resp.extend_from_slice(&[0x81, 0x80, 0x00, 0x01]); // QR=1, RCODE=0, QD=1
            if qtype == 1 {
                resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]); // AN=1
                resp.extend_from_slice(&req[12..qend + 4]);
                // Answer name uses 0xC0 0x0C compression pointer back to question
                resp.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
                    198, 51, 100, 77,
                ]);
            } else {
                resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN=0
                resp.extend_from_slice(&req[12..qend + 4]);
            }
            server.send_to(&resp, peer).await.expect("send");
        }
    });

    let ips = resolve_via_dns_server("cloud-api.yandex.test", &addr.to_string())
        .await
        .expect("custom UDP DNS resolve");
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
    let _ = srv.await;
}

#[tokio::test]
async fn kcp_lane_returns_would_block_instead_of_unbounded_queueing() {
    use std::io;
    use tamizdat_vks::olc::transport::common::KcpLane;
    use tokio::sync::mpsc;

    let (tx, _rx) = mpsc::channel::<Vec<u8>>(32);
    let lane = KcpLane::start(tx, Arc::new(|_| {}), vec![0xAA; 36], 1000, 64);

    let big = vec![0x5Au8; 10_000];
    let mut hit_would_block = false;
    for _ in 0..64 {
        match lane.send(&big) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                hit_would_block = true;
                break;
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert!(
        hit_would_block,
        "KcpLane must return WouldBlock once send window / output queue saturates"
    );
    lane.close();
}

#[tokio::test]
async fn vp8_transport_skips_periodic_midstream_keyframes_and_honors_pli() {
    use async_trait::async_trait;
    use parking_lot::Mutex;
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tamizdat_vks::olc::engine::{EngineSession, SessionCallbacks};
    use tamizdat_vks::olc::transport::vp8channel::{self, EPOCH_HDR_LEN};
    use tamizdat_vks::olc::transport::{TransportConfig, TransportOptions};

    struct MockVideoEngine {
        cbs: SessionCallbacks,
        emitted: Mutex<Vec<Vec<u8>>>,
        closed: AtomicBool,
    }

    #[async_trait]
    impl EngineSession for MockVideoEngine {
        async fn connect(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn send(&self, _data: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn close(&self) -> io::Result<()> {
            self.closed.store(true, Ordering::Release);
            Ok(())
        }
        fn set_reconnect_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
            *self.cbs.reconnect_cb.write() = Some(cb);
        }
        fn set_should_reconnect(&self, f: Arc<dyn Fn() -> bool + Send + Sync>) {
            *self.cbs.should_reconnect.write() = Some(f);
        }
        fn set_ended_callback(&self, cb: Arc<dyn Fn(String) + Send + Sync>) {
            *self.cbs.ended_cb.write() = Some(cb);
        }
        async fn watch_connection(&self) {}
        fn can_send(&self) -> bool {
            !self.closed.load(Ordering::Acquire)
        }
        fn write_video_sample(&self, _mime: &str, data: &[u8], _dur: Duration) -> io::Result<()> {
            if !data.is_empty() {
                self.emitted.lock().push(data.to_vec());
            }
            Ok(())
        }
        fn set_video_sample_handler(&self, cb: tamizdat_vks::olc::engine::VideoSampleCallback) {
            *self.cbs.video_handler.write() = Some(cb);
        }
        fn set_pli_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
            *self.cbs.pli_cb.write() = Some(cb);
        }
    }

    let eng = Arc::new(MockVideoEngine {
        cbs: SessionCallbacks::default(),
        emitted: Mutex::new(Vec::new()),
        closed: AtomicBool::new(false),
    });

    let cfg = TransportConfig {
        provider: "builtin".to_owned(),
        room_url: "pli-test-room".to_owned(),
        options: TransportOptions::Vp8(vp8channel::Options {
            fps: 100,
            batch_size: 64,
            auto_confirm_targeted: false,
        }),
        engine_override: Some(Arc::clone(&eng) as Arc<dyn EngineSession>),
        ..Default::default()
    };
    let tr = vp8channel::new_transport(cfg).await.expect("vp8 transport");

    // Startup bare keyframe is emitted promptly once can_send() is true.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let initial_ka = eng
        .emitted
        .lock()
        .iter()
        .filter(|s| s.len() == EPOCH_HDR_LEN && (s[0] & 0x01) == 0)
        .count();
    assert!(initial_ka >= 1, "must emit startup bare keyframe");

    // Deliver one remote keepalive so the transport leaves cold-attach (500ms) into warm state (2000ms),
    // then wait past KEYFRAME_MIN_COOLDOWN_MS (500ms) before starting active data flow.
    let token = tamizdat_vks::olc::transport::common::binding_token("", "pli-test-room");
    let remote_ka = vp8channel::build_epoch_header(token, 0x00AA_BBCC, 0);
    if let Some(cb) = eng.cbs.video_handler.read().clone() {
        cb(&remote_ka);
    }
    tokio::time::sleep(Duration::from_millis(550)).await;
    eng.emitted.lock().clear();
    for _ in 0..8 {
        tr.send(&[0x42u8; 4000]).expect("send bulk");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let mid_ka_before_pli = eng
        .emitted
        .lock()
        .iter()
        .filter(|s| s.len() == EPOCH_HDR_LEN && (s[0] & 0x01) == 0)
        .count();
    assert_eq!(
        mid_ka_before_pli, 0,
        "must NOT inject unsolicited bare keyframes during active bulk flow"
    );

    // Wait briefly after the burst stops: writer must emit a trailing 1,142-byte padded interframe
    // (`0x31` + "OLKB\0\0" + 1100 zero bytes) to flush Yandex Goolom SFU's 1-frame pipeline and
    // cut post-burst SFU replay PPS by ~20x without injecting a keyframe (0x30).
    tokio::time::sleep(Duration::from_millis(40)).await;
    let tail_flushes = eng
        .emitted
        .lock()
        .iter()
        .filter(|s| {
            s.len() == vp8channel::PADDED_TAIL_FLUSH_LEN
                && (s[0] & 0x01) == 1
                && &s[EPOCH_HDR_LEN..EPOCH_HDR_LEN + 6] == b"OLKB\0\0"
        })
        .count();
    assert!(
        tail_flushes >= 1,
        "must emit trailing padded 1142B 0x31 OLKB-empty interframe flush after a burst"
    );

    eng.cbs.fire_pli();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let mid_ka_after_pli = eng
        .emitted
        .lock()
        .iter()
        .filter(|s| s.len() == EPOCH_HDR_LEN && (s[0] & 0x01) == 0)
        .count();
    assert_eq!(
        mid_ka_after_pli, 1,
        "RTCP PLI callback must emit exactly one on-demand bare keyframe"
    );

    let _ = tr.close();
}

#[test]
fn batch_kcp_frames_never_double_wraps_existing_olkb_batch() {
    use tamizdat_vks::olc::transport::common::{batch_kcp_frames, split_batched_kcp};
    use tamizdat_vks::olc::transport::vp8channel::{
        build_epoch_header, EPOCH_HDR_LEN, KCP_BATCH_MAGIC,
    };

    let hdr = build_epoch_header(0x1122_3344, 0x0000_0007, 0);
    let make_pkt = |payload: &[u8]| {
        let mut v = hdr.to_vec();
        v.extend_from_slice(payload);
        v
    };

    let mut rest = vec![make_pkt(b"kcp-pkt-2")];
    let (batched, leftover) = batch_kcp_frames(
        EPOCH_HDR_LEN,
        &KCP_BATCH_MAGIC,
        make_pkt(b"kcp-pkt-1"),
        &mut rest,
        16,
        11_500,
    );
    assert!(leftover.is_none());
    assert!(batched[EPOCH_HDR_LEN..].starts_with(&KCP_BATCH_MAGIC));

    // Re-passing an already-batched OLKB sample alongside a new frame must NEVER double-wrap OLKB.
    let mut more = vec![make_pkt(b"kcp-pkt-3")];
    let (retried, retried_leftover) = batch_kcp_frames(
        EPOCH_HDR_LEN,
        &KCP_BATCH_MAGIC,
        batched.clone(),
        &mut more,
        16,
        11_500,
    );
    assert_eq!(retried, batched, "existing OLKB batch must pass through verbatim");
    assert!(retried_leftover.is_none());
    assert_eq!(more.len(), 1, "unconsumed queued frame must stay untouched in rest");

    let mut decoded = Vec::new();
    split_batched_kcp(&KCP_BATCH_MAGIC, &retried[EPOCH_HDR_LEN..], |p| {
        decoded.push(p.to_vec());
    });
    assert_eq!(decoded, vec![b"kcp-pkt-1".to_vec(), b"kcp-pkt-2".to_vec()]);
}

#[tokio::test]
async fn padded_tail_flush_is_1142_bytes_and_ignored_by_rust_and_legacy_olkb_parsers() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tamizdat_vks::olc::engine::builtin::open_loopback_session;
    use tamizdat_vks::olc::engine::EngineConfig;
    use tamizdat_vks::olc::transport::common::{binding_token, split_batched_kcp};
    use tamizdat_vks::olc::transport::vp8channel::{
        self, build_padded_tail_flush, parse_epoch_header, EPOCH_HDR_LEN, KCP_BATCH_MAGIC,
        PADDED_TAIL_FLUSH_LEN,
    };
    use tamizdat_vks::olc::transport::{TransportConfig, TransportOptions};

    let token = binding_token("ch-pad", "pad-room");
    let flush = build_padded_tail_flush(token, 0x0012_3456);
    assert_eq!(flush.len(), 1_142);
    assert_eq!(flush.len(), PADDED_TAIL_FLUSH_LEN);
    assert_eq!(flush[0], 0x31, "must be VP8 interframe (bit 0 set)");
    assert_eq!(parse_epoch_header(&flush), Some((token, 0x0012_3456, 0)));
    assert_eq!(&flush[EPOCH_HDR_LEN..EPOCH_HDR_LEN + 4], &KCP_BATCH_MAGIC);
    assert_eq!(&flush[EPOCH_HDR_LEN + 4..EPOCH_HDR_LEN + 6], &[0x00, 0x00]);

    // 1. Current Rust `split_batched_kcp` must deliver 0 KCP packets.
    let mut rust_delivered = 0usize;
    split_batched_kcp(&KCP_BATCH_MAGIC, &flush[EPOCH_HDR_LEN..], |_| {
        rust_delivered += 1;
    });
    assert_eq!(rust_delivered, 0);

    // 2. Exact Go / legacy iOS 0.4.444 `splitBatchedKCP` wire logic (`size == 0 -> return`)
    //    must also deliver 0 KCP packets with zero CRC failures.
    let payload = &flush[EPOCH_HDR_LEN..];
    assert!(payload.len() >= 4 && payload[..4] == KCP_BATCH_MAGIC);
    let rest = &payload[4..];
    assert!(rest.len() >= 2);
    let legacy_size = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    assert_eq!(legacy_size, 0, "legacy parser must hit `size == 0` early return");

    // 3. End-to-end delivery into a live `Vp8Transport` delivers 0 messages to on_data.
    let rx_msgs = Arc::new(AtomicUsize::new(0));
    let rx_cb = Arc::clone(&rx_msgs);
    let loopback = open_loopback_session(EngineConfig {
        url: "pad-flush-e2e-room".to_owned(),
        ..Default::default()
    });
    let cfg = TransportConfig {
        provider: "builtin".to_owned(),
        channel_id: "ch-pad".to_owned(),
        room_url: "pad-room".to_owned(),
        options: TransportOptions::Vp8(vp8channel::Options::default()),
        on_data: Some(Arc::new(move |_| {
            rx_cb.fetch_add(1, Ordering::SeqCst);
        })),
        engine_override: Some(loopback),
        ..Default::default()
    };
    let tr = vp8channel::new_transport(cfg).await.expect("vp8 transport");
    let sender = open_loopback_session(EngineConfig {
        url: "pad-flush-e2e-room".to_owned(),
        ..Default::default()
    });
    sender.connect().await.expect("sender connect");
    sender
        .write_video_sample("video/VP8", &flush, Duration::ZERO)
        .expect("send padded flush");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(rx_msgs.load(Ordering::SeqCst), 0, "padded tail flush must deliver 0 KCP messages");
    let _ = sender.close();
    let _ = tr.close();
}
