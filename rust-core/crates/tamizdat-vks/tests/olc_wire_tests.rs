//! OLC wire-protocol parity tests: crypto, handshake, control, smux v1/v2, udpwire,
//! vp8channel (incl. commit `e5ee5c2` wall-clock RTP), seichannel (incl. commit `b4eb6d5`
//! targeted discovery), videochannel, jazz/livekit/jitsi codecs, names, and mobile FFI.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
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
use tamizdat_vks::olc::engine::jazz::{decode_data_packet, encode_data_packet, JazzEpochState};
use tamizdat_vks::olc::engine::jitsi::{decode_endpoint_message, encode_endpoint_message};
use tamizdat_vks::olc::engine::livekit::{
    decode_lk_data_packet, encode_lk_data_packet, DATA_PUBLISH_TOPIC,
};
use tamizdat_vks::olc::engine::EngineConfig;
use tamizdat_vks::olc::handshake::{client_handshake, server_handshake};
use tamizdat_vks::olc::smux::{SmuxConfig, SmuxFrame, SmuxSession, CMD_PSH, CMD_SYN};
use tamizdat_vks::olc::transport::common::{
    binding_token, decode_frame, encode_ack, encode_data, encode_hello, OlvcDataHeader,
    ROLE_CLIENT, ROLE_SERVER,
};
use tamizdat_vks::olc::transport::seichannel::{
    self, build_epoch_header as sei_hdr, build_video_access_unit, extract_video_payloads,
    parse_epoch_header as sei_parse_hdr, SeiTransport,
};
use tamizdat_vks::olc::transport::videochannel::{decode_visual_grid, encode_visual_grid};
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

#[tokio::test]
async fn seichannel_h264_sei_escaping_and_commit_b4eb6d5_targeted_discovery() {
    // Test payload containing Annex-B start code emulation sequences (00 00 00 / 00 00 01 / 00 00 02 / 00 00 03)
    let tricky = vec![
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x03, 0xde, 0xad, 0xbe, 0xef,
    ];
    let au = build_video_access_unit(&tricky);
    let extracted = extract_video_payloads(&au);
    assert_eq!(extracted, vec![tricky]);

    // Commit b4eb6d5: client with auto_confirm_targeted=true ignores broadcasts from other participants
    // and binds ONLY when a frame arrives with dst == local_epoch.
    let eng = open_loopback_session(EngineConfig {
        url: "sei-b4eb6d5-test".to_owned(),
        ..Default::default()
    });
    let tcfg = TransportConfig {
        provider: "builtin".to_owned(),
        room_url: "sei-b4eb6d5-test".to_owned(),
        channel_id: "chan-mts".to_owned(),
        options: TransportOptions::Sei(seichannel::Options {
            auto_confirm_targeted: true,
            ..Default::default()
        }),
        engine_override: Some(eng),
        ..Default::default()
    };
    let tr_dyn = seichannel::new_transport(tcfg).await.expect("sei");
    // Downcast not needed if we inspect peer_id via Transport API; construct directly via SeiTransport test helper
    let tok = binding_token("chan-mts", "sei-b4eb6d5-test");
    let local_ep = u32::from_str_radix(&tr_dyn.local_peer_id(), 16).expect("hex ep");

    // Verify epoch header CRC helper
    let hdr = sei_hdr(tok, 0x1234_5678, local_ep);
    assert_eq!(sei_parse_hdr(&hdr), Some((tok, 0x1234_5678, local_ep)));

    // Inject a broadcast frame (dst=0) from stranger 0x00001111 via loopback video sample -> must NOT bind!
    let stranger_peer = open_loopback_session(EngineConfig {
        url: "sei-b4eb6d5-test".to_owned(),
        ..Default::default()
    });
    tr_dyn.connect().await.expect("connect");
    stranger_peer.connect().await.expect("connect stranger");

    let mut bcast = sei_hdr(tok, 0x0000_1111, 0).to_vec();
    bcast.extend_from_slice(b"stranger-broadcast-kcp");
    stranger_peer
        .write_video_sample(
            "video/H264",
            &build_video_access_unit(&bcast),
            Duration::from_millis(33),
        )
        .expect("write bcast");
    // wait_for_peer must still time out because broadcast was ignored!
    assert!(tr_dyn
        .wait_for_peer(Duration::from_millis(40))
        .await
        .is_err());

    // Now send a targeted frame (dst == local_ep) from server 0x00002222 -> MUST bind!
    let mut targeted = sei_hdr(tok, 0x0000_2222, local_ep).to_vec();
    targeted.extend_from_slice(b"server-targeted-kcp");
    stranger_peer
        .write_video_sample(
            "video/H264",
            &build_video_access_unit(&targeted),
            Duration::from_millis(33),
        )
        .expect("write targeted");
    tr_dyn
        .wait_for_peer(Duration::from_millis(200))
        .await
        .expect("targeted frame must bind peer");

    let _ = tr_dyn.close();
    let _ = stranger_peer.close();
    let _ = std::mem::size_of::<SeiTransport>();
}

#[test]
fn videochannel_olvc_and_visual_grid_and_engine_codecs() {
    let payload = b"hello visual videochannel";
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

    let grid = encode_visual_grid(320, 180, 8, payload).expect("encode grid");
    assert_eq!(
        decode_visual_grid(320, 180, 8, &grid).as_deref(),
        Some(&payload[..])
    );

    // Jazz DataPacket & OLJ1 epoch framing
    let jdp = encode_data_packet(b"jazz-payload");
    assert_eq!(
        decode_data_packet(&jdp).as_deref(),
        Some(&b"jazz-payload"[..])
    );
    let j_srv = JazzEpochState::new(false);
    let j_cli = JazzEpochState::new(true);
    let f_c2s = j_cli.encode_frame(b"hello-srv", 0);
    let (body, sender) = j_srv.accept(&f_c2s).expect("srv accept");
    assert_eq!(body, b"hello-srv");
    let f_s2c = j_srv.encode_frame(b"hello-cli", sender);
    let (body2, _) = j_cli.accept(&f_s2c).expect("cli accept");
    assert_eq!(body2, b"hello-cli");

    // LiveKit protobuf DataPacket
    let lk = encode_lk_data_packet(true, DATA_PUBLISH_TOPIC, b"lk-bytes", Some("peer-1"));
    let (topic, _ident, pl) = decode_lk_data_packet(&lk).expect("decode lk");
    assert_eq!(topic, DATA_PUBLISH_TOPIC);
    assert_eq!(pl, b"lk-bytes");

    // Jitsi EndpointMessage exact JSON key order (colibriClass before to before msgPayload)
    let jmsg = encode_endpoint_message("ep-1", b"jvb-raw").expect("jitsi encode");
    let i_cls = jmsg.find("\"colibriClass\"").expect("cls");
    let i_to = jmsg.find("\"to\"").expect("to");
    let i_pl = jmsg.find("\"msgPayload\"").expect("pl");
    assert!(i_cls < i_to && i_to < i_pl);
    let (_, raw) = decode_endpoint_message(&jmsg).expect("jitsi decode");
    assert_eq!(raw, b"jvb-raw");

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
