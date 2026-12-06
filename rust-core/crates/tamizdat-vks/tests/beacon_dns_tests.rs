//! Authoritative beacon DNS, shortID selector, encrypt-then-MAC TXT envelope,
//! login-required advertisement (commit `9f20cd1`), and WatchServer tests.

use std::sync::Arc;
use std::time::Duration;

use tamizdat_vks::beacon_dns::{
    build_a_query, build_txt_query, build_txt_response, clear_login_required_provider,
    decode_answer_spec, decode_qname, login_required_providers, normalize_bind_addr,
    parse_txt_answer_all, run_beacon_dns, send_wake, send_wake_provider,
};
use tamizdat_vks::credstore::CredStore;
use tamizdat_vks::roomfactory::RoomCreateError;
use tamizdat_vks::server::ServerHooks;
use tamizdat_vks::telemost_rooms::TelemostPool;
use tamizdat_vks::watch::{match_provider_key, provider_wake_key, room_wake_key, WatchServer};
use tamizdat_vks::VksConfig;
use tokio::net::UdpSocket;
use tokio::sync::watch;

const TEST_SHORT_ID: &str = "0011223344556677";
const OTHER_SHORT_ID: &str = "ffeeddccbbaa9988";

#[test]
fn beacon_bind_addr_normalizes_go_shorthand() {
    assert_eq!(normalize_bind_addr(":53"), "0.0.0.0:53");
    assert_eq!(normalize_bind_addr(" :5353 "), "0.0.0.0:5353");
    assert_eq!(normalize_bind_addr("127.0.0.1:53"), "127.0.0.1:53");
    assert_eq!(normalize_bind_addr("[::]:53"), "[::]:53");
}

#[test]
fn beacon_qname_roundtrip() {
    let name = "abcdef0123456789abcdef01.w.example.com.";
    let q = build_a_query(name);
    let (got, end) = decode_qname(&q, 12).expect("decode_qname");
    assert_eq!(got, "abcdef0123456789abcdef01.w.example.com");
    assert!(end + 4 <= q.len());
}

#[test]
fn wake_keys_are_deterministic_and_user_bound() {
    let a = room_wake_key(TEST_SHORT_ID, "telemost", "https://telemost.yandex.ru/j/room1");
    let b = room_wake_key(TEST_SHORT_ID, "telemost", "https://telemost.yandex.ru/j/room1");
    assert_eq!(a, b);
    assert_eq!(a.len(), 24);
    assert_ne!(
        room_wake_key(OTHER_SHORT_ID, "telemost", "https://telemost.yandex.ru/j/room1"),
        a
    );
    assert_ne!(
        room_wake_key(TEST_SHORT_ID, "telemost", "https://telemost.yandex.ru/j/room2"),
        a
    );
    assert_ne!(
        room_wake_key(TEST_SHORT_ID, "builtin", "https://telemost.yandex.ru/j/room1"),
        a
    );

    let p = provider_wake_key(TEST_SHORT_ID, "telemost");
    assert_eq!(p.len(), 24);
    assert_eq!(match_provider_key(&p, TEST_SHORT_ID), Some("telemost"));
    assert_eq!(match_provider_key(&p, OTHER_SHORT_ID), None);
}

#[test]
fn txt_answer_is_encrypted_and_authenticated_per_user() {
    let q = build_txt_query("abc.w.example.com.");
    let (_, qend) = decode_qname(&q, 12).expect("qname");
    let nonce = "aabbccdd";
    let resp = build_txt_response(
        &q,
        qend,
        TEST_SHORT_ID,
        nonce,
        "telemost:https://telemost.yandex.ru/j/xyz",
        &["login=telemost".to_owned()],
    );
    let all = parse_txt_answer_all(&resp).expect("parse txt");
    assert_eq!(all.len(), 2);
    assert_eq!(all[1], "login=telemost");
    assert!(!all[0].contains("telemost:"));
    assert_eq!(
        decode_answer_spec(TEST_SHORT_ID, nonce, &all[0]).as_deref(),
        Some("telemost:https://telemost.yandex.ru/j/xyz")
    );
    assert!(decode_answer_spec(OTHER_SHORT_ID, nonce, &all[0]).is_none());
    assert!(decode_answer_spec(TEST_SHORT_ID, "deadbeef", &all[0]).is_none());

    // Empty spec + login flags roundtrip
    let empty_resp = build_txt_response(
        &q,
        qend,
        TEST_SHORT_ID,
        nonce,
        "",
        &["login=telemost".to_owned()],
    );
    let empty_all = parse_txt_answer_all(&empty_resp).expect("parse empty txt");
    assert_eq!(
        decode_answer_spec(TEST_SHORT_ID, nonce, &empty_all[0]).as_deref(),
        Some("")
    );
    assert_eq!(empty_all[1], "login=telemost");
}

#[tokio::test]
async fn live_beacon_dns_wakes_armed_room_and_advertises_empty_telemost_login_flag() {
    // Pick an ephemeral UDP port
    let probe = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = probe.local_addr().expect("addr").to_string();
    drop(probe);

    let room_url = "https://telemost.yandex.ru/j/13704628620010";
    let cfg = VksConfig {
        provider: "telemost".to_owned(),
        room_url: room_url.to_owned(),
        ..Default::default()
    };
    let watch_srv = WatchServer::new(vec![cfg], ServerHooks::default(), Duration::from_secs(30));
    watch_srv.set_short_id_validator(Arc::new(|sid| sid == TEST_SHORT_ID));
    watch_srv.set_native_serve(Arc::new(|_cfg, mut stop_rx| {
        Box::pin(async move {
            let _ = stop_rx.changed().await;
            Ok(())
        })
    }));

    // Configured empty Telemost cookie file must advertise login=telemost
    let tmp = tempfile::tempdir().expect("tempdir");
    let empty_tm = tmp.path().join("yandex_cookies.txt");
    std::fs::write(&empty_tm, "").expect("write empty file");
    let creds = Arc::new(CredStore::new());
    creds.load_configured_file("telemost", &empty_tm);
    assert_eq!(creds.login_required(), vec!["telemost".to_owned()]);
    watch_srv.set_cred_store(creds);

    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_handle = {
        let a = addr.clone();
        let w = Arc::clone(&watch_srv);
        tokio::spawn(async move { run_beacon_dns(&a, "w.example.com", w, stop_rx).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 1. Provider beacon with valid shortID assigns telemost armed room and carries login=telemost flag
    let (spec, flags) = send_wake_provider(&addr, "w.example.com", "telemost", TEST_SHORT_ID)
        .await
        .expect("valid provider beacon");
    assert_eq!(spec, format!("telemost:{room_url}"));
    assert_eq!(flags, vec!["login=telemost".to_owned()]);
    assert_eq!(login_required_providers(), vec!["telemost".to_owned()]);

    // Clear client-side login_required cache immediately after credential upload
    clear_login_required_provider("telemost");
    assert!(login_required_providers().is_empty());

    // Wait for room to become active
    for _ in 0..20 {
        if watch_srv.active_rooms() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(watch_srv.active_rooms(), 1);

    // 2. Provider beacon with unknown shortID is rejected (no TXT answer)
    let bad = send_wake_provider(&addr, "w.example.com", "telemost", OTHER_SHORT_ID).await;
    assert!(bad.is_err(), "unknown shortid must be rejected");

    // 3. Armed-room A query wake
    let rk = room_wake_key(TEST_SHORT_ID, "telemost", room_url);
    send_wake(&addr, "w.example.com", TEST_SHORT_ID, &rk)
        .await
        .expect("send_wake");

    let _ = stop_tx.send(true);
    watch_srv.shutdown_all();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn watch_server_telemost_pool_reuse_max_rooms_cap_and_login_required_fallback() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pool_file = tmp.path().join("tm-pool.txt");
    let pool = Arc::new(TelemostPool::new(Some(&pool_file)));
    pool.add("https://telemost.yandex.ru/j/pool-room-1");

    let watch_srv = WatchServer::new(Vec::new(), ServerHooks::default(), Duration::from_secs(30));
    watch_srv.set_telemost_pool(Arc::clone(&pool));
    watch_srv.set_max_rooms(2);
    watch_srv.set_native_serve(Arc::new(|_cfg, mut stop_rx| {
        Box::pin(async move {
            let _ = stop_rx.changed().await;
            Ok(())
        })
    }));
    // Simulate expired Yandex cookies during dynamic room creation.
    watch_srv.set_creator(Arc::new(|_provider| {
        Box::pin(async { Err(RoomCreateError::LoginRequired("expired".to_owned())) })
    }));

    // First assignment wakes the idle 45-day pool room.
    let first = watch_srv
        .assign_room("telemost")
        .await
        .expect("first assign");
    assert_eq!(first.room_url, "https://telemost.yandex.ru/j/pool-room-1");
    for _ in 0..20 {
        if watch_srv.active_rooms() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Even below cap=2, when dynamic room creation fails with LoginRequired,
    // Telemost falls back to sharing the active 45-day pooled room instead of failing!
    let second = watch_srv
        .assign_room("telemost")
        .await
        .expect("share busy telemost when cookies expired");
    assert_eq!(second.room_url, "https://telemost.yandex.ru/j/pool-room-1");
    assert_eq!(watch_srv.active_rooms(), 1);

    // At cap=1, another unknown provider fails cleanly.
    watch_srv.set_max_rooms(1);
    let cap_err = watch_srv.assign_room("unknown").await;
    assert!(cap_err.is_err());

    watch_srv.shutdown_all();
}

#[tokio::test]
async fn watch_server_telemost_login_required_without_busy_room_returns_login_required() {
    let watch_srv = WatchServer::new(Vec::new(), ServerHooks::default(), Duration::from_secs(30));
    watch_srv.set_creator(Arc::new(|_provider| {
        Box::pin(async { Err(RoomCreateError::LoginRequired("expired".to_owned())) })
    }));

    let err = match watch_srv.assign_room("telemost").await {
        Err(e) => e,
        Ok(_) => panic!("must return LoginRequired when no busy pooled room exists"),
    };
    assert!(matches!(err, RoomCreateError::LoginRequired(_)));
    watch_srv.shutdown_all();
}

#[test]
fn beacon_dns_follows_compression_pointers_and_scans_all_answer_rrs() {
    // 1. decode_qname follows 0xC0 pointer to full domain name
    let mut msg = vec![0u8; 12];
    msg.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
    let ptr_off = msg.len();
    msg.extend_from_slice(&[3, b's', b'u', b'b', 0xC0, 12]);
    let (decoded, end) = decode_qname(&msg, ptr_off).expect("compressed qname");
    assert_eq!(decoded, "sub.example.com");
    assert_eq!(end, ptr_off + 6);

    // 2. parse_txt_answer_all skips leading CNAME RR (#0) and reads TXT RR (#1)
    let q = build_txt_query("alias.w.example.com.");
    let (_, qend) = decode_qname(&q, 12).expect("qname");
    let mut resp = Vec::new();
    resp.extend_from_slice(&q[0..2]); // ID
    resp.extend_from_slice(&[0x84, 0x00]); // QR=1, AA=1, RCODE=0
    resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    resp.extend_from_slice(&[0x00, 0x02]); // ANCOUNT=2 (CNAME + TXT)
    resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    resp.extend_from_slice(&q[12..qend + 4]);
    // RR #0: CNAME pointing to 0xC00C (rdlen=2)
    resp.extend_from_slice(&[
        0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xC0, 0x0C,
    ]);
    // RR #1: TXT "hello-txt"
    let txt = b"hello-txt";
    resp.extend_from_slice(&[
        0xC0,
        0x0C,
        0x00,
        0x10,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        (1 + txt.len()) as u8,
        txt.len() as u8,
    ]);
    resp.extend_from_slice(txt);

    let parsed = parse_txt_answer_all(&resp).expect("parse TXT in RR #1");
    assert_eq!(parsed, vec!["hello-txt".to_owned()]);
}
