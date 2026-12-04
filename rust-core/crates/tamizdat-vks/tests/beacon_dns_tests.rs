//! Authoritative beacon DNS, shortID selector, encrypt-then-MAC TXT envelope,
//! login-required advertisement (commit `9f20cd1`), and WatchServer tests.

use std::sync::Arc;
use std::time::Duration;

use tamizdat_vks::beacon_dns::{
    build_a_query, build_txt_query, build_txt_response, decode_answer_spec, decode_qname,
    login_required_providers, parse_txt_answer_all, run_beacon_dns, send_wake, send_wake_provider,
};
use tamizdat_vks::credstore::CredStore;
use tamizdat_vks::server::ServerHooks;
use tamizdat_vks::telemost_rooms::TelemostPool;
use tamizdat_vks::watch::{match_provider_key, provider_wake_key, room_wake_key, WatchServer};
use tamizdat_vks::VksConfig;
use tokio::net::UdpSocket;
use tokio::sync::watch;

const TEST_SHORT_ID: &str = "0011223344556677";
const OTHER_SHORT_ID: &str = "ffeeddccbbaa9988";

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
    let a = room_wake_key(TEST_SHORT_ID, "wbstream", "stab_gw");
    let b = room_wake_key(TEST_SHORT_ID, "wbstream", "stab_gw");
    assert_eq!(a, b);
    assert_eq!(a.len(), 24);
    assert_ne!(room_wake_key(OTHER_SHORT_ID, "wbstream", "stab_gw"), a);
    assert_ne!(room_wake_key(TEST_SHORT_ID, "wbstream", "other"), a);
    assert_ne!(room_wake_key(TEST_SHORT_ID, "jazz", "stab_gw"), a);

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
        &["login=mts".to_owned()],
    );
    let all = parse_txt_answer_all(&resp).expect("parse txt");
    assert_eq!(all.len(), 2);
    assert_eq!(all[1], "login=mts");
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
        &["login=telemost,mts".to_owned()],
    );
    let empty_all = parse_txt_answer_all(&empty_resp).expect("parse empty txt");
    assert_eq!(
        decode_answer_spec(TEST_SHORT_ID, nonce, &empty_all[0]).as_deref(),
        Some("")
    );
    assert_eq!(empty_all[1], "login=telemost,mts");
}

#[tokio::test]
async fn live_beacon_dns_wakes_armed_room_and_advertises_empty_telemost_login_flag() {
    // Pick an ephemeral UDP port
    let probe = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = probe.local_addr().expect("addr").to_string();
    drop(probe);

    let cfg = VksConfig {
        provider: "wbstream".to_owned(),
        room_url: "stab_gw".to_owned(),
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

    // Commit 9f20cd1: configured empty Telemost cookie file must advertise login=telemost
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

    // 1. Provider beacon with valid shortID assigns wbstream:stab_gw and carries login=telemost flag
    let (spec, flags) = send_wake_provider(&addr, "w.example.com", "wbstream", TEST_SHORT_ID)
        .await
        .expect("valid provider beacon");
    assert_eq!(spec, "wbstream:stab_gw");
    assert_eq!(flags, vec!["login=telemost".to_owned()]);
    assert_eq!(login_required_providers(), vec!["telemost".to_owned()]);

    // Wait for room to become active
    for _ in 0..20 {
        if watch_srv.active_rooms() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(watch_srv.active_rooms(), 1);

    // 2. Provider beacon with unknown shortID is rejected (no TXT answer)
    let bad = send_wake_provider(&addr, "w.example.com", "wbstream", OTHER_SHORT_ID).await;
    assert!(bad.is_err(), "unknown shortid must be rejected");

    // 3. Armed-room A query wake
    let rk = room_wake_key(TEST_SHORT_ID, "wbstream", "stab_gw");
    send_wake(&addr, "w.example.com", TEST_SHORT_ID, &rk)
        .await
        .expect("send_wake");

    let _ = stop_tx.send(true);
    watch_srv.shutdown_all();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn watch_server_telemost_pool_reuse_and_max_rooms_cap() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pool_file = tmp.path().join("tm-pool.txt");
    let pool = Arc::new(TelemostPool::new(Some(&pool_file)));
    pool.add("https://telemost.yandex.ru/j/pool-room-1");

    let watch_srv = WatchServer::new(Vec::new(), ServerHooks::default(), Duration::from_secs(30));
    watch_srv.set_telemost_pool(Arc::clone(&pool));
    watch_srv.set_max_rooms(1);
    watch_srv.set_native_serve(Arc::new(|_cfg, mut stop_rx| {
        Box::pin(async move {
            let _ = stop_rx.changed().await;
            Ok(())
        })
    }));

    // First assignment wakes the idle pool room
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

    // At cap=1, Telemost shares the busy pool room instead of creating a new one
    let second = watch_srv
        .assign_room("telemost")
        .await
        .expect("share busy telemost at cap");
    assert_eq!(second.room_url, "https://telemost.yandex.ru/j/pool-room-1");
    assert_eq!(watch_srv.active_rooms(), 1);

    // At cap=1, another provider fails over cleanly
    let cap_err = watch_srv.assign_room("jazz").await;
    assert!(cap_err.is_err());

    watch_srv.shutdown_all();
}
