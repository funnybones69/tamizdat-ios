//! Tests for `desktop` helpers: tray multi-profile config, health/network
//! fingerprinting, logring & rotating log writer, WGTURN creds cache, `SO_MARK`,
//! PID file guard, and `/debug/vars` expvar HTTP endpoint.

use std::sync::Arc;
use std::time::Duration;

use tamizdat_core::rtt_probe::RttProbe;
use tamizdat_tun::desktop::{
    classify_connection_log, fingerprint_physical_network, load_tray_config,
    load_wgturn_creds_file, on_ready_hit, parse_go_duration, parse_so_mark,
    parse_turn_url_metadata, parse_wgturn_creds_json, save_active_profile, save_wgturn_creds,
    short_network_fingerprint, spawn_expvar_server, ConnectionLogSignal, ExpvarExtras, LogRing,
    NodeRoutingProxyClient, PhysicalAdapterSnapshot, PidFileGuard, RotatingLogWriter,
    TurnServerMeta, WgTurnCredentials, WgTurnProxyClient, WgTurnProxyConfig,
};
use tamizdat_tun::tunengine::options::{FlowRequest, NetworkKind, RequestProxyClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TEST_PUB: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TEST_SID: &str = "0123456789abcdef";

#[test]
fn tray_multi_profile_config_and_active_state_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.uri");
    let uri1 = format!(
        "tamizdat://1.1.1.1:443/?sni=ya.ru&pubkey={TEST_PUB}&shortid={TEST_SID}&fp=chrome&transport=h2"
    );
    let uri2 = format!(
        "tamizdat://2.2.2.2:443/?sni=vk.com&pubkey={TEST_PUB}&shortid={TEST_SID}&transport=fragpoc&fragpoc_workers=80&fragpoc_secure=true&fragpoc_udp_policy=dns-only&bypass_routes=api.openai.com,ya.ru&tun_mtu=1400"
    );
    std::fs::write(&cfg_path, format!("# comment\n{uri1}\n\n{uri2}\n")).unwrap();

    let cfg = load_tray_config(&cfg_path).unwrap();
    assert_eq!(cfg.profiles.len(), 2);
    assert_eq!(cfg.active_index, 0);
    assert_eq!(cfg.profiles[1].transport, "fragpoc");
    assert_eq!(cfg.profiles[1].fragpoc_workers, 80);
    assert!(cfg.profiles[1].fragpoc_secure);
    assert_eq!(
        cfg.profiles[1].bypass_routes,
        vec!["api.openai.com", "ya.ru"]
    );
    assert_eq!(cfg.profiles[1].tun.mtu, 1400);

    // Save second profile as active and reload
    save_active_profile(&cfg.state_path, &cfg.profiles[1]).unwrap();
    let reloaded = load_tray_config(&cfg_path).unwrap();
    assert_eq!(reloaded.active_index, 1);
    assert_eq!(reloaded.active().server, "2.2.2.2:443");
}

#[test]
fn health_classifier_and_network_fingerprint_invariance() {
    assert_eq!(
        classify_connection_log("WARN: dial failed: connection reset by peer"),
        ConnectionLogSignal::Degraded
    );
    assert_eq!(
        classify_connection_log("cleanup warning: optional error ignored"),
        ConnectionLogSignal::Neutral
    );
    assert!(on_ready_hit("auto-routing configured on Samizdat"));
    assert!(!on_ready_hit("TUN up: name=Samizdat"));

    let a1 = PhysicalAdapterSnapshot {
        network_guid: "{A}".into(),
        if_index: 1,
        luid: 10,
        name: "Ethernet".into(),
        ipv4: vec!["192.168.1.2".into(), "192.168.1.3".into()],
        gateways: vec!["192.168.1.1".into()],
    };
    let a2 = PhysicalAdapterSnapshot {
        network_guid: "{B}".into(),
        if_index: 2,
        luid: 20,
        name: "Wi-Fi".into(),
        ipv4: vec!["10.0.0.5".into()],
        gateways: vec!["10.0.0.1".into()],
    };
    let fp_ab = fingerprint_physical_network(&[a1.clone(), a2.clone()]);
    let fp_ba = fingerprint_physical_network(&[a2, a1]);
    assert_eq!(fp_ab, fp_ba);
    assert_eq!(short_network_fingerprint(&fp_ab).len(), 12);
}

#[test]
fn logring_and_rotating_log_writer() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("tray.log");
    let writer = RotatingLogWriter::open(&log_path, 40, 0).unwrap();
    let ring = LogRing::new(3);
    ring.set_file(Some(writer));

    for i in 1..=5 {
        ring.log_line(&format!("line-{i} payload data"));
    }
    let snap = ring.snapshot();
    assert!(!snap.contains("line-1"));
    assert!(snap.contains("line-3"));
    assert!(snap.contains("line-5"));
    // With max_backups=0, no .1 backup is left behind
    assert!(!dir.path().join("tray.log.1").exists());
}

#[test]
fn wgturn_proxy_creds_somark_pidfile_and_durations() {
    assert_eq!(parse_so_mark("0x42").unwrap(), 0x42);
    assert_eq!(parse_so_mark("157").unwrap(), 157);
    assert_eq!(parse_so_mark("0").unwrap(), 0);
    assert!(parse_so_mark("0xZZ").is_err());

    assert_eq!(
        parse_go_duration("500ms").unwrap(),
        Duration::from_millis(500)
    );
    assert_eq!(parse_go_duration("3s").unwrap(), Duration::from_secs(3));
    assert_eq!(parse_go_duration("5m").unwrap(), Duration::from_secs(300));
    assert!(parse_go_duration("-1s").is_err());

    let (meta, addr) = parse_turn_url_metadata("turns:193.203.43.11:19302?transport=tcp").unwrap();
    assert_eq!(addr, "193.203.43.11:19302");
    assert_eq!(meta.scheme, "turns");
    assert_eq!(meta.transport, "tcp");

    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("vkturn-creds.json");
    let creds = WgTurnCredentials {
        user: "u1".into(),
        pass: "p1".into(),
        turn_urls: vec!["193.203.43.11:19302".into()],
        turn_servers: vec![TurnServerMeta {
            host: "193.203.43.11".into(),
            port: 19302,
            scheme: "turn".into(),
            transport: "tcp".into(),
        }],
        lifetime_sec: 1800,
    };
    save_wgturn_creds(&cache, &["hash-a".into()], &creds).unwrap();
    let loaded = load_wgturn_creds_file(&cache).unwrap();
    assert_eq!(loaded.user, "u1");
    assert_eq!(loaded.turn_urls, vec!["193.203.43.11:19302"]);

    // Expired cache must be rejected
    let expired_json = br#"{
        "username":"u1","password":"p1",
        "turn_servers":["1.2.3.4:3478"],
        "expires_at":"2020-01-01T00:00:00Z"
    }"#;
    let (_, exp) = parse_wgturn_creds_json(expired_json).unwrap();
    assert!(exp.is_some());
    let exp_path = dir.path().join("expired.json");
    std::fs::write(&exp_path, expired_json).unwrap();
    assert!(load_wgturn_creds_file(&exp_path).is_err());

    // PID file guard writes and removes on Drop
    let pid_path = dir.path().join("test.pid");
    {
        let _g = PidFileGuard::create(&pid_path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&pid_path).unwrap().trim(),
            std::process::id().to_string()
        );
    }
    assert!(!pid_path.exists());
}

#[tokio::test]
async fn expvar_http_server_serves_debug_vars_json() {
    let probe = Arc::new(RttProbe::new("1.1.1.1:80"));
    probe.record_sample(Duration::from_millis(25));
    let (addr, handle) = spawn_expvar_server(
        "127.0.0.1:0",
        ExpvarExtras {
            rtt_probe: Some(probe),
            transport: Some("h2".into()),
        },
    )
    .await
    .unwrap();

    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(b"GET /debug/vars HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    conn.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let body = text.split("\r\n\r\n").nth(1).expect("http body");
    let v: serde_json::Value = serde_json::from_str(body).expect("valid expvar JSON");
    assert!(v.get("tamizdat_local_tun").is_some());
    assert!(v.get("tamizdat_tun_dialer").is_some());
    assert_eq!(v["tamizdat_rtt_probe"]["p50_ms"], 25);
    assert_eq!(v["tamizdat_transport"], "h2");
    assert!(v["cmdline"].is_array());
    handle.abort();
}

#[tokio::test]
async fn wgturn_proxy_client_writes_degraded_state_when_creds_missing_without_vk_hash() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("wgturn-state.json");
    let bad_cache = dir.path().join("missing-creds.json");
    let cfg = WgTurnProxyConfig {
        peer_addr: "127.0.0.1:443".into(),
        cred_cache: Some(bad_cache),
        state_path: state_path.clone(),
        startup_wait: Duration::from_secs(2),
        ..WgTurnProxyConfig::default()
    };
    let err = WgTurnProxyClient::start(cfg)
        .await
        .err()
        .expect("missing cache without vk_hashes must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    let raw = std::fs::read_to_string(&state_path).expect("state file written");
    let val: serde_json::Value = serde_json::from_str(&raw).expect("valid state JSON");
    assert_eq!(val["state"], "degraded");
    assert_eq!(val["last_error"], "creds");
}

#[test]
fn wgturn_creds_file_clamps_lifetime_to_remaining_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("short-ttl.json");
    let exp = time::OffsetDateTime::now_utc() + time::Duration::seconds(180);
    let exp_str = exp
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let payload = serde_json::json!({
        "username": "u1",
        "password": "p1",
        "turn_servers": ["1.2.3.4:3478"],
        "lifetime_sec": 3600,
        "expires_at": exp_str,
    });
    std::fs::write(&cache, serde_json::to_vec(&payload).unwrap()).unwrap();
    let loaded = load_wgturn_creds_file(&cache).unwrap();
    assert!(
        loaded.lifetime_sec > 0 && loaded.lifetime_sec <= 185,
        "expected lifetime_sec clamped near 180s, got {}",
        loaded.lifetime_sec
    );
}

#[tokio::test]
async fn node_routing_proxy_client_dispatches_blackhole_rules() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("routing.json");
    let cfg_json = serde_json::json!({
        "outbounds": [
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "defaultOutbound": "direct",
            "rules": [
                { "domain": ["blocked.example"], "outboundTag": "block" }
            ]
        }
    });
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_json).unwrap()).unwrap();
    let proxy = NodeRoutingProxyClient::from_file(&cfg_path).unwrap();
    let req = FlowRequest {
        network: NetworkKind::Tcp,
        target_host: "sub.blocked.example".into(),
        target_port: 443,
        source_ip: None,
        inbound_tag: "tun".into(),
        user: String::new(),
    };
    let err = proxy
        .dial_request(&req)
        .await
        .err()
        .expect("blackhole rule must reject");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
}
