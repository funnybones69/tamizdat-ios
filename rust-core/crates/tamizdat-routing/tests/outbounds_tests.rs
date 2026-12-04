use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use rusqlite::Connection;
use tamizdat_core::traits::{AsyncPacketConn, AsyncStream, TrafficAccounting};
use tamizdat_routing::outbounds::{
    ensure_schema, outbound_expvar_snapshot, parse_balancer_config, persist_outbound_stream_peak,
    BalancerConfig, BalancerDialer, DialerConfigKey, OutboundDialer, OutboundStreamTracker,
    Registry, RttSnapshot, TamizdatClient, TrackedDialer, UdpPacketConnAdapter,
    BALANCER_MODE_ALIVE, BALANCER_MODE_ROUND_ROBIN, BALANCER_PROBE_FAIL_DEMOTE,
};
use tokio::net::UdpSocket;

#[derive(Default)]
struct CallLog {
    calls: Mutex<Vec<String>>,
}

impl CallLog {
    fn push(&self, entry: impl Into<String>) {
        self.calls.lock().push(entry.into());
    }

    fn snapshot(&self) -> Vec<String> {
        self.calls.lock().clone()
    }
}

struct MockDialer {
    tag: String,
    log: Arc<CallLog>,
    fail_tcp: AtomicBool,
    fail_udp: AtomicBool,
    rtt_ms: AtomicI64,
    consec_fails: AtomicUsize,
    close_count: AtomicUsize,
}

impl MockDialer {
    fn new(tag: &str, log: Arc<CallLog>) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.to_string(),
            log,
            fail_tcp: AtomicBool::new(false),
            fail_udp: AtomicBool::new(false),
            rtt_ms: AtomicI64::new(-1),
            consec_fails: AtomicUsize::new(0),
            close_count: AtomicUsize::new(0),
        })
    }
}

#[async_trait]
impl OutboundDialer for MockDialer {
    fn kind(&self) -> &'static str {
        "tamizdat"
    }

    async fn dial_tcp(&self, _target: &str) -> io::Result<Box<dyn AsyncStream>> {
        self.log.push(self.tag.clone());
        if self.fail_tcp.load(Ordering::Acquire) {
            return Err(io::Error::other(format!("dial {} failed", self.tag)));
        }
        let (a, _b) = tokio::io::duplex(256);
        Ok(Box::new(a))
    }

    async fn dial_udp(&self, _target: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        self.log.push(format!("{}:udp", self.tag));
        if self.fail_udp.load(Ordering::Acquire) {
            return Err(io::Error::other(format!("udp {} failed", self.tag)));
        }
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        Ok(Box::new(UdpPacketConnAdapter::new(sock)))
    }

    async fn close(&self) -> io::Result<()> {
        self.close_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn rtt_probe_snapshot(&self) -> Option<RttSnapshot> {
        let rtt = self.rtt_ms.load(Ordering::Acquire);
        let fails = self.consec_fails.load(Ordering::Acquire);
        if rtt < 0 && fails == 0 {
            return None;
        }
        Some(RttSnapshot {
            p50_ms: rtt,
            count: if rtt >= 0 { 8 } else { 0 },
            last_ms: rtt,
            consec_fails: fails,
        })
    }

    fn config_key(&self) -> DialerConfigKey {
        DialerConfigKey::Custom(self.tag.clone())
    }
}

struct MockTamizdatClient {
    closed: Arc<AtomicUsize>,
}

#[async_trait]
impl TamizdatClient for MockTamizdatClient {
    async fn dial_tcp(&self, _target: &str) -> io::Result<Box<dyn AsyncStream>> {
        let (a, _b) = tokio::io::duplex(256);
        Ok(Box::new(a))
    }

    async fn dial_udp(&self, _target: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        Ok(Box::new(UdpPacketConnAdapter::new(sock)))
    }

    async fn close(&self) -> io::Result<()> {
        self.closed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

struct RecordingAccounting {
    entries: Mutex<Vec<(String, i64, i64)>>,
}

impl TrafficAccounting for RecordingAccounting {
    fn add_user(&self, _user_id: &str, _session_id: &str, _up: i64, _down: i64) {}

    fn add_outbound(&self, tag: &str, up: i64, down: i64) {
        self.entries.lock().push((tag.to_string(), up, down));
    }
}

#[test]
fn parse_balancer_config_json_and_uri_aliases() {
    let json_cfg = parse_balancer_config(
        r#"{"mode":"failover","members":["primary","backup"],"failover_on_high_rtt":true,"high_rtt_ms":750}"#,
    )
    .unwrap();
    assert_eq!(json_cfg.mode, BALANCER_MODE_ALIVE);
    assert_eq!(json_cfg.outbounds, vec!["primary", "backup"]);
    assert!(json_cfg.failover_on_high_rtt);
    assert_eq!(json_cfg.rtt_threshold_ms, 750);

    let uri_cfg =
        parse_balancer_config("balancer://rr?targets=a,b,c&failover_on_high_rtt=1&max_rtt_ms=250")
            .unwrap();
    assert_eq!(uri_cfg.mode, BALANCER_MODE_ROUND_ROBIN);
    assert_eq!(uri_cfg.outbounds, vec!["a", "b", "c"]);
    assert!(uri_cfg.failover_on_high_rtt);
    assert_eq!(uri_cfg.rtt_threshold_ms, 250);
}

#[tokio::test]
async fn balancer_alive_failover_high_rtt_hysteresis_and_probe_demotion() {
    // 1. High-RTT hysteresis: threshold=750ms, recovery=675ms (90%)
    let log = Arc::new(CallLog::default());
    let primary = MockDialer::new("primary", Arc::clone(&log));
    let backup = MockDialer::new("backup", Arc::clone(&log));
    primary.rtt_ms.store(1200, Ordering::Release);
    backup.rtt_ms.store(100, Ordering::Release);

    let mut by_tag = HashMap::new();
    by_tag.insert(
        "primary".into(),
        TrackedDialer::new("primary", primary.clone()),
    );
    by_tag.insert(
        "backup".into(),
        TrackedDialer::new("backup", backup.clone()),
    );

    let bal = BalancerDialer::new(
        "alive",
        BalancerConfig {
            mode: BALANCER_MODE_ALIVE.into(),
            outbounds: vec!["primary".into(), "backup".into()],
            failover_on_high_rtt: true,
            rtt_threshold_ms: 750,
        },
        &by_tag,
    )
    .unwrap();

    let _ = bal.dial_tcp("example.com:443").await.unwrap();
    primary.rtt_ms.store(700, Ordering::Release); // below 750 but > 675 -> stays on backup
    let _ = bal.dial_tcp("example.com:443").await.unwrap();
    primary.rtt_ms.store(600, Ordering::Release); // <= 675 -> recovers to primary
    let _ = bal.dial_tcp("example.com:443").await.unwrap();
    assert_eq!(log.snapshot(), vec!["backup", "backup", "primary"]);

    // 2. Consecutive probe failure demotion even with healthy frozen p50
    let log2 = Arc::new(CallLog::default());
    let p2 = MockDialer::new("primary", Arc::clone(&log2));
    let b2 = MockDialer::new("backup", Arc::clone(&log2));
    p2.rtt_ms.store(100, Ordering::Release);
    b2.rtt_ms.store(120, Ordering::Release);
    p2.consec_fails
        .store(BALANCER_PROBE_FAIL_DEMOTE, Ordering::Release);
    let mut map2 = HashMap::new();
    map2.insert("primary".into(), TrackedDialer::new("primary", p2.clone()));
    map2.insert("backup".into(), TrackedDialer::new("backup", b2.clone()));

    let bal2 = BalancerDialer::new(
        "alive2",
        BalancerConfig {
            mode: BALANCER_MODE_ALIVE.into(),
            outbounds: vec!["primary".into(), "backup".into()],
            failover_on_high_rtt: true,
            rtt_threshold_ms: 10_000,
        },
        &map2,
    )
    .unwrap();
    let _ = bal2.dial_tcp("example.com:443").await.unwrap();
    assert_eq!(log2.snapshot(), vec!["backup"]);
    p2.consec_fails.store(0, Ordering::Release);
    let _ = bal2.dial_tcp("example.com:443").await.unwrap();
    assert_eq!(log2.snapshot(), vec!["backup", "primary"]);

    // 3. Dial failure cooldown + round-robin + UDP failover
    let log3 = Arc::new(CallLog::default());
    let m1 = MockDialer::new("m1", Arc::clone(&log3));
    let m2 = MockDialer::new("m2", Arc::clone(&log3));
    m1.fail_tcp.store(true, Ordering::Release);
    m1.fail_udp.store(true, Ordering::Release);
    let mut map3 = HashMap::new();
    map3.insert("m1".into(), TrackedDialer::new("m1", m1.clone()));
    map3.insert("m2".into(), TrackedDialer::new("m2", m2.clone()));

    let bal_alive = BalancerDialer::new(
        "failover",
        BalancerConfig {
            mode: BALANCER_MODE_ALIVE.into(),
            outbounds: vec!["m1".into(), "m2".into()],
            failover_on_high_rtt: false,
            rtt_threshold_ms: 0,
        },
        &map3,
    )
    .unwrap()
    .with_timings(Duration::from_secs(30), Duration::from_secs(2));

    let _ = bal_alive.dial_tcp("example.com:443").await.unwrap(); // tries m1 -> fails -> m2
    let _ = bal_alive.dial_tcp("example.com:443").await.unwrap(); // m1 cooling -> directly m2
    let _ = bal_alive.dial_udp("1.1.1.1:53").await.unwrap(); // m1 cooling -> m2:udp
    assert_eq!(log3.snapshot(), vec!["m1", "m2", "m2", "m2:udp"]);

    // Round-robin alternates cleanly
    let log_rr = Arc::new(CallLog::default());
    let ra = MockDialer::new("a", Arc::clone(&log_rr));
    let rb = MockDialer::new("b", Arc::clone(&log_rr));
    let mut map_rr = HashMap::new();
    map_rr.insert("a".into(), TrackedDialer::new("a", ra));
    map_rr.insert("b".into(), TrackedDialer::new("b", rb));
    let bal_rr = BalancerDialer::new(
        "rr",
        BalancerConfig {
            mode: BALANCER_MODE_ROUND_ROBIN.into(),
            outbounds: vec!["a".into(), "b".into()],
            failover_on_high_rtt: false,
            rtt_threshold_ms: 0,
        },
        &map_rr,
    )
    .unwrap();
    let _ = bal_rr.dial_tcp("x:443").await.unwrap();
    let _ = bal_rr.dial_tcp("x:443").await.unwrap();
    let _ = bal_rr.dial_tcp("x:443").await.unwrap();
    assert_eq!(log_rr.snapshot(), vec!["a", "b", "a"]);
}

#[tokio::test]
async fn registry_sqlite_reload_lease_retirement_and_expvar_json() {
    let conn = Connection::open_in_memory().unwrap();
    ensure_schema(&conn).unwrap();

    let pubhex = "11".repeat(32);
    let sid1 = "aa".repeat(8);
    let sid2 = "bb".repeat(8);
    let uri1 = format!("tamizdat://1.2.3.4:443/?sni=ok.ru&pubkey={pubhex}&shortid={sid1}");
    let uri2 = format!("tamizdat://1.2.3.4:443/?sni=ok.ru&pubkey={pubhex}&shortid={sid2}");

    conn.execute(
        "INSERT INTO outbounds(tag, kind, uri, created_at, updated_at) VALUES
         ('via-a', 'tamizdat', ?1, 100, 100),
         ('block-out', 'blackhole', NULL, 100, 100),
         ('bal', 'balancer', '{\"mode\":\"alive\",\"outbounds\":[\"via-a\",\"direct\"]}', 100, 100)",
        [&uri1],
    )
    .unwrap();

    let created_clients = Arc::new(AtomicUsize::new(0));
    let closed_clients = Arc::new(AtomicUsize::new(0));
    let created_c = Arc::clone(&created_clients);
    let closed_c = Arc::clone(&closed_clients);

    let reg = Registry::new(Some(Arc::new(move |_cfg| {
        created_c.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(MockTamizdatClient {
            closed: Arc::clone(&closed_c),
        }))
    })));

    let accounting = Arc::new(RecordingAccounting {
        entries: Mutex::new(Vec::new()),
    });
    reg.set_recorder(Some(accounting.clone()));

    reg.reload(&conn).unwrap();
    assert_eq!(reg.tags(), vec!["bal", "block-out", "direct", "via-a"]);
    assert_eq!(reg.default_tag(), "direct");

    // Resolve & trigger lazy client construction + record outbound bytes
    let (lease1, tag) = reg.resolve("via-a");
    assert_eq!(tag, "via-a");
    let _s = lease1.dial_tcp("example.com:443").await.unwrap();
    lease1.record_bytes(1024, 4096);
    assert_eq!(created_clients.load(Ordering::Relaxed), 1);
    assert_eq!(
        accounting.entries.lock().as_slice(),
        &[("via-a".to_string(), 1024, 4096)]
    );

    // Reload with identical URI -> reuses existing TamizdatDialer (no close, no new client)
    reg.reload(&conn).unwrap();
    let (lease_reused, _) = reg.resolve("via-a");
    let _s2 = lease_reused.dial_tcp("example.com:443").await.unwrap();
    assert_eq!(created_clients.load(Ordering::Relaxed), 1);
    assert_eq!(closed_clients.load(Ordering::Relaxed), 0);
    drop(lease_reused);

    // Update URI -> old dialer retired, NOT closed while lease1 is still held!
    conn.execute("UPDATE outbounds SET uri=?1 WHERE tag='via-a'", [&uri2])
        .unwrap();
    reg.reload(&conn).unwrap();
    tokio::task::yield_now().await;
    assert_eq!(closed_clients.load(Ordering::Relaxed), 0);

    // Dropping final lease closes retired generation
    drop(lease1);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(closed_clients.load(Ordering::Relaxed), 1);

    // ResolveExact fails closed for unknown tag
    assert!(reg.resolve_exact("does-not-exist").is_err());

    // Blackhole rejects dials
    let (bh, _) = reg.resolve_exact("block-out").unwrap();
    assert!(bh.dial_tcp("example.com:443").await.is_err());
    assert!(bh.dial_udp("1.1.1.1:53").await.is_err());

    // Stream tracker + peak persistence + exact `tamizdat_outbounds` expvar JSON
    let tracker = OutboundStreamTracker::new();
    let (g1, p1) = tracker.acquire("via-a", "tcp");
    assert!(p1.advanced);
    persist_outbound_stream_peak(&conn, "via-a", p1).unwrap();
    let (_g2, p2) = tracker.acquire("via-a", "udp");
    assert!(p2.advanced);
    persist_outbound_stream_peak(&conn, "via-a", p2).unwrap();
    tracker.record_dial_failure("via-a", "tcp", Some("i/o timeout"));

    let snap = outbound_expvar_snapshot(&conn, Some(&tracker));
    let json_val = serde_json::to_value(&snap).unwrap();
    let via_a = &json_val["via-a"];
    assert_eq!(via_a["tag"], "via-a");
    assert_eq!(via_a["kind"], "tamizdat");
    assert_eq!(via_a["h2_live_streams"], 2);
    assert_eq!(via_a["h2_live_tcp_streams"], 1);
    assert_eq!(via_a["h2_live_udp_streams"], 1);
    assert_eq!(via_a["h2_peak_streams"], 2);
    assert_eq!(via_a["h2_peak_tcp_streams"], 1);
    assert_eq!(via_a["h2_peak_udp_streams"], 1);
    assert!(via_a["h2_peak_at"].as_i64().unwrap() > 0);
    assert_eq!(via_a["h2_dial_failed_tcp_streams"], 1);
    assert_eq!(via_a["h2_dial_failed_udp_streams"], 0);
    assert_eq!(via_a["h2_dial_failed_network"], "tcp");
    assert_eq!(via_a["h2_dial_failed_error"], "i/o timeout");

    drop(g1);
    assert_eq!(tracker.snapshot("via-a").live_tcp, 0);
    assert_eq!(tracker.snapshot("via-a").live_udp, 1);
}

#[tokio::test]
async fn direct_dialer_udp_bind_ip_respects_address_family_without_double_bind() {
    use std::net::{IpAddr, Ipv4Addr};
    use tamizdat_routing::outbounds::DirectDialer;

    let d = DirectDialer {
        timeout: Duration::from_secs(2),
        bind_iface: String::new(),
        bind_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    };
    let v4_pkt = d.dial_udp("127.0.0.1:53").await.unwrap();
    assert_eq!(
        v4_pkt.local_addr().unwrap().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );

    // Mismatched IPv4 bind_ip for IPv6 target must fall back to [::]:0 instead of EINVAL.
    if let Ok(v6_pkt) = d.dial_udp("[::1]:53").await {
        assert!(v6_pkt.local_addr().unwrap().is_ipv6());
    }
}

#[tokio::test]
async fn registry_reload_reuses_unchanged_balancer_preserving_rr_and_cooldown() {
    let conn = Connection::open_in_memory().unwrap();
    ensure_schema(&conn).unwrap();

    let pubhex = "11".repeat(32);
    let uri_a = format!("tamizdat://127.0.0.1:443/?sni=ok.ru&pubkey={pubhex}&shortid=1111111111111111");
    let uri_b = format!("tamizdat://127.0.0.2:443/?sni=ok.ru&pubkey={pubhex}&shortid=2222222222222222");
    let uri_extra = format!("tamizdat://127.0.0.3:443/?sni=ok.ru&pubkey={pubhex}&shortid=3333333333333333");

    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let ha = Arc::clone(&hits_a);
    let hb = Arc::clone(&hits_b);

    let factory: tamizdat_routing::ClientFactory = Arc::new(move |cfg| {
        let is_a = cfg.server_addr.starts_with("127.0.0.1:");
        let counter = if is_a { Arc::clone(&ha) } else { Arc::clone(&hb) };
        Ok(Arc::new(CountingDialClient {
            dials: counter,
            fail_first: is_a,
            failed_once: AtomicBool::new(false),
        }))
    });

    conn.execute(
        "INSERT INTO outbounds(tag, kind, uri, created_at, updated_at) VALUES('mem-a', 'tamizdat', ?1, 1, 1)",
        [&uri_a],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outbounds(tag, kind, uri, created_at, updated_at) VALUES('mem-b', 'tamizdat', ?1, 1, 1)",
        [&uri_b],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outbounds(tag, kind, uri, created_at, updated_at) VALUES('bal-alive', 'balancer', '{\"mode\":\"alive\",\"outbounds\":[\"mem-a\",\"mem-b\"]}', 1, 1)",
        [],
    )
    .unwrap();

    let reg = Registry::new(Some(factory));
    reg.reload(&conn).unwrap();

    // First dial: mem-a fails once -> enters 30s cooldown, failover succeeds on mem-b.
    let (lease1, _) = reg.resolve("bal-alive");
    let _ = lease1.dial_tcp("example.com:443").await.unwrap();
    assert_eq!(hits_a.load(Ordering::Relaxed), 1);
    assert_eq!(hits_b.load(Ordering::Relaxed), 1);
    drop(lease1);

    // Unrelated SIGHUP reload (add an unrelated outbound) MUST reuse `bal-alive`
    // so mem-a remains in cooldown and next dial goes straight to mem-b.
    conn.execute(
        "INSERT INTO outbounds(tag, kind, uri, created_at, updated_at) VALUES('unrelated', 'tamizdat', ?1, 2, 2)",
        [&uri_extra],
    )
    .unwrap();
    reg.reload(&conn).unwrap();

    let (lease2, _) = reg.resolve("bal-alive");
    let _ = lease2.dial_tcp("example.com:443").await.unwrap();
    assert_eq!(
        hits_a.load(Ordering::Relaxed),
        1,
        "reused BalancerDialer must preserve mem-a cooldown across unrelated SIGHUP"
    );
    assert_eq!(hits_b.load(Ordering::Relaxed), 2);
}

struct CountingDialClient {
    dials: Arc<AtomicUsize>,
    fail_first: bool,
    failed_once: AtomicBool,
}

#[async_trait::async_trait]
impl TamizdatClient for CountingDialClient {
    async fn dial_tcp(&self, _addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        self.dials.fetch_add(1, Ordering::Relaxed);
        if self.fail_first && !self.failed_once.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "primary down"));
        }
        let (a, _b) = tokio::io::duplex(64);
        Ok(Box::new(a))
    }

    async fn dial_udp(&self, _addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        Err(io::Error::other("unused"))
    }
}

#[test]
fn node_outbounds_ipv6_nat64_ssrf_guard() {
    use std::net::IpAddr;
    use tamizdat_routing::node::outbounds::is_unsafe_ip;

    for blocked in [
        "64:ff9b::10.0.0.1",
        "64:ff9b:1::1",
        "::ffff:0:10.0.0.1",
        "::10.0.0.1",
        "100::1",
        "fec0::1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(is_unsafe_ip(ip), "expected {blocked} to be blocked by SSRF guard");
    }
    let public: IpAddr = "2606:4700:4700::1111".parse().unwrap();
    assert!(!is_unsafe_ip(public));
}
