//! Tests for `localtun`: policy compilation & ChinaDNS limits, `dnsplan`,
//! `fakeip_match`, `dnsmasq_state`, `chinadns_cache`, `dns_forwarder`,
//! `selective` nftables script generation & atomic rollback, `LocalTunClient`
//! fake-IP recovery & direct UDP translation, and `LocalTunManager` crash recovery
//! + `tamizdat_local_tun` expvar JSON.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use ipnet::{IpNet, Ipv4Net};
use parking_lot::Mutex;
use tamizdat_core::traits::{
    AsyncDialer, AsyncPacketConn, AsyncStream, RoutingResolver, TrafficAccounting,
};
use tamizdat_fakeip::Table as FakeIpTable;
use tamizdat_tun::localtun::{
    build_dns_question, build_ingress_policy, build_status_json, classify_fingerprint,
    clean_dnsmasq_snapshot, current_local_tun_expvar_json, decode_dns_qname, dns_plan_fingerprint,
    domain_matcher_for_policy, enforce_china_dns_group_limit,
    load_or_create_fake_table_with_legacy, managed_dns_cache_fingerprint, normalize_ipv4_prefixes,
    parse_china_dns_cache, parse_dns_fallback_servers, prepare_china_dns_cache,
    prepare_enabled_config, read_dnsmasq_state_from, render_selective_nft_config,
    render_selective_nft_config_active, tag_plan_for_config, validate_config, ChinaDnsCacheQuery,
    CommandError, CommandRunner, DirectUdpResolver, DnsForwarder, DnsmasqSnapshot, FakeClass,
    GeoProvider, GeoSiteEntry, IngressAction, LoadedRule, LocalTunClient, LocalTunConfig,
    LocalTunManager, OutboundResolver, PolicyDomainMatcher, PolicySnapshot, RuleMatchSpec,
    SelectiveRouteController,
};
use tamizdat_tun::tunengine::options::{FlowRequest, NetworkKind, RequestProxyClient};
use tokio::net::{TcpListener, UdpSocket};

struct StubGeo;
impl GeoProvider for StubGeo {
    fn geoip_cidrs(&self, name: &str) -> Vec<IpNet> {
        if name == "ru" {
            vec!["95.108.0.0/16".parse().unwrap()]
        } else {
            Vec::new()
        }
    }
    fn geosite_domains(&self, name: &str) -> Vec<GeoSiteEntry> {
        if name == "openai" {
            vec![
                GeoSiteEntry {
                    kind: "domain".into(),
                    value: "openai.com".into(),
                },
                GeoSiteEntry {
                    kind: "regex".into(),
                    value: ".*ignored.*".into(),
                },
            ]
        } else {
            Vec::new()
        }
    }
}

fn rule(priority: i64, outbound: &str, m: RuleMatchSpec) -> LoadedRule {
    LoadedRule {
        priority,
        outbound_tag: outbound.to_string(),
        r#match: m,
    }
}

#[test]
fn policy_coalescing_prefix_normalization_limits_and_fingerprint() {
    let snap = PolicySnapshot {
        geodb: Some(Arc::new(StubGeo)),
        rules: vec![
            rule(
                10,
                "tun-eu",
                RuleMatchSpec {
                    domain: vec!["youtube.com".into(), "full:youtu.be".into()],
                    ..Default::default()
                },
            ),
            // Adjacent identical-action domain rule must coalesce into 1 ChinaDNS group
            rule(
                20,
                "tun-fi",
                RuleMatchSpec {
                    geosite: vec!["openai".into()],
                    ..Default::default()
                },
            ),
            rule(
                30,
                "direct",
                RuleMatchSpec {
                    geoip: vec!["ru".into()],
                    ip: vec!["95.108.128.0/24".into(), "8.8.8.8".into()],
                    ..Default::default()
                },
            ),
        ],
    };

    let policy = build_ingress_policy(Some(&snap), "router").expect("valid policy");
    assert_eq!(
        policy.dynamic_groups, 1,
        "adjacent tunnel domain rules coalesce"
    );
    assert_eq!(policy.rules.len(), 2);
    assert_eq!(policy.rules[0].action, IngressAction::Tunnel);
    assert_eq!(
        policy.rules[0].domains,
        vec!["youtube.com", "youtu.be", "openai.com"]
    );
    // 95.108.128.0/24 is covered by 95.108.0.0/16 and must be stripped
    assert_eq!(policy.rules[1].ipv4.len(), 2);
    enforce_china_dns_group_limit(&policy).expect("within 6 groups");

    // Re-pointing tunnel outbound tag preserves classifier fingerprint (zero-downtime reload)
    let mut snap2 = snap.clone();
    snap2.rules[0].outbound_tag = "tun-de".into();
    assert_eq!(
        classify_fingerprint(Some(&snap), "router").unwrap(),
        classify_fingerprint(Some(&snap2), "router").unwrap()
    );

    // Combining domain + IP in a single rule is rejected
    let bad = PolicySnapshot {
        geodb: None,
        rules: vec![rule(
            1,
            "tun-eu",
            RuleMatchSpec {
                domain: vec!["example.com".into()],
                ip: vec!["1.1.1.1/32".into()],
                ..Default::default()
            },
        )],
    };
    assert!(build_ingress_policy(Some(&bad), "router")
        .unwrap_err()
        .contains("combines domain and IP"));

    // Exceeding 6 non-mergeable ChinaDNS groups fails real-IP check
    let mut many = Vec::new();
    for i in 0..7 {
        many.push(rule(
            i,
            if i % 2 == 0 { "tun-eu" } else { "direct" },
            RuleMatchSpec {
                domain: vec![format!("d{i}.example.com")],
                ..Default::default()
            },
        ));
    }
    let pol7 = build_ingress_policy(
        Some(&PolicySnapshot {
            rules: many,
            geodb: None,
        }),
        "router",
    )
    .expect("builds for fake-ip");
    assert_eq!(pol7.dynamic_groups, 7);
    assert!(enforce_china_dns_group_limit(&pol7).is_err());

    // Prefix normalization strips duplicates and covered subnets
    let norm = normalize_ipv4_prefixes(vec![
        "10.0.1.0/24".parse::<Ipv4Net>().unwrap(),
        "10.0.0.0/16".parse::<Ipv4Net>().unwrap(),
        "10.0.0.0/16".parse::<Ipv4Net>().unwrap(),
    ]);
    assert_eq!(norm, vec!["10.0.0.0/16".parse::<Ipv4Net>().unwrap()]);
}

#[test]
fn dnsplan_and_fakeip_domain_matcher_with_bypass() {
    let snap_a = PolicySnapshot {
        geodb: None,
        rules: vec![rule(
            1,
            "tun-eu",
            RuleMatchSpec {
                domain: vec!["example.com".into(), "full:exact.test".into()],
                ..Default::default()
            },
        )],
    };
    let snap_b = PolicySnapshot {
        geodb: None,
        rules: vec![rule(
            1,
            "tun-eu",
            RuleMatchSpec {
                domain: vec!["other.com".into(), "full:exact.test".into()],
                ..Default::default()
            },
        )],
    };
    let pol_a = build_ingress_policy(Some(&snap_a), "router").unwrap();
    let pol_b = build_ingress_policy(Some(&snap_b), "router").unwrap();
    // Same dynamic group count (1), different domains -> MUST yield distinct fingerprints!
    assert_ne!(dns_plan_fingerprint(&pol_a), dns_plan_fingerprint(&pol_b));

    let m = domain_matcher_for_policy(&pol_a);
    assert!(m.matches("sub.example.com."));
    assert!(m.matches("EXACT.TEST"));
    assert!(!m.matches("unruled.org"));

    let m_bypass =
        PolicyDomainMatcher::from_policy_with_bypass(&pol_a, &["proxy.example.com".to_string()]);
    assert!(m_bypass.matches("app.example.com"));
    assert!(!m_bypass.matches("proxy.example.com"));
    assert!(!m_bypass.matches("edge.proxy.example.com"));
}

#[test]
fn dnsmasq_state_cleaning_and_corruption_detection() {
    let cleaned = clean_dnsmasq_snapshot(DnsmasqSnapshot {
        servers: vec![
            "127.0.0.1#5335".into(),
            "127.0.0.1#65353".into(),
            "127.0.0.1#41234".into(),
            "77.88.8.8".into(),
            "77.88.8.8".into(),
        ],
        managed_servers: vec!["127.0.0.1#41234".into()],
        strict_order: "1".into(),
        strict_order_set: true,
    });
    assert_eq!(cleaned.servers, vec!["77.88.8.8"]);

    let dir = tempfile::tempdir().unwrap();
    let primary = dir.path().join("primary.json");
    let legacy = dir.path().join("legacy.json");
    std::fs::write(&primary, "{}").unwrap(); // empty remnant must not mask legacy
    std::fs::write(
        &legacy,
        r#"{"servers":["1.1.1.1"],"strict_order_set":false}"#,
    )
    .unwrap();
    let loaded = read_dnsmasq_state_from(&[&primary, &legacy])
        .unwrap()
        .expect("migrates from legacy");
    assert_eq!(loaded.servers, vec!["1.1.1.1"]);

    std::fs::write(&primary, "{corrupt json").unwrap();
    assert!(read_dnsmasq_state_from(&[&primary]).is_err());
}

#[test]
fn chinadns_cache_binary_parser_and_reset() {
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let fp1 = managed_dns_cache_fingerprint(&["1.1.1.1:53".into()]);
    let fp2 = managed_dns_cache_fingerprint(&["8.8.8.8:53".into()]);
    assert_ne!(fp1, fp2);

    // Build two native CacheMsg entries: one live A record (MixedCase.Example), one expired
    let build_entry = |updated_at: u64, ttl: i32, qname: &[u8], qtype: u16| -> Vec<u8> {
        let mut msg = vec![0u8; 12];
        msg.extend_from_slice(qname);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut hdr = [0u8; 24];
        hdr[0..8].copy_from_slice(&updated_at.to_ne_bytes());
        hdr[12..16].copy_from_slice(&ttl.to_ne_bytes());
        hdr[20..22].copy_from_slice(&(msg.len() as u16).to_ne_bytes());
        hdr[22] = qname.len() as u8;
        let mut rec = Vec::new();
        rec.extend_from_slice(&hdr);
        rec.extend_from_slice(&msg);
        rec
    };

    let qname = b"\x09MixedCase\x07Example\x00";
    assert_eq!(decode_dns_qname(qname).unwrap(), "MixedCase.Example");
    let mut blob = build_entry(1_699_999_950, 300, qname, 1);
    blob.extend_from_slice(&build_entry(1_699_999_000, 10, b"\x03old\x03com\x00", 1));

    let parsed = parse_china_dns_cache(&blob, now).unwrap();
    assert_eq!(
        parsed,
        vec![ChinaDnsCacheQuery {
            name: "MixedCase.Example".into(),
            qtype: 1,
        }]
    );

    let (pkt, id) = build_dns_question(&parsed[0]).unwrap();
    assert_eq!(u16::from_be_bytes([pkt[0], pkt[1]]), id);

    // Truncated cache is reset cleanly on prepare
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("cache.db");
    let meta_path = dir.path().join("cache.meta");
    std::fs::write(&meta_path, format!("{fp1}\n")).unwrap();
    std::fs::write(&cache_path, [1u8, 2, 3, 4]).unwrap();
    let res = prepare_china_dns_cache(&cache_path, &meta_path, &fp1, now).unwrap();
    assert!(res.is_empty());
    assert!(std::fs::read(&cache_path).unwrap().is_empty());
}

#[tokio::test]
async fn dns_forwarder_parses_specs_and_retries_truncated_udp_over_tcp() {
    let parsed =
        parse_dns_fallback_servers("1.1.1.1, [2606:4700:4700::1111]:5353\n9.9.9.9:53").unwrap();
    assert_eq!(
        parsed,
        vec!["1.1.1.1:53", "[2606:4700:4700::1111]:5353", "9.9.9.9:53"]
    );
    assert!(parse_dns_fallback_servers("bad host!").is_err());

    // Mock upstream: UDP replies with TC=1, TCP replies with full answer
    let up_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_udp.local_addr().unwrap().port();
    let up_tcp = TcpListener::bind(("127.0.0.1", up_port)).await.unwrap();

    let udp_srv = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        if let Ok((n, peer)) = up_udp.recv_from(&mut buf).await {
            let mut reply = buf[..n].to_vec();
            reply[2] |= 0x82; // QR=1 | TC=1
            let _ = up_udp.send_to(&reply, peer).await;
        }
    });
    let tcp_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = up_tcp.accept().await {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut len_b = [0u8; 2];
            s.read_exact(&mut len_b).await.unwrap();
            let len = u16::from_be_bytes(len_b) as usize;
            let mut q = vec![0u8; len];
            s.read_exact(&mut q).await.unwrap();
            q[2] = 0x81; // QR=1, TC=0
            q.extend_from_slice(b"TCP!");
            let out_len = (q.len() as u16).to_be_bytes();
            s.write_all(&out_len).await.unwrap();
            s.write_all(&q).await.unwrap();
        }
    });

    let fwd = DnsForwarder::start(vec![format!("127.0.0.1:{up_port}")])
        .await
        .unwrap();
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut query = vec![0u8; 20];
    query[0..2].copy_from_slice(&0x4242u16.to_be_bytes());
    cli.send_to(&query, fwd.addr()).await.unwrap();
    let mut resp = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), cli.recv_from(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&resp[n - 4..n], b"TCP!");

    fwd.close().await;
    let _ = udp_srv.await;
    let _ = tcp_srv.await;
}

struct MockRunner {
    log: Mutex<Vec<(String, Option<String>)>>,
    fail_on_dry_run: AtomicBool,
}

impl MockRunner {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            log: Mutex::new(Vec::new()),
            fail_on_dry_run: AtomicBool::new(false),
        })
    }
}

#[async_trait]
impl CommandRunner for MockRunner {
    async fn run(
        &self,
        stdin: Option<&[u8]>,
        program: &str,
        args: &[&str],
    ) -> Result<String, CommandError> {
        let cmd = format!("{program} {}", args.join(" "));
        let stdin_str = stdin.map(|b| String::from_utf8_lossy(b).into_owned());
        self.log.lock().push((cmd.clone(), stdin_str));
        if self.fail_on_dry_run.load(Ordering::Relaxed) && cmd == "nft -c -f -" {
            return Err(CommandError {
                command: cmd,
                output: "syntax error".into(),
                not_found_exe: false,
            });
        }
        Ok(String::new())
    }
}

#[tokio::test]
async fn selective_nftables_generation_and_atomic_rollback() {
    let snap1 = PolicySnapshot {
        geodb: None,
        rules: vec![
            rule(
                1,
                "tun-eu",
                RuleMatchSpec {
                    domain: vec!["youtube.com".into()],
                    ..Default::default()
                },
            ),
            rule(
                2,
                "block",
                RuleMatchSpec {
                    ip: vec!["203.0.113.0/24".into()],
                    network: "udp".into(),
                    port: "443".into(),
                    ..Default::default()
                },
            ),
        ],
    };
    let mut cfg = LocalTunConfig {
        user_id: "u1".into(),
        user_name: "router".into(),
        enabled: true,
        interface: "br-lan".into(),
        auto_route: true,
        bypass_private: true,
        fail_closed: true,
        fake_ip: true,
        fake_dns_hijack: true,
        policy: Some(Arc::new(snap1.clone())),
        ..LocalTunConfig::default()
    }
    .normalized();
    prepare_enabled_config(&mut cfg).unwrap();
    validate_config(&cfg).unwrap();

    let pol1 = build_ingress_policy(Some(&snap1), "router").unwrap();
    let staged = render_selective_nft_config(&cfg, &pol1, &["br-lan".into()]);
    assert!(staged.contains(
        "set fakeip_v4 { type ipv4_addr; flags interval; elements = { 198.19.0.0/16 }; }"
    ));
    assert!(staged.contains("chain dnshijack {"));
    assert!(staged.contains("jump killswitch;"));
    assert!(staged.contains("meta l4proto udp th dport { 443 } ip daddr @r14 drop"));

    let active = render_selective_nft_config_active(&cfg, &pol1, &["br-lan".into()]);
    assert!(active.starts_with("flush table inet tamizdat_local\n"));
    assert!(active.contains("add rule inet tamizdat_local prerouting jump classify"));
    assert!(!active.contains("jump killswitch;"));

    // Test atomic rollback in real-IP mode when ChinaDNS update fails
    let mut cfg_real = cfg.clone();
    cfg_real.fake_ip = false;
    cfg_real.fail_closed = false;
    let runner = MockRunner::new();
    let ctrl = SelectiveRouteController::new(cfg_real, runner.clone())
        .with_china_dns_update_hook(Arc::new(|_| Err("chinadns reload failed".into())));
    ctrl.setup().await.unwrap();

    let snap2 = PolicySnapshot {
        geodb: None,
        rules: vec![rule(
            1,
            "tun-eu",
            RuleMatchSpec {
                domain: vec!["openai.com".into()],
                ..Default::default()
            },
        )],
    };
    let pol2 = build_ingress_policy(Some(&snap2), "router").unwrap();
    let err = ctrl.apply_policy(pol2).await.unwrap_err();
    assert!(err.contains("fully rolled back to previous policy"));

    // Verify sequence: dry-run (`nft -c -f -`), apply (`nft -f -`), rollback (`nft -f -` with youtube.com/r04)
    let cmds: Vec<String> = runner.log.lock().iter().map(|(c, _)| c.clone()).collect();
    assert!(cmds.iter().any(|c| c == "nft -c -f -"));
    let apply_count = cmds.iter().filter(|c| c.as_str() == "nft -f -").count();
    assert!(apply_count >= 3, "setup + candidate apply + rollback apply");

    // Dry-run failure prevents nft apply altogether
    runner.fail_on_dry_run.store(true, Ordering::Relaxed);
    let snap3 = PolicySnapshot {
        geodb: None,
        rules: vec![rule(
            1,
            "tun-eu",
            RuleMatchSpec {
                ip: vec!["1.1.1.1/32".into()],
                ..Default::default()
            },
        )],
    };
    let before_count = runner.log.lock().len();
    let err = ctrl
        .apply_policy(build_ingress_policy(Some(&snap3), "router").unwrap())
        .await
        .unwrap_err();
    assert!(err.contains("nft dry-run failed"));
    assert_eq!(runner.log.lock().len(), before_count + 1);
    ctrl.cleanup().await.unwrap();
}

struct StubPacketConn {
    last_sent_target: Arc<Mutex<Option<SocketAddr>>>,
    reply_from: SocketAddr,
}

#[async_trait]
impl AsyncPacketConn for StubPacketConn {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let msg = b"pong";
        buf[..msg.len()].copy_from_slice(msg);
        Ok((msg.len(), self.reply_from))
    }
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        *self.last_sent_target.lock() = Some(target);
        Ok(buf.len())
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

struct StubDialer {
    last_target: Arc<Mutex<Option<SocketAddr>>>,
    reply_from: SocketAddr,
}

#[async_trait]
impl AsyncDialer for StubDialer {
    async fn dial_tcp(&self, _addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        let (a, _b) = tokio::io::duplex(1024);
        Ok(Box::new(a))
    }
    async fn dial_udp(&self, _addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        Ok(Box::new(StubPacketConn {
            last_sent_target: Arc::clone(&self.last_target),
            reply_from: self.reply_from,
        }))
    }
}

struct StubRegistry {
    map: HashMap<String, Arc<dyn AsyncDialer>>,
}

impl OutboundResolver for StubRegistry {
    fn resolve_exact(&self, tag: &str) -> io::Result<(Arc<dyn AsyncDialer>, String)> {
        self.map
            .get(tag)
            .map(|d| (Arc::clone(d), tag.to_string()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("unknown tag {tag}")))
    }
}

struct StubRouter;
impl RoutingResolver for StubRouter {
    fn resolve(&self, _net: &str, host: &str, _port: u16, _inbound: &str, _user: &str) -> String {
        if host == "direct.example" {
            "direct".to_string()
        } else if host == "blocked.example" {
            "block".to_string()
        } else {
            String::new()
        }
    }
}

struct StubDirectResolver(Ipv4Addr);
#[async_trait]
impl DirectUdpResolver for StubDirectResolver {
    async fn lookup_ipv4(&self, _domain: &str) -> io::Result<Ipv4Addr> {
        Ok(self.0)
    }
}

struct CounterAccounting(Mutex<(i64, i64)>);
impl TrafficAccounting for CounterAccounting {
    fn add_user(&self, _uid: &str, _sid: &str, up: i64, down: i64) {
        let mut g = self.0.lock();
        g.0 += up;
        g.1 += down;
    }
    fn add_outbound(&self, _tag: &str, _up: i64, _down: i64) {}
}

#[tokio::test]
async fn localtun_client_fakeip_recovery_direct_udp_translation_and_manager_recovery() {
    let real_ip = Ipv4Addr::new(93, 184, 216, 34);
    let last_target = Arc::new(Mutex::new(None));
    let mut map: HashMap<String, Arc<dyn AsyncDialer>> = HashMap::new();
    map.insert(
        "direct".into(),
        Arc::new(StubDialer {
            last_target: Arc::clone(&last_target),
            reply_from: SocketAddr::new(IpAddr::V4(real_ip), 5353),
        }),
    );
    map.insert(
        "tun-eu".into(),
        Arc::new(StubDialer {
            last_target: Arc::new(Mutex::new(None)),
            reply_from: SocketAddr::from(([1, 1, 1, 1], 5353)),
        }),
    );

    let table = Arc::new(
        FakeIpTable::new(Ipv4Addr::new(198, 19, 0, 0), 16, Duration::from_secs(60)).unwrap(),
    );
    let fake_direct = table.allocate("direct.example").unwrap();
    let fake_blocked = table.allocate("blocked.example").unwrap();

    let acc = Arc::new(CounterAccounting(Mutex::new((0, 0))));
    let client = LocalTunClient::new(
        Arc::new(StubRegistry { map }),
        Some(Arc::new(StubRouter)),
        Some(acc.clone()),
        "u1",
        "router",
        "direct",
        true,
    );
    client.set_fake_ip_table(Some(Arc::clone(&table)));
    client.set_direct_udp_resolver(Arc::new(StubDirectResolver(real_ip)));
    client.use_preselected_outbound("tun-eu");

    // Unknown fake-IP in pool -> FakeClass::Unknown (refused)
    let mut unknown_req = FlowRequest {
        network: NetworkKind::Tcp,
        target_host: "198.19.255.250".into(),
        target_port: 443,
        source_ip: None,
        inbound_tag: "local-tun".into(),
        user: "router".into(),
    };
    assert_eq!(
        client.restore_fake_class(&mut unknown_req).1,
        FakeClass::Unknown
    );
    assert!(client.dial_request(&unknown_req).await.is_err());

    // Blocked domain recovered from fake-IP is blocked even with preselected tun-eu
    let blocked_req = FlowRequest {
        network: NetworkKind::Tcp,
        target_host: fake_blocked.to_string(),
        target_port: 443,
        source_ip: None,
        inbound_tag: "local-tun".into(),
        user: "router".into(),
    };
    assert!(client.dial_request(&blocked_req).await.is_err());

    // Direct UDP recovered from fake-IP translates fake <-> real transparently
    let direct_udp_req = FlowRequest {
        network: NetworkKind::Udp,
        target_host: fake_direct.to_string(),
        target_port: 5353,
        source_ip: None,
        inbound_tag: "local-tun".into(),
        user: "router".into(),
    };
    let pc = client.dial_packet_request(&direct_udp_req).await.unwrap();
    let fake_sock = SocketAddr::new(IpAddr::V4(fake_direct), 5353);
    pc.send_to(b"hello", fake_sock).await.unwrap();
    assert_eq!(
        *last_target.lock(),
        Some(SocketAddr::new(IpAddr::V4(real_ip), 5353))
    );
    let mut rbuf = [0u8; 32];
    let (n, from) = pc.recv_from(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n], b"pong");
    assert_eq!(
        from, fake_sock,
        "real peer addr must translate back to fake addr"
    );
    pc.close().await.unwrap();
    assert_eq!(*acc.0.lock(), (5, 4));

    // Crash-safe fake-IP backup recovery & corrupt evidence preservation
    let dir = tempfile::tempdir().unwrap();
    let store_path = dir.path().join("fakeip.json");
    let t_seed =
        FakeIpTable::new(Ipv4Addr::new(198, 19, 0, 0), 16, Duration::from_secs(60)).unwrap();
    t_seed.set_persistence(&store_path);
    let saved_ip = t_seed.allocate("persist.example").unwrap();
    // Corrupt primary, keep `.bak` intact
    std::fs::write(&store_path, b"corrupt-bytes").unwrap();
    let cfg = LocalTunConfig {
        fake_ip: true,
        fake_ip_range: Some("198.19.0.0/16".parse().unwrap()),
        fake_store_path: Some(store_path.clone()),
        ..LocalTunConfig::default()
    };
    let (recovered, outcome) = load_or_create_fake_table_with_legacy(&cfg, None).unwrap();
    assert_eq!(outcome.source, "backup");
    assert!(outcome.corrupt);
    assert_eq!(outcome.plane_state(), "degraded (backup)");
    assert_eq!(recovered.lookup(saved_ip), Some("persist.example".into()));

    // Verify tag_plan_for_config multi-tunnel & expvar JSON shape
    let tp_multi = tag_plan_for_config(&cfg, &["tun-a".into(), "tun-b".into()]);
    assert!(tp_multi.multi_tunnel);
    assert_eq!(tp_multi.per_flow_fallback, "tun-a");
    assert!(tp_multi.preselected_tag.is_empty());

    let st = build_status_json(&cfg, "running", "", 1700000000, Some("ready"), true);
    assert_eq!(st["state"], "running");
    assert_eq!(st["status"], "degraded (dns)");
    assert_eq!(st["fake_plane"], "ready");

    // LocalTunManager reconcile + close updates `tamizdat_local_tun` expvar JSON
    let mut rmap: HashMap<String, Arc<dyn AsyncDialer>> = HashMap::new();
    rmap.insert(
        "tun-eu".into(),
        Arc::new(StubDialer {
            last_target: Arc::new(Mutex::new(None)),
            reply_from: SocketAddr::from(([1, 1, 1, 1], 53)),
        }),
    );
    let mgr = LocalTunManager::with_runner(
        Arc::new(StubRegistry { map: rmap }),
        None,
        None,
        MockRunner::new(),
        false,
    );
    let snap = Arc::new(PolicySnapshot {
        geodb: None,
        rules: vec![rule(
            1,
            "tun-eu",
            RuleMatchSpec {
                ip: vec!["1.1.1.1/32".into()],
                ..Default::default()
            },
        )],
    });
    mgr.reconcile(vec![LocalTunConfig {
        user_id: "u1".into(),
        user_name: "router".into(),
        enabled: true,
        interface: "br-lan".into(),
        policy: Some(snap),
        ..LocalTunConfig::default()
    }])
    .await
    .unwrap();
    assert_eq!(current_local_tun_expvar_json()["state"], "running");
    mgr.close().await.unwrap();
    assert_eq!(current_local_tun_expvar_json()["state"], "disabled");
}

struct SerializedNftProbeRunner {
    inflight: std::sync::atomic::AtomicUsize,
    max_inflight: std::sync::atomic::AtomicUsize,
    calls: Mutex<Vec<String>>,
}

impl SerializedNftProbeRunner {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inflight: std::sync::atomic::AtomicUsize::new(0),
            max_inflight: std::sync::atomic::AtomicUsize::new(0),
            calls: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl CommandRunner for SerializedNftProbeRunner {
    async fn run(
        &self,
        stdin: Option<&[u8]>,
        program: &str,
        args: &[&str],
    ) -> Result<String, CommandError> {
        let cur = self.inflight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_inflight.fetch_max(cur, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(35)).await;
        self.inflight.fetch_sub(1, Ordering::SeqCst);
        let payload = format!(
            "{program} {}::{}",
            args.join(" "),
            stdin
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default()
        );
        self.calls.lock().push(payload);
        Ok(String::new())
    }
}

#[tokio::test]
async fn nft_element_batcher_serializes_coalesces_and_deduplicates() {
    use std::net::IpAddr;
    use tamizdat_tun::localtun::NftElementBatcher;

    let probe = SerializedNftProbeRunner::new();
    let batcher = Arc::new(NftElementBatcher::start(probe.clone()));

    // Seed an already-known warm-up entry; populating it must skip nft completely.
    let seeded = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    batcher.seed_known([(3usize, seeded, 300u32)]);
    batcher.populate(&[3], &[(seeded, 300)]).await;
    assert_eq!(probe.calls.lock().len(), 0);

    // Fire 16 concurrent distinct populate requests; worker must serialize (max_inflight == 1)
    // and coalesce concurrent arrivals into far fewer nft invocations (<= 3).
    let mut handles = Vec::new();
    for i in 10u8..26u8 {
        let b = Arc::clone(&batcher);
        handles.push(tokio::spawn(async move {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
            b.populate(&[3, 5], &[(ip, 300)]).await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(probe.max_inflight.load(Ordering::SeqCst), 1);
    let call_count_after_burst = probe.calls.lock().len();
    assert!(
        (1..=3).contains(&call_count_after_burst),
        "expected coalesced nft calls in 1..=3, got {call_count_after_burst}"
    );
    let combined = probe.calls.lock().join("\n");
    for i in 10u8..26u8 {
        let needle = format!("198.51.100.{i} timeout 300s");
        assert!(combined.contains(&needle), "missing {needle} in {combined}");
    }

    // Repeat the same IPs immediately: dedup cache must suppress all nft calls.
    for i in 10u8..26u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
        batcher.populate(&[3, 5], &[(ip, 300)]).await;
    }
    assert_eq!(probe.calls.lock().len(), call_count_after_burst);

    // Clearing cache forces re-insertion on next populate.
    batcher.clear_cache();
    batcher
        .populate(&[3], &[(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 300)])
        .await;
    assert_eq!(probe.calls.lock().len(), call_count_after_burst + 1);

    batcher.close();
}
