use std::net::IpAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use tamizdat_routing::geo_dat::{
    encode_geoip_list, encode_geosite_list, DomainRule, DomainRuleType, GeoIP, GeoSite,
};
use tamizdat_routing::node::{
    compile_rules, is_unsafe_ip, parse_uri, BlackholeOutbound, Config, Dispatcher, InboundConfig,
    Node, NodeHooks, NodeOutbound, OutboundConfig, Request, RoutingConfig, Rule,
};
use tamizdat_routing::os_route::{
    find_orphan_tun_routes, local_ipv4_bypass_prefixes, next_hop_from_tun_ip,
    parse_powershell_default_route, parse_route_print_default_gateway, prefix_to_mask,
    route_print_contains_prefix, strip_port,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

#[test]
fn node_uri_parser_roundtrip_and_validation() {
    let pbk = "22".repeat(32);
    let sid = "0102030405060708";
    let uri = format!(
        "tamizdat://{sid}@proxy.example.com:8443?pbk={pbk}&sni=ok.ru&cpool=ya.ru:443,vk.com:443&pool_variant=v2&min_transports=2&max_transports=4&rotation_overlap=1&bytes_per_transport=13312#Moscow%20Node"
    );
    let p = parse_uri(&uri).unwrap();
    assert_eq!(hex::encode(p.master_short_id), sid);
    assert_eq!(p.host, "proxy.example.com");
    assert_eq!(p.port, 8443);
    assert_eq!(p.primary_sni, "ok.ru");
    assert_eq!(p.cover_traffic_targets, vec!["ya.ru:443", "vk.com:443"]);
    assert_eq!(p.pool_variant, "v2");
    assert_eq!(p.min_transports, 2);
    assert_eq!(p.max_transports, 4);
    assert_eq!(p.rotation_overlap_allowance, 1);
    assert_eq!(p.bytes_per_transport_soft_cap, 13312);
    assert_eq!(p.label, "Moscow Node");

    // max < min rejected
    let bad = format!(
        "tamizdat://{sid}@proxy.example.com:443?pbk={pbk}&sni=ok.ru&min_transports=3&max_transports=1"
    );
    assert!(parse_uri(&bad).is_err());

    // duplicate cpool rejected
    let dup = format!(
        "tamizdat://{sid}@proxy.example.com:443?pbk={pbk}&sni=ok.ru&cpool=a.ru:443&cpool=b.ru:443"
    );
    assert!(parse_uri(&dup).is_err());
}

#[test]
fn dispatcher_ip_if_non_match_preserves_rule_priority_across_multi_ip() {
    // H-RR-2: host resolves to [clean_ip, blocked_ip]; rule 0 blocks blocked_ip,
    // rule 1 catches all IPv4 -> rule 0 MUST win over rule 1 despite DNS order!
    let rules = compile_rules(&[
        Rule {
            ip: vec!["203.0.113.0/24".into()],
            outbound: "block".into(),
            ..Rule::default()
        },
        Rule {
            ip: vec!["0.0.0.0/0".into()],
            outbound: "direct".into(),
            ..Rule::default()
        },
    ])
    .unwrap();

    let mut outbounds: std::collections::HashMap<String, Arc<dyn NodeOutbound>> =
        std::collections::HashMap::new();
    outbounds.insert("block".into(), Arc::new(BlackholeOutbound::new("block")));
    outbounds.insert("direct".into(), Arc::new(BlackholeOutbound::new("direct")));

    let disp = Dispatcher::new(outbounds, rules, "direct", "direct", "IPIfNonMatch")
        .unwrap()
        .with_resolver(Arc::new(|_host| {
            vec![
                "198.51.100.10".parse::<IpAddr>().unwrap(),
                "203.0.113.42".parse::<IpAddr>().unwrap(),
            ]
        }));

    let (tag, _) = disp.resolve(&Request {
        network: "tcp".into(),
        target_host: "cdn.example".into(),
        target_port: 443,
        ..Request::default()
    });
    assert_eq!(tag, "block");

    // Atomic ArcSwap live rule update via set_rules
    let new_rules = compile_rules(&[Rule {
        domain: vec!["full:cdn.example".into()],
        outbound: "direct".into(),
        ..Rule::default()
    }])
    .unwrap();
    disp.set_rules(new_rules);
    let (tag2, _) = disp.resolve(&Request {
        network: "tcp".into(),
        target_host: "cdn.example".into(),
        target_port: 443,
        ..Request::default()
    });
    assert_eq!(tag2, "direct");
}

#[test]
fn ssrf_guard_blocks_private_loopback_cgnat_and_allows_public() {
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "240.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
    ] {
        assert!(is_unsafe_ip(ip.parse().unwrap()), "{ip} should be unsafe");
    }
    for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
        assert!(!is_unsafe_ip(ip.parse().unwrap()), "{ip} should be safe");
    }
}

#[tokio::test]
async fn live_node_socks_and_http_inbounds_with_auth_and_routing() {
    // Echo backend server
    let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_ln.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo_ln.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // Configure Node with SOCKS5 (multi-user: alice->direct, mallory->block) + HTTP CONNECT (Basic auth)
    let cfg = Config {
        inbounds: vec![
            InboundConfig {
                tag: "socks-in".into(),
                protocol: "socks".into(),
                listen: "127.0.0.1:0".into(),
                settings: serde_json::json!({
                    "accounts": [
                        { "username": "alice", "password": "secret" },
                        { "username": "mallory", "password": "bad" }
                    ]
                }),
            },
            InboundConfig {
                tag: "http-in".into(),
                protocol: "http".into(),
                listen: "127.0.0.1:0".into(),
                settings: serde_json::json!({
                    "username": "httpuser",
                    "password": "httppass"
                }),
            },
        ],
        outbounds: vec![
            OutboundConfig {
                tag: "direct".into(),
                protocol: "freedom".into(),
                settings: serde_json::Value::Null,
            },
            OutboundConfig {
                tag: "block".into(),
                protocol: "blackhole".into(),
                settings: serde_json::Value::Null,
            },
        ],
        routing: RoutingConfig {
            domain_strategy: "AsIs".into(),
            default_outbound: "direct".into(),
            rules: vec![Rule {
                user: vec!["mallory".into()],
                outbound: "block".into(),
                ..Rule::default()
            }],
        },
        ..Config::default()
    };

    let node = Arc::new(
        Node::new_with_hooks(
            cfg,
            NodeHooks {
                enforce_ssrf_guard: Some(false), // allow 127.0.0.1 echo server in test
                ..NodeHooks::default()
            },
        )
        .unwrap(),
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let node_run = Arc::clone(&node);
    let runner = tokio::spawn(async move {
        let _ = node_run.start(shutdown_rx).await;
    });

    // Wait for both ephemeral listeners to bind
    let (socks_addr, http_addr) = loop {
        let s = node.inbounds()[0].local_addr();
        let h = node.inbounds()[1].local_addr();
        if let (Some(sa), Some(ha)) = (s, h) {
            break (sa, ha);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    // 1. SOCKS5 as alice -> reaches echo server via SocksOutbound!
    let socks_out =
        tamizdat_routing::outbounds::SocksDialer::new(socks_addr.to_string(), "alice", "secret");
    let mut stream =
        tamizdat_routing::outbounds::OutboundDialer::dial_tcp(&socks_out, &echo_addr.to_string())
            .await
            .unwrap();
    stream.write_all(b"ping-socks").await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping-socks");

    // 2. SOCKS5 as mallory -> blocked by routing rule!
    let socks_blocked =
        tamizdat_routing::outbounds::SocksDialer::new(socks_addr.to_string(), "mallory", "bad");
    assert!(tamizdat_routing::outbounds::OutboundDialer::dial_tcp(
        &socks_blocked,
        &echo_addr.to_string()
    )
    .await
    .is_err());

    // 3. HTTP CONNECT with Basic Auth -> reaches echo server
    let mut hc = TcpStream::connect(http_addr).await.unwrap();
    let creds = base64::engine::general_purpose::STANDARD.encode("httpuser:httppass");
    let req = format!(
        "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\nProxy-Authorization: Basic {creds}\r\n\r\nping-http"
    );
    hc.write_all(req.as_bytes()).await.unwrap();
    let mut hbuf = vec![0u8; 64];
    let n = hc.read(&mut hbuf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&hbuf[..n]);
    assert!(resp_str.starts_with("HTTP/1.1 200 Connection Established\r\n\r\n"));
    let mut tail = resp_str
        .strip_prefix("HTTP/1.1 200 Connection Established\r\n\r\n")
        .unwrap()
        .as_bytes()
        .to_vec();
    while tail.len() < 9 {
        let m = hc.read(&mut hbuf).await.unwrap();
        if m == 0 {
            break;
        }
        tail.extend_from_slice(&hbuf[..m]);
    }
    assert_eq!(&tail[..9], b"ping-http");

    let _ = shutdown_tx.send(true);
    let _ = runner.await;
    node.close().await;
    echo_task.abort();
}

#[test]
fn os_route_helpers_and_parsers() {
    let prefixes = local_ipv4_bypass_prefixes();
    assert_eq!(prefixes.len(), 3);
    assert_eq!(prefixes[0].cidr, "10.0.0.0/8");
    assert_eq!(prefixes[1].cidr, "172.16.0.0/12");
    assert_eq!(prefixes[2].cidr, "192.168.0.0/16");

    assert_eq!(prefix_to_mask(24), "255.255.255.0");
    assert_eq!(prefix_to_mask(12), "255.240.0.0");
    assert_eq!(prefix_to_mask(0), "0.0.0.0");
    assert_eq!(next_hop_from_tun_ip("10.255.0.2"), "10.255.0.1");
    assert_eq!(strip_port("1.2.3.4:443"), "1.2.3.4");
    assert_eq!(strip_port("[::1]:443"), "::1");
    assert_eq!(strip_port("example.com"), "example.com");

    let ps = "NextHop        : 192.168.1.1\r\nInterfaceAlias : Ethernet\r\nRouteMetric    : 25\r\n";
    let snap = parse_powershell_default_route(ps).unwrap();
    assert_eq!(snap.gateway, "192.168.1.1");
    assert_eq!(snap.iface_alias, "Ethernet");
    assert_eq!(snap.metric, "25");

    let route_out = "\
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0          On-link       10.255.0.2      1
          0.0.0.0          0.0.0.0      10.255.0.1       10.255.0.2      1
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.10     25
         10.0.0.0        255.0.0.0      192.168.1.1    192.168.1.10      1
        1.1.1.1    255.255.255.255      10.255.0.1       10.255.0.2      1
";
    assert_eq!(
        parse_route_print_default_gateway(route_out)
            .unwrap()
            .gateway,
        "10.255.0.1"
    );
    assert!(route_print_contains_prefix(
        route_out,
        "10.0.0.0",
        "255.0.0.0",
        "192.168.1.1"
    ));
    let orphans = find_orphan_tun_routes(route_out, "10.255.0.1", "10.255.0.2");
    assert_eq!(orphans.len(), 2);
    assert_eq!(orphans[0].0, "0.0.0.0");
    assert_eq!(orphans[1].0, "1.1.1.1");
}

#[test]
fn tamizdat_geo_cli_go_parity() {
    let dir = tempfile::tempdir().unwrap();
    let ip0 = dir.path().join("geoip.dat");
    let ip1 = dir.path().join("geoip-1.dat");
    let site0 = dir.path().join("geosite.dat");

    std::fs::write(
        &ip0,
        encode_geoip_list(&[GeoIP {
            country_code: "RU".into(),
            cidr: vec!["10.0.0.0/8".parse().unwrap()],
        }]),
    )
    .unwrap();
    std::fs::write(
        &ip1,
        encode_geoip_list(&[
            GeoIP {
                country_code: "RU".into(),
                cidr: vec!["11.0.0.0/8".parse().unwrap()],
            },
            GeoIP {
                country_code: "DE".into(),
                cidr: vec!["203.0.113.0/24".parse().unwrap()],
            },
        ]),
    )
    .unwrap();
    std::fs::write(
        &site0,
        encode_geosite_list(&[GeoSite {
            country_code: "GOOGLE".into(),
            domain: vec![
                DomainRule::new(DomainRuleType::RootDomain, "google.com"),
                DomainRule::new(DomainRuleType::RootDomain, "google.cn").with_bool_attr("cn", true),
                DomainRule::new(DomainRuleType::Regex, ".*\\.ignored$"),
            ],
        }]),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_tamizdat-geo");
    let ip_arg = format!("{},{}", ip0.display(), ip1.display());

    // Single-dash Go flag `-geoip` + `ip-names`
    let out = Command::new(bin)
        .args(["-geoip", &ip_arg, "ip-names"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "de\nru");

    // `cidrs ru` merges both files
    let out = Command::new(bin)
        .args(["-geoip", &ip_arg, "cidrs", "ru"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let cidrs: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(cidrs, vec!["10.0.0.0/8", "11.0.0.0/8"]);

    // `-geosite=...` + `site-names`
    let out = Command::new(bin)
        .args([&format!("-geosite={}", site0.display()), "site-names"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "google");

    // `domains google@cn`
    let out = Command::new(bin)
        .args([
            &format!("-geosite={}", site0.display()),
            "domains",
            "google@cn",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "google.cn");

    // Missing group for `cidrs` -> exit code 2
    let bad = Command::new(bin).args(["cidrs"]).output().unwrap();
    assert_eq!(bad.status.code(), Some(2));
}
