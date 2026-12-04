use std::net::IpAddr;
use std::sync::Arc;

use rusqlite::Connection;
use tamizdat_core::traits::RoutingResolver;
use tamizdat_routing::geo_dat::{encode_geosite_list, DomainRule, DomainRuleType, GeoDB, GeoSite};
use tamizdat_routing::node::Request;
use tamizdat_routing::rulesdb::{
    build, build_with_geodb, load, LoadedRule, Match, Snapshot, Store,
};

const FLAT_SCHEMA: &str = r#"
CREATE TABLE routing_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    priority INTEGER NOT NULL,
    match_json TEXT NOT NULL,
    outbound_tag TEXT NOT NULL,
    description_override TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
"#;

const FOLDERS_SCHEMA: &str = r#"
CREATE TABLE routing_folders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    priority INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE routing_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    priority INTEGER NOT NULL,
    match_json TEXT NOT NULL,
    outbound_tag TEXT NOT NULL,
    description_override TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    folder_id INTEGER REFERENCES routing_folders(id),
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
"#;

#[test]
fn hierarchical_folders_cte_ordering_and_disabled_skip() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(FOLDERS_SCHEMA).unwrap();

    // Folder X at global priority 2 (enabled)
    conn.execute(
        "INSERT INTO routing_folders(id, name, priority, enabled) VALUES(1, 'FolderX', 2, 1)",
        [],
    )
    .unwrap();
    // Folder Y at global priority 4 (enabled)
    conn.execute(
        "INSERT INTO routing_folders(id, name, priority, enabled) VALUES(2, 'FolderY', 4, 1)",
        [],
    )
    .unwrap();
    // Folder Z at global priority 0 (DISABLED — all its rules must be skipped)
    conn.execute(
        "INSERT INTO routing_folders(id, name, priority, enabled) VALUES(3, 'FolderDisabled', 0, 0)",
        [],
    )
    .unwrap();

    // Ungrouped rules at priority 1 and 3, plus a disabled ungrouped rule at 0
    conn.execute(
        "INSERT INTO routing_rules(priority, outbound_tag, match_json, enabled, folder_id) VALUES
         (1, 'r-ung-a', '{\"domain\":[\"full:a.test\"]}', 1, NULL),
         (3, 'r-ung-b', '{\"domain\":[\"full:b.test\"]}', 1, NULL),
         (0, 'r-disabled', '{}', 0, NULL),
         (2, 'r-x2', '{\"domain\":[\"full:x2.test\"]}', 1, 1),
         (1, 'r-x1', '{\"domain\":[\"full:x1.test\"]}', 1, 1),
         (1, 'r-x-off', '{}', 0, 1),
         (1, 'r-y1', '{\"domain\":[\"full:y1.test\"]}', 1, 2),
         (1, 'r-z-in-off-folder', '{}', 1, 3)",
        [],
    )
    .unwrap();

    let loaded = load(&conn).unwrap();
    let tags: Vec<&str> = loaded.iter().map(|r| r.outbound_tag.as_str()).collect();
    assert_eq!(tags, vec!["r-ung-a", "r-x1", "r-x2", "r-ung-b", "r-y1"]);
    // Global priority propagated on FolderX rules
    assert_eq!(loaded[1].priority, 2);
    assert_eq!(loaded[2].priority, 2);
}

#[test]
fn flat_schema_fallback_and_absent_table_handling() {
    // Missing table -> empty vec, no error
    let empty_conn = Connection::open_in_memory().unwrap();
    assert!(load(&empty_conn).unwrap().is_empty());

    // Pre-folders flat schema -> fallback query works
    let flat_conn = Connection::open_in_memory().unwrap();
    flat_conn.execute_batch(FLAT_SCHEMA).unwrap();
    flat_conn
        .execute(
            "INSERT INTO routing_rules(priority, outbound_tag, match_json, enabled) VALUES
             (2, 'via-relay', '{\"user\":[\"alice\"]}', 1),
             (1, 'direct', '{\"ip\":[\"10.0.0.0/8\"]}', 1),
             (3, 'block', '{\"network\":\"udp\",\"port\":\"443\"}', 1),
             (0, 'disabled', '{}', 0)",
            [],
        )
        .unwrap();

    let rules = load(&flat_conn).unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0].outbound_tag, "direct");
    assert_eq!(rules[1].outbound_tag, "via-relay");
    assert_eq!(rules[2].outbound_tag, "block");
}

#[test]
fn store_implements_routing_resolver_with_udp_block_and_matched_vs_default() {
    let dir = tempfile::tempdir().unwrap();
    let site_path = dir.path().join("geosite.dat");
    std::fs::write(
        &site_path,
        encode_geosite_list(&[GeoSite {
            country_code: "SOCIAL".into(),
            domain: vec![
                DomainRule::new(DomainRuleType::RootDomain, "social.example")
                    .with_bool_attr("cn", false),
                DomainRule::new(DomainRuleType::RootDomain, "local.cn").with_bool_attr("cn", true),
            ],
        }]),
    )
    .unwrap();
    let geo_db = Arc::new(
        GeoDB::load(None, Some(&site_path))
            .unwrap()
            .expect("geosite loaded"),
    );

    let rules = vec![
        // Block QUIC (UDP:443)
        LoadedRule {
            priority: 1,
            outbound_tag: "block".into(),
            r#match: Match {
                network: "udp".into(),
                port: "443".into(),
                ..Match::default()
            },
        },
        // Geosite @cn direct
        LoadedRule {
            priority: 2,
            outbound_tag: "direct".into(),
            r#match: Match {
                geosite: vec!["social@cn".into()],
                ..Match::default()
            },
        },
        // User + inbound_tag + source CIDR match
        LoadedRule {
            priority: 3,
            outbound_tag: "via-eu".into(),
            r#match: Match {
                user: vec!["alice".into()],
                inbound_tag: vec!["lan-tun".into()],
                source: vec!["192.168.1.0/24".into()],
                ..Match::default()
            },
        },
        // GeoIP curated telegram match
        LoadedRule {
            priority: 4,
            outbound_tag: "via-tg".into(),
            r#match: Match {
                geoip: vec!["telegram".into()],
                ..Match::default()
            },
        },
        // Domain regex/keyword/full
        LoadedRule {
            priority: 5,
            outbound_tag: "via-regex".into(),
            r#match: Match {
                domain: vec![
                    "regexp:^api-[0-9]+\\.corp\\.io$".into(),
                    "keyword:secret".into(),
                ],
                ..Match::default()
            },
        },
    ];

    let disp = build_with_geodb(
        &rules,
        &[
            "direct".into(),
            "via-eu".into(),
            "via-tg".into(),
            "via-regex".into(),
        ],
        "direct",
        Some(&geo_db),
    )
    .unwrap()
    .expect("dispatcher built");

    let store = Store::new();
    // Empty store returns ""
    assert_eq!(store.resolve("tcp", "example.com", 443, "", ""), "");

    store.store(Some(Arc::new(Snapshot {
        dispatcher: Some(disp),
        default_tag: "direct".into(),
        rules,
        geo_db: Some(geo_db),
    })));

    // RoutingResolver trait: UDP:443 -> "block", TCP:443 -> falls through to "direct"
    let resolver: &dyn RoutingResolver = &store;
    assert_eq!(
        resolver.resolve("udp", "google.com", 443, "h2-in", "bob"),
        "block"
    );
    assert_eq!(
        resolver.resolve("tcp", "google.com", 443, "h2-in", "bob"),
        "direct"
    );
    assert_eq!(
        resolver.resolve("tcp", "sub.local.cn", 443, "h2-in", "bob"),
        "direct"
    );
    assert_eq!(
        resolver.resolve("tcp", "149.154.166.5", 443, "h2-in", "bob"),
        "via-tg"
    );
    assert_eq!(
        resolver.resolve("tcp", "api-42.corp.io", 443, "h2-in", "bob"),
        "via-regex"
    );
    assert_eq!(
        resolver.resolve("tcp", "my-secret-host.net", 80, "h2-in", "bob"),
        "via-regex"
    );

    // Full Request with SourceIP
    let lan_req = Request {
        network: "tcp".into(),
        target_host: "example.org".into(),
        target_port: 443,
        source_ip: Some("192.168.1.44".parse::<IpAddr>().unwrap()),
        inbound_tag: "lan-tun".into(),
        user: "alice".into(),
    };
    assert_eq!(store.resolve_request(&lan_req), "via-eu");
    assert_eq!(store.resolve_matched_request(&lan_req), "via-eu");

    // Unmatched request: resolve_request returns default ("direct"), resolve_matched_request returns ""
    let unmatched = Request {
        network: "tcp".into(),
        target_host: "unmatched.example".into(),
        target_port: 80,
        source_ip: Some("10.0.0.9".parse::<IpAddr>().unwrap()),
        inbound_tag: "lan-tun".into(),
        user: "bob".into(),
    };
    assert_eq!(store.resolve_request(&unmatched), "direct");
    assert_eq!(store.resolve_matched_request(&unmatched), "");

    // Empty rules build -> Ok(None)
    assert!(build(&[], &["direct".into()], "direct").unwrap().is_none());
}
