use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use tamizdat_routing::geo_dat::{
    collect_geo_dat_paths, curated_geoip_cidrs, encode_geoip_list, encode_geosite_list,
    geoip_cidrs_opt, parse_geoip_list, parse_geosite_list, split_geo_urls, DomainRule,
    DomainRuleType, GeoDB, GeoDBCache, GeoDataUpdater, GeoIP, GeoSite, GeoSourceConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_geoip_bytes() -> Vec<u8> {
    encode_geoip_list(&[
        GeoIP {
            country_code: "TELEGRAM".into(),
            cidr: vec![
                "149.154.160.0/20".parse().unwrap(),
                "2001:67c:4e8::/48".parse().unwrap(),
            ],
        },
        GeoIP {
            country_code: "PRIVATE".into(),
            cidr: vec!["10.0.0.0/8".parse().unwrap()],
        },
    ])
}

fn sample_geosite_bytes() -> Vec<u8> {
    encode_geosite_list(&[
        GeoSite {
            country_code: "GOOGLE".into(),
            domain: vec![
                DomainRule::new(DomainRuleType::RootDomain, "google.com"),
                DomainRule::new(DomainRuleType::RootDomain, "google.cn").with_bool_attr("cn", true),
                DomainRule::new(DomainRuleType::Full, "ads.google.com").with_bool_attr("ads", true),
                DomainRule::new(DomainRuleType::Plain, "gstatic"),
                DomainRule::new(DomainRuleType::Regex, r"^mtalk\d*\.google\.com$"),
            ],
        },
        GeoSite {
            country_code: "OPENAI".into(),
            domain: vec![
                DomainRule::new(DomainRuleType::RootDomain, "openai.com"),
                DomainRule::new(DomainRuleType::Full, "api.openai.com"),
            ],
        },
    ])
}

#[test]
fn protobuf_geoip_and_geosite_roundtrip_with_attributes() {
    let ip_bytes = sample_geoip_bytes();
    let decoded_ip = parse_geoip_list(&ip_bytes).expect("decode geoip");
    assert_eq!(decoded_ip.len(), 2);
    assert_eq!(decoded_ip[0].country_code, "TELEGRAM");
    assert_eq!(decoded_ip[0].cidr.len(), 2);
    assert!(decoded_ip[0].cidr[0].contains(&"149.154.166.1".parse::<IpAddr>().unwrap()));
    assert!(decoded_ip[0].cidr[1].contains(&"2001:67c:4e8::1".parse::<IpAddr>().unwrap()));

    let site_bytes = sample_geosite_bytes();
    let decoded_site = parse_geosite_list(&site_bytes).expect("decode geosite");
    assert_eq!(decoded_site.len(), 2);
    assert_eq!(decoded_site[0].country_code, "GOOGLE");
    assert_eq!(decoded_site[0].domain.len(), 5);
    assert_eq!(decoded_site[0].domain[1].attributes.len(), 1);
    assert!(decoded_site[0].domain[1].matches_attribute("cn"));
    assert!(!decoded_site[0].domain[1].matches_attribute("!cn"));
    assert!(decoded_site[0].domain[2].matches_attribute("ads"));

    let dir = tempfile::tempdir().unwrap();
    let ip_path = dir.path().join("geoip.dat");
    let site_path = dir.path().join("geosite.dat");
    std::fs::write(&ip_path, &ip_bytes).unwrap();
    std::fs::write(&site_path, &site_bytes).unwrap();

    let db = GeoDB::load(Some(&ip_path), Some(&site_path))
        .unwrap()
        .expect("db loaded");
    assert_eq!(db.geoip_names(), vec!["private", "telegram"]);
    assert_eq!(db.geosite_names(), vec!["google", "openai"]);

    // Attribute filtering: google@cn vs google@!cn vs google@ads
    let cn_matchers = db.geosite_matchers("google@cn");
    assert_eq!(cn_matchers.len(), 1);
    assert!(cn_matchers[0].matches("maps.google.cn"));
    assert!(!cn_matchers[0].matches("www.google.com"));

    let non_cn = db.geosite_matchers("geosite:google@!cn");
    assert_eq!(non_cn.len(), 4);
    assert!(non_cn.iter().any(|m| m.matches("mtalk2.google.com")));
    assert!(non_cn.iter().any(|m| m.matches("cdn-gstatic.example")));
    assert!(!non_cn.iter().any(|m| m.matches("maps.google.cn")));

    let ads_vals = db.geosite_domain_values("google@ads");
    assert_eq!(ads_vals, vec!["ads.google.com"]);

    // Regex entries are omitted from geosite_domain_values
    let all_google_vals = db.geosite_domain_values("google");
    assert!(!all_google_vals.iter().any(|v| v.contains("mtalk")));
    assert!(all_google_vals.contains(&"google.com".to_string()));
}

#[test]
fn multi_file_merge_deduplicates_and_tolerates_missing() {
    let dir = tempfile::tempdir().unwrap();
    let ip0 = dir.path().join("geoip.dat");
    let ip1 = dir.path().join("geoip-1.dat");
    let ip_missing = dir.path().join("geoip-99.dat");
    std::fs::write(
        &ip0,
        encode_geoip_list(&[GeoIP {
            country_code: "RU".into(),
            cidr: vec!["10.0.0.0/8".parse().unwrap(), "11.0.0.0/8".parse().unwrap()],
        }]),
    )
    .unwrap();
    std::fs::write(
        &ip1,
        encode_geoip_list(&[
            GeoIP {
                country_code: "RU".into(),
                cidr: vec!["10.0.0.0/8".parse().unwrap(), "12.0.0.0/8".parse().unwrap()],
            },
            GeoIP {
                country_code: "CN".into(),
                cidr: vec!["20.0.0.0/8".parse().unwrap()],
            },
        ]),
    )
    .unwrap();

    let site0 = dir.path().join("geosite.dat");
    let site1 = dir.path().join("geosite-1.dat");
    std::fs::write(
        &site0,
        encode_geosite_list(&[GeoSite {
            country_code: "ADS".into(),
            domain: vec![
                DomainRule::new(DomainRuleType::RootDomain, "doubleclick.net"),
                DomainRule::new(DomainRuleType::RootDomain, "googleadservices.com"),
            ],
        }]),
    )
    .unwrap();
    std::fs::write(
        &site1,
        encode_geosite_list(&[GeoSite {
            country_code: "ADS".into(),
            domain: vec![
                DomainRule::new(DomainRuleType::RootDomain, "doubleclick.net"),
                DomainRule::new(DomainRuleType::RootDomain, "googlesyndication.com"),
            ],
        }]),
    )
    .unwrap();

    let db = GeoDB::load_multi(&[&ip0, &ip1, &ip_missing], &[&site0, &site1])
        .unwrap()
        .expect("merged db");
    let mut ru: Vec<String> = db
        .geoip_cidrs("ru")
        .into_iter()
        .map(|p| p.to_string())
        .collect();
    ru.sort();
    assert_eq!(ru, vec!["10.0.0.0/8", "11.0.0.0/8", "12.0.0.0/8"]);
    assert_eq!(
        db.geoip_cidrs("CN"),
        vec!["20.0.0.0/8".parse::<IpNet>().unwrap()]
    );

    let ads = db.geosite_domain_rules("ads");
    assert_eq!(ads.len(), 3);

    // No existing files -> Ok(None)
    let none_db = GeoDB::load_multi(&[&ip_missing], &[] as &[&std::path::Path]).unwrap();
    assert!(none_db.is_none());
}

#[test]
fn curated_geoip_fallback_covers_telegram_v4_and_v6() {
    let cidrs = geoip_cidrs_opt(None, "geoip:telegram");
    assert!(!cidrs.is_empty());
    for ip in [
        "91.105.192.5",
        "91.108.4.5",
        "95.161.64.5",
        "149.154.166.1",
        "185.76.151.5",
        "2001:67c:4e8::1",
        "2001:b28:f23c::1",
        "2001:b28:f23f::1",
        "2a0a:f280:200::1",
    ] {
        let addr: IpAddr = ip.parse().unwrap();
        assert!(
            cidrs.iter().any(|c| c.contains(&addr)),
            "curated telegram missing {ip}"
        );
    }
    assert!(!curated_geoip_cidrs("private").is_empty());
    assert!(!curated_geoip_cidrs("cloudflare").is_empty());
    assert!(!curated_geoip_cidrs("google").is_empty());
}

#[test]
fn split_urls_collect_paths_and_mtime_cache() {
    assert_eq!(
        split_geo_urls("https://a\n\n# comment\n  https://b  \n"),
        vec!["https://a", "https://b"]
    );
    assert!(split_geo_urls(" \n# only comment\n").is_empty());

    let dir = tempfile::tempdir().unwrap();
    let p0 = dir.path().join("geoip.dat");
    let p1 = dir.path().join("geoip-1.dat");
    let p3 = dir.path().join("geoip-3.dat");
    std::fs::write(&p0, sample_geoip_bytes()).unwrap();
    std::fs::write(&p1, sample_geoip_bytes()).unwrap();
    std::fs::write(&p3, sample_geoip_bytes()).unwrap();

    let collected = collect_geo_dat_paths(dir.path(), "geoip");
    assert_eq!(collected, vec![p0.clone(), p1.clone(), p3.clone()]);

    let cache = GeoDBCache::new();
    let first = cache
        .load_cached(std::slice::from_ref(&p0), &[])
        .expect("loaded");
    let second = cache
        .load_cached(std::slice::from_ref(&p0), &[])
        .expect("cached");
    assert!(Arc::ptr_eq(&first, &second), "mtime cache must reuse Arc");
    assert!(cache.is_loaded());

    // Mutate file size/contents -> cache invalidates and reloads
    let larger = encode_geoip_list(&[GeoIP {
        country_code: "US".into(),
        cidr: vec!["1.1.1.0/24".parse().unwrap()],
    }]);
    std::fs::write(&p0, &larger).unwrap();
    let third = cache
        .load_cached(std::slice::from_ref(&p0), &[])
        .expect("reloaded");
    assert!(!Arc::ptr_eq(&first, &third));
    assert_eq!(third.geoip_names(), vec!["us"]);

    // Empty paths clear memory
    assert!(cache.load_cached(&[], &[]).is_none());
    assert!(!cache.is_loaded());
}

#[tokio::test]
async fn geodata_updater_etag_validation_and_empty_url_clears_cache() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let ip_body = Arc::new(sample_geoip_bytes());
    let site_body = Arc::new(sample_geosite_bytes());
    let get_count = Arc::new(AtomicUsize::new(0));
    let head_count = Arc::new(AtomicUsize::new(0));
    let serve_corrupt = Arc::new(AtomicBool::new(false));
    let etag_version = Arc::new(AtomicUsize::new(1));

    let ip_c = Arc::clone(&ip_body);
    let site_c = Arc::clone(&site_body);
    let gets = Arc::clone(&get_count);
    let heads = Arc::clone(&head_count);
    let corrupt = Arc::clone(&serve_corrupt);
    let etag_v = Arc::clone(&etag_version);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let ip_c = Arc::clone(&ip_c);
            let site_c = Arc::clone(&site_c);
            let gets = Arc::clone(&gets);
            let heads = Arc::clone(&heads);
            let corrupt = Arc::clone(&corrupt);
            let etag_v = Arc::clone(&etag_v);
            tokio::spawn(async move {
                let mut req_buf = vec![0u8; 2048];
                let Ok(n) = sock.read(&mut req_buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                let body: &[u8] = if corrupt.load(Ordering::Acquire) {
                    b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"
                } else if path.ends_with("geoip.dat") {
                    &ip_c
                } else if path.ends_with("geosite.dat") {
                    &site_c
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                };
                let etag = format!("\"v{}\"", etag_v.load(Ordering::Acquire));
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                if method == "HEAD" {
                    heads.fetch_add(1, Ordering::Relaxed);
                    let _ = sock.write_all(header.as_bytes()).await;
                } else if method == "GET" {
                    gets.fetch_add(1, Ordering::Relaxed);
                    let _ = sock.write_all(header.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let refreshed = Arc::new(AtomicUsize::new(0));
    let refreshed_cb = Arc::clone(&refreshed);
    let cache = Arc::new(GeoDBCache::new());

    let mut updater = GeoDataUpdater::new(dir.path());
    updater.geoip_source = GeoSourceConfig::Urls(vec![format!("http://{addr}/geoip.dat")]);
    updater.geosite_source = GeoSourceConfig::Urls(vec![format!("http://{addr}/geosite.dat")]);
    updater.update_interval = Some(Duration::ZERO);
    updater.cache = Some(Arc::clone(&cache));
    updater.on_refresh = Some(Arc::new(move |_| {
        refreshed_cb.fetch_add(1, Ordering::Relaxed);
    }));
    let updater = Arc::new(updater);

    let (_tx, rx) = tokio::sync::watch::channel(false);
    updater.start(rx).await.unwrap();

    assert_eq!(get_count.load(Ordering::Relaxed), 2);
    assert_eq!(refreshed.load(Ordering::Relaxed), 2);
    assert!(dir.path().join("geoip.dat").exists());
    assert!(dir.path().join("geosite.dat").exists());

    // Populate cache from downloaded files
    let loaded = cache
        .load_cached(&updater.geoip_paths(), &updater.geosite_paths())
        .expect("cache loaded");
    assert_eq!(loaded.geoip_names(), vec!["private", "telegram"]);

    // Second refresh with same ETag skips GET completely
    updater.refresh_now().await;
    assert_eq!(get_count.load(Ordering::Relaxed), 2);
    assert!(head_count.load(Ordering::Relaxed) >= 2);

    // Bump ETag + serve corrupt protobuf -> old valid files stay intact
    etag_version.store(2, Ordering::Release);
    serve_corrupt.store(true, Ordering::Release);
    updater.refresh_now().await;
    assert_eq!(get_count.load(Ordering::Relaxed), 4);
    assert_eq!(refreshed.load(Ordering::Relaxed), 2);
    let still_valid = GeoDB::load(
        Some(&dir.path().join("geoip.dat")),
        Some(&dir.path().join("geosite.dat")),
    )
    .unwrap()
    .expect("old files kept intact");
    assert_eq!(still_valid.geoip_names(), vec!["private", "telegram"]);

    // Empty URL disables downloads and clears cache memory
    let mut disabled = GeoDataUpdater::new(dir.path());
    disabled.geoip_source = GeoSourceConfig::from_setting(Some(""));
    disabled.geosite_source = GeoSourceConfig::from_setting(Some("# disabled\n"));
    disabled.cache = Some(Arc::clone(&cache));
    disabled.refresh_now().await;
    assert!(!cache.is_loaded(), "empty URL must clear GeoDBCache");

    srv.abort();
}
