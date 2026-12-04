//! Direct out-of-tunnel probes (`tamizdat_ios_probe_direct`) and comparative
//! domestic-vs-foreign whitelist probe cycle (`tamizdat_ios_run_whitelist_probe_json`).
//!
//! 1:1 port of `samizdat-ios/mobile/socksstub/whitelist_probe.go`.

use std::collections::HashSet;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;
use url::Url;

const DEFAULT_WHITELIST_TIMEOUT_MS: u64 = 4_000;
const DEFAULT_WHITELIST_PORT: u16 = 443;

/// Process-wide standard WebPKI rustls `ClientConfig` used for direct probes & HTTPS pings.
pub fn shared_tls_client_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("rustls default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(cfg)
    }))
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectProbeResult {
    pub ok: bool,
    #[serde(rename = "statusCode")]
    pub status_code: u16,
    #[serde(rename = "durationMs")]
    pub duration_ms: i64,
    #[serde(rename = "remoteAddr")]
    pub remote_addr: String,
    pub error: String,
}

/// Direct (non-tunneled) TCP + optional TLS + HTTP HEAD reachability probe.
pub async fn probe_direct(raw_url: &str, timeout_ms: u32) -> DirectProbeResult {
    let start = Instant::now();
    let budget = Duration::from_millis(if timeout_ms == 0 {
        DEFAULT_WHITELIST_TIMEOUT_MS
    } else {
        u64::from(timeout_ms).min(30_000)
    });

    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return DirectProbeResult {
            ok: false,
            status_code: 0,
            duration_ms: start.elapsed().as_millis() as i64,
            remote_addr: String::new(),
            error: format!("invalid URL {raw_url:?}"),
        };
    };
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return DirectProbeResult {
            ok: false,
            status_code: 0,
            duration_ms: start.elapsed().as_millis() as i64,
            remote_addr: String::new(),
            error: format!("unsupported scheme {scheme:?}"),
        };
    }
    let Some(host) = parsed.host_str() else {
        return DirectProbeResult {
            ok: false,
            status_code: 0,
            duration_ms: start.elapsed().as_millis() as i64,
            remote_addr: String::new(),
            error: "missing host".to_string(),
        };
    };
    let is_https = scheme == "https";
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let fut = async {
        let stream = TcpStream::connect(&addr).await?;
        let remote = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_default();
        let path_q = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };
        let path_q = if path_q.is_empty() {
            "/".to_string()
        } else {
            path_q
        };
        let host_hdr = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let req = format!(
            "HEAD {path_q} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Tamizdat-iOS\r\nConnection: close\r\n\r\n"
        );

        let mut buf = [0u8; 512];
        let n = if is_https {
            let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad sni"))?;
            let connector = TlsConnector::from(shared_tls_client_config());
            let mut tls = connector.connect(server_name, stream).await?;
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await?;
            tls.read(&mut buf).await?
        } else {
            let mut stream = stream;
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;
            stream.read(&mut buf).await?
        };
        let line = String::from_utf8_lossy(&buf[..n]);
        let code: u16 = line
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        Ok::<(u16, String), std::io::Error>((code, remote))
    };

    match tokio::time::timeout(budget, fut).await {
        Ok(Ok((status_code, remote_addr))) => DirectProbeResult {
            ok: status_code > 0,
            status_code,
            duration_ms: start.elapsed().as_millis() as i64,
            remote_addr,
            error: if status_code > 0 {
                String::new()
            } else {
                "malformed HTTP response".to_string()
            },
        },
        Ok(Err(e)) => DirectProbeResult {
            ok: false,
            status_code: 0,
            duration_ms: start.elapsed().as_millis() as i64,
            remote_addr: String::new(),
            error: e.to_string(),
        },
        Err(_) => DirectProbeResult {
            ok: false,
            status_code: 0,
            duration_ms: start.elapsed().as_millis() as i64,
            remote_addr: String::new(),
            error: "timeout".to_string(),
        },
    }
}

// ---------------------------------------------------------------------------
// Comparative whitelist probe cycle (whitelist_probe.go 1:1 parity)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct WhitelistProbeRequest {
    #[serde(default)]
    foreign: Vec<String>,
    #[serde(default)]
    domestic: Vec<String>,
    #[serde(default)]
    timeout_ms: u64,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    #[allow(dead_code)]
    interface_index: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct WhitelistProbeTargetResult {
    pub group: String,
    pub host: String,
    pub port: u16,
    pub tcp_ok: bool,
    pub tls_ok: bool,
    pub pass: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error_class: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remote_address: String,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WhitelistProbeCycleResult {
    pub ok: bool,
    pub classification: String,
    pub summary: String,
    pub domestic_pass: usize,
    pub domestic_total: usize,
    pub foreign_pass: usize,
    pub foreign_total: usize,
    pub targets: Vec<WhitelistProbeTargetResult>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// Runs the comparative domestic-vs-foreign TCP4+TLS whitelist probe cycle and returns JSON.
pub async fn run_whitelist_probe_cycle_json(config_json: &str) -> String {
    let req = match parse_whitelist_request(config_json) {
        Ok(r) => r,
        Err(e) => {
            let res = WhitelistProbeCycleResult {
                ok: false,
                classification: "error".to_string(),
                summary: "bad probe config".to_string(),
                domestic_pass: 0,
                domestic_total: 0,
                foreign_pass: 0,
                foreign_total: 0,
                targets: Vec::new(),
                error: e,
            };
            return serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string());
        }
    };

    let timeout = Duration::from_millis(req.timeout_ms);
    let port = req.port;
    let domestic_total = req.domestic.len();
    let foreign_total = req.foreign.len();
    let mut handles = Vec::with_capacity(foreign_total + domestic_total);

    for host in req.foreign {
        handles.push(tokio::spawn(async move {
            let mut r = probe_tcp4_then_tls(&host, port, timeout).await;
            r.group = "foreign".to_string();
            r
        }));
    }
    for host in req.domestic {
        handles.push(tokio::spawn(async move {
            let mut r = probe_tcp4_then_tls(&host, port, timeout).await;
            r.group = "domestic".to_string();
            r
        }));
    }

    let mut targets = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            targets.push(r);
        }
    }

    let domestic_pass = targets
        .iter()
        .filter(|t| t.group == "domestic" && t.pass)
        .count();
    let foreign_pass = targets
        .iter()
        .filter(|t| t.group == "foreign" && t.pass)
        .count();
    let (classification, summary) =
        classify_whitelist_cycle(domestic_pass, domestic_total, foreign_pass, foreign_total);

    let res = WhitelistProbeCycleResult {
        ok: true,
        classification: classification.to_string(),
        summary: summary.to_string(),
        domestic_pass,
        domestic_total,
        foreign_pass,
        foreign_total,
        targets,
        error: String::new(),
    };
    serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string())
}

fn parse_whitelist_request(config_json: &str) -> Result<WhitelistProbeRequest, String> {
    let mut req: WhitelistProbeRequest = if config_json.trim().is_empty() {
        WhitelistProbeRequest::default()
    } else {
        serde_json::from_str(config_json).map_err(|e| e.to_string())?
    };
    req.foreign = normalize_hosts(&req.foreign);
    req.domestic = normalize_hosts(&req.domestic);
    if req.foreign.is_empty() {
        req.foreign = vec!["google.com".to_string(), "cloudflare.com".to_string()];
    }
    if req.domestic.is_empty() {
        req.domestic = vec![
            "ya.ru".to_string(),
            "ozon.ru".to_string(),
            "gosuslugi.ru".to_string(),
        ];
    }
    if req.timeout_ms == 0 || req.timeout_ms > 15_000 {
        req.timeout_ms = DEFAULT_WHITELIST_TIMEOUT_MS;
    }
    if req.port == 0 {
        req.port = DEFAULT_WHITELIST_PORT;
    }
    Ok(req)
}

fn normalize_hosts(input: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in input {
        for part in raw.split([',', ';', '\n', '\r', '\t']) {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen.insert(trimmed.to_ascii_lowercase()) {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

pub fn classify_whitelist_cycle(
    domestic_pass: usize,
    domestic_total: usize,
    foreign_pass: usize,
    foreign_total: usize,
) -> (&'static str, &'static str) {
    if domestic_total == 0 || foreign_total == 0 {
        return ("error", "missing domestic or foreign targets");
    }
    let domestic_high = (domestic_pass as f64) / (domestic_total as f64) >= 0.60;
    let foreign_zero = foreign_pass == 0 && foreign_total >= 1;
    let foreign_high = (foreign_pass as f64) / (foreign_total as f64) >= 0.60;

    if domestic_high && foreign_zero {
        (
            "allowlist",
            "domestic targets pass while foreign controls fail",
        )
    } else if domestic_high && foreign_high {
        ("normal", "domestic and foreign targets pass")
    } else if domestic_pass == 0 && foreign_pass == 0 {
        (
            "offline",
            "no usable TCP+TLS path to domestic or foreign targets",
        )
    } else if domestic_high {
        ("partial", "some foreign controls pass; not full allowlist")
    } else {
        (
            "anomalous",
            "domestic targets fail; do not declare allowlist",
        )
    }
}

async fn probe_tcp4_then_tls(
    host: &str,
    port: u16,
    timeout: Duration,
) -> WhitelistProbeTargetResult {
    let start = Instant::now();
    let mut res = WhitelistProbeTargetResult {
        group: String::new(),
        host: host.to_string(),
        port,
        tcp_ok: false,
        tls_ok: false,
        pass: false,
        error_class: String::new(),
        error: String::new(),
        remote_address: String::new(),
        duration_ms: 0,
    };

    let resolve_and_connect = async {
        let mut v4_addr: Option<SocketAddrV4> = None;
        for addr in lookup_host((host, port)).await? {
            if let SocketAddr::V4(v4) = addr {
                v4_addr = Some(v4);
                break;
            }
        }
        let target = v4_addr.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no IPv4 DNS answer")
        })?;
        TcpStream::connect(SocketAddr::V4(target)).await
    };

    let stream = match tokio::time::timeout(timeout, resolve_and_connect).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            res.duration_ms = start.elapsed().as_millis() as i64;
            res.error_class = classify_io_error(&e).to_string();
            res.error = e.to_string();
            return res;
        }
        Err(_) => {
            res.duration_ms = start.elapsed().as_millis() as i64;
            res.error_class = "timeout".to_string();
            res.error = "tcp connect timeout".to_string();
            return res;
        }
    };

    res.tcp_ok = true;
    if let Ok(peer) = stream.peer_addr() {
        res.remote_address = peer.to_string();
    }

    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        res.duration_ms = start.elapsed().as_millis() as i64;
        res.error_class = "timeout".to_string();
        res.error = "tls budget exhausted".to_string();
        return res;
    }

    let Ok(server_name) = rustls::pki_types::ServerName::try_from(host.to_string()) else {
        res.duration_ms = start.elapsed().as_millis() as i64;
        res.error_class = "invalid_host".to_string();
        res.error = format!("invalid SNI {host:?}");
        return res;
    };
    let connector = TlsConnector::from(shared_tls_client_config());
    match tokio::time::timeout(remaining, connector.connect(server_name, stream)).await {
        Ok(Ok(_tls)) => {
            res.tls_ok = true;
            res.pass = true;
            res.duration_ms = start.elapsed().as_millis() as i64;
        }
        Ok(Err(e)) => {
            res.duration_ms = start.elapsed().as_millis() as i64;
            res.error_class = classify_io_error(&e).to_string();
            res.error = e.to_string();
        }
        Err(_) => {
            res.duration_ms = start.elapsed().as_millis() as i64;
            res.error_class = "timeout".to_string();
            res.error = "tls handshake timeout".to_string();
        }
    }
    res
}

fn classify_io_error(e: &std::io::Error) -> &'static str {
    match e.kind() {
        std::io::ErrorKind::TimedOut => "timeout",
        std::io::ErrorKind::ConnectionReset => "reset",
        std::io::ErrorKind::ConnectionRefused => "refused",
        std::io::ErrorKind::UnexpectedEof => "eof",
        _ => "io_error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_classification_parity() {
        assert_eq!(classify_whitelist_cycle(3, 3, 0, 2).0, "allowlist");
        assert_eq!(classify_whitelist_cycle(2, 3, 0, 1).0, "allowlist");
        assert_eq!(classify_whitelist_cycle(3, 3, 2, 2).0, "normal");
        assert_eq!(classify_whitelist_cycle(3, 3, 1, 2).0, "partial");
        assert_eq!(classify_whitelist_cycle(0, 3, 0, 2).0, "offline");
        assert_eq!(classify_whitelist_cycle(1, 3, 0, 2).0, "anomalous");
    }

    #[test]
    fn normalize_hosts_splits_and_dedupes() {
        let got = normalize_hosts(&[
            "ya.ru, ozon.ru;YA.RU".to_string(),
            "gosuslugi.ru\n".to_string(),
        ]);
        assert_eq!(got, vec!["ya.ru", "ozon.ru", "gosuslugi.ru"]);
    }
}
