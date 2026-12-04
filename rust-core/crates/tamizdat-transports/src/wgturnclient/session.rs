//! Single TURN allocation + throttled DTLS worker session (`GETCONF`, `WAKEUP`,
//! optional uplink pacing, bidirectional proxy with `Dispatcher`) — 1:1 port of
//! Go `internal/wgturnclient/session.go`.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::{mpsc, watch, Semaphore};
use webrtc_util::Conn as WebrtcConn;

use crate::turn_client::{TurnClient, TurnClientConfig, TurnTransport};
use crate::wgturn::dtls_conn::dial_dtls_over_packet_conn;
use crate::wgturn::server::TokenBucketPacer;

use super::creds::{Credentials, TurnServer};
use super::dispatcher::{Dispatcher, WorkerSlot};
use super::protocol::request_config;
use super::runner::TurnParams;
use super::stats::Stats;

const WORKER_SEND_BUF: usize = 128;
const SESSION_READ_TIMEOUT: Duration = Duration::from_secs(60);
const HANDSHAKE_SEM_CAP: usize = 3;
const HANDSHAKE_ACQUIRE_TTL: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(45);

fn handshake_semaphore() -> &'static Semaphore {
    static SEM: OnceLock<Semaphore> = OnceLock::new();
    SEM.get_or_init(|| Semaphore::new(HANDSHAKE_SEM_CAP))
}

pub fn uplink_pacing_mbps() -> f64 {
    std::env::var("WGTURN_UPLINK_MBPS")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|&f| f > 0.0)
        .unwrap_or(0.0)
}

pub fn wakeup_interval() -> Duration {
    std::env::var("WGTURN_WAKEUP_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms >= 20)
        .map(Duration::from_millis)
        .unwrap_or(Duration::from_secs(10))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnEndpoint {
    pub addr: String,
    pub scheme: String,
    pub transport: String,
    pub proto: String,
    pub use_udp: bool,
    pub use_tls: bool,
}

pub fn select_turn_endpoint(
    creds: &Credentials,
    session_id: usize,
    prefer_udp: bool,
) -> Result<TurnEndpoint, String> {
    if !creds.turn_servers.is_empty() {
        let mut matching = Vec::new();
        let mut fallback = Vec::new();
        for server in &creds.turn_servers {
            let Some(ep) = endpoint_from_turn_server(server) else {
                continue;
            };
            if ep.use_udp == prefer_udp {
                matching.push(ep);
            } else {
                fallback.push(ep);
            }
        }
        let pool = if !matching.is_empty() {
            matching
        } else {
            fallback
        };
        if pool.is_empty() {
            return Err("no supported TURN endpoints".into());
        }
        return Ok(pool[session_id % pool.len()].clone());
    }
    if creds.turn_urls.is_empty() {
        return Err("no TURN URLs in credentials".into());
    }
    let addr = creds.turn_urls[session_id % creds.turn_urls.len()]
        .trim()
        .to_owned();
    if !addr.contains(':') {
        return Err(format!("invalid TURN URL {addr:?}"));
    }
    let (proto, transport) = if prefer_udp {
        ("UDP", "udp")
    } else {
        ("TCP", "tcp")
    };
    Ok(TurnEndpoint {
        addr,
        scheme: "turn".into(),
        transport: transport.into(),
        proto: proto.into(),
        use_udp: prefer_udp,
        use_tls: false,
    })
}

fn endpoint_from_turn_server(server: &TurnServer) -> Option<TurnEndpoint> {
    let host = server.host.trim();
    if host.is_empty() || server.port == 0 {
        return None;
    }
    let scheme = if server.scheme.trim().is_empty() {
        "turn".to_owned()
    } else {
        server.scheme.trim().to_ascii_lowercase()
    };
    let mut transport = server.transport.trim().to_ascii_lowercase();
    if transport.is_empty() {
        transport = if scheme == "turns" {
            "tcp".into()
        } else {
            "udp".into()
        };
    }
    if transport != "udp" && transport != "tcp" {
        transport = "udp".into();
    }
    let use_tls = scheme == "turns";
    let use_udp = transport == "udp" && !use_tls;
    let proto = if use_udp {
        "UDP"
    } else if use_tls {
        transport = "tcp".into();
        "TLS"
    } else {
        "TCP"
    };
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{}", server.port)
    } else {
        format!("{host}:{}", server.port)
    };
    Some(TurnEndpoint {
        addr,
        scheme,
        transport,
        proto: proto.into(),
        use_udp,
        use_tls,
    })
}

pub struct SessionParams<'a> {
    pub stop_rx: watch::Receiver<bool>,
    pub tp: &'a TurnParams,
    pub peer: SocketAddr,
    pub dispatcher: &'a Arc<Dispatcher>,
    pub local_port: &'a str,
    pub use_udp: bool,
    pub get_config: bool,
    pub config_tx: Option<tokio::sync::mpsc::Sender<String>>,
    pub session_id: usize,
    pub creds: &'a Credentials,
    pub device_id: &'a str,
    pub password: &'a str,
    pub stats: &'a Arc<Stats>,
}

pub async fn run_session(params: SessionParams<'_>) -> (bool, Result<(), String>) {
    let SessionParams {
        mut stop_rx,
        tp,
        peer,
        dispatcher,
        local_port,
        use_udp,
        get_config,
        config_tx,
        session_id,
        creds,
        device_id,
        password,
        stats,
    } = params;
    let mut config_delivered = false;
    let endpoint = match select_turn_endpoint(creds, session_id, use_udp) {
        Ok(ep) => ep,
        Err(e) => return (false, Err(e)),
    };

    let (mut host, mut port) = split_host_port(&endpoint.addr)
        .map(|(h, p)| (h.to_owned(), p.to_owned()))
        .unwrap_or_else(|| (endpoint.addr.clone(), String::new()));
    if !tp.host.is_empty() {
        host = tp.host.clone();
    }
    if !tp.port.is_empty() {
        port = tp.port.clone();
    }
    let turn_addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let transport = if endpoint.use_udp {
        TurnTransport::Udp
    } else if endpoint.use_tls {
        TurnTransport::Tls
    } else {
        TurnTransport::Tcp
    };

    let tc = match TurnClient::connect(TurnClientConfig {
        server_addr: turn_addr.clone(),
        username: creds.user.clone(),
        password: creds.pass.clone(),
        transport,
        timeout: Duration::from_secs(10),
    })
    .await
    {
        Ok(c) => c,
        Err(e) => return (false, Err(format!("TURN connect {turn_addr}: {e}"))),
    };

    if let Err(e) = tc.allocate().await {
        let s = e.to_string();
        tc.close();
        if s.contains("Quota") || s.contains("486") {
            return (false, Err(format!("TURN quota: {s}")));
        }
        return (false, Err(format!("TURN Allocate: {s}")));
    }

    let relay = Arc::new(tc.relay_conn());
    let (sess_stop_tx, sess_stop_rx) = watch::channel(false);

    // 10s STUN Binding keepalive.
    let tc_ka = Arc::clone(&tc);
    let mut ka_stop = sess_stop_rx.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ka_stop.changed() => return,
                _ = ticker.tick() => {
                    let _ = tc_ka.send_binding_request().await;
                }
            }
        }
    });

    // Throttled DTLS handshake.
    let permit =
        match tokio::time::timeout(HANDSHAKE_ACQUIRE_TTL, handshake_semaphore().acquire()).await {
            Ok(Ok(p)) => p,
            _ => {
                let _ = sess_stop_tx.send(true);
                tc.close();
                return (false, Err("DTLS handshake throttle timeout".into()));
            }
        };
    let sni = if tp.sni.is_empty() {
        "calls.okcdn.ru"
    } else {
        &tp.sni
    };
    let dtls_res = dial_dtls_over_packet_conn(relay, peer, sni, HANDSHAKE_TIMEOUT).await;
    drop(permit);

    let dtls_conn: Arc<dyn WebrtcConn + Send + Sync> = match dtls_res {
        Ok(c) => c,
        Err(e) => {
            let _ = sess_stop_tx.send(true);
            tc.close();
            return (false, Err(format!("DTLS handshake: {e}")));
        }
    };

    stats.active_connections.fetch_add(1, Ordering::Relaxed);
    let _active_guard = ActiveGuard(Arc::clone(stats));

    if get_config {
        if let Some(ref cfg_tx) = config_tx {
            match request_config(&dtls_conn, local_port, device_id, password).await {
                Err(e) if e.contains("FATAL_AUTH") => {
                    let _ = sess_stop_tx.send(true);
                    let _ = dtls_conn.close().await;
                    tc.close();
                    return (false, Err(e));
                }
                Ok(Some(conf)) => {
                    let _ = cfg_tx.try_send(conf);
                    config_delivered = true;
                }
                _ => {}
            }
        }
    }

    let (send_tx, mut send_rx) = mpsc::channel::<Vec<u8>>(WORKER_SEND_BUF);
    let slot = Arc::new(WorkerSlot {
        id: session_id,
        send_tx,
    });
    dispatcher.register(Arc::clone(&slot));

    let return_tx = dispatcher.return_sender();

    // Writer task: dispatcher -> DTLS (with WAKEUP + optional uplink pacing).
    let w_conn = Arc::clone(&dtls_conn);
    let mut w_stop = sess_stop_rx.clone();
    let w_stop_tx = sess_stop_tx.clone();
    let w_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(wakeup_interval());
        ticker.tick().await;
        let mbps = uplink_pacing_mbps();
        let mut pacer = if mbps > 0.0 {
            Some(TokenBucketPacer::new(mbps * 1e6 / 8.0, 4096.0))
        } else {
            None
        };
        loop {
            tokio::select! {
                _ = w_stop.changed() => return,
                _ = ticker.tick() => {
                    if w_conn.send(b"WAKEUP").await.is_err() {
                        let _ = w_stop_tx.send(true);
                        return;
                    }
                }
                maybe_pkt = send_rx.recv() => {
                    let Some(pkt) = maybe_pkt else { return };
                    if let Some(ref mut p) = pacer {
                        p.wait_n(pkt.len()).await;
                    }
                    if w_conn.send(&pkt).await.is_err() {
                        let _ = w_stop_tx.send(true);
                        return;
                    }
                }
            }
        }
    });

    // Reader task: DTLS -> dispatcher ReturnCh.
    let r_conn = Arc::clone(&dtls_conn);
    let mut r_stop = sess_stop_rx.clone();
    let r_stop_tx = sess_stop_tx.clone();
    let r_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                _ = r_stop.changed() => return,
                res = tokio::time::timeout(SESSION_READ_TIMEOUT, r_conn.recv(&mut buf)) => {
                    match res {
                        Ok(Ok(n)) if n > 0 => {
                            if n == 6 && &buf[..6] == b"WAKEUP" {
                                continue;
                            }
                            if return_tx.send(buf[..n].to_vec()).await.is_err() {
                                let _ = r_stop_tx.send(true);
                                return;
                            }
                        }
                        Err(_) => continue,
                        _ => {
                            let _ = r_stop_tx.send(true);
                            return;
                        }
                    }
                }
            }
        }
    });

    tokio::select! {
        _ = stop_rx.changed() => {
            let _ = sess_stop_tx.send(true);
        }
        _ = async {
            let _ = tokio::join!(w_task, r_task);
        } => {}
    }

    dispatcher.unregister(&slot);
    let _ = sess_stop_tx.send(true);
    let _ = dtls_conn.close().await;
    tc.close();
    (config_delivered, Ok(()))
}

struct ActiveGuard(Arc<Stats>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

fn split_host_port(addr: &str) -> Option<(&str, &str)> {
    if let Some(rest) = addr.strip_prefix('[') {
        return rest.split_once("]:");
    }
    addr.rsplit_once(':')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_turn_endpoint_honours_scheme_and_transport() {
        let creds = Credentials {
            turn_servers: vec![
                TurnServer {
                    host: "193.203.43.11".into(),
                    port: 19302,
                    scheme: "turn".into(),
                    transport: "udp".into(),
                },
                TurnServer {
                    host: "193.203.43.12".into(),
                    port: 443,
                    scheme: "turns".into(),
                    transport: "tcp".into(),
                },
            ],
            ..Default::default()
        };
        let ep_udp = select_turn_endpoint(&creds, 0, true).unwrap();
        assert!(ep_udp.use_udp);
        assert_eq!(ep_udp.addr, "193.203.43.11:19302");

        let ep_tls = select_turn_endpoint(&creds, 0, false).unwrap();
        assert!(ep_tls.use_tls);
        assert_eq!(ep_tls.proto, "TLS");
    }
}
