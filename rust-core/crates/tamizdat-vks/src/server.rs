//! High-level VKS room server wrapper (`internal/vks/server.go`).
//!
//! Bridges OLC handshake claims (`shortid`), outbound dialing, per-user traffic accounting,
//! and idle room teardown to Tamizdat core traits (`ShortIdAuthenticator`, `AsyncDialer`,
//! `TrafficAccounting`).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tamizdat_core::traits::{AsyncDialer, AsyncStream, ShortIdAuthenticator, TrafficAccounting};
use tokio::sync::watch;

use crate::olc::control::ControlConfig;
use crate::olc::server::{run_server as run_olc_server, OlcServerConfig};
use crate::VksConfig;

pub type AuthenticateFn = Arc<dyn Fn(&str) -> Option<(String, String, String)> + Send + Sync>;
pub type EndSessionFn = Arc<dyn Fn(&str, &str) + Send + Sync>;
pub type ServerDialFn = Arc<
    dyn Fn(String, String) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncStream>>> + Send>>
        + Send
        + Sync,
>;
pub type AddTrafficFn = Arc<dyn Fn(&str, &str, i64, i64) + Send + Sync>;

#[derive(Clone, Default)]
pub struct ServerHooks {
    pub authenticate: Option<AuthenticateFn>,
    pub end_session: Option<EndSessionFn>,
    pub dial: Option<ServerDialFn>,
    pub add_traffic: Option<AddTrafficFn>,
}

impl ServerHooks {
    /// Builds `ServerHooks` directly from the frozen `tamizdat-core` traits.
    pub fn from_traits(
        auth: Arc<dyn ShortIdAuthenticator>,
        dialer: Arc<dyn AsyncDialer>,
        accounting: Option<Arc<dyn TrafficAccounting>>,
    ) -> Self {
        let auth_check = Arc::clone(&auth);
        let auth_end = auth;
        let dial_fn: ServerDialFn = Arc::new(move |addr, _uid| {
            let d = Arc::clone(&dialer);
            Box::pin(async move { d.dial_tcp(&addr).await })
        });
        let add_traffic = accounting.map(|acc| -> AddTrafficFn {
            Arc::new(move |uid, sid, up, down| acc.add_user(uid, sid, up, down))
        });
        Self {
            authenticate: Some(Arc::new(move |short_id| {
                auth_check.authenticate_shortid(short_id, "vks")
            })),
            end_session: Some(Arc::new(move |uid, sid| auth_end.end_session(uid, sid))),
            dial: Some(dial_fn),
            add_traffic,
        }
    }
}

struct PeerBook {
    rooms: HashMap<String, String>,     // olc_sid -> user_id
    room_sess: HashMap<String, String>, // olc_sid -> tamizdat_session_id
}

impl PeerBook {
    fn new() -> Self {
        Self {
            rooms: HashMap::new(),
            room_sess: HashMap::new(),
        }
    }

    fn peer_count(&self) -> usize {
        self.rooms.len()
    }
}

/// Runs one VKS room server until `shutdown` triggers or `cfg.idle_timeout` elapses with 0 peers.
pub async fn run_server(
    cfg: VksConfig,
    hooks: ServerHooks,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let book = Arc::new(Mutex::new(PeerBook::new()));
    let (local_stop_tx, local_stop_rx) = watch::channel(false);

    // Bridge external shutdown into local_stop_tx
    let tx_bridge = local_stop_tx.clone();
    let bridge_h = tokio::spawn(async move {
        if *shutdown.borrow() {
            let _ = tx_bridge.send(true);
            return;
        }
        while shutdown.changed().await.is_ok() {
            if *shutdown.borrow() {
                let _ = tx_bridge.send(true);
                break;
            }
        }
    });

    // Optional idle watcher
    let idle_h = if !cfg.idle_timeout.is_zero() {
        let book_i = Arc::clone(&book);
        let tx_i = local_stop_tx.clone();
        let mut rx_i = local_stop_rx.clone();
        let idle = cfg.idle_timeout;
        Some(tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(2));
            let mut empty_since = Instant::now();
            loop {
                tokio::select! {
                    _ = rx_i.changed() => {
                        if *rx_i.borrow() {
                            break;
                        }
                    }
                    _ = iv.tick() => {
                        if book_i.lock().peer_count() == 0 {
                            if empty_since.elapsed() >= idle {
                                let _ = tx_i.send(true);
                                break;
                            }
                        } else {
                            empty_since = Instant::now();
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    let book_auth = Arc::clone(&book);
    let auth_fn = hooks.authenticate.clone();
    let auth_hook = Arc::new(
        move |_dev_id: &str, claims: Option<&HashMap<String, serde_json::Value>>| {
            let raw = claims
                .and_then(|c| c.get("shortid"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if raw.is_empty() {
                return Err("vks: missing shortid claim".to_owned());
            }
            let Some(auth) = &auth_fn else {
                return Err("vks: no authenticator configured".to_owned());
            };
            let Some((user_id, _user_name, t_sess_id)) = auth(raw) else {
                return Err("vks: shortid rejected".to_owned());
            };
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let olc_sid = format!("vks-{t_sess_id}-{nanos}");
            let mut b = book_auth.lock();
            b.rooms.insert(olc_sid.clone(), user_id);
            b.room_sess.insert(olc_sid.clone(), t_sess_id);
            Ok(olc_sid)
        },
    );

    let book_dial = Arc::clone(&book);
    let dial_fn = hooks.dial.clone();
    let dial_hook: crate::olc::server::DialHook = Arc::new(move |addr, olc_sid| {
        let user_id = book_dial.lock().rooms.get(&olc_sid).cloned();
        let dial_fn = dial_fn.clone();
        Box::pin(async move {
            let Some(uid) = user_id else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("vks: unknown session {olc_sid}"),
                ));
            };
            if let Some(d) = dial_fn {
                d(addr, uid).await
            } else {
                tokio::net::TcpStream::connect(&addr)
                    .await
                    .map(|s| Box::new(s) as Box<dyn AsyncStream>)
            }
        })
    });

    let book_tr = Arc::clone(&book);
    let traffic_fn = hooks.add_traffic.clone();
    let on_traffic = Arc::new(
        move |olc_sid: &str, _addr: &str, bytes_in: u64, bytes_out: u64| {
            let Some(f) = &traffic_fn else {
                return;
            };
            let ids = {
                let b = book_tr.lock();
                b.rooms
                    .get(olc_sid)
                    .cloned()
                    .zip(b.room_sess.get(olc_sid).cloned())
            };
            if let Some((uid, tsid)) = ids {
                f(&uid, &tsid, bytes_in as i64, bytes_out as i64);
            }
        },
    );

    let book_cl = Arc::clone(&book);
    let end_fn = hooks.end_session.clone();
    let on_close = Arc::new(move |olc_sid: &str, _reason: &str| {
        let ids = {
            let mut b = book_cl.lock();
            let uid = b.rooms.remove(olc_sid);
            let tsid = b.room_sess.remove(olc_sid);
            uid.zip(tsid)
        };
        if let (Some(f), Some((uid, tsid))) = (&end_fn, ids) {
            f(&uid, &tsid);
        }
    });

    let olc_cfg = OlcServerConfig {
        transport: cfg.transport_name(),
        provider: cfg.provider.clone(),
        room_url: cfg.room_url.clone(),
        channel_id: cfg.channel_id.clone(),
        key_hex: cfg.key_hex.clone(),
        name: cfg.resolved_name(),
        dns_server: cfg.dns_server.clone(),
        provider_token: cfg.provider_token.clone(),
        transport_options: cfg.transport_options(),
        liveness: ControlConfig {
            interval: Duration::from_secs(10),
            timeout: Duration::from_secs(15),
            failures: 4,
            ..Default::default()
        },
        auth_hook: Some(auth_hook),
        dial_hook: Some(dial_hook),
        on_traffic: Some(on_traffic),
        on_session_close: Some(on_close),
        engine_override: cfg.engine_override.clone(),
    };

    let res = run_olc_server(olc_cfg, local_stop_rx).await;
    bridge_h.abort();
    if let Some(h) = idle_h {
        h.abort();
    }
    res
}
