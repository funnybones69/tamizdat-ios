//! OLC server accepting encrypted `smux` sessions over a VKS room transport
//! (`internal/vks/olc/core/server`).
//!
//! Supports both singleton and multi-peer (`PeerTransport` + `PeerControlPlane`) routing,
//! pluggable `AuthHook`, `DialHook`, `OnTraffic`, and `OnSessionClose`.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use serde_json::Value;
use tamizdat_core::traits::AsyncStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::olc::control::{run_control, ControlConfig, HealthTracker};
use crate::olc::crypto::{KeySet, Role};
use crate::olc::engine::EngineSession;
use crate::olc::handshake;
use crate::olc::muxconn::{MuxConn, MuxConnPusher};
use crate::olc::smux::{SessionRole, SmuxConfig, SmuxSession, SmuxStream};
use crate::olc::transport::{self, Transport, TransportConfig, TransportOptions};
use crate::olc::tunnelcore::{self, SessionPair, CONNECT_ACK_HOST_UNREACHABLE, CONNECT_ACK_OK};

pub type AuthHook =
    Arc<dyn Fn(&str, Option<&HashMap<String, Value>>) -> Result<String, String> + Send + Sync>;
pub type DialHook = Arc<
    dyn Fn(String, String) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncStream>>> + Send>>
        + Send
        + Sync,
>;
pub type OnTrafficHook = Arc<dyn Fn(&str, &str, u64, u64) + Send + Sync>;
pub type OnSessionCloseHook = Arc<dyn Fn(&str, &str) + Send + Sync>;

#[derive(Clone)]
pub struct OlcServerConfig {
    pub transport: String,
    pub provider: String,
    pub room_url: String,
    pub channel_id: String,
    pub key_hex: String,
    pub name: String,
    pub dns_server: String,
    pub provider_token: String,
    pub transport_options: TransportOptions,
    pub liveness: ControlConfig,
    pub auth_hook: Option<AuthHook>,
    pub dial_hook: Option<DialHook>,
    pub on_traffic: Option<OnTrafficHook>,
    pub on_session_close: Option<OnSessionCloseHook>,
    pub engine_override: Option<Arc<dyn EngineSession>>,
}

impl Default for OlcServerConfig {
    fn default() -> Self {
        Self {
            transport: "vp8channel".to_owned(),
            provider: String::new(),
            room_url: String::new(),
            channel_id: String::new(),
            key_hex: String::new(),
            name: String::new(),
            dns_server: String::new(),
            provider_token: String::new(),
            transport_options: TransportOptions::None,
            liveness: ControlConfig::default(),
            auth_hook: None,
            dial_hook: None,
            on_traffic: None,
            on_session_close: None,
            engine_override: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct ConnectRequest {
    #[serde(default)]
    cmd: String,
    addr: String,
    port: u16,
}

impl ConnectRequest {
    fn validate(&self) -> anyhow::Result<()> {
        if self.addr.trim().is_empty() {
            anyhow::bail!("empty target host");
        }
        if self.port == 0 {
            anyhow::bail!("invalid target port 0");
        }
        Ok(())
    }
}

struct PeerHandle {
    data_pusher: MuxConnPusher,
    ctrl_pusher: Option<MuxConnPusher>,
    data_session: Arc<SmuxSession>,
    ctrl_session: Arc<SmuxSession>,
}

/// Runs the OLC server until `shutdown` signals `true`.
pub async fn run_server(
    cfg: OlcServerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let keys = Arc::new(KeySet::from_hex(&cfg.key_hex, Role::Server)?);
    let data_pusher_slot: Arc<RwLock<Option<MuxConnPusher>>> = Arc::new(RwLock::new(None));
    let peers: Arc<Mutex<HashMap<String, Arc<PeerHandle>>>> = Arc::new(Mutex::new(HashMap::new()));
    let tr_slot: Arc<RwLock<Option<Arc<dyn Transport>>>> = Arc::new(RwLock::new(None));

    let pusher_cb = Arc::clone(&data_pusher_slot);
    let peers_cb = Arc::clone(&peers);
    let tr_cb = Arc::clone(&tr_slot);
    let keys_cb = Arc::clone(&keys);
    let cfg_cb = cfg.clone();
    let shutdown_cb = shutdown.clone();

    let spawn_peer = Arc::new(move |peer_id: String| -> Option<Arc<PeerHandle>> {
        if let Some(existing) = peers_cb.lock().get(&peer_id).cloned() {
            return Some(existing);
        }
        let tr = tr_cb.read().clone()?;
        let (data_conn, data_pusher) =
            MuxConn::new_peer(Arc::clone(&tr), Arc::clone(&keys_cb), peer_id.clone());
        let data_sess = Arc::new(SmuxSession::server(
            data_conn,
            tunnelcore::smux_config_for(tr.as_ref()),
        ));

        let (ctrl_pusher, ctrl_sess) = if let Some((cc, cp)) = MuxConn::new_peer_control_unbound(
            Arc::clone(&tr),
            Arc::clone(&keys_cb),
            peer_id.clone(),
        ) {
            let cs = Arc::new(SmuxSession::server(
                cc,
                SmuxConfig::control(tr.features().max_payload_size),
            ));
            (Some(cp), cs)
        } else {
            (None, Arc::clone(&data_sess))
        };

        let handle = Arc::new(PeerHandle {
            data_pusher,
            ctrl_pusher,
            data_session: Arc::clone(&data_sess),
            ctrl_session: Arc::clone(&ctrl_sess),
        });
        peers_cb.lock().insert(peer_id.clone(), Arc::clone(&handle));

        let peers_rm = Arc::clone(&peers_cb);
        let c = cfg_cb.clone();
        let sh = shutdown_cb.clone();
        let local_pid = tr.local_peer_id();
        tokio::spawn(async move {
            serve_smux_pair(data_sess, ctrl_sess, local_pid, c, sh).await;
            peers_rm.lock().remove(&peer_id);
        });
        Some(handle)
    });

    let spawn_peer_data = Arc::clone(&spawn_peer);
    let tcfg = TransportConfig {
        provider: cfg.provider.clone(),
        room_url: cfg.room_url.clone(),
        channel_id: cfg.channel_id.clone(),
        name: if cfg.name.is_empty() {
            crate::names::display_name()
        } else {
            cfg.name.clone()
        },
        dns_server: cfg.dns_server.clone(),
        provider_token: cfg.provider_token.clone(),
        options: cfg.transport_options.clone(),
        on_data: Some(Arc::new(move |data| {
            if let Some(p) = pusher_cb.read().as_ref() {
                p.push(data);
            }
        })),
        on_peer_data: Some(Arc::new(move |peer_id, data| {
            if let Some(h) = spawn_peer_data(peer_id.to_owned()) {
                h.data_pusher.push(data);
            }
        })),
        engine_override: cfg.engine_override.clone(),
        ..Default::default()
    };

    let tr = transport::new_transport(&cfg.transport, tcfg).await?;
    *tr_slot.write() = Some(Arc::clone(&tr));

    if tr.has_peer_control_plane() {
        let spawn_peer_ctrl = Arc::clone(&spawn_peer);
        tr.set_control_on_peer_data(Arc::new(move |peer_id, data| {
            if let Some(h) = spawn_peer_ctrl(peer_id.to_owned()) {
                if let Some(cp) = &h.ctrl_pusher {
                    cp.push(data);
                }
            }
        }));
    }

    tr.connect().await?;

    if tr.supports_peer_routing() {
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }
        let all: Vec<Arc<PeerHandle>> = peers.lock().drain().map(|(_, v)| v).collect();
        for p in all {
            p.data_session.close();
            p.ctrl_session.close();
            p.data_pusher.close();
            if let Some(cp) = &p.ctrl_pusher {
                cp.close();
            }
        }
    } else {
        let pair = Arc::new(SessionPair::new(
            Arc::clone(&tr),
            Arc::clone(&keys),
            SessionRole::Server,
        ));
        *data_pusher_slot.write() = Some(pair.data_pusher.clone());
        let local_pid = tr.local_peer_id();
        serve_smux_pair(
            Arc::clone(&pair.data_session),
            Arc::clone(&pair.control_session),
            local_pid,
            cfg,
            shutdown,
        )
        .await;
        pair.close();
    }

    let _ = tr.close();
    Ok(())
}

async fn serve_smux_pair(
    data_sess: Arc<SmuxSession>,
    ctrl_sess: Arc<SmuxSession>,
    local_peer_id: String,
    cfg: OlcServerConfig,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ctrl_stream = match ctrl_sess.accept_stream().await {
        Ok(s) => s,
        Err(_) => return,
    };

    let auth_hook = cfg.auth_hook.clone();
    let hs = tokio::time::timeout(
        handshake::DEFAULT_TIMEOUT,
        handshake::server_handshake(
            &mut ctrl_stream,
            move |dev_id, claims| {
                if let Some(h) = &auth_hook {
                    h(dev_id, claims)
                } else {
                    Ok(uuid::Uuid::new_v4().to_string())
                }
            },
            &local_peer_id,
        ),
    )
    .await;

    let session_id = match hs {
        Ok(Ok((_hello, sid))) => sid,
        _ => return,
    };

    let health = Arc::new(HealthTracker::new(None));
    health.record_session(&session_id);

    let (ctrl_stop_tx, ctrl_stop_rx) = watch::channel(false);
    let ctrl_cfg = ControlConfig {
        interval: cfg.liveness.interval,
        timeout: cfg.liveness.timeout,
        failures: cfg.liveness.failures,
        ..Default::default()
    };
    let ctrl_task =
        tokio::spawn(async move { run_control(ctrl_stream, ctrl_cfg, ctrl_stop_rx).await });

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = data_sess.accept_stream() => {
                match res {
                    Ok(stream) => {
                        let sid = session_id.clone();
                        let dial = cfg.dial_hook.clone();
                        let on_traffic = cfg.on_traffic.clone();
                        tokio::spawn(async move {
                            handle_data_stream(stream, sid, dial, on_traffic).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }

    let _ = ctrl_stop_tx.send(true);
    ctrl_task.abort();
    if let Some(on_close) = &cfg.on_session_close {
        on_close(&session_id, "closed");
    }
}

async fn handle_data_stream(
    mut stream: SmuxStream,
    session_id: String,
    dial_hook: Option<DialHook>,
    on_traffic: Option<OnTrafficHook>,
) {
    let mut buf = vec![0u8; 4096];
    let n = match tokio::time::timeout(Duration::from_secs(15), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let req: ConnectRequest = match serde_json::from_slice(&buf[..n]) {
        Ok(r) => r,
        Err(_) => return,
    };
    if (!req.cmd.is_empty() && req.cmd != "connect") || req.validate().is_err() {
        let _ = stream.write_all(&[CONNECT_ACK_HOST_UNREACHABLE]).await;
        return;
    }

    let target = format!("{}:{}", req.addr, req.port);
    let outbound: io::Result<Box<dyn AsyncStream>> = if let Some(hook) = dial_hook {
        hook(target.clone(), session_id.clone()).await
    } else {
        TcpStream::connect(&target)
            .await
            .map(|s| Box::new(s) as Box<dyn AsyncStream>)
    };

    let outbound = match outbound {
        Ok(c) => c,
        Err(_) => {
            let _ = stream.write_all(&[CONNECT_ACK_HOST_UNREACHABLE]).await;
            return;
        }
    };

    if stream.write_all(&[CONNECT_ACK_OK]).await.is_err() {
        return;
    }
    let _ = stream.flush().await;

    if let Ok(counts) = tunnelcore::copy_bidirectional(stream, outbound).await {
        if let Some(cb) = on_traffic {
            cb(
                &session_id,
                &target,
                counts.left_to_right,
                counts.right_to_left,
            );
        }
    }
}
