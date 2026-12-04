//! OLC SOCKS5 client over an encrypted `smux` VKS room transport
//! (`internal/vks/olc/core/client`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::olc::control::{run_control, ControlConfig, HealthTracker};
use crate::olc::crypto::{KeySet, Role};
use crate::olc::engine::EngineSession;
use crate::olc::handshake;
use crate::olc::muxconn::MuxConnPusher;
use crate::olc::smux::{SessionRole, SmuxSession};
use crate::olc::transport::{self, TransportConfig, TransportOptions};
use crate::olc::tunnelcore::{self, SessionPair, CONNECT_ACK_OK};

#[derive(Clone)]
pub struct OlcClientConfig {
    pub transport: String,
    pub provider: String,
    pub room_url: String,
    pub channel_id: String,
    pub key_hex: String,
    pub local_addr: String,
    pub name: String,
    pub dns_server: String,
    pub provider_token: String,
    pub transport_options: TransportOptions,
    pub device_id: String,
    pub claims: Option<HashMap<String, Value>>,
    pub socks_user: String,
    pub socks_pass: String,
    pub exit_on_reconnect_exhaustion: bool,
    pub low_memory_smux: bool,
    pub engine_override: Option<Arc<dyn EngineSession>>,
}

impl Default for OlcClientConfig {
    fn default() -> Self {
        Self {
            transport: "vp8channel".to_owned(),
            provider: String::new(),
            room_url: String::new(),
            channel_id: String::new(),
            key_hex: String::new(),
            local_addr: "127.0.0.1:1080".to_owned(),
            name: String::new(),
            dns_server: String::new(),
            provider_token: String::new(),
            transport_options: TransportOptions::None,
            device_id: uuid::Uuid::new_v4().to_string(),
            claims: None,
            socks_user: String::new(),
            socks_pass: String::new(),
            exit_on_reconnect_exhaustion: true,
            low_memory_smux: false,
            engine_override: None,
        }
    }
}

/// Runs the OLC client (SOCKS5 listener -> VKS room transport -> handshake + liveness).
pub async fn run_with_ready(
    cfg: OlcClientConfig,
    on_ready: Option<Arc<dyn Fn() + Send + Sync>>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let keys = Arc::new(KeySet::from_hex(&cfg.key_hex, Role::Client)?);
    let data_pusher_slot: Arc<RwLock<Option<MuxConnPusher>>> = Arc::new(RwLock::new(None));
    let pusher_cb = Arc::clone(&data_pusher_slot);

    let tcfg = TransportConfig {
        provider: cfg.provider.clone(),
        room_url: cfg.room_url.clone(),
        channel_id: cfg.channel_id.clone(),
        name: if cfg.name.is_empty() {
            crate::names::display_name()
        } else {
            cfg.name.clone()
        },
        device_id: cfg.device_id.clone(),
        dns_server: cfg.dns_server.clone(),
        provider_token: cfg.provider_token.clone(),
        require_targeted_peer: true,
        options: cfg.transport_options.clone(),
        on_data: Some(Arc::new(move |data| {
            if let Some(p) = pusher_cb.read().as_ref() {
                p.push(data);
            }
        })),
        engine_override: cfg.engine_override.clone(),
        ..Default::default()
    };

    let tr = transport::new_transport(&cfg.transport, tcfg).await?;
    tr.connect().await?;

    let pair = Arc::new(SessionPair::new_with_options(
        Arc::clone(&tr),
        Arc::clone(&keys),
        SessionRole::Client,
        cfg.low_memory_smux,
    ));
    *data_pusher_slot.write() = Some(pair.data_pusher.clone());

    // Open control stream & execute OLC v3 handshake
    let mut ctrl_stream = pair.control_session.open_stream().await?;
    let (session_id, peer_id) = tokio::time::timeout(
        handshake::DEFAULT_TIMEOUT,
        handshake::client_handshake(&mut ctrl_stream, &cfg.device_id, cfg.claims.clone()),
    )
    .await
    .map_err(|_| anyhow::anyhow!("olc client handshake timeout"))??;

    if !peer_id.is_empty() {
        let _ = tr.confirm_peer(&peer_id);
    }

    let health = Arc::new(HealthTracker::new(None));
    health.record_session(&session_id);

    let listener = TcpListener::bind(&cfg.local_addr).await?;
    if let Some(cb) = on_ready {
        cb();
    }

    let (ctrl_stop_tx, ctrl_stop_rx) = watch::channel(false);
    let ctrl_cfg = ControlConfig {
        timeout: tunnelcore::liveness_timeout(tr.as_ref()),
        ..Default::default()
    };
    let mut ctrl_task =
        tokio::spawn(async move { run_control(ctrl_stream, ctrl_cfg, ctrl_stop_rx).await });

    let data_sess = Arc::clone(&pair.data_session);
    let ack_timeout = tunnelcore::connect_ack_timeout(tr.as_ref());
    let socks_user = cfg.socks_user.clone();
    let socks_pass = cfg.socks_pass.clone();
    let mut link_dead = false;
    let mut ctrl_done = false;

    let result = loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break Ok(());
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let ds = Arc::clone(&data_sess);
                        let u = socks_user.clone();
                        let p = socks_pass.clone();
                        tokio::spawn(async move {
                            let _ = handle_socks5_conn(stream, ds, &u, &p, ack_timeout).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!("olc client socks accept: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            _ = tr.watch_connection(), if !link_dead => {
                link_dead = true;
                if cfg.exit_on_reconnect_exhaustion {
                    break Err(anyhow::anyhow!("olc client link ended"));
                }
            }
            res = &mut ctrl_task, if !ctrl_done => {
                ctrl_done = true;
                let reason = match res {
                    Ok(Err(e)) => format!("olc client control plane failed: {e}"),
                    Ok(Ok(())) => "olc client control plane ended".to_owned(),
                    Err(e) => format!("olc client control task panicked: {e}"),
                };
                if cfg.exit_on_reconnect_exhaustion {
                    break Err(anyhow::anyhow!("{reason}"));
                }
            }
        }
    };

    let _ = ctrl_stop_tx.send(true);
    ctrl_task.abort();
    pair.close();
    let _ = tr.close();
    result
}

async fn handle_socks5_conn(
    mut conn: TcpStream,
    session: Arc<SmuxSession>,
    socks_user: &str,
    socks_pass: &str,
    ack_timeout: Duration,
) -> anyhow::Result<()> {
    let mut hdr = [0u8; 2];
    conn.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        anyhow::bail!("invalid socks version {}", hdr[0]);
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    conn.read_exact(&mut methods).await?;

    if !socks_user.is_empty() {
        conn.write_all(&[5, 2]).await?;
        let mut ah = [0u8; 2];
        conn.read_exact(&mut ah).await?;
        let mut u = vec![0u8; ah[1] as usize];
        conn.read_exact(&mut u).await?;
        let mut plen = [0u8; 1];
        conn.read_exact(&mut plen).await?;
        let mut p = vec![0u8; plen[0] as usize];
        conn.read_exact(&mut p).await?;
        if u != socks_user.as_bytes() || p != socks_pass.as_bytes() {
            let _ = conn.write_all(&[1, 1]).await;
            anyhow::bail!("socks auth failed");
        }
        conn.write_all(&[1, 0]).await?;
    } else {
        conn.write_all(&[5, 0]).await?;
    }

    let mut req = [0u8; 4];
    conn.read_exact(&mut req).await?;
    if req[1] != 1 {
        let _ = conn.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        anyhow::bail!("unsupported socks command {}", req[1]);
    }
    let target_host = match req[3] {
        1 => {
            let mut b = [0u8; 4];
            conn.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            conn.read_exact(&mut len).await?;
            let mut d = vec![0u8; len[0] as usize];
            conn.read_exact(&mut d).await?;
            String::from_utf8(d)?
        }
        4 => {
            let mut b = [0u8; 16];
            conn.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        other => anyhow::bail!("unsupported socks atyp {other}"),
    };
    let mut port_b = [0u8; 2];
    conn.read_exact(&mut port_b).await?;
    let target_port = u16::from_be_bytes(port_b);

    let mut stream = match session.open_stream().await {
        Ok(s) => s,
        Err(e) => {
            let _ = conn.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(e.into());
        }
    };

    let req_json = serde_json::to_vec(&serde_json::json!({
        "cmd": "connect",
        "addr": target_host,
        "port": target_port,
    }))?;
    stream.write_all(&req_json).await?;
    stream.flush().await?;

    let mut ack = [0u8; 1];
    match tokio::time::timeout(ack_timeout, stream.read_exact(&mut ack)).await {
        Ok(Ok(_)) if ack[0] == CONNECT_ACK_OK => {
            let rep = socks5_reply(0, &target_host);
            conn.write_all(&rep).await?;
            let _ = tunnelcore::copy_bidirectional(conn, stream).await;
            Ok(())
        }
        Ok(Ok(_)) => {
            let rep = socks5_reply(ack[0], &target_host);
            let _ = conn.write_all(&rep).await;
            anyhow::bail!("remote connect ack 0x{:02x}", ack[0])
        }
        _ => {
            let rep = socks5_reply(4, &target_host);
            let _ = conn.write_all(&rep).await;
            anyhow::bail!("remote connect ack timeout")
        }
    }
}

fn socks5_reply(code: u8, target: &str) -> Vec<u8> {
    if let Ok(IpAddr::V6(_)) = target.parse::<IpAddr>() {
        let mut r = vec![5, code, 0, 4];
        r.extend_from_slice(&[0u8; 16]);
        r.extend_from_slice(&[0u8; 2]);
        r
    } else {
        vec![5, code, 0, 1, 0, 0, 0, 0, 0, 0]
    }
}

pub fn format_sockaddr(addr: SocketAddr) -> String {
    addr.to_string()
}
