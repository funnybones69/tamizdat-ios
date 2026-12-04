//! Post-handshake OLC control stream protocol (`CONTROL_PING`, `CONTROL_PONG`, `CONTROL_CLOSE`).
//!
//! Exact wire parity with `internal/vks/olc/core/control/control.go` and
//! `internal/vks/olc/core/runtime/runtime.go` (`HealthTracker`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

use crate::olc::framing::{self, FramingError};

pub const PROTO_VERSION: i32 = 1;
pub const MAX_MESSAGE_SIZE: usize = 16 * 1024;
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(10);
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_FAILURES: usize = 4;

pub const TYPE_PING: &str = "CONTROL_PING";
pub const TYPE_PONG: &str = "CONTROL_PONG";
pub const TYPE_CLOSE: &str = "CONTROL_CLOSE";

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("control stream unhealthy")]
    Unhealthy,
    #[error("control stream closed by peer")]
    ClosedByPeer,
    #[error("incompatible control protocol version: {0}")]
    ProtocolVersion(i32),
    #[error("unexpected control message: {0:?}")]
    UnexpectedMessage(String),
    #[error("framing: {0}")]
    Framing(#[from] FramingError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub version: i32,
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub seq: u64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub sent_unix_nano: i64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone)]
pub struct Health {
    pub seq: u64,
    pub rtt: Duration,
    pub last_seen: SystemTime,
}

#[derive(Debug, Clone, Default)]
pub struct Status {
    pub session_id: String,
    pub last_pong: Option<SystemTime>,
    pub last_rtt: Duration,
    pub missed_pongs: usize,
    pub reconnects: u64,
    pub unhealthy_events: u64,
    pub last_unhealthy: Option<SystemTime>,
}

#[derive(Clone)]
pub struct ControlConfig {
    pub interval: Duration,
    pub timeout: Duration,
    pub failures: usize,
    pub on_pong: Option<Arc<dyn Fn(Health) + Send + Sync>>,
    pub on_missed_pong: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    pub on_unhealthy: Option<Arc<dyn Fn(usize) + Send + Sync>>,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            interval: DEFAULT_INTERVAL,
            timeout: DEFAULT_TIMEOUT,
            failures: DEFAULT_FAILURES,
            on_pong: None,
            on_missed_pong: None,
            on_unhealthy: None,
        }
    }
}

impl ControlConfig {
    fn with_defaults(mut self) -> Self {
        if self.interval.is_zero() {
            self.interval = DEFAULT_INTERVAL;
        }
        if self.timeout.is_zero() {
            self.timeout = DEFAULT_TIMEOUT;
        }
        if self.failures == 0 {
            self.failures = DEFAULT_FAILURES;
        }
        self
    }
}

/// Shared liveness health tracker matching Go `runtime.HealthTracker`.
pub struct HealthTracker {
    status: RwLock<Status>,
    notify: Option<Arc<dyn Fn(Status) + Send + Sync>>,
}

impl HealthTracker {
    pub fn new(notify: Option<Arc<dyn Fn(Status) + Send + Sync>>) -> Self {
        Self {
            status: RwLock::new(Status::default()),
            notify,
        }
    }

    pub fn status(&self) -> Status {
        self.status.read().clone()
    }

    fn publish(&self, snap: Status) {
        if let Some(cb) = &self.notify {
            cb(snap);
        }
    }

    pub fn record_session(&self, session_id: impl Into<String>) {
        let snap = {
            let mut s = self.status.write();
            s.session_id = session_id.into();
            s.missed_pongs = 0;
            s.clone()
        };
        self.publish(snap);
    }

    pub fn record_pong(&self, h: &Health) {
        let snap = {
            let mut s = self.status.write();
            s.last_pong = Some(h.last_seen);
            s.last_rtt = h.rtt;
            s.missed_pongs = 0;
            s.clone()
        };
        self.publish(snap);
    }

    pub fn record_missed_pong(&self, missed: usize) {
        let snap = {
            let mut s = self.status.write();
            s.missed_pongs = missed;
            s.clone()
        };
        self.publish(snap);
    }

    pub fn record_unhealthy(&self, missed: usize) {
        let snap = {
            let mut s = self.status.write();
            s.missed_pongs = missed;
            s.unhealthy_events += 1;
            s.last_unhealthy = Some(SystemTime::now());
            s.clone()
        };
        self.publish(snap);
    }

    pub fn record_reconnect(&self) {
        let snap = {
            let mut s = self.status.write();
            s.reconnects += 1;
            s.clone()
        };
        self.publish(snap);
    }
}

fn now_unix_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Drives bidirectional ping/pong liveness over `rw` until `shutdown` triggers,
/// the peer closes, or `cfg.failures` consecutive pongs time out.
pub async fn run_control<RW>(
    rw: RW,
    cfg: ControlConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), ControlError>
where
    RW: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let cfg = cfg.with_defaults();
    let (mut reader, mut writer) = tokio::io::split(rw);
    let (out_tx, mut out_rx) = mpsc::channel::<Message>(16);

    let pending: Arc<parking_lot::Mutex<HashMap<u64, Instant>>> =
        Arc::new(parking_lot::Mutex::new(HashMap::new()));
    let failures: Arc<parking_lot::Mutex<usize>> = Arc::new(parking_lot::Mutex::new(0));

    let write_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if let Err(e) = framing::write_json(&mut writer, &msg, MAX_MESSAGE_SIZE).await {
                return Err(ControlError::Framing(e));
            }
        }
        let _ = writer.shutdown().await;
        Ok(())
    });

    let pending_r = Arc::clone(&pending);
    let failures_r = Arc::clone(&failures);
    let out_tx_r = out_tx.clone();
    let on_pong = cfg.on_pong.clone();
    let read_task = tokio::spawn(async move {
        loop {
            let raw = framing::read_bytes(&mut reader, MAX_MESSAGE_SIZE).await?;
            let msg: Message = serde_json::from_slice(&raw)?;
            if msg.version != PROTO_VERSION {
                return Err(ControlError::ProtocolVersion(msg.version));
            }
            match msg.msg_type.as_str() {
                TYPE_PING => {
                    let pong = Message {
                        version: PROTO_VERSION,
                        msg_type: TYPE_PONG.to_owned(),
                        seq: msg.seq,
                        sent_unix_nano: msg.sent_unix_nano,
                    };
                    if out_tx_r.send(pong).await.is_err() {
                        return Ok(());
                    }
                }
                TYPE_PONG => {
                    if let Some(sent_at) = pending_r.lock().remove(&msg.seq) {
                        *failures_r.lock() = 0;
                        if let Some(cb) = &on_pong {
                            cb(Health {
                                seq: msg.seq,
                                rtt: sent_at.elapsed(),
                                last_seen: SystemTime::now(),
                            });
                        }
                    }
                }
                TYPE_CLOSE => return Err(ControlError::ClosedByPeer),
                other => return Err(ControlError::UnexpectedMessage(other.to_owned())),
            }
        }
    });

    let mut next_seq: u64 = 0;
    let mut probe_tick = tokio::time::interval(cfg.interval);
    probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip immediate tick so first ping goes after interval (or quickly check expired).
    probe_tick.tick().await;

    let mut check_tick = tokio::time::interval(
        Duration::from_millis(250).min(cfg.timeout / 2 + Duration::from_millis(1)),
    );
    check_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    tokio::pin!(write_task);
    tokio::pin!(read_task);

    let result = loop {
        tokio::select! {
            res = &mut read_task => {
                break match res {
                    Ok(r) => r,
                    Err(_) => Ok(()),
                };
            }
            res = &mut write_task => {
                break match res {
                    Ok(r) => r,
                    Err(_) => Ok(()),
                };
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    let _ = out_tx.try_send(Message {
                        version: PROTO_VERSION,
                        msg_type: TYPE_CLOSE.to_owned(),
                        seq: 0,
                        sent_unix_nano: 0,
                    });
                    break Ok(());
                }
            }
            _ = probe_tick.tick() => {
                next_seq += 1;
                pending.lock().insert(next_seq, Instant::now());
                let ping = Message {
                    version: PROTO_VERSION,
                    msg_type: TYPE_PING.to_owned(),
                    seq: next_seq,
                    sent_unix_nano: now_unix_nanos(),
                };
                if out_tx.send(ping).await.is_err() {
                    break Ok(());
                }
            }
            _ = check_tick.tick() => {
                let now = Instant::now();
                let expired = {
                    let mut p = pending.lock();
                    let before = p.len();
                    p.retain(|_, sent| now.duration_since(*sent) < cfg.timeout);
                    before - p.len()
                };
                if expired > 0 {
                    let missed = {
                        let mut f = failures.lock();
                        *f += expired;
                        *f
                    };
                    if let Some(cb) = &cfg.on_missed_pong {
                        cb(missed);
                    }
                    if missed >= cfg.failures {
                        if let Some(cb) = &cfg.on_unhealthy {
                            cb(missed);
                        }
                        break Err(ControlError::Unhealthy);
                    }
                }
            }
        }
    };

    drop(out_tx);
    read_task.abort();
    write_task.abort();
    result
}
