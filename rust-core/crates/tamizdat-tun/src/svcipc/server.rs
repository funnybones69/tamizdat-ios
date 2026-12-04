//! Service runtime state machine, log broadcast hub, and JSON-RPC IPC server
//! (portable over any async stream + native Windows Named Pipe server).
//!
//! 1:1 port of Go `cmd/tamizdat-svc/{service_runtime.go,loghub.go,ipc_server_windows.go}`.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::Value;
use tamizdat_core::telemetry::global_telemetry;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(windows)]
use tokio::sync::Notify;
use tokio::sync::{broadcast, mpsc, watch, Mutex as AsyncMutex};

use super::protocol::{
    read_frame_async, write_frame_async, ConnectRequest, ConnectResponse, ConnectionStateChanged,
    Frame, LogLine, PingResponse, Settings, StatsResponse, StatusResponse, SubscribeLogsRequest,
    EVENT_CONNECTION_STATE_CHANGED, EVENT_LOG_LINES, METHOD_CONNECT, METHOD_DISCONNECT,
    METHOD_GET_SETTINGS, METHOD_GET_STATS, METHOD_GET_STATUS, METHOD_PING, METHOD_SET_SETTINGS,
    METHOD_SUBSCRIBE_LOGS, STATE_CONNECTED, STATE_CONNECTING, STATE_DISCONNECTED,
    STATE_DISCONNECTING, STATE_FAILED, TYPE_REQUEST,
};

#[derive(Debug, Clone)]
pub struct TunnelStatus {
    pub server_addr: String,
    pub rtt: i64,
}

#[async_trait]
pub trait TunnelSession: Send + Sync {
    async fn stop(&self) -> io::Result<()>;
    fn status(&self) -> TunnelStatus;
    fn stats(&self) -> StatsResponse;
}

#[async_trait]
pub trait TunnelEngine: Send + Sync {
    async fn connect(
        &self,
        req: &ConnectRequest,
    ) -> io::Result<(Arc<dyn TunnelSession>, ConnectResponse)>;
    async fn close(&self) -> io::Result<()>;
}

/// Snapshot of service stats derived from process-wide [`global_telemetry`].
pub fn stats_from_telemetry(started_at: Option<Instant>) -> StatsResponse {
    let t = global_telemetry();
    let uptime = started_at
        .map(|s| s.elapsed().as_secs() as i64)
        .unwrap_or(0);
    StatsResponse {
        bytes_up: t.bytes_client_to_target.load(Ordering::Relaxed),
        bytes_down: t.bytes_target_to_client.load(Ordering::Relaxed),
        tcp_open_total: t.tunnels_tcp_opened.load(Ordering::Relaxed),
        tcp_close_total: t.tunnels_tcp_closed.load(Ordering::Relaxed),
        udp_open_total: t.tunnels_udp_opened.load(Ordering::Relaxed),
        udp_close_total: t.tunnels_udp_closed.load(Ordering::Relaxed),
        rtt_ms: -1,
        last_rtt_ms: -1,
        uptime,
    }
}

struct RuntimeInner {
    state: String,
    session: Option<Arc<dyn TunnelSession>>,
    started_at: Option<Instant>,
    server: String,
    settings: Settings,
    connect_cancel: Option<watch::Sender<bool>>,
    connect_done: Option<watch::Receiver<bool>>,
}

async fn wait_flag(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Service connection state machine matching Go `cmd/tamizdat-svc/service_runtime.go`.
pub struct ServiceRuntime {
    engine: Arc<dyn TunnelEngine>,
    inner: Mutex<RuntimeInner>,
    events_tx: broadcast::Sender<Frame>,
}

impl ServiceRuntime {
    pub fn new(engine: Arc<dyn TunnelEngine>) -> Self {
        let (events_tx, _) = broadcast::channel(64);
        Self {
            engine,
            inner: Mutex::new(RuntimeInner {
                state: STATE_DISCONNECTED.to_string(),
                session: None,
                started_at: None,
                server: String::new(),
                settings: Settings::default(),
                connect_cancel: None,
                connect_done: None,
            }),
            events_tx,
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<Frame> {
        self.events_tx.subscribe()
    }

    pub fn snapshot(&self) -> StatusResponse {
        let (state, server, started_at, session) = {
            let st = self.inner.lock();
            (
                st.state.clone(),
                st.server.clone(),
                st.started_at,
                st.session.clone(),
            )
        };
        let mut resp = StatusResponse {
            state,
            server_addr: server,
            uptime: started_at
                .map(|s| s.elapsed().as_secs() as i64)
                .unwrap_or(0),
            rtt: -1,
        };
        if let Some(sess) = session {
            let st = sess.status();
            resp.server_addr = st.server_addr;
            resp.rtt = st.rtt;
        }
        resp
    }

    pub fn stats(&self) -> StatsResponse {
        let sess = self.inner.lock().session.clone();
        match sess {
            Some(s) => s.stats(),
            None => StatsResponse::default(),
        }
    }

    pub fn get_settings(&self) -> Settings {
        self.inner.lock().settings.clone()
    }

    pub fn set_settings(&self, settings: Settings) {
        self.inner.lock().settings = settings;
    }

    pub async fn connect(&self, req: &ConnectRequest) -> io::Result<ConnectResponse> {
        let (mut cancel_rx, done_tx) = {
            let mut st = self.inner.lock();
            if st.state != STATE_DISCONNECTED {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("cannot Connect while {}", st.state),
                ));
            }
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let (done_tx, done_rx) = watch::channel(false);
            st.connect_cancel = Some(cancel_tx);
            st.connect_done = Some(done_rx);
            self.set_state_locked(&mut st, STATE_CONNECTING, "connect requested");
            (cancel_rx, done_tx)
        };

        let result = tokio::select! {
            biased;
            _ = wait_flag(&mut cancel_rx) => {
                Err(io::Error::new(io::ErrorKind::Interrupted, "connect cancelled by disconnect"))
            }
            res = self.engine.connect(req) => res,
        };

        let out = {
            let mut st = self.inner.lock();
            st.connect_cancel = None;
            st.connect_done = None;
            match result {
                Err(err) => {
                    if st.state == STATE_CONNECTING {
                        st.session = None;
                        st.started_at = None;
                        st.server.clear();
                        self.set_state_locked(&mut st, STATE_DISCONNECTED, &err.to_string());
                    }
                    Err(err)
                }
                Ok((sess, resp)) => {
                    if st.state != STATE_CONNECTING {
                        st.session = Some(sess);
                        st.started_at = Some(Instant::now());
                        st.server = resp.server_addr;
                        Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "connect cancelled by disconnect",
                        ))
                    } else {
                        st.session = Some(sess);
                        st.started_at = Some(Instant::now());
                        st.server = resp.server_addr.clone();
                        self.set_state_locked(&mut st, STATE_CONNECTED, "");
                        Ok(resp)
                    }
                }
            }
        };
        let _ = done_tx.send(true);
        out
    }

    pub async fn disconnect(&self, stop_timeout: Duration) -> io::Result<()> {
        let (wait_done, cancel_connect, sess_opt) = {
            let mut st = self.inner.lock();
            if st.state == STATE_DISCONNECTED {
                return Ok(());
            }
            if st.state == STATE_CONNECTING {
                let cancel = st.connect_cancel.clone();
                let done = st.connect_done.clone();
                self.set_state_locked(
                    &mut st,
                    STATE_DISCONNECTING,
                    "disconnect requested during connect",
                );
                (done, cancel, None)
            } else {
                let sess = st.session.clone();
                self.set_state_locked(&mut st, STATE_DISCONNECTING, "disconnect requested");
                (None, None, sess)
            }
        };

        if let Some(cancel) = cancel_connect {
            let _ = cancel.send(true);
        }
        if let Some(mut done) = wait_done {
            if tokio::time::timeout(stop_timeout, wait_flag(&mut done))
                .await
                .is_err()
            {
                let err = io::Error::new(
                    io::ErrorKind::TimedOut,
                    "disconnect timed out waiting connect",
                );
                self.finish_disconnect(Some(&err));
                return Err(err);
            }
        }

        let sess = sess_opt.or_else(|| self.inner.lock().session.clone());
        let mut final_err = None;
        if let Some(s) = sess {
            match tokio::time::timeout(stop_timeout, s.stop()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => final_err = Some(e),
                Err(_) => {
                    final_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "tunnel session stop timed out",
                    ));
                }
            }
        }
        if let Err(e) = self.engine.close().await {
            if final_err.is_none() {
                final_err = Some(e);
            }
        }
        self.finish_disconnect(final_err.as_ref());
        match final_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub async fn shutdown(&self, stop_timeout: Duration) -> io::Result<()> {
        self.disconnect(stop_timeout).await?;
        self.engine.close().await
    }

    fn finish_disconnect(&self, err: Option<&io::Error>) {
        let mut st = self.inner.lock();
        if let Some(e) = err {
            self.set_state_locked(&mut st, STATE_FAILED, &e.to_string());
            return;
        }
        st.session = None;
        st.started_at = None;
        st.server.clear();
        self.set_state_locked(&mut st, STATE_DISCONNECTED, "");
    }

    fn set_state_locked(&self, st: &mut RuntimeInner, new_state: &str, reason: &str) {
        st.state = new_state.to_string();
        let ev = Frame::event(
            EVENT_CONNECTION_STATE_CHANGED,
            serde_json::to_value(ConnectionStateChanged {
                new_state: new_state.to_string(),
                reason: reason.to_string(),
            })
            .ok(),
        );
        let _ = self.events_tx.send(ev);
    }
}

/// Ring-buffered log hub matching Go `cmd/tamizdat-svc/loghub.go`.
pub struct LogHub {
    capacity: usize,
    next_id: AtomicU64,
    lines: Mutex<VecDeque<LogLine>>,
    tx: broadcast::Sender<LogLine>,
}

impl LogHub {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(64);
        let (tx, _) = broadcast::channel(256);
        Self {
            capacity: cap,
            next_id: AtomicU64::new(1),
            lines: Mutex::new(VecDeque::with_capacity(cap)),
            tx,
        }
    }

    pub fn add(&self, level: &str, source: &str, msg: &str) -> LogLine {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ts = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();
        let line = LogLine {
            id,
            time: ts,
            level: level.to_string(),
            source: source.to_string(),
            msg: msg.trim_end().to_string(),
        };
        {
            let mut ring = self.lines.lock();
            if ring.len() >= self.capacity {
                ring.pop_front();
            }
            ring.push_back(line.clone());
        }
        let _ = self.tx.send(line.clone());
        line
    }

    pub fn tail_from(&self, from_id: u64) -> (Vec<LogLine>, broadcast::Receiver<LogLine>) {
        let rx = self.tx.subscribe();
        let backlog = self
            .lines
            .lock()
            .iter()
            .filter(|l| l.id > from_id)
            .cloned()
            .collect();
        (backlog, rx)
    }
}

/// JSON-RPC connection handler serving `ServiceRuntime` + `LogHub` over any
/// async stream (Named Pipe in production, `tokio::io::duplex` in tests).
pub async fn serve_ipc_stream<S>(
    stream: S,
    rt: Arc<ServiceRuntime>,
    logs: Arc<LogHub>,
    version: String,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, wr) = tokio::io::split(stream);
    let writer = Arc::new(AsyncMutex::new(wr));

    let (out_tx, mut out_rx) = mpsc::channel::<Frame>(128);
    let write_task = {
        let writer = Arc::clone(&writer);
        tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                let mut w = writer.lock().await;
                if write_frame_async(&mut *w, &frame).await.is_err() {
                    break;
                }
            }
        })
    };

    let mut ev_rx = rt.subscribe_events();
    let ev_tx = out_tx.clone();
    let ev_task = tokio::spawn(async move {
        while let Ok(ev) = ev_rx.recv().await {
            if ev_tx.send(ev).await.is_err() {
                break;
            }
        }
    });

    let mut log_tasks = Vec::new();
    loop {
        let frame = match read_frame_async(&mut rd).await {
            Ok(f) => f,
            Err(_) => break,
        };
        if frame.kind != TYPE_REQUEST {
            continue;
        }
        let resp = handle_request(&frame, &rt, &logs, &version, &out_tx, &mut log_tasks).await;
        if out_tx.send(resp).await.is_err() {
            break;
        }
    }

    ev_task.abort();
    for t in log_tasks {
        t.abort();
    }
    drop(out_tx);
    let _ = write_task.await;
    Ok(())
}

async fn handle_request(
    f: &Frame,
    rt: &Arc<ServiceRuntime>,
    logs: &Arc<LogHub>,
    version: &str,
    out_tx: &mpsc::Sender<Frame>,
    log_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) -> Frame {
    let res: Result<Option<Value>, String> = match f.method.as_str() {
        METHOD_PING => Ok(serde_json::to_value(PingResponse {
            version: version.to_string(),
            build_time: String::new(),
        })
        .ok()),
        METHOD_GET_STATUS => Ok(serde_json::to_value(rt.snapshot()).ok()),
        METHOD_GET_STATS => Ok(serde_json::to_value(rt.stats()).ok()),
        METHOD_GET_SETTINGS => Ok(serde_json::to_value(rt.get_settings()).ok()),
        METHOD_SET_SETTINGS => match f.payload.clone() {
            Some(val) => match serde_json::from_value::<Settings>(val) {
                Ok(settings) => {
                    rt.set_settings(settings);
                    Ok(None)
                }
                Err(e) => Err(e.to_string()),
            },
            None => Ok(None),
        },
        METHOD_CONNECT => {
            let parsed = f
                .payload
                .clone()
                .ok_or_else(|| "missing ConnectRequest payload".to_string())
                .and_then(|v| {
                    serde_json::from_value::<ConnectRequest>(v).map_err(|e| e.to_string())
                });
            match parsed {
                Ok(req) => {
                    match tokio::time::timeout(Duration::from_secs(30), rt.connect(&req)).await {
                        Ok(Ok(resp)) => Ok(serde_json::to_value(resp).ok()),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err("connect timed out".to_string()),
                    }
                }
                Err(e) => Err(e),
            }
        }
        METHOD_DISCONNECT => match rt.disconnect(Duration::from_secs(25)).await {
            Ok(()) => Ok(None),
            Err(e) => Err(e.to_string()),
        },
        METHOD_SUBSCRIBE_LOGS => {
            let req: SubscribeLogsRequest = f
                .payload
                .clone()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let (backlog, mut rx) = logs.tail_from(req.tail_from_id);
            let tx = out_tx.clone();
            let task = tokio::spawn(async move {
                if !backlog.is_empty() {
                    let ev = Frame::event(EVENT_LOG_LINES, serde_json::to_value(&backlog).ok());
                    if tx.send(ev).await.is_err() {
                        return;
                    }
                }
                while let Ok(line) = rx.recv().await {
                    let ev = Frame::event(EVENT_LOG_LINES, serde_json::to_value(vec![line]).ok());
                    if tx.send(ev).await.is_err() {
                        break;
                    }
                }
            });
            log_tasks.push(task);
            Ok(None)
        }
        other => Err(format!("unknown method: {other}")),
    };

    match res {
        Ok(payload) => Frame::response(f.id, &f.method, payload),
        Err(err) => Frame::error_response(f.id, &f.method, err),
    }
}

/// Native Windows Named Pipe listener serving `\\.\pipe\tamizdat-svc` with
/// multi-client accept loop (`tokio::net::windows::named_pipe::ServerOptions`).
#[cfg(windows)]
pub async fn serve_windows_named_pipe(
    pipe_name: &str,
    rt: Arc<ServiceRuntime>,
    logs: Arc<LogHub>,
    version: String,
    shutdown: Arc<Notify>,
) -> io::Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut first = true;
    loop {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first);
        first = false;
        let server = opts.create(pipe_name)?;

        tokio::select! {
            _ = shutdown.notified() => return Ok(()),
            res = server.connect() => {
                res?;
                let rt = Arc::clone(&rt);
                let logs = Arc::clone(&logs);
                let ver = version.clone();
                tokio::spawn(async move {
                    let _ = serve_ipc_stream(server, rt, logs, ver).await;
                });
            }
        }
    }
}
