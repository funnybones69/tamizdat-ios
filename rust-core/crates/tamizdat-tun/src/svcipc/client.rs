//! Multiplexed async JSON-RPC IPC client (`svcipc.Client` + Windows Named Pipe dialer).
//!
//! 1:1 port of Go `internal/svcipc/client.go` and `client_windows.go`.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tokio::time::timeout;

use super::protocol::{
    read_frame_async, write_frame_async, ConnectRequest, ConnectResponse, Frame, PingResponse,
    Settings, StatsResponse, StatusResponse, SubscribeLogsRequest, METHOD_CONNECT,
    METHOD_DISCONNECT, METHOD_GET_SETTINGS, METHOD_GET_STATS, METHOD_GET_STATUS, METHOD_PING,
    METHOD_SET_SETTINGS, METHOD_SUBSCRIBE_LOGS, TYPE_EVENT,
};

/// Multiplexed IPC client supporting concurrent RPC calls and async event streams.
pub struct IpcClient {
    writer: Arc<AsyncMutex<Option<Box<dyn AsyncWrite + Unpin + Send>>>>,
    next_id: AtomicU32,
    pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Frame>>>>,
    closed: Arc<AtomicBool>,
    events_rx: AsyncMutex<mpsc::Receiver<Frame>>,
    reader_task: tokio::task::JoinHandle<()>,
}

impl IpcClient {
    /// Wrap any full-duplex async byte stream (Windows Named Pipe, Unix socket, or `tokio::io::duplex`).
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, wr) = tokio::io::split(stream);
        let writer: Arc<AsyncMutex<Option<Box<dyn AsyncWrite + Unpin + Send>>>> =
            Arc::new(AsyncMutex::new(Some(Box::new(wr))));
        let pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Frame>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (events_tx, events_rx) = mpsc::channel::<Frame>(64);

        let r_pending = Arc::clone(&pending);
        let r_closed = Arc::clone(&closed);
        let reader_task = tokio::spawn(async move {
            loop {
                let frame = match read_frame_async(&mut rd).await {
                    Ok(f) => f,
                    Err(_) => break,
                };
                if frame.kind == TYPE_EVENT {
                    if events_tx.send(frame).await.is_err() {
                        break;
                    }
                    continue;
                }
                let tx = r_pending.lock().remove(&frame.id);
                if let Some(tx) = tx {
                    let _ = tx.send(frame);
                }
            }
            r_closed.store(true, Ordering::SeqCst);
            let drained: Vec<_> = r_pending.lock().drain().collect();
            drop(drained);
        });

        Self {
            writer,
            next_id: AtomicU32::new(1),
            pending,
            closed,
            events_rx: AsyncMutex::new(events_rx),
            reader_task,
        }
    }

    /// Receive the next pushed event frame (e.g. `ConnectionStateChanged`, `LogLines`).
    pub async fn next_event(&self) -> Option<Frame> {
        self.events_rx.lock().await.recv().await
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.reader_task.abort();
        self.pending.lock().clear();
        if let Ok(mut guard) = self.writer.try_lock() {
            guard.take();
        }
    }

    async fn call<Req, Resp>(
        &self,
        method: &str,
        req: &Req,
        call_timeout: Duration,
    ) -> io::Result<Resp>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
    {
        let payload = serde_json::to_value(req)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let resp_frame = self.call_raw(method, Some(payload), call_timeout).await?;
        let val = resp_frame.payload.unwrap_or(serde_json::Value::Null);
        serde_json::from_value(val).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("decode {method}: {e}"))
        })
    }

    async fn call_void<Req>(
        &self,
        method: &str,
        req: &Req,
        call_timeout: Duration,
    ) -> io::Result<()>
    where
        Req: Serialize,
    {
        let payload = serde_json::to_value(req)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let _ = self.call_raw(method, Some(payload), call_timeout).await?;
        Ok(())
    }

    async fn call_raw(
        &self,
        method: &str,
        payload: Option<serde_json::Value>,
        call_timeout: Duration,
    ) -> io::Result<Frame> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "svcipc client is closed",
            ));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(id, tx);

        let frame = Frame::request(id, method, payload);
        let write_res = {
            let mut wr = self.writer.lock().await;
            match wr.as_mut() {
                Some(w) => write_frame_async(&mut *w, &frame).await,
                None => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "svcipc client is closed",
                )),
            }
        };
        if let Err(err) = write_res {
            self.pending.lock().remove(&id);
            return Err(err);
        }

        let resp = match timeout(call_timeout, rx).await {
            Ok(Ok(f)) => f,
            Ok(Err(_)) => {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"));
            }
            Err(_) => {
                self.pending.lock().remove(&id);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("svcipc {method} timed out"),
                ));
            }
        };
        if !resp.error.is_empty() {
            return Err(io::Error::other(resp.error));
        }
        Ok(resp)
    }

    pub async fn ping(&self, call_timeout: Duration) -> io::Result<PingResponse> {
        self.call(METHOD_PING, &serde_json::json!({}), call_timeout)
            .await
    }

    pub async fn get_status(&self, call_timeout: Duration) -> io::Result<StatusResponse> {
        self.call(METHOD_GET_STATUS, &serde_json::json!({}), call_timeout)
            .await
    }

    pub async fn get_stats(&self, call_timeout: Duration) -> io::Result<StatsResponse> {
        self.call(METHOD_GET_STATS, &serde_json::json!({}), call_timeout)
            .await
    }

    pub async fn connect(
        &self,
        req: &ConnectRequest,
        call_timeout: Duration,
    ) -> io::Result<ConnectResponse> {
        self.call(METHOD_CONNECT, req, call_timeout).await
    }

    pub async fn disconnect(&self, call_timeout: Duration) -> io::Result<()> {
        self.call_void(METHOD_DISCONNECT, &serde_json::json!({}), call_timeout)
            .await
    }

    pub async fn get_settings(&self, call_timeout: Duration) -> io::Result<Settings> {
        self.call(METHOD_GET_SETTINGS, &serde_json::json!({}), call_timeout)
            .await
    }

    pub async fn set_settings(
        &self,
        settings: &Settings,
        call_timeout: Duration,
    ) -> io::Result<()> {
        self.call_void(METHOD_SET_SETTINGS, settings, call_timeout)
            .await
    }

    pub async fn subscribe_logs(
        &self,
        req: &SubscribeLogsRequest,
        call_timeout: Duration,
    ) -> io::Result<()> {
        self.call_void(METHOD_SUBSCRIBE_LOGS, req, call_timeout)
            .await
    }
}

impl Drop for IpcClient {
    fn drop(&mut self) {
        self.close();
    }
}

/// Dial the Windows Named Pipe (`\\.\pipe\tamizdat-svc`) with exponential
/// backoff + jitter matching Go `svcipc.Dial`.
#[cfg(windows)]
pub async fn dial_pipe(pipe_name: &str, max_wait: Duration) -> io::Result<IpcClient> {
    use rand::Rng;
    use tokio::net::windows::named_pipe::ClientOptions;

    let deadline = tokio::time::Instant::now() + max_wait;
    let mut backoff = Duration::from_millis(100);
    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(pipe) => return Ok(IpcClient::from_stream(pipe)),
            Err(err) => {
                if !is_retryable_pipe_error(&err) {
                    return Err(err);
                }
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("dial named pipe {pipe_name}: {err}"),
                    ));
                }
                let jitter_ms =
                    rand::thread_rng().gen_range(0..=(backoff.as_millis() as u64 / 4).max(1));
                let wait = (backoff + Duration::from_millis(jitter_ms))
                    .min(Duration::from_secs(5))
                    .min(deadline.saturating_duration_since(now));
                tokio::time::sleep(wait).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    }
}

pub fn is_retryable_pipe_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        return true;
    }
    let s = err.to_string().to_ascii_lowercase();
    s.contains("pipe")
        || s.contains("file not found")
        || s.contains("not connected")
        || s.contains("broken")
        || s.contains("busy")
}
