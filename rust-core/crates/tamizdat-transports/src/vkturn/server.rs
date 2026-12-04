//! VK TURN KCP server — accepts KCP sessions, verifies `FRAME_HELLO` shortID,
//! and serves multiplexed streams via `MuxSession`.
//! 1:1 port of Go `internal/transport/vkturn/server.go`.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tamizdat_core::traits::AsyncStream;
use tokio::sync::watch;

use super::kcp_conn::KcpListener;
use super::mux::{
    read_raw_frame, write_raw_frame, MuxSession, MuxStream, FRAME_HELLO, FRAME_HELLO_ERR,
    FRAME_HELLO_OK,
};
use super::{clamp_max_frame_payload, duration_or_default, DEFAULT_CONNECT_TIMEOUT, SHORT_ID_LEN};

static NEXT_SESS_ID: AtomicU64 = AtomicU64::new(1);

pub type HandlerFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
pub type ServerHandler =
    Arc<dyn Fn(MuxStream, String, [u8; SHORT_ID_LEN]) -> HandlerFuture + Send + Sync>;
pub type AuthorizeFn = Arc<dyn Fn([u8; SHORT_ID_LEN]) -> bool + Send + Sync>;

#[derive(Clone)]
pub struct ServerConfig {
    pub short_id: [u8; SHORT_ID_LEN],
    pub authorize: Option<AuthorizeFn>,
    pub handler: ServerHandler,
    pub max_frame_payload: usize,
    pub handshake_timeout: Duration,
}

pub struct Server {
    config: ServerConfig,
    max_frame_payload: usize,
    handshake_timeout: Duration,
    sessions: Mutex<HashMap<u64, Arc<MuxSession>>>,
    closed: AtomicBool,
}

impl Server {
    pub fn new(config: ServerConfig) -> Arc<Self> {
        Arc::new(Self {
            max_frame_payload: clamp_max_frame_payload(config.max_frame_payload),
            handshake_timeout: duration_or_default(
                config.handshake_timeout,
                DEFAULT_CONNECT_TIMEOUT,
            ),
            sessions: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            config,
        })
    }

    pub async fn listen_and_serve(
        self: &Arc<Self>,
        listen_addr: &str,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let listener = KcpListener::bind(listen_addr).await?;
        self.serve_listener(listener, shutdown).await
    }

    pub async fn serve_listener(
        self: &Arc<Self>,
        listener: KcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    listener.close();
                    return Ok(());
                }
                accepted = listener.accept() => {
                    let (conn, _peer) = accepted?;
                    let srv = Arc::clone(self);
                    tokio::spawn(async move {
                        srv.serve_conn(conn).await;
                    });
                }
            }
        }
    }

    pub async fn serve_conn<S: AsyncStream + 'static>(self: &Arc<Self>, mut conn: S) {
        let fr = match tokio::time::timeout(self.handshake_timeout, read_raw_frame(&mut conn)).await
        {
            Ok(Ok(f)) => f,
            _ => return,
        };
        if fr.typ != FRAME_HELLO || fr.payload.len() != SHORT_ID_LEN {
            return;
        }
        let mut short_id = [0u8; SHORT_ID_LEN];
        short_id.copy_from_slice(&fr.payload);
        if !self.authorize(short_id) {
            let _ = write_raw_frame(&mut conn, FRAME_HELLO_ERR, 0, b"auth").await;
            return;
        }
        if write_raw_frame(&mut conn, FRAME_HELLO_OK, 0, &[])
            .await
            .is_err()
        {
            return;
        }

        let sess = MuxSession::new(
            conn,
            self.max_frame_payload,
            true,
            short_id,
            Some(Arc::clone(&self.config.handler)),
        );
        let id = NEXT_SESS_ID.fetch_add(1, Ordering::Relaxed);
        self.sessions.lock().insert(id, Arc::clone(&sess));

        let srv = Arc::clone(self);
        tokio::spawn(async move {
            sess.wait_closed().await;
            srv.sessions.lock().remove(&id);
        });
    }

    fn authorize(&self, short_id: [u8; SHORT_ID_LEN]) -> bool {
        if let Some(auth) = &self.config.authorize {
            auth(short_id)
        } else {
            short_id == self.config.short_id
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().len()
    }

    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let sessions: Vec<Arc<MuxSession>> = self.sessions.lock().drain().map(|(_, s)| s).collect();
        for sess in sessions {
            sess.close();
        }
    }
}
