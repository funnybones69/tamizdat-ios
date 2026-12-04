//! FragPoC server — accepts short-TCP fragmented UP/DOWN ops, manages per-session
//! downstream producer & replay ring, and handles `OpPortHint`.
//! 1:1 wire-compatible port of Go `internal/transport/fragpoc/server.go`.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rand::RngCore;
use tamizdat_core::traits::AsyncStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Notify};

use super::buffered_pipe::{buffered_pipe, BufferedPipeConn};
use super::secure::{
    derive_secure_session_key, derive_secure_static_key, read_secure_body, secure_request_ad,
    secure_response_ad, write_secure_body, OP_CLOSE_SECURE, OP_CLOSE_SECURE_COMPAT, OP_DOWN_SECURE,
    OP_DOWN_SECURE_COMPAT, OP_OPEN_SECURE, OP_OPEN_SECURE_COMPAT, OP_UP_SECURE,
    OP_UP_SECURE_COMPAT, SECURE_OPEN_MARKER, SECURE_OVERHEAD,
};
use super::{
    clamp_max_payload, duration_or_default, FragpocError, ACK_ERR, ACK_OK, DOWN_REQUEST_SIZE,
    MAX_DOWN_WINDOW, MAX_UP_PAYLOAD, OP_CLOSE, OP_DOWN, OP_OPEN, OP_PORT_HINT, OP_UP, SHORT_ID_LEN,
    SID_LEN,
};

const DEFAULT_DESTINATION_LIMIT: usize = 0xffff - SECURE_OVERHEAD;
const REPLAY_RING_SIZE: usize = 32;
const RETRANSMIT_GAP: u32 = 4;
const RETRANSMIT_AFTER: usize = MAX_DOWN_WINDOW;

pub type HandlerFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
pub type ServerHandler =
    Arc<dyn Fn(BufferedPipeConn, String, [u8; SHORT_ID_LEN]) -> HandlerFuture + Send + Sync>;
pub type AuthorizeFn = Arc<dyn Fn([u8; SHORT_ID_LEN]) -> bool + Send + Sync>;
pub type PortHintHandler = Arc<
    dyn Fn([u8; SHORT_ID_LEN], Vec<u16>) -> Pin<Box<dyn Future<Output = Vec<u16>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone)]
pub struct ServerConfig {
    pub short_id: [u8; SHORT_ID_LEN],
    pub authorize: Option<AuthorizeFn>,
    pub handler: ServerHandler,
    pub max_payload: usize,
    pub session_ttl: Duration,
    pub session_reap_interval: Duration,
    pub down_read_timeout: Duration,
    pub operation_timeout: Duration,
    pub destination_limit: usize,
    pub port_hint_handler: Option<PortHintHandler>,
}

#[derive(Clone)]
struct DownFrame {
    seq: u32,
    data: Vec<u8>,
    eof: bool,
}

struct RetransmitState {
    last_ack: u32,
    served_since_ack: usize,
}

struct Session {
    sid: [u8; SID_LEN],
    up_writer: tokio::sync::Mutex<tokio::io::WriteHalf<BufferedPipeConn>>,
    last_used_ns: AtomicI64,
    closed: AtomicBool,
    secure: bool,
    secure_key: [u8; 32],
    frame_rx: tokio::sync::Mutex<mpsc::Receiver<DownFrame>>,
    frame_tx_requeue: mpsc::Sender<DownFrame>,
    producer_done: AtomicBool,
    producer_notify: Notify,
    replay_ring: Mutex<VecDeque<DownFrame>>,
    retransmit: Mutex<RetransmitState>,
}

impl Session {
    fn touch(&self) {
        self.last_used_ns.store(now_nanos(), Ordering::Relaxed);
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.producer_notify.notify_waiters();
    }

    fn should_retransmit(&self, ack: u32) -> bool {
        let mut st = self.retransmit.lock();
        if ack > st.last_ack {
            st.last_ack = ack;
            st.served_since_ack = 1;
            false
        } else if ack == st.last_ack {
            st.served_since_ack += 1;
            st.served_since_ack > RETRANSMIT_AFTER
        } else {
            false
        }
    }

    fn push_replay(&self, frame: DownFrame) {
        let mut ring = self.replay_ring.lock();
        if ring.len() == REPLAY_RING_SIZE {
            ring.pop_front();
        }
        ring.push_back(frame);
    }

    fn find_replay(&self, ack: u32) -> Option<DownFrame> {
        let ring = self.replay_ring.lock();
        if ring.is_empty() {
            return None;
        }
        if let Some(exact) = ring.iter().find(|f| f.seq == ack) {
            return Some(exact.clone());
        }
        if let Some(closest) = ring.iter().find(|f| f.seq >= ack) {
            return Some(closest.clone());
        }
        ring.back().cloned()
    }
}

pub struct Server {
    config: ServerConfig,
    max_payload: usize,
    session_ttl: Duration,
    session_reap_interval: Duration,
    down_read_timeout: Duration,
    operation_timeout: Duration,
    destination_limit: usize,
    sessions: Mutex<HashMap<[u8; SID_LEN], Arc<Session>>>,
    stop_tx: watch::Sender<bool>,
    closed: AtomicBool,
}

impl Server {
    pub fn new(config: ServerConfig) -> Arc<Self> {
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let server = Arc::new(Self {
            max_payload: clamp_max_payload(config.max_payload),
            session_ttl: duration_or_default(config.session_ttl, Duration::from_secs(300)),
            session_reap_interval: duration_or_default(
                config.session_reap_interval,
                Duration::from_secs(30),
            ),
            down_read_timeout: duration_or_default(
                config.down_read_timeout,
                Duration::from_secs(15),
            ),
            operation_timeout: duration_or_default(
                config.operation_timeout,
                Duration::from_secs(30),
            ),
            destination_limit: if config.destination_limit == 0 {
                DEFAULT_DESTINATION_LIMIT
            } else {
                config.destination_limit
            },
            sessions: Mutex::new(HashMap::new()),
            stop_tx,
            closed: AtomicBool::new(false),
            config,
        });

        let reaper = Arc::clone(&server);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(reaper.session_reap_interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => return,
                    _ = ticker.tick() => {
                        reaper.cleanup_expired();
                    }
                }
            }
        });

        server
    }

    pub async fn serve(
        self: &Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        loop {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    let _ = stream.set_nodelay(true);
                    let srv = Arc::clone(self);
                    tokio::spawn(async move {
                        srv.serve_conn(stream).await;
                    });
                }
            }
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().len()
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.stop_tx.send(true);
        }
    }

    pub async fn serve_conn<S: AsyncStream + 'static>(self: &Arc<Self>, mut conn: S) {
        let op_timeout = self.operation_timeout;
        let _ = tokio::time::timeout(op_timeout, async {
            let mut op = [0u8; 1];
            if conn.read_exact(&mut op).await.is_err() {
                return;
            }
            match op[0] {
                OP_OPEN => self.handle_open(&mut conn).await,
                OP_UP => self.handle_up(&mut conn).await,
                OP_DOWN => self.handle_down(&mut conn).await,
                OP_CLOSE => self.handle_close(&mut conn).await,
                OP_OPEN_SECURE | OP_OPEN_SECURE_COMPAT => self.handle_open_secure(&mut conn).await,
                OP_UP_SECURE | OP_UP_SECURE_COMPAT => self.handle_up_secure(&mut conn).await,
                OP_DOWN_SECURE | OP_DOWN_SECURE_COMPAT => self.handle_down_secure(&mut conn).await,
                OP_CLOSE_SECURE | OP_CLOSE_SECURE_COMPAT => {
                    self.handle_close_secure(&mut conn).await
                }
                OP_PORT_HINT => self.handle_port_hint(&mut conn).await,
                _ => {
                    let _ = conn.write_all(&[ACK_ERR]).await;
                }
            }
        })
        .await;
    }

    async fn handle_open<S: AsyncRead + AsyncWrite + Unpin>(self: &Arc<Self>, conn: &mut S) {
        let mut short_id = [0u8; SHORT_ID_LEN];
        if conn.read_exact(&mut short_id).await.is_err() {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }
        if !self.authorize(short_id) {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }
        let mut first = [0u8; 1];
        if conn.read_exact(&mut first).await.is_err() {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }
        if first[0] == SECURE_OPEN_MARKER {
            self.handle_open_secure_body(conn, short_id).await;
            return;
        }
        let Ok(destination) =
            read_nul_string_with_prefix(conn, first[0], self.destination_limit).await
        else {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        };
        if destination.is_empty() {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }

        let (sess, server_conn, down_reader) = self.create_session(false, [0u8; 32]);
        let sid = sess.sid;
        self.add_session(Arc::clone(&sess));

        let mut resp = [0u8; 1 + SID_LEN];
        resp[0] = ACK_OK;
        resp[1..].copy_from_slice(&sid);
        if conn.write_all(&resp).await.is_err() {
            self.delete_session(sid);
            sess.close();
            return;
        }

        self.spawn_session_tasks(sess, server_conn, down_reader, destination, short_id);
    }

    async fn handle_open_secure<S: AsyncRead + AsyncWrite + Unpin>(self: &Arc<Self>, conn: &mut S) {
        let mut short_id = [0u8; SHORT_ID_LEN];
        if conn.read_exact(&mut short_id).await.is_err() {
            return;
        }
        self.handle_open_secure_body(conn, short_id).await;
    }

    async fn handle_open_secure_body<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        conn: &mut S,
        short_id: [u8; SHORT_ID_LEN],
    ) {
        let static_key = derive_secure_static_key(short_id);
        let resp_ad = secure_response_ad(OP_OPEN_SECURE, &short_id);
        let Ok((plain, open_nonce)) = read_secure_body(
            conn,
            static_key,
            &secure_request_ad(OP_OPEN_SECURE, &short_id),
            Some(self.destination_limit + 1),
        )
        .await
        else {
            return;
        };

        if !self.authorize(short_id) {
            let _ = write_secure_body(conn, static_key, &resp_ad, &[ACK_ERR]).await;
            return;
        }
        let Ok(destination) = read_nul_bytes(&plain, self.destination_limit) else {
            let _ = write_secure_body(conn, static_key, &resp_ad, &[ACK_ERR]).await;
            return;
        };
        if destination.is_empty() {
            let _ = write_secure_body(conn, static_key, &resp_ad, &[ACK_ERR]).await;
            return;
        }

        let (mut sid_placeholder, server_conn, down_reader) = self.create_session(true, [0u8; 32]);
        let sid = sid_placeholder.sid;
        let secure_key = derive_secure_session_key(static_key, sid, &open_nonce);
        Arc::get_mut(&mut sid_placeholder)
            .expect("unique")
            .secure_key = secure_key;
        self.add_session(Arc::clone(&sid_placeholder));

        let mut resp = [0u8; 1 + SID_LEN];
        resp[0] = ACK_OK;
        resp[1..].copy_from_slice(&sid);
        if write_secure_body(conn, static_key, &resp_ad, &resp)
            .await
            .is_err()
        {
            self.delete_session(sid);
            sid_placeholder.close();
            return;
        }

        self.spawn_session_tasks(
            sid_placeholder,
            server_conn,
            down_reader,
            destination,
            short_id,
        );
    }

    fn create_session(
        &self,
        secure: bool,
        secure_key: [u8; 32],
    ) -> (
        Arc<Session>,
        BufferedPipeConn,
        tokio::io::ReadHalf<BufferedPipeConn>,
    ) {
        let (client_conn, server_conn) = buffered_pipe();
        let (down_reader, up_writer) = tokio::io::split(client_conn);
        let (frame_tx, frame_rx) = mpsc::channel(16);
        let mut sid = [0u8; SID_LEN];
        rand::rngs::OsRng.fill_bytes(&mut sid);
        let sess = Arc::new(Session {
            sid,
            up_writer: tokio::sync::Mutex::new(up_writer),
            last_used_ns: AtomicI64::new(now_nanos()),
            closed: AtomicBool::new(false),
            secure,
            secure_key,
            frame_rx: tokio::sync::Mutex::new(frame_rx),
            frame_tx_requeue: frame_tx,
            producer_done: AtomicBool::new(false),
            producer_notify: Notify::new(),
            replay_ring: Mutex::new(VecDeque::with_capacity(REPLAY_RING_SIZE)),
            retransmit: Mutex::new(RetransmitState {
                last_ack: 0,
                served_since_ack: 0,
            }),
        });
        (sess, server_conn, down_reader)
    }

    fn spawn_session_tasks(
        self: &Arc<Self>,
        sess: Arc<Session>,
        server_conn: BufferedPipeConn,
        down_reader: tokio::io::ReadHalf<BufferedPipeConn>,
        destination: String,
        short_id: [u8; SHORT_ID_LEN],
    ) {
        let srv_h = Arc::clone(self);
        let sess_h = Arc::clone(&sess);
        tokio::spawn(async move {
            (srv_h.config.handler)(server_conn, destination, short_id).await;
            srv_h.delete_session(sess_h.sid);
            sess_h.close();
        });

        let srv_p = Arc::clone(self);
        tokio::spawn(async move {
            srv_p.down_producer(sess, down_reader).await;
        });
    }

    async fn handle_up<S: AsyncRead + AsyncWrite + Unpin>(&self, conn: &mut S) {
        let Some(sess) = self.read_session(conn).await else {
            return;
        };
        if sess.secure {
            self.handle_up_secure_session(conn, &sess).await;
            return;
        }
        let mut hdr = [0u8; 2];
        if conn.read_exact(&mut hdr).await.is_err() {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }
        let n = u16::from_be_bytes(hdr) as usize;
        if n > MAX_UP_PAYLOAD {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }
        let mut buf = vec![0u8; n];
        if conn.read_exact(&mut buf).await.is_err() {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }
        let write_timeout = up_write_timeout(self.operation_timeout);
        let res = {
            let mut w = sess.up_writer.lock().await;
            tokio::time::timeout(write_timeout, w.write_all(&buf)).await
        };
        if !matches!(res, Ok(Ok(()))) {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }
        sess.touch();
        let _ = conn.write_all(&[ACK_OK]).await;
    }

    async fn handle_up_secure<S: AsyncRead + AsyncWrite + Unpin>(&self, conn: &mut S) {
        let Some(sess) = self.read_secure_session(conn).await else {
            return;
        };
        self.handle_up_secure_session(conn, &sess).await;
    }

    async fn handle_up_secure_session<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut S,
        sess: &Session,
    ) {
        let resp_ad = secure_response_ad(OP_UP_SECURE, &sess.sid);
        let Ok((plain, _)) = read_secure_body(
            conn,
            sess.secure_key,
            &secure_request_ad(OP_UP_SECURE, &sess.sid),
            Some(2 + MAX_UP_PAYLOAD),
        )
        .await
        else {
            let _ = write_secure_body(conn, sess.secure_key, &resp_ad, &[ACK_ERR]).await;
            return;
        };
        if plain.len() < 2 {
            let _ = write_secure_body(conn, sess.secure_key, &resp_ad, &[ACK_ERR]).await;
            return;
        }
        let n = u16::from_be_bytes([plain[0], plain[1]]) as usize;
        if n > MAX_UP_PAYLOAD || plain.len() != 2 + n {
            let _ = write_secure_body(conn, sess.secure_key, &resp_ad, &[ACK_ERR]).await;
            return;
        }
        let write_timeout = up_write_timeout(self.operation_timeout);
        let res = {
            let mut w = sess.up_writer.lock().await;
            tokio::time::timeout(write_timeout, w.write_all(&plain[2..])).await
        };
        if !matches!(res, Ok(Ok(()))) {
            let _ = write_secure_body(conn, sess.secure_key, &resp_ad, &[ACK_ERR]).await;
            return;
        }
        sess.touch();
        let _ = write_secure_body(conn, sess.secure_key, &resp_ad, &[ACK_OK]).await;
    }

    async fn handle_down<S: AsyncRead + AsyncWrite + Unpin>(&self, conn: &mut S) {
        let Some(sess) = self.read_session(conn).await else {
            return;
        };
        if sess.secure {
            self.handle_down_secure_session(conn, &sess).await;
            return;
        }
        let Some(ack) = read_down_request(conn).await else {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        };
        let resp = self.next_down_response(&sess, ack).await;
        let _ = conn.write_all(&resp).await;
    }

    async fn handle_down_secure<S: AsyncRead + AsyncWrite + Unpin>(&self, conn: &mut S) {
        let Some(sess) = self.read_secure_session(conn).await else {
            return;
        };
        self.handle_down_secure_session(conn, &sess).await;
    }

    async fn handle_down_secure_session<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut S,
        sess: &Session,
    ) {
        let resp_ad = secure_response_ad(OP_DOWN_SECURE, &sess.sid);
        let Ok((plain, _)) = read_secure_body(
            conn,
            sess.secure_key,
            &secure_request_ad(OP_DOWN_SECURE, &sess.sid),
            Some(DOWN_REQUEST_SIZE),
        )
        .await
        else {
            let _ = write_secure_body(conn, sess.secure_key, &resp_ad, &[ACK_ERR]).await;
            return;
        };
        let Some(ack) = read_down_request_bytes(&plain) else {
            let _ = write_secure_body(conn, sess.secure_key, &resp_ad, &[ACK_ERR]).await;
            return;
        };
        let resp = self.next_down_response(sess, ack).await;
        let _ = write_secure_body(conn, sess.secure_key, &resp_ad, &resp).await;
    }

    async fn next_down_response(&self, sess: &Session, ack: u32) -> Vec<u8> {
        let should_rt = sess.should_retransmit(ack);

        // Try immediate frame from channel.
        {
            let mut rx = sess.frame_rx.lock().await;
            if let Ok(frame) = rx.try_recv() {
                sess.touch();
                if should_rt && frame.seq >= ack.saturating_add(RETRANSMIT_GAP) {
                    if let Some(rf) = sess.find_replay(ack) {
                        if rf.seq == ack {
                            let _ = sess.frame_tx_requeue.try_send(frame);
                            return encode_down_frame(&rf);
                        }
                    }
                }
                return encode_down_frame(&frame);
            }
        }

        // Channel empty — check replay ring for retransmission.
        if let Some(frame) = sess.find_replay(ack) {
            return encode_down_frame(&frame);
        }

        // Long-poll for new data from producer.
        let recv_result = {
            let mut rx = sess.frame_rx.lock().await;
            let done_notified = sess.producer_notify.notified();
            if sess.producer_done.load(Ordering::Acquire) {
                rx.try_recv().ok()
            } else {
                tokio::select! {
                    maybe = rx.recv() => maybe,
                    _ = tokio::time::sleep(self.down_read_timeout) => None,
                    _ = done_notified => None,
                }
            }
        };

        if let Some(frame) = recv_result {
            sess.touch();
            if should_rt && frame.seq >= ack.saturating_add(RETRANSMIT_GAP) {
                if let Some(rf) = sess.find_replay(ack) {
                    if rf.seq == ack {
                        let _ = sess.frame_tx_requeue.try_send(frame);
                        return encode_down_frame(&rf);
                    }
                }
            }
            return encode_down_frame(&frame);
        }

        // Drain one more from channel on timeout/producer exit.
        {
            let mut rx = sess.frame_rx.lock().await;
            if let Ok(frame) = rx.try_recv() {
                sess.touch();
                return encode_down_frame(&frame);
            }
        }

        if let Some(frame) = sess.find_replay(ack) {
            return encode_down_frame(&frame);
        }
        let mut zero = vec![0u8; 6];
        zero[..4].copy_from_slice(&ack.to_be_bytes());
        zero
    }

    async fn handle_close<S: AsyncRead + AsyncWrite + Unpin>(&self, conn: &mut S) {
        let mut sid = [0u8; SID_LEN];
        if conn.read_exact(&mut sid).await.is_err() {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }
        if let Some(sess) = self.get_session(sid) {
            if sess.secure {
                self.handle_close_secure_session(conn, &sess).await;
                return;
            }
        }
        if let Some(sess) = self.delete_session(sid) {
            sess.close();
        }
        let _ = conn.write_all(&[ACK_OK]).await;
    }

    async fn handle_close_secure<S: AsyncRead + AsyncWrite + Unpin>(&self, conn: &mut S) {
        let Some(sess) = self.read_secure_session(conn).await else {
            return;
        };
        self.handle_close_secure_session(conn, &sess).await;
    }

    async fn handle_close_secure_session<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut S,
        sess: &Session,
    ) {
        let resp_ad = secure_response_ad(OP_CLOSE_SECURE, &sess.sid);
        if read_secure_body(
            conn,
            sess.secure_key,
            &secure_request_ad(OP_CLOSE_SECURE, &sess.sid),
            Some(0),
        )
        .await
        .is_err()
        {
            let _ = write_secure_body(conn, sess.secure_key, &resp_ad, &[ACK_ERR]).await;
            return;
        }
        let key = sess.secure_key;
        let sid = sess.sid;
        if let Some(deleted) = self.delete_session(sid) {
            deleted.close();
        }
        let _ = write_secure_body(conn, key, &resp_ad, &[ACK_OK]).await;
    }

    async fn handle_port_hint<S: AsyncRead + AsyncWrite + Unpin>(&self, conn: &mut S) {
        let mut short_id = [0u8; SHORT_ID_LEN];
        if conn.read_exact(&mut short_id).await.is_err() {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }
        if !self.authorize(short_id) {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        }
        let Ok(ports_csv) = read_nul_string(conn, 1024).await else {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        };
        let Some(handler) = &self.config.port_hint_handler else {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return;
        };
        let requested = parse_port_csv(&ports_csv);
        let open_ports = handler(short_id, requested).await;
        let resp_str = format_port_csv(&open_ports);
        let mut out = Vec::with_capacity(1 + resp_str.len() + 1);
        out.push(ACK_OK);
        out.extend_from_slice(resp_str.as_bytes());
        out.push(0);
        let _ = conn.write_all(&out).await;
    }

    async fn read_session<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut S,
    ) -> Option<Arc<Session>> {
        let mut sid = [0u8; SID_LEN];
        if conn.read_exact(&mut sid).await.is_err() {
            let _ = conn.write_all(&[ACK_ERR]).await;
            return None;
        }
        match self.get_session(sid) {
            Some(s) => Some(s),
            None => {
                let _ = conn.write_all(&[ACK_ERR]).await;
                None
            }
        }
    }

    async fn read_secure_session<S: AsyncRead + Unpin>(
        &self,
        conn: &mut S,
    ) -> Option<Arc<Session>> {
        let mut sid = [0u8; SID_LEN];
        if conn.read_exact(&mut sid).await.is_err() {
            return None;
        }
        let sess = self.get_session(sid)?;
        if !sess.secure {
            return None;
        }
        Some(sess)
    }

    fn authorize(&self, short_id: [u8; SHORT_ID_LEN]) -> bool {
        if let Some(auth) = &self.config.authorize {
            auth(short_id)
        } else {
            short_id == self.config.short_id
        }
    }

    fn add_session(&self, sess: Arc<Session>) {
        let mut map = self.sessions.lock();
        self.cleanup_expired_locked(&mut map);
        map.insert(sess.sid, sess);
    }

    fn get_session(&self, sid: [u8; SID_LEN]) -> Option<Arc<Session>> {
        let mut map = self.sessions.lock();
        self.cleanup_expired_locked(&mut map);
        let sess = map.get(&sid)?;
        if sess.closed.load(Ordering::Acquire) {
            return None;
        }
        Some(Arc::clone(sess))
    }

    fn delete_session(&self, sid: [u8; SID_LEN]) -> Option<Arc<Session>> {
        self.sessions.lock().remove(&sid)
    }

    fn cleanup_expired(&self) {
        let mut map = self.sessions.lock();
        self.cleanup_expired_locked(&mut map);
    }

    fn cleanup_expired_locked(&self, map: &mut HashMap<[u8; SID_LEN], Arc<Session>>) {
        let now = now_nanos();
        let ttl_ns = self.session_ttl.as_nanos() as i64;
        let expired: Vec<[u8; SID_LEN]> = map
            .iter()
            .filter_map(|(&sid, sess)| {
                let last = sess.last_used_ns.load(Ordering::Relaxed);
                if now.saturating_sub(last) > ttl_ns {
                    Some(sid)
                } else {
                    None
                }
            })
            .collect();
        for sid in expired {
            if let Some(sess) = map.remove(&sid) {
                sess.close();
            }
        }
    }

    async fn down_producer(
        &self,
        sess: Arc<Session>,
        mut reader: tokio::io::ReadHalf<BufferedPipeConn>,
    ) {
        let mut buf = vec![0u8; self.max_payload];
        let mut seq = 0u32;
        loop {
            if sess.closed.load(Ordering::Acquire) {
                break;
            }
            match tokio::time::timeout(self.down_read_timeout, reader.read(&mut buf)).await {
                Err(_) => continue,
                Ok(Ok(n)) if n > 0 => {
                    sess.touch();
                    let frame = DownFrame {
                        seq,
                        data: buf[..n].to_vec(),
                        eof: false,
                    };
                    seq = seq.wrapping_add(1);
                    sess.push_replay(frame.clone());
                    if tokio::time::timeout(
                        Duration::from_secs(5),
                        sess.frame_tx_requeue.send(frame),
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
                Ok(Ok(_)) | Ok(Err(_)) => {
                    let eof_frame = DownFrame {
                        seq,
                        data: Vec::new(),
                        eof: true,
                    };
                    sess.push_replay(eof_frame.clone());
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        sess.frame_tx_requeue.send(eof_frame),
                    )
                    .await;
                    break;
                }
            }
        }
        sess.producer_done.store(true, Ordering::Release);
        sess.producer_notify.notify_waiters();
    }
}

fn encode_down_frame(frame: &DownFrame) -> Vec<u8> {
    if frame.eof {
        let mut resp = Vec::with_capacity(6);
        resp.extend_from_slice(&frame.seq.to_be_bytes());
        resp.extend_from_slice(&0xffffu16.to_be_bytes());
        return resp;
    }
    let mut resp = Vec::with_capacity(6 + frame.data.len());
    resp.extend_from_slice(&frame.seq.to_be_bytes());
    resp.extend_from_slice(&(frame.data.len() as u16).to_be_bytes());
    resp.extend_from_slice(&frame.data);
    resp
}

async fn read_down_request<R: AsyncRead + Unpin>(r: &mut R) -> Option<u32> {
    let mut hdr = [0u8; 6];
    r.read_exact(&mut hdr).await.ok()?;
    let ack = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let n = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    if n > DOWN_REQUEST_SIZE {
        return None;
    }
    if n > 0 {
        let mut discard = vec![0u8; n];
        r.read_exact(&mut discard).await.ok()?;
    }
    Some(ack)
}

fn read_down_request_bytes(p: &[u8]) -> Option<u32> {
    if p.len() < 6 {
        return None;
    }
    let ack = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
    let n = u16::from_be_bytes([p[4], p[5]]) as usize;
    if n > DOWN_REQUEST_SIZE || p.len() != 6 + n {
        return None;
    }
    Some(ack)
}

async fn read_nul_string<R: AsyncRead + Unpin>(
    r: &mut R,
    limit: usize,
) -> Result<String, FragpocError> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await?;
    read_nul_string_with_prefix(r, first[0], limit).await
}

async fn read_nul_string_with_prefix<R: AsyncRead + Unpin>(
    r: &mut R,
    first: u8,
    limit: usize,
) -> Result<String, FragpocError> {
    let limit = if limit == 0 { 512 } else { limit };
    if first == 0 {
        return Ok(String::new());
    }
    let mut buf = vec![first];
    let mut b = [0u8; 1];
    while buf.len() <= limit {
        r.read_exact(&mut b).await?;
        if b[0] == 0 {
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        buf.push(b[0]);
    }
    Err(FragpocError::Protocol(format!(
        "NUL string exceeds {limit} bytes"
    )))
}

fn read_nul_bytes(p: &[u8], limit: usize) -> Result<String, FragpocError> {
    let limit = if limit == 0 { 512 } else { limit };
    for (i, &b) in p.iter().enumerate() {
        if i > limit {
            break;
        }
        if b == 0 {
            return Ok(String::from_utf8_lossy(&p[..i]).into_owned());
        }
    }
    Err(FragpocError::Protocol(format!(
        "NUL string exceeds {limit} bytes"
    )))
}

fn up_write_timeout(op_timeout: Duration) -> Duration {
    const MAX_UP_WRITE: Duration = Duration::from_secs(8);
    if op_timeout.is_zero() || op_timeout > MAX_UP_WRITE {
        MAX_UP_WRITE
    } else {
        op_timeout
    }
}

fn parse_port_csv(s: &str) -> Vec<u16> {
    s.split(',')
        .filter_map(|tok| tok.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .collect()
}

fn format_port_csv(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn now_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}
