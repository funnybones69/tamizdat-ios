//! FragPoC client — short-TCP fragmented UP/DOWN transport with dynamic port
//! rotation, DNS priority token pool, adaptive DOWN scheduler, and secure AEAD.
//! 1:1 wire-compatible port of Go `internal/transport/fragpoc/client.go`.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use rand::Rng;
use socket2::SockRef;
use tamizdat_core::traits::{AsyncDialer, AsyncPacketConn, AsyncStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify, Semaphore};

use super::scheduler::{DownPollOutcome, DownScheduler};
use super::secure::{
    derive_secure_session_key, derive_secure_static_key, encode_secure_body_with_nonce,
    new_secure_nonce, read_secure_body, secure_request_ad, secure_response_ad, secure_wire_op,
    OP_CLOSE_SECURE, OP_DOWN_SECURE, OP_OPEN_SECURE, OP_UP_SECURE, SECURE_NONCE_LEN,
    SECURE_OPEN_MARKER,
};
use super::udp_packetconn::UdpFramedPacketConn;
use super::{
    clamp_max_payload, clamp_worker_count, down_window_count, down_worker_count,
    duration_or_default, FragpocError, ACK_OK, DEFAULT_CONNECT_TIMEOUT, DEFAULT_OPERATION_TIMEOUT,
    MAX_UP_PAYLOAD, OP_CLOSE, OP_DOWN, OP_OPEN, OP_PORT_HINT, OP_UP, SHORT_ID_LEN, SID_LEN,
    UDP_DESTINATION_PREFIX,
};

const FRAGPOC_METRICS_INTERVAL: Duration = Duration::from_secs(10);
const DEFAULT_DOWN_POLL_TIMEOUT: Duration = Duration::from_secs(5);
const FRAGPOC_CLIENT_PORT_COOLDOWN: Duration = Duration::from_secs(30);
const DNS_RESERVE: usize = 8;
const MAX_PENDING_FRAMES: usize = 16;

const DOWN_REQUEST_PAD_MIN: usize = 128;
const DOWN_REQUEST_PAD_MAX: usize = 480;
const UP_CHUNK_MIN: usize = 480;
const UP_CHUNK_MAX: usize = 620;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

pub type DialFuture = Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncStream>>> + Send>>;
pub type CustomDialer = Arc<dyn Fn(String) -> DialFuture + Send + Sync>;

#[derive(Clone)]
pub struct ClientConfig {
    pub server_addr: String,
    pub short_id: [u8; SHORT_ID_LEN],
    pub secure: bool,
    pub max_payload: usize,
    pub workers: usize,
    pub down_window: usize,
    pub connect_timeout: Duration,
    pub operation_timeout: Duration,
    pub down_poll_timeout: Duration,
    pub dynamic_port_pool: Vec<u16>,
    pub dialer: Option<CustomDialer>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_addr: String::new(),
            short_id: [0u8; SHORT_ID_LEN],
            secure: true,
            max_payload: 0,
            workers: 0,
            down_window: 0,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            operation_timeout: DEFAULT_OPERATION_TIMEOUT,
            down_poll_timeout: DEFAULT_DOWN_POLL_TIMEOUT,
            dynamic_port_pool: Vec::new(),
            dialer: None,
        }
    }
}

struct PortRotator {
    base_port: u16,
    dial_ports: Vec<u16>,
    rr: usize,
    cooldown: HashMap<u16, Instant>,
}

impl PortRotator {
    fn new(base_port: u16, extra: &[u16]) -> Self {
        let mut dial_ports = Vec::new();
        if base_port > 0 && !extra.is_empty() {
            dial_ports.push(base_port);
            for &p in extra {
                if p > 0 && p != base_port && !dial_ports.contains(&p) {
                    dial_ports.push(p);
                }
            }
        }
        Self {
            base_port,
            dial_ports,
            rr: 0,
            cooldown: HashMap::new(),
        }
    }

    fn enabled(&self) -> bool {
        self.dial_ports.len() > 1
    }

    fn next_port(&mut self) -> u16 {
        if self.dial_ports.is_empty() {
            return self.base_port;
        }
        let now = Instant::now();
        for _ in 0..self.dial_ports.len() {
            let port = self.dial_ports[self.rr];
            self.rr = (self.rr + 1) % self.dial_ports.len();
            if port == self.base_port {
                return port;
            }
            match self.cooldown.get(&port) {
                None => return port,
                Some(&until) if now >= until => return port,
                _ => {}
            }
        }
        self.base_port
    }

    fn mark_result(&mut self, port: u16, ok: bool) {
        if ok {
            self.cooldown.remove(&port);
        } else if port != self.base_port {
            self.cooldown
                .insert(port, Instant::now() + FRAGPOC_CLIENT_PORT_COOLDOWN);
        }
    }
}

pub struct Client {
    config: ClientConfig,
    max_payload: usize,
    workers: usize,
    down_workers: usize,
    down_window: usize,
    op_tokens: Arc<Semaphore>,
    down_tokens: Arc<Semaphore>,
    dns_tokens: Arc<Semaphore>,
    down_poll_timeout: Duration,
    connect_timeout: Duration,
    operation_timeout: Duration,
    scheduler: Arc<DownScheduler>,
    server_host: String,
    server_port: u16,
    rotator: Mutex<PortRotator>,
    resolved_server_host: tokio::sync::Mutex<Option<String>>,
    closed: AtomicBool,
    stop_metrics: Notify,
    open_conns: AtomicI64,
    open_conns_peak: AtomicI64,
}

#[derive(Debug, Clone)]
pub(crate) struct DownResult {
    pub seq: u32,
    pub buf: Vec<u8>,
    pub eof: bool,
}

struct OpenResult {
    sid: [u8; SID_LEN],
    secure_key: [u8; 32],
}

struct SecureExchangeReq<'a> {
    prefix: &'a [u8],
    key: [u8; 32],
    req_ad: &'a [u8],
    resp_ad: &'a [u8],
    req_plain: &'a [u8],
    resp_limit: usize,
    nonce: Option<&'a [u8; SECURE_NONCE_LEN]>,
    is_dns: bool,
}

impl Client {
    pub fn new(config: ClientConfig) -> Result<Arc<Self>, FragpocError> {
        if config.server_addr.is_empty() {
            return Err(FragpocError::Config("ServerAddr is required".into()));
        }
        let (host, port) = split_host_port(&config.server_addr).ok_or_else(|| {
            FragpocError::Config(format!("invalid ServerAddr: {}", config.server_addr))
        })?;
        let workers = clamp_worker_count(config.workers);
        let down_workers = down_worker_count(workers);
        let down_window = down_window_count(workers, config.down_window);
        let rotator = PortRotator::new(port, &config.dynamic_port_pool);
        let scheduler = DownScheduler::start(down_workers, down_window);

        let client = Arc::new(Self {
            max_payload: clamp_max_payload(config.max_payload),
            workers,
            down_workers,
            down_window,
            op_tokens: Arc::new(Semaphore::new(workers)),
            down_tokens: Arc::new(Semaphore::new(down_workers)),
            dns_tokens: Arc::new(Semaphore::new(DNS_RESERVE)),
            down_poll_timeout: duration_or_default(
                config.down_poll_timeout,
                DEFAULT_DOWN_POLL_TIMEOUT,
            ),
            connect_timeout: duration_or_default(config.connect_timeout, DEFAULT_CONNECT_TIMEOUT),
            operation_timeout: duration_or_default(
                config.operation_timeout,
                DEFAULT_OPERATION_TIMEOUT,
            ),
            scheduler,
            server_host: host,
            server_port: port,
            rotator: Mutex::new(rotator),
            resolved_server_host: tokio::sync::Mutex::new(None),
            closed: AtomicBool::new(false),
            stop_metrics: Notify::new(),
            open_conns: AtomicI64::new(0),
            open_conns_peak: AtomicI64::new(0),
            config,
        });

        let metrics_client = Arc::clone(&client);
        tokio::spawn(async move {
            metrics_client.metrics_loop().await;
        });

        Ok(client)
    }

    async fn metrics_loop(self: Arc<Self>) {
        let mut ticker = tokio::time::interval(FRAGPOC_METRICS_INTERVAL);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = self.stop_metrics.notified() => return,
                _ = ticker.tick() => {
                    if self.closed.load(Ordering::Acquire) {
                        return;
                    }
                    let stats = self.scheduler.stats();
                    let open_now = self.open_conns.load(Ordering::Relaxed);
                    let open_peak = self.open_conns_peak.swap(open_now, Ordering::Relaxed);
                    let op_used = self.workers.saturating_sub(self.op_tokens.available_permits());
                    let down_used = self.down_workers.saturating_sub(self.down_tokens.available_permits());
                    tracing::debug!(
                        op_tokens = op_used,
                        op_cap = self.workers,
                        down_tokens = down_used,
                        down_cap = self.down_workers,
                        sched_conns = stats.active_conns,
                        sched_queued = stats.queued_conns,
                        sched_inflight = stats.total_in_flight,
                        down_workers = self.down_workers,
                        down_window = self.down_window,
                        open_conns = open_now,
                        open_conns_peak = open_peak,
                        "[FRAGPOC-METRICS]"
                    );
                }
            }
        }
    }

    pub async fn dial_stream(
        self: &Arc<Self>,
        destination: &str,
    ) -> Result<FragpocStream, FragpocError> {
        if destination.is_empty() {
            return Err(FragpocError::Config("empty destination".into()));
        }
        if self.closed.load(Ordering::Acquire) {
            return Err(FragpocError::Closed);
        }
        let is_dns = is_dns_destination(destination);
        let opened = self.open_session(destination, is_dns).await?;
        Ok(FragpocStream::new(
            Arc::clone(self),
            opened.sid,
            opened.secure_key,
            is_dns,
            destination.to_owned(),
        ))
    }

    pub async fn dial_udp_packet(
        self: &Arc<Self>,
        destination: &str,
    ) -> Result<UdpFramedPacketConn, FragpocError> {
        if destination.is_empty() {
            return Err(FragpocError::Config("empty UDP destination".into()));
        }
        let dest = format!("{UDP_DESTINATION_PREFIX}{destination}");
        let stream = self.dial_stream(&dest).await?;
        Ok(UdpFramedPacketConn::from_stream_and_addr(
            Box::new(stream),
            destination,
        ))
    }

    /// Send `OpPortHint` to ask the server to open requested dynamic ports and
    /// return the list of open ports (including base port).
    pub async fn send_port_hint(&self, requested_ports: &[u16]) -> Result<Vec<u16>, FragpocError> {
        let csv = requested_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let mut req = Vec::with_capacity(1 + SHORT_ID_LEN + csv.len() + 1);
        req.push(OP_PORT_HINT);
        req.extend_from_slice(&self.config.short_id);
        req.extend_from_slice(csv.as_bytes());
        req.push(0);

        let _permit = self
            .op_tokens
            .acquire()
            .await
            .map_err(|_| FragpocError::Closed)?;
        let (mut conn, _guard) = self.dial_counted().await?;
        tokio::time::timeout(self.operation_timeout, async {
            conn.write_all(&req).await?;
            let mut ack = [0u8; 1];
            conn.read_exact(&mut ack).await?;
            if ack[0] != ACK_OK {
                return Err(FragpocError::AuthFailed);
            }
            let mut resp = Vec::new();
            let mut b = [0u8; 1];
            while resp.len() <= 1024 {
                conn.read_exact(&mut b).await?;
                if b[0] == 0 {
                    break;
                }
                resp.push(b[0]);
            }
            let text = String::from_utf8_lossy(&resp);
            let ports = text
                .split(',')
                .filter_map(|t| t.trim().parse::<u16>().ok())
                .filter(|&p| p > 0)
                .collect();
            Ok(ports)
        })
        .await
        .map_err(|_| {
            FragpocError::Io(io::Error::new(io::ErrorKind::TimedOut, "port hint timeout"))
        })?
    }

    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.stop_metrics.notify_waiters();
        self.scheduler.close();
    }

    async fn open_session(
        &self,
        destination: &str,
        is_dns: bool,
    ) -> Result<OpenResult, FragpocError> {
        if self.config.secure {
            let static_key = derive_secure_static_key(self.config.short_id);
            let mut req_plain = Vec::with_capacity(destination.len() + 1);
            req_plain.extend_from_slice(destination.as_bytes());
            req_plain.push(0);
            let nonce = new_secure_nonce();
            let mut prefix = Vec::with_capacity(1 + SHORT_ID_LEN + 1);
            prefix.push(secure_wire_op(OP_OPEN_SECURE));
            prefix.extend_from_slice(&self.config.short_id);
            prefix.push(SECURE_OPEN_MARKER);

            let req_ad = secure_request_ad(OP_OPEN_SECURE, &self.config.short_id);
            let resp_ad = secure_response_ad(OP_OPEN_SECURE, &self.config.short_id);
            let resp = self
                .exchange_secure(SecureExchangeReq {
                    prefix: &prefix,
                    key: static_key,
                    req_ad: &req_ad,
                    resp_ad: &resp_ad,
                    req_plain: &req_plain,
                    resp_limit: 1 + SID_LEN,
                    nonce: Some(&nonce),
                    is_dns,
                })
                .await?;
            if resp.len() != 1 + SID_LEN || resp[0] != ACK_OK {
                return Err(FragpocError::AuthFailed);
            }
            let mut sid = [0u8; SID_LEN];
            sid.copy_from_slice(&resp[1..]);
            let secure_key = derive_secure_session_key(static_key, sid, &nonce);
            return Ok(OpenResult { sid, secure_key });
        }

        let mut req = Vec::with_capacity(1 + SHORT_ID_LEN + destination.len() + 1);
        req.push(OP_OPEN);
        req.extend_from_slice(&self.config.short_id);
        req.extend_from_slice(destination.as_bytes());
        req.push(0);
        let resp = self.exchange_fixed(&req, 1 + SID_LEN, is_dns).await?;
        if resp[0] != ACK_OK {
            return Err(FragpocError::AuthFailed);
        }
        let mut sid = [0u8; SID_LEN];
        sid.copy_from_slice(&resp[1..]);
        Ok(OpenResult {
            sid,
            secure_key: [0u8; 32],
        })
    }

    pub(crate) async fn send_up(
        &self,
        sid: [u8; SID_LEN],
        secure_key: [u8; 32],
        payload: &[u8],
        is_dns: bool,
    ) -> Result<(), FragpocError> {
        if payload.len() > MAX_UP_PAYLOAD {
            return Err(FragpocError::Protocol(format!(
                "UP chunk too large: {} > {MAX_UP_PAYLOAD}",
                payload.len()
            )));
        }
        if self.config.secure {
            let mut req_plain = Vec::with_capacity(2 + payload.len());
            req_plain.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            req_plain.extend_from_slice(payload);
            let mut prefix = [0u8; 1 + SID_LEN];
            prefix[0] = secure_wire_op(OP_UP_SECURE);
            prefix[1..].copy_from_slice(&sid);
            let req_ad = secure_request_ad(OP_UP_SECURE, &sid);
            let resp_ad = secure_response_ad(OP_UP_SECURE, &sid);
            let resp = self
                .exchange_secure(SecureExchangeReq {
                    prefix: &prefix,
                    key: secure_key,
                    req_ad: &req_ad,
                    resp_ad: &resp_ad,
                    req_plain: &req_plain,
                    resp_limit: 1,
                    nonce: None,
                    is_dns,
                })
                .await?;
            if resp.first().copied() != Some(ACK_OK) {
                return Err(FragpocError::Protocol("UP rejected".into()));
            }
            return Ok(());
        }

        let mut req = Vec::with_capacity(1 + SID_LEN + 2 + payload.len());
        req.push(OP_UP);
        req.extend_from_slice(&sid);
        req.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        req.extend_from_slice(payload);
        let resp = self.exchange_fixed(&req, 1, is_dns).await?;
        if resp[0] != ACK_OK {
            return Err(FragpocError::Protocol("UP rejected".into()));
        }
        Ok(())
    }

    pub(crate) async fn down_poll(
        &self,
        sid: [u8; SID_LEN],
        secure_key: [u8; 32],
        ack: u32,
    ) -> Result<DownResult, FragpocError> {
        let _down_permit = tokio::time::timeout(self.down_poll_timeout, self.down_tokens.acquire())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "down token timeout"))?
            .map_err(|_| FragpocError::Closed)?;

        let pad_len = down_request_padding_len();
        let fut = async {
            let (mut conn, _guard) = self.dial_counted().await?;
            if self.config.secure {
                let mut req_plain = vec![0u8; 6 + pad_len];
                req_plain[..4].copy_from_slice(&ack.to_be_bytes());
                req_plain[4..6].copy_from_slice(&(pad_len as u16).to_be_bytes());
                fill_down_request_padding(&mut req_plain[6..], sid);

                let nonce = new_secure_nonce();
                let body = encode_secure_body_with_nonce(
                    secure_key,
                    &secure_request_ad(OP_DOWN_SECURE, &sid),
                    &nonce,
                    &req_plain,
                )?;
                let mut framed = Vec::with_capacity(1 + SID_LEN + body.len());
                framed.push(secure_wire_op(OP_DOWN_SECURE));
                framed.extend_from_slice(&sid);
                framed.extend_from_slice(&body);
                conn.write_all(&framed).await?;

                let (plain, _) = read_secure_body(
                    &mut conn,
                    secure_key,
                    &secure_response_ad(OP_DOWN_SECURE, &sid),
                    Some(6 + self.max_payload),
                )
                .await?;
                if plain.len() < 6 {
                    return Err(FragpocError::Protocol("short secure DOWN response".into()));
                }
                let seq = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
                let n = u16::from_be_bytes([plain[4], plain[5]]);
                if n == 0xffff {
                    return Ok(DownResult {
                        seq,
                        buf: Vec::new(),
                        eof: true,
                    });
                }
                if usize::from(n) > self.max_payload {
                    return Err(FragpocError::Protocol(format!("DOWN chunk too large: {n}")));
                }
                if n == 0 {
                    return Ok(DownResult {
                        seq,
                        buf: Vec::new(),
                        eof: false,
                    });
                }
                if plain.len() != 6 + usize::from(n) {
                    return Err(FragpocError::Protocol("DOWN length mismatch".into()));
                }
                Ok(DownResult {
                    seq,
                    buf: plain[6..].to_vec(),
                    eof: false,
                })
            } else {
                let mut req = vec![0u8; 1 + SID_LEN + 6 + pad_len];
                req[0] = OP_DOWN;
                req[1..1 + SID_LEN].copy_from_slice(&sid);
                req[1 + SID_LEN..1 + SID_LEN + 4].copy_from_slice(&ack.to_be_bytes());
                req[1 + SID_LEN + 4..1 + SID_LEN + 6]
                    .copy_from_slice(&(pad_len as u16).to_be_bytes());
                fill_down_request_padding(&mut req[1 + SID_LEN + 6..], sid);
                conn.write_all(&req).await?;

                let mut hdr = [0u8; 6];
                conn.read_exact(&mut hdr).await?;
                let seq = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let n = u16::from_be_bytes([hdr[4], hdr[5]]);
                if n == 0xffff {
                    return Ok(DownResult {
                        seq,
                        buf: Vec::new(),
                        eof: true,
                    });
                }
                if usize::from(n) > self.max_payload {
                    return Err(FragpocError::Protocol(format!("DOWN chunk too large: {n}")));
                }
                if n == 0 {
                    return Ok(DownResult {
                        seq,
                        buf: Vec::new(),
                        eof: false,
                    });
                }
                let mut buf = vec![0u8; usize::from(n)];
                conn.read_exact(&mut buf).await?;
                Ok(DownResult {
                    seq,
                    buf,
                    eof: false,
                })
            }
        };

        tokio::time::timeout(self.down_poll_timeout, fut)
            .await
            .map_err(|_| {
                FragpocError::Io(io::Error::new(io::ErrorKind::TimedOut, "down poll timeout"))
            })?
    }

    pub(crate) async fn close_session(
        &self,
        sid: [u8; SID_LEN],
        secure_key: [u8; 32],
        is_dns: bool,
    ) -> Result<(), FragpocError> {
        if self.config.secure {
            let mut prefix = [0u8; 1 + SID_LEN];
            prefix[0] = secure_wire_op(OP_CLOSE_SECURE);
            prefix[1..].copy_from_slice(&sid);
            let req_ad = secure_request_ad(OP_CLOSE_SECURE, &sid);
            let resp_ad = secure_response_ad(OP_CLOSE_SECURE, &sid);
            let resp = self
                .exchange_secure(SecureExchangeReq {
                    prefix: &prefix,
                    key: secure_key,
                    req_ad: &req_ad,
                    resp_ad: &resp_ad,
                    req_plain: &[],
                    resp_limit: 1,
                    nonce: None,
                    is_dns,
                })
                .await?;
            if resp.first().copied() != Some(ACK_OK) {
                return Err(FragpocError::Protocol("CLOSE rejected".into()));
            }
            return Ok(());
        }
        let mut req = [0u8; 1 + SID_LEN];
        req[0] = OP_CLOSE;
        req[1..].copy_from_slice(&sid);
        let resp = self.exchange_fixed(&req, 1, is_dns).await?;
        if resp[0] != ACK_OK {
            return Err(FragpocError::Protocol("CLOSE rejected".into()));
        }
        Ok(())
    }

    async fn exchange_secure(
        &self,
        params: SecureExchangeReq<'_>,
    ) -> Result<Vec<u8>, FragpocError> {
        let pool = if params.is_dns {
            &self.dns_tokens
        } else {
            &self.op_tokens
        };
        let _permit = tokio::time::timeout(self.operation_timeout, pool.acquire())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "op token timeout"))?
            .map_err(|_| FragpocError::Closed)?;

        let chosen_nonce = params.nonce.copied().unwrap_or_else(new_secure_nonce);
        let body = encode_secure_body_with_nonce(
            params.key,
            params.req_ad,
            &chosen_nonce,
            params.req_plain,
        )?;
        let mut req = Vec::with_capacity(params.prefix.len() + body.len());
        req.extend_from_slice(params.prefix);
        req.extend_from_slice(&body);

        tokio::time::timeout(self.operation_timeout, async {
            let (mut conn, _guard) = self.dial_counted().await?;
            conn.write_all(&req).await?;
            let (resp, _) = read_secure_body(
                &mut conn,
                params.key,
                params.resp_ad,
                Some(params.resp_limit),
            )
            .await?;
            Ok(resp)
        })
        .await
        .map_err(|_| {
            FragpocError::Io(io::Error::new(io::ErrorKind::TimedOut, "exchange timeout"))
        })?
    }

    async fn exchange_fixed(
        &self,
        req: &[u8],
        resp_len: usize,
        is_dns: bool,
    ) -> Result<Vec<u8>, FragpocError> {
        let pool = if is_dns {
            &self.dns_tokens
        } else {
            &self.op_tokens
        };
        let _permit = tokio::time::timeout(self.operation_timeout, pool.acquire())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "op token timeout"))?
            .map_err(|_| FragpocError::Closed)?;

        tokio::time::timeout(self.operation_timeout, async {
            let (mut conn, _guard) = self.dial_counted().await?;
            conn.write_all(req).await?;
            let mut resp = vec![0u8; resp_len];
            conn.read_exact(&mut resp).await?;
            Ok(resp)
        })
        .await
        .map_err(|_| {
            FragpocError::Io(io::Error::new(io::ErrorKind::TimedOut, "exchange timeout"))
        })?
    }

    async fn dial_counted(
        &self,
    ) -> Result<(Box<dyn AsyncStream>, OpenConnGuard<'_>), FragpocError> {
        let stream = self.dial_raw().await?;
        let n = self.open_conns.fetch_add(1, Ordering::Relaxed) + 1;
        let _ = self.open_conns_peak.fetch_max(n, Ordering::Relaxed);
        Ok((stream, OpenConnGuard { client: self }))
    }

    async fn dial_raw(&self) -> Result<Box<dyn AsyncStream>, FragpocError> {
        if let Some(dialer) = &self.config.dialer {
            let s = tokio::time::timeout(
                self.connect_timeout,
                dialer(self.config.server_addr.clone()),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dial timeout"))??;
            return Ok(s);
        }

        let host = self.resolve_server_host().await?;
        let rotation_on = self.rotator.lock().enabled();
        if !rotation_on {
            let addr = format_host_port(&host, self.server_port);
            let tcp = dial_tcp_rst(&addr, self.connect_timeout).await?;
            return Ok(Box::new(tcp));
        }

        let port = self.rotator.lock().next_port();
        let addr = format_host_port(&host, port);
        match dial_tcp_rst(&addr, self.connect_timeout).await {
            Ok(tcp) => {
                self.rotator.lock().mark_result(port, true);
                Ok(Box::new(tcp))
            }
            Err(err) => {
                self.rotator.lock().mark_result(port, false);
                if port != self.server_port {
                    let base_addr = format_host_port(&host, self.server_port);
                    let tcp = dial_tcp_rst(&base_addr, self.connect_timeout).await?;
                    Ok(Box::new(tcp))
                } else {
                    Err(FragpocError::Io(err))
                }
            }
        }
    }

    async fn resolve_server_host(&self) -> Result<String, FragpocError> {
        if self.server_host.parse::<IpAddr>().is_ok() {
            return Ok(self.server_host.clone());
        }
        let mut cached = self.resolved_server_host.lock().await;
        if let Some(ref h) = *cached {
            return Ok(h.clone());
        }
        let lookup_target = format_host_port(&self.server_host, self.server_port);
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&lookup_target).await?.collect();
        let chosen = addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.first())
            .ok_or_else(|| {
                FragpocError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("resolve {}: no addresses", self.server_host),
                ))
            })?;
        let ip_str = chosen.ip().to_string();
        *cached = Some(ip_str.clone());
        Ok(ip_str)
    }
}

struct OpenConnGuard<'a> {
    client: &'a Client,
}

impl Drop for OpenConnGuard<'_> {
    fn drop(&mut self) {
        self.client.open_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait]
impl AsyncDialer for Client {
    async fn dial_tcp(&self, _addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "use Arc<fragpoc::Client> as AsyncDialer",
        ))
    }

    async fn dial_udp(&self, _addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "use Arc<fragpoc::Client> as AsyncDialer",
        ))
    }
}

/// Wrapper implementing `AsyncDialer` on an `Arc<Client>`.
#[derive(Clone)]
pub struct FragpocDialer(pub Arc<Client>);

#[async_trait]
impl AsyncDialer for FragpocDialer {
    async fn dial_tcp(&self, addr: &str) -> io::Result<Box<dyn AsyncStream>> {
        let s = self.0.dial_stream(addr).await?;
        Ok(Box::new(s))
    }

    async fn dial_udp(&self, addr: &str) -> io::Result<Box<dyn AsyncPacketConn>> {
        let p = self.0.dial_udp_packet(addr).await?;
        Ok(Box::new(p))
    }
}

/// Shared state between `FragpocStream` and `DownScheduler`.
pub struct ConnShared {
    id: u64,
    client: Arc<Client>,
    sid: [u8; SID_LEN],
    secure_key: [u8; 32],
    is_dns: bool,
    closed: AtomicBool,
    eof: AtomicBool,
    recv_ack: AtomicU32,
    down_tx: mpsc::Sender<DownResult>,
    down_cap: usize,
    down_queued: AtomicU32,
    fatal_err: Mutex<Option<FragpocError>>,
    err_notify: Notify,
}

impl ConnShared {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn is_closed_or_eof(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.eof.load(Ordering::Acquire)
    }

    pub(crate) fn down_queue_len(&self) -> usize {
        self.down_queued.load(Ordering::Acquire) as usize
    }

    pub(crate) fn down_queue_cap(&self) -> usize {
        self.down_cap
    }

    pub(crate) fn fail_stuck(&self) {
        self.set_fatal(FragpocError::SchedulerStuck);
        self.close_done();
    }

    fn set_fatal(&self, err: FragpocError) {
        let mut g = self.fatal_err.lock();
        if g.is_none() {
            *g = Some(err);
        }
        self.err_notify.notify_waiters();
    }

    fn close_done(&self) {
        self.client.scheduler.remove_conn(self.id);
        self.err_notify.notify_waiters();
    }

    pub(crate) async fn run_scheduled_down_poll(&self) -> DownPollOutcome {
        if self.is_closed_or_eof() {
            return DownPollOutcome::Closed;
        }
        let ack = self.recv_ack.load(Ordering::Acquire);
        match self.client.down_poll(self.sid, self.secure_key, ack).await {
            Err(err) => {
                if is_transient_down_error(&err) {
                    return DownPollOutcome::Transient;
                }
                self.set_fatal(err);
                self.close_done();
                DownPollOutcome::Fatal
            }
            Ok(res) => {
                if !res.eof && res.buf.is_empty() {
                    return DownPollOutcome::Idle;
                }
                let is_eof = res.eof;
                self.down_queued.fetch_add(1, Ordering::AcqRel);
                if self.down_tx.send(res).await.is_err() {
                    self.down_queued.fetch_sub(1, Ordering::AcqRel);
                    return DownPollOutcome::Closed;
                }
                if is_eof {
                    DownPollOutcome::Eof
                } else {
                    DownPollOutcome::Data
                }
            }
        }
    }
}

struct ReadState {
    read_buf: Vec<u8>,
    read_pos: usize,
    pending: BTreeMap<u32, Vec<u8>>,
    next_seq: u32,
    eof_seq: u32,
    have_eof: bool,
    down_rx: mpsc::Receiver<DownResult>,
    started: bool,
}

type PendingReadFut = Mutex<Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send>>>;
type PendingWriteFut = Mutex<Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>>;

pub struct FragpocStream {
    shared: Arc<ConnShared>,
    destination: String,
    read_state: Arc<tokio::sync::Mutex<ReadState>>,
    pending_read: Option<PendingReadFut>,
    pending_write: Option<PendingWriteFut>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl FragpocStream {
    fn new(
        client: Arc<Client>,
        sid: [u8; SID_LEN],
        secure_key: [u8; 32],
        is_dns: bool,
        destination: String,
    ) -> Self {
        let down_cap = (client.down_window * 2).max(2);
        let (down_tx, down_rx) = mpsc::channel(down_cap);
        let shared = Arc::new(ConnShared {
            id: NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed),
            client,
            sid,
            secure_key,
            is_dns,
            closed: AtomicBool::new(false),
            eof: AtomicBool::new(false),
            recv_ack: AtomicU32::new(0),
            down_tx,
            down_cap,
            down_queued: AtomicU32::new(0),
            fatal_err: Mutex::new(None),
            err_notify: Notify::new(),
        });
        Self {
            shared,
            destination,
            read_state: Arc::new(tokio::sync::Mutex::new(ReadState {
                read_buf: Vec::new(),
                read_pos: 0,
                pending: BTreeMap::new(),
                next_seq: 0,
                eof_seq: 0,
                have_eof: false,
                down_rx,
                started: false,
            })),
            pending_read: None,
            pending_write: None,
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }

    pub fn sid(&self) -> [u8; SID_LEN] {
        self.shared.sid
    }

    pub fn destination(&self) -> &str {
        &self.destination
    }

    pub async fn close(&self) -> Result<(), FragpocError> {
        if self.shared.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.shared.close_done();
        self.shared
            .client
            .close_session(self.shared.sid, self.shared.secure_key, self.shared.is_dns)
            .await
    }
}

impl Drop for FragpocStream {
    fn drop(&mut self) {
        if !self.shared.closed.swap(true, Ordering::AcqRel) {
            self.shared.close_done();
            let shared = Arc::clone(&self.shared);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = shared
                        .client
                        .close_session(shared.sid, shared.secure_key, shared.is_dns)
                        .await;
                });
            }
        }
    }
}

async fn read_next_chunk(
    shared: Arc<ConnShared>,
    state_lock: Arc<tokio::sync::Mutex<ReadState>>,
) -> io::Result<Vec<u8>> {
    let mut state = state_lock.lock().await;
    if !state.started {
        state.started = true;
        shared.client.scheduler.add_conn(Arc::clone(&shared));
    }

    loop {
        if state.read_pos < state.read_buf.len() {
            let pos = state.read_pos;
            let out = state.read_buf.split_off(pos);
            state.read_buf.clear();
            state.read_pos = 0;
            return Ok(out);
        }
        let next_seq = state.next_seq;
        if let Some(buf) = state.pending.remove(&next_seq) {
            state.next_seq = next_seq.wrapping_add(1);
            shared.recv_ack.store(state.next_seq, Ordering::Release);
            return Ok(buf);
        }
        if state.have_eof && state.eof_seq == state.next_seq {
            state.next_seq = state.next_seq.wrapping_add(1);
            shared.recv_ack.store(state.next_seq, Ordering::Release);
            shared.eof.store(true, Ordering::Release);
            shared.close_done();
            return Ok(Vec::new());
        }
        if let Some(err) = shared.fatal_err.lock().take() {
            return Err(err.into());
        }
        if shared.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "fragpoc closed"));
        }

        let err_notified = shared.err_notify.notified();
        tokio::select! {
            res = state.down_rx.recv() => {
                let Some(res) = res else {
                    return Ok(Vec::new());
                };
                shared.down_queued.fetch_sub(1, Ordering::AcqRel);
                if res.eof {
                    if res.seq < state.next_seq {
                        shared.eof.store(true, Ordering::Release);
                        shared.close_done();
                        return Ok(Vec::new());
                    }
                    state.have_eof = true;
                    state.eof_seq = res.seq;
                    continue;
                }
                if res.buf.is_empty() || res.seq < state.next_seq {
                    continue;
                }
                if res.seq == state.next_seq {
                    state.next_seq = state.next_seq.wrapping_add(1);
                    shared.recv_ack.store(state.next_seq, Ordering::Release);
                    return Ok(res.buf);
                }
                if !state.pending.contains_key(&res.seq) && state.pending.len() < MAX_PENDING_FRAMES {
                    state.pending.insert(res.seq, res.buf);
                }
            }
            _ = err_notified => {
                if let Some(err) = shared.fatal_err.lock().take() {
                    return Err(err.into());
                }
                if shared.eof.load(Ordering::Acquire) {
                    return Ok(Vec::new());
                }
                if shared.closed.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "fragpoc closed"));
                }
            }
        }
    }
}

impl AsyncRead for FragpocStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let avail = self.read_buf.len() - self.read_pos;
            let n = avail.min(buf.remaining());
            buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if self.pending_read.is_none() {
            let shared = Arc::clone(&self.shared);
            let state = Arc::clone(&self.read_state);
            self.pending_read = Some(Mutex::new(Box::pin(read_next_chunk(shared, state))));
        }

        let fut = self.pending_read.as_mut().expect("set").get_mut();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.pending_read = None;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(chunk)) => {
                self.pending_read = None;
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk;
                    self.read_pos = n;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for FragpocStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "fragpoc stream closed",
            )));
        }

        if self.pending_write.is_none() {
            let chunk_len = random_up_chunk().min(data.len());
            let chunk = data[..chunk_len].to_vec();
            let shared = Arc::clone(&self.shared);
            self.pending_write = Some(Mutex::new(Box::pin(async move {
                shared
                    .client
                    .send_up(shared.sid, shared.secure_key, &chunk, shared.is_dns)
                    .await
                    .map_err(io::Error::from)?;
                Ok(chunk.len())
            })));
        }

        let fut = self.pending_write.as_mut().expect("set").get_mut();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                self.pending_write = None;
                Poll::Ready(res)
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(fut_lock) = self.pending_write.as_mut() {
            match fut_lock.get_mut().as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(res) => {
                    self.pending_write = None;
                    res?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shared.closed.swap(true, Ordering::AcqRel) {
            self.shared.close_done();
            let shared = Arc::clone(&self.shared);
            tokio::spawn(async move {
                let _ = shared
                    .client
                    .close_session(shared.sid, shared.secure_key, shared.is_dns)
                    .await;
            });
        }
        Poll::Ready(Ok(()))
    }
}

/// Probe a specific host:port with one `OpOpenSecure` round-trip.
pub async fn probe_port(
    host: &str,
    port: u16,
    short_id: [u8; SHORT_ID_LEN],
    timeout: Duration,
) -> Result<(), FragpocError> {
    let timeout = duration_or_default(timeout, DEFAULT_CONNECT_TIMEOUT);
    let addr = format_host_port(host, port);
    tokio::time::timeout(timeout, async {
        let mut conn = dial_tcp_rst(&addr, timeout).await?;
        let static_key = derive_secure_static_key(short_id);
        const PROBE_DEST: &[u8] = b"fragpoc-smoke.invalid:80\0";
        let nonce = new_secure_nonce();
        let body = encode_secure_body_with_nonce(
            static_key,
            &secure_request_ad(OP_OPEN_SECURE, &short_id),
            &nonce,
            PROBE_DEST,
        )?;
        let mut req = Vec::with_capacity(1 + SHORT_ID_LEN + 1 + body.len());
        req.push(secure_wire_op(OP_OPEN_SECURE));
        req.extend_from_slice(&short_id);
        req.push(SECURE_OPEN_MARKER);
        req.extend_from_slice(&body);
        conn.write_all(&req).await?;
        let (resp, _) = read_secure_body(
            &mut conn,
            static_key,
            &secure_response_ad(OP_OPEN_SECURE, &short_id),
            Some(1 + SID_LEN),
        )
        .await?;
        if resp.len() != 1 + SID_LEN || resp[0] != ACK_OK {
            return Err(FragpocError::Protocol("probe ack rejected".into()));
        }
        Ok(())
    })
    .await
    .map_err(|_| FragpocError::Io(io::Error::new(io::ErrorKind::TimedOut, "probe timeout")))?
}

async fn dial_tcp_rst(addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp connect timeout"))??;
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(&stream);
    let _ = sock_ref.set_linger(Some(Duration::ZERO));
    Ok(stream)
}

fn down_request_padding_len() -> usize {
    rand::thread_rng().gen_range(DOWN_REQUEST_PAD_MIN..=DOWN_REQUEST_PAD_MAX)
}

fn random_up_chunk() -> usize {
    rand::thread_rng().gen_range(UP_CHUNK_MIN..=UP_CHUNK_MAX)
}

fn fill_down_request_padding(buf: &mut [u8], sid: [u8; SID_LEN]) {
    for (i, byte) in buf.iter_mut().enumerate() {
        *byte = sid[i % sid.len()] ^ (0x51u8.wrapping_add((i as u8).wrapping_mul(17)));
    }
}

fn is_dns_destination(addr: &str) -> bool {
    addr.ends_with(":53")
}

fn is_transient_down_error(err: &FragpocError) -> bool {
    match err {
        FragpocError::Io(e) => matches!(
            e.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ),
        _ => false,
    }
}

fn split_host_port(addr: &str) -> Option<(String, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, port_str) = rest.split_once("]:")?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_owned(), port));
    }
    let (host, port_str) = addr.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    Some((host.to_owned(), port))
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
