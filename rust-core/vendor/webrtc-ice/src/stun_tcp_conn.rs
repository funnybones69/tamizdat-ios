//! RFC 5766 §2.5 / RFC 4571 STUN & ChannelData framing adapter over TCP and TLS
//! (`tokio::net::TcpStream` / `tokio_rustls::client::TlsStream<TcpStream>`)
//! implementing `webrtc_util::Conn` so `turn::client::Client` works natively over
//! `turn:...:443?transport=tcp` and `turns:...:443?transport=tcp`.

use std::any::Any;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{watch, Mutex};
use tokio_rustls::TlsConnector;
use util::Conn;

const STUN_HEADER_LEN: usize = 20;
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const MAX_FRAMED_PACKET: usize = 65_540;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

static CRYPTO_INIT: Once = Once::new();
static TLS_CLIENT_CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

fn tls_client_config() -> Arc<rustls::ClientConfig> {
    TLS_CLIENT_CFG
        .get_or_init(|| {
            CRYPTO_INIT.call_once(|| {
                let _ = rustls::crypto::ring::default_provider().install_default();
            });
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut cfg = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            cfg.alpn_protocols = Vec::new();
            Arc::new(cfg)
        })
        .clone()
}

struct ReaderState<S> {
    half: ReadHalf<S>,
    buf: Vec<u8>,
}

/// Datagram-oriented `util::Conn` framing STUN messages and RFC 5766 ChannelData
/// packets over any stream transport (`TcpStream`, `TlsStream`, or `tokio::io::DuplexStream`).
pub struct StunTcpConn<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    reader: Mutex<ReaderState<S>>,
    writer: Mutex<WriteHalf<S>>,
    local: SocketAddr,
    remote: SocketAddr,
    closed: AtomicBool,
    close_tx: watch::Sender<bool>,
    close_rx: watch::Receiver<bool>,
}

impl<S> StunTcpConn<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    pub fn new(stream: S, local: SocketAddr, remote: SocketAddr) -> Self {
        let (r, w) = tokio::io::split(stream);
        let (close_tx, close_rx) = watch::channel(false);
        Self {
            reader: Mutex::new(ReaderState {
                half: r,
                buf: Vec::with_capacity(4096),
            }),
            writer: Mutex::new(w),
            local,
            remote,
            closed: AtomicBool::new(false),
            close_tx,
            close_rx,
        }
    }
}

/// Returns the wire frame length on a TCP/TLS stream for a single outgoing
/// STUN or ChannelData packet (ChannelData is padded to a 4-byte boundary per RFC 5766 §11.5).
pub fn padded_wire_len(pkt: &[u8]) -> usize {
    if pkt.len() >= 4 && (pkt[0] & 0xC0) == 0x40 {
        (pkt.len() + 3) & !3
    } else {
        pkt.len()
    }
}

/// Attempts to parse and consume one complete STUN or ChannelData frame from `acc`.
/// Leaves `acc` untouched when more bytes are required so caller reads remain 100% cancel-safe.
fn try_extract_frame(acc: &mut Vec<u8>, out: &mut [u8]) -> io::Result<Option<usize>> {
    if acc.len() < 4 {
        return Ok(None);
    }
    let top_bits = acc[0] & 0xC0;
    if top_bits == 0x40 {
        // RFC 5766 ChannelData (channel number 0x4000..=0x7FFF)
        let body_len = u16::from_be_bytes([acc[2], acc[3]]) as usize;
        let total = 4 + body_len;
        let pad = (4 - (total % 4)) % 4;
        let wire_total = total + pad;
        if total > MAX_FRAMED_PACKET || total > out.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "TURN TCP ChannelData frame ({total} bytes) exceeds buffer ({})",
                    out.len()
                ),
            ));
        }
        if acc.len() < wire_total {
            return Ok(None);
        }
        out[..total].copy_from_slice(&acc[..total]);
        acc.drain(..wire_total);
        Ok(Some(total))
    } else if top_bits == 0x00 {
        // RFC 5389 STUN message (20-byte header + 4-byte aligned body length)
        if acc.len() < STUN_HEADER_LEN {
            return Ok(None);
        }
        if acc[4..8] != STUN_MAGIC_COOKIE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TURN TCP stream desync: bad STUN magic cookie",
            ));
        }
        let body_len = u16::from_be_bytes([acc[2], acc[3]]) as usize;
        if body_len % 4 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("TURN TCP STUN body length {body_len} is not 4-byte aligned"),
            ));
        }
        let total = STUN_HEADER_LEN + body_len;
        if total > MAX_FRAMED_PACKET || total > out.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "TURN TCP STUN frame ({total} bytes) exceeds buffer ({})",
                    out.len()
                ),
            ));
        }
        if acc.len() < total {
            return Ok(None);
        }
        out[..total].copy_from_slice(&acc[..total]);
        acc.drain(..total);
        Ok(Some(total))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("TURN TCP invalid leading byte 0x{:02x}", acc[0]),
        ))
    }
}

async fn read_one_frame<S: AsyncRead + Unpin>(
    state: &mut ReaderState<S>,
    close_rx: &mut watch::Receiver<bool>,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(n) = try_extract_frame(&mut state.buf, buf)? {
            return Ok(n);
        }
        if *close_rx.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TURN TCP conn closed",
            ));
        }
        let read_n = tokio::select! {
            biased;
            res = close_rx.changed() => {
                if res.is_err() || *close_rx.borrow() {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TURN TCP conn closed",
                    ));
                }
                continue;
            }
            res = state.half.read(&mut tmp) => res?,
        };
        if read_n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TURN TCP peer closed",
            ));
        }
        state.buf.extend_from_slice(&tmp[..read_n]);
    }
}

#[async_trait]
impl<S> Conn for StunTcpConn<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    async fn connect(&self, _addr: SocketAddr) -> util::Result<()> {
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> util::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TURN TCP conn closed").into());
        }
        let mut close_rx = self.close_rx.clone();
        let mut state = tokio::select! {
            biased;
            res = close_rx.changed() => {
                if res.is_err() || *close_rx.borrow() {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TURN TCP conn closed").into());
                }
                self.reader.lock().await
            }
            guard = self.reader.lock() => guard,
        };
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TURN TCP conn closed").into());
        }
        read_one_frame(&mut state, &mut close_rx, buf)
            .await
            .map_err(Into::into)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> util::Result<(usize, SocketAddr)> {
        let n = self.recv(buf).await?;
        Ok((n, self.remote))
    }

    async fn send(&self, buf: &[u8]) -> util::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TURN TCP conn closed").into());
        }
        let wire_len = padded_wire_len(buf);
        let pad = wire_len - buf.len();
        let mut w = self.writer.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TURN TCP conn closed").into());
        }
        let write_fut = async {
            if pad == 0 {
                w.write_all(buf).await?;
            } else {
                let mut framed = Vec::with_capacity(wire_len);
                framed.extend_from_slice(buf);
                framed.resize(wire_len, 0u8);
                w.write_all(&framed).await?;
            }
            w.flush().await
        };
        tokio::time::timeout(WRITE_TIMEOUT, write_fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN TCP write timeout"))??;
        Ok(buf.len())
    }

    async fn send_to(&self, buf: &[u8], _target: SocketAddr) -> util::Result<usize> {
        self.send(buf).await
    }

    fn local_addr(&self) -> util::Result<SocketAddr> {
        Ok(self.local)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.remote)
    }

    async fn close(&self) -> util::Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.close_tx.send(true);
            let _ = tokio::time::timeout(CLOSE_SHUTDOWN_TIMEOUT, async {
                let mut w = self.writer.lock().await;
                let _ = w.shutdown().await;
            })
            .await;
        }
        Ok(())
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

/// Dials a plain TCP TURN connection (`turn:host:port?transport=tcp`).
pub async fn dial_turn_tcp(
    remote: SocketAddr,
    timeout: Duration,
) -> io::Result<Arc<dyn Conn + Send + Sync>> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect(remote))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN TCP connect timeout"))??;
    let _ = stream.set_nodelay(true);
    let local = stream.local_addr()?;
    Ok(Arc::new(StunTcpConn::new(stream, local, remote)))
}

/// Dials a TLS-over-TCP TURNS connection (`turns:host:port?transport=tcp`) with SNI = `sni_host`.
pub async fn dial_turn_tls(
    remote: SocketAddr,
    sni_host: &str,
    timeout: Duration,
) -> io::Result<Arc<dyn Conn + Send + Sync>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(remote))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURNS TCP connect timeout"))??;
    let _ = tcp.set_nodelay(true);
    let local = tcp.local_addr()?;

    let server_name = ServerName::try_from(sni_host.to_owned())
        .or_else(|_| ServerName::try_from(remote.ip().to_string()))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid TURNS SNI: {e}")))?;

    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TURNS TLS handshake timeout",
        ));
    }
    let connector = TlsConnector::from(tls_client_config());
    let tls = tokio::time::timeout(rem, connector.connect(server_name, tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURNS TLS handshake timeout"))??;

    Ok(Arc::new(StunTcpConn::new(tls, local, remote)))
}
