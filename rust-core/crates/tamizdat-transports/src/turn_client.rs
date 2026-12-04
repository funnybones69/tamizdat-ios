//! Pure-Rust RFC 5389 / RFC 5766 STUN/TURN allocation client supporting UDP,
//! TCP, and TLS (TURNS) transports, long-term credentials (MD5 + HMAC-SHA1),
//! CreatePermission, ChannelBind, Send/Data Indications, ChannelData, and
//! Binding keepalives.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use parking_lot::Mutex;
use rand::RngCore;
use sha1::Sha1;
use tamizdat_core::traits::{AsyncPacketConn, AsyncStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Notify};

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_HEADER_LEN: usize = 20;

// STUN/TURN message types.
pub const MSG_BINDING_REQUEST: u16 = 0x0001;
pub const MSG_BINDING_SUCCESS: u16 = 0x0101;
pub const MSG_ALLOCATE_REQUEST: u16 = 0x0003;
pub const MSG_ALLOCATE_SUCCESS: u16 = 0x0103;
pub const MSG_ALLOCATE_ERROR: u16 = 0x0113;
pub const MSG_REFRESH_REQUEST: u16 = 0x0004;
pub const MSG_REFRESH_SUCCESS: u16 = 0x0104;
pub const MSG_SEND_INDICATION: u16 = 0x0016;
pub const MSG_DATA_INDICATION: u16 = 0x0017;
pub const MSG_CREATE_PERMISSION_REQUEST: u16 = 0x0008;
pub const MSG_CREATE_PERMISSION_SUCCESS: u16 = 0x0108;
pub const MSG_CREATE_PERMISSION_ERROR: u16 = 0x0118;
pub const MSG_CHANNEL_BIND_REQUEST: u16 = 0x0009;
pub const MSG_CHANNEL_BIND_SUCCESS: u16 = 0x0109;
pub const MSG_CHANNEL_BIND_ERROR: u16 = 0x0119;

// STUN/TURN attribute types.
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
pub const ATTR_LIFETIME: u16 = 0x000D;
pub const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
pub const ATTR_DATA: u16 = 0x0013;
pub const ATTR_REALM: u16 = 0x0014;
pub const ATTR_NONCE: u16 = 0x0015;
pub const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
pub const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_FINGERPRINT: u16 = 0x8028;

const REQUESTED_TRANSPORT_UDP: [u8; 4] = [17, 0, 0, 0];
const CHANNEL_NUM_MIN: u16 = 0x4000;
const CHANNEL_NUM_MAX: u16 = 0x7FFF;

#[derive(Debug, Clone)]
pub struct StunMessage {
    pub msg_type: u16,
    pub tx_id: [u8; 12],
    pub attrs: Vec<(u16, Vec<u8>)>,
}

impl StunMessage {
    pub fn new(msg_type: u16) -> Self {
        let mut tx_id = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut tx_id);
        Self {
            msg_type,
            tx_id,
            attrs: Vec::new(),
        }
    }

    pub fn add_attr(&mut self, typ: u16, val: Vec<u8>) {
        self.attrs.push((typ, val));
    }

    pub fn get_attr(&self, typ: u16) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, v)| v.as_slice())
    }

    pub fn error_code(&self) -> Option<(u16, String)> {
        let raw = self.get_attr(ATTR_ERROR_CODE)?;
        if raw.len() < 4 {
            return None;
        }
        let class = u16::from(raw[2] & 0x07);
        let number = u16::from(raw[3]);
        let code = class * 100 + number;
        let reason = String::from_utf8_lossy(&raw[4..]).into_owned();
        Some((code, reason))
    }

    pub fn xor_addr(&self, typ: u16) -> Option<SocketAddr> {
        decode_xor_addr(self.get_attr(typ)?, &self.tx_id)
    }

    pub fn encode(&self, integrity_key: Option<&[u8; 16]>) -> Vec<u8> {
        let mut body = Vec::new();
        for (typ, val) in &self.attrs {
            append_attr(&mut body, *typ, val);
        }

        let mut msg = Vec::with_capacity(STUN_HEADER_LEN + body.len() + 32);
        msg.extend_from_slice(&self.msg_type.to_be_bytes());
        let len_with_mi = if integrity_key.is_some() {
            body.len() + 24
        } else {
            body.len()
        };
        msg.extend_from_slice(&(len_with_mi as u16).to_be_bytes());
        msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        msg.extend_from_slice(&self.tx_id);
        msg.extend_from_slice(&body);

        if let Some(key) = integrity_key {
            let mut mac = <Hmac<Sha1> as hmac::Mac>::new_from_slice(key).expect("hmac key");
            mac.update(&msg);
            let digest = mac.finalize().into_bytes();
            append_attr(&mut msg, ATTR_MESSAGE_INTEGRITY, &digest);
        }

        // Append RFC 5389 FINGERPRINT.
        let total_body_len = (msg.len() - STUN_HEADER_LEN) + 8;
        msg[2..4].copy_from_slice(&(total_body_len as u16).to_be_bytes());
        let crc = crc32fast::hash(&msg) ^ 0x5354_554e;
        append_attr(&mut msg, ATTR_FINGERPRINT, &crc.to_be_bytes());
        msg
    }

    pub fn decode(raw: &[u8]) -> io::Result<Self> {
        if raw.len() < STUN_HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short stun header",
            ));
        }
        let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
        let body_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        let cookie = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if cookie != STUN_MAGIC_COOKIE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad stun magic cookie",
            ));
        }
        if raw.len() < STUN_HEADER_LEN + body_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated stun body",
            ));
        }
        let mut tx_id = [0u8; 12];
        tx_id.copy_from_slice(&raw[8..20]);

        let mut attrs = Vec::new();
        let mut pos = STUN_HEADER_LEN;
        let end = STUN_HEADER_LEN + body_len;
        while pos + 4 <= end {
            let typ = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
            let len = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
            pos += 4;
            if pos + len > end {
                break;
            }
            attrs.push((typ, raw[pos..pos + len].to_vec()));
            let padded = (len + 3) & !3;
            pos = pos.saturating_add(padded);
        }
        Ok(Self {
            msg_type,
            tx_id,
            attrs,
        })
    }
}

fn append_attr(buf: &mut Vec<u8>, typ: u16, val: &[u8]) {
    buf.extend_from_slice(&typ.to_be_bytes());
    buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
    buf.extend_from_slice(val);
    let pad = (4 - (val.len() % 4)) % 4;
    buf.resize(buf.len() + pad, 0);
}

pub fn encode_xor_addr(addr: SocketAddr, tx_id: &[u8; 12]) -> Vec<u8> {
    let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match addr.ip() {
        IpAddr::V4(ip4) => {
            let mut out = Vec::with_capacity(8);
            out.push(0);
            out.push(0x01);
            out.extend_from_slice(&xport.to_be_bytes());
            let ip_u32 = u32::from_be_bytes(ip4.octets()) ^ STUN_MAGIC_COOKIE;
            out.extend_from_slice(&ip_u32.to_be_bytes());
            out
        }
        IpAddr::V6(ip6) => {
            let mut out = Vec::with_capacity(20);
            out.push(0);
            out.push(0x02);
            out.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(tx_id);
            let octets = ip6.octets();
            for i in 0..16 {
                out.push(octets[i] ^ mask[i]);
            }
            out
        }
    }
}

pub fn decode_xor_addr(raw: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if raw.len() < 8 {
        return None;
    }
    let family = raw[1];
    let xport = u16::from_be_bytes([raw[2], raw[3]]);
    let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match family {
        0x01 if raw.len() >= 8 => {
            let xip = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let ip = Ipv4Addr::from(xip ^ STUN_MAGIC_COOKIE);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 if raw.len() >= 20 => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(tx_id);
            let mut ip_bytes = [0u8; 16];
            for i in 0..16 {
                ip_bytes[i] = raw[4 + i] ^ mask[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_bytes)), port))
        }
        _ => None,
    }
}

pub fn derive_long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(username.as_bytes());
    h.update(b":");
    h.update(realm.as_bytes());
    h.update(b":");
    h.update(password.as_bytes());
    h.finalize().into()
}

pub fn encode_channel_data(channel: u16, payload: &[u8], tcp_pad: bool) -> Vec<u8> {
    let pad = if tcp_pad {
        (4 - (payload.len() % 4)) % 4
    } else {
        0
    };
    let mut out = Vec::with_capacity(4 + payload.len() + pad);
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len() + pad, 0);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnTransport {
    Udp,
    Tcp,
    Tls,
}

#[derive(Debug, Clone)]
pub struct TurnClientConfig {
    pub server_addr: String,
    pub username: String,
    pub password: String,
    pub transport: TurnTransport,
    pub timeout: Duration,
}

impl Default for TurnClientConfig {
    fn default() -> Self {
        Self {
            server_addr: String::new(),
            username: String::new(),
            password: String::new(),
            transport: TurnTransport::Tcp,
            timeout: Duration::from_secs(10),
        }
    }
}

struct TurnClientInner {
    username: String,
    password: String,
    is_stream: bool,
    timeout: Duration,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    pending: Mutex<HashMap<[u8; 12], oneshot::Sender<StunMessage>>>,
    realm: Mutex<String>,
    nonce: Mutex<String>,
    integrity_key: Mutex<Option<[u8; 16]>>,
    relayed_addr: Mutex<Option<SocketAddr>>,
    peer_to_chan: Mutex<HashMap<SocketAddr, u16>>,
    chan_to_peer: Mutex<HashMap<u16, SocketAddr>>,
    next_channel: AtomicU16,
    inbound_rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    closed: AtomicBool,
    close_notify: Notify,
}

pub struct TurnClient {
    inner: Arc<TurnClientInner>,
}

impl TurnClient {
    pub async fn connect(cfg: TurnClientConfig) -> io::Result<Arc<Self>> {
        let timeout = if cfg.timeout.is_zero() {
            Duration::from_secs(10)
        } else {
            cfg.timeout
        };
        match cfg.transport {
            TurnTransport::Udp => {
                let target: SocketAddr = tokio::net::lookup_host(&cfg.server_addr)
                    .await?
                    .next()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "resolve TURN UDP addr failed")
                    })?;
                let bind_addr: SocketAddr = if target.is_ipv6() {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };
                let sock = UdpSocket::bind(bind_addr).await?;
                sock.connect(target).await?;
                Self::from_udp(Arc::new(sock), cfg.username, cfg.password, timeout)
            }
            TurnTransport::Tcp => {
                let tcp = tokio::time::timeout(timeout, TcpStream::connect(&cfg.server_addr))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN TCP timeout"))??;
                let _ = tcp.set_nodelay(true);
                Self::from_stream(Box::new(tcp), cfg.username, cfg.password, timeout)
            }
            TurnTransport::Tls => {
                let tcp = tokio::time::timeout(timeout, TcpStream::connect(&cfg.server_addr))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN TLS timeout"))??;
                let _ = tcp.set_nodelay(true);
                let host = cfg
                    .server_addr
                    .rsplit_once(':')
                    .map(|(h, _)| h.trim_matches(&['[', ']'][..]))
                    .unwrap_or(&cfg.server_addr)
                    .to_owned();
                let tls_stream = wrap_tls_client(tcp, &host, timeout).await?;
                Self::from_stream(Box::new(tls_stream), cfg.username, cfg.password, timeout)
            }
        }
    }

    pub fn from_udp(
        sock: Arc<UdpSocket>,
        username: String,
        password: String,
        timeout: Duration,
    ) -> io::Result<Arc<Self>> {
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);
        let (in_tx, in_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(512);

        let inner = Arc::new(TurnClientInner {
            username,
            password,
            is_stream: false,
            timeout,
            outbound_tx: out_tx,
            pending: Mutex::new(HashMap::new()),
            realm: Mutex::new(String::new()),
            nonce: Mutex::new(String::new()),
            integrity_key: Mutex::new(None),
            relayed_addr: Mutex::new(None),
            peer_to_chan: Mutex::new(HashMap::new()),
            chan_to_peer: Mutex::new(HashMap::new()),
            next_channel: AtomicU16::new(CHANNEL_NUM_MIN),
            inbound_rx: tokio::sync::Mutex::new(in_rx),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
        });

        let sock_w = Arc::clone(&sock);
        let inner_w = Arc::clone(&inner);
        tokio::spawn(async move {
            while let Some(pkt) = out_rx.recv().await {
                if sock_w.send(&pkt).await.is_err() {
                    break;
                }
            }
            inner_w.mark_closed();
        });

        let inner_r = Arc::clone(&inner);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match sock.recv(&mut buf).await {
                    Ok(n) if n > 0 => {
                        inner_r.dispatch_packet(&buf[..n], &in_tx).await;
                    }
                    _ => break,
                }
            }
            inner_r.mark_closed();
        });

        Ok(Arc::new(Self { inner }))
    }

    pub fn from_stream(
        stream: Box<dyn AsyncStream>,
        username: String,
        password: String,
        timeout: Duration,
    ) -> io::Result<Arc<Self>> {
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);
        let (in_tx, in_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(512);

        let inner = Arc::new(TurnClientInner {
            username,
            password,
            is_stream: true,
            timeout,
            outbound_tx: out_tx,
            pending: Mutex::new(HashMap::new()),
            realm: Mutex::new(String::new()),
            nonce: Mutex::new(String::new()),
            integrity_key: Mutex::new(None),
            relayed_addr: Mutex::new(None),
            peer_to_chan: Mutex::new(HashMap::new()),
            chan_to_peer: Mutex::new(HashMap::new()),
            next_channel: AtomicU16::new(CHANNEL_NUM_MIN),
            inbound_rx: tokio::sync::Mutex::new(in_rx),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
        });

        let (mut reader, mut writer) = tokio::io::split(stream);
        let inner_w = Arc::clone(&inner);
        tokio::spawn(async move {
            while let Some(pkt) = out_rx.recv().await {
                if writer.write_all(&pkt).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
            inner_w.mark_closed();
        });

        let inner_r = Arc::clone(&inner);
        tokio::spawn(async move {
            let mut hdr4 = [0u8; 4];
            loop {
                if reader.read_exact(&mut hdr4).await.is_err() {
                    break;
                }
                let first2 = u16::from_be_bytes([hdr4[0], hdr4[1]]);
                let body_len = u16::from_be_bytes([hdr4[2], hdr4[3]]) as usize;
                if (CHANNEL_NUM_MIN..=CHANNEL_NUM_MAX).contains(&first2) {
                    let padded = (body_len + 3) & !3;
                    let mut payload = vec![0u8; padded];
                    if padded > 0 && reader.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    payload.truncate(body_len);
                    let peer = inner_r.chan_to_peer.lock().get(&first2).copied();
                    if let Some(addr) = peer {
                        let _ = in_tx.try_send((payload, addr));
                    }
                } else {
                    // STUN message: 16 remaining header bytes + body_len.
                    let mut rest = vec![0u8; 16 + body_len];
                    if reader.read_exact(&mut rest).await.is_err() {
                        break;
                    }
                    let mut full = Vec::with_capacity(STUN_HEADER_LEN + body_len);
                    full.extend_from_slice(&hdr4);
                    full.extend_from_slice(&rest);
                    inner_r.dispatch_packet(&full, &in_tx).await;
                }
            }
            inner_r.mark_closed();
        });

        Ok(Arc::new(Self { inner }))
    }

    /// Perform RFC 5766 Allocate (handling 401/438 digest challenge automatically).
    pub async fn allocate(&self) -> io::Result<SocketAddr> {
        let mut req = StunMessage::new(MSG_ALLOCATE_REQUEST);
        req.add_attr(ATTR_REQUESTED_TRANSPORT, REQUESTED_TRANSPORT_UDP.to_vec());
        let resp = self.inner.transact(req, false).await?;

        let final_resp = if resp.msg_type == MSG_ALLOCATE_ERROR {
            if let Some((code, reason)) = resp.error_code() {
                if code == 401 || code == 438 {
                    self.inner.update_auth_from_error(&resp)?;
                    let mut auth_req = StunMessage::new(MSG_ALLOCATE_REQUEST);
                    auth_req.add_attr(ATTR_REQUESTED_TRANSPORT, REQUESTED_TRANSPORT_UDP.to_vec());
                    self.inner.attach_auth_attrs(&mut auth_req);
                    self.inner.transact(auth_req, true).await?
                } else {
                    return Err(io::Error::other(format!(
                        "TURN Allocate error {code}: {reason}"
                    )));
                }
            } else {
                return Err(io::Error::other("TURN Allocate error"));
            }
        } else {
            resp
        };

        if final_resp.msg_type == MSG_ALLOCATE_ERROR {
            if let Some((code, reason)) = final_resp.error_code() {
                return Err(io::Error::other(format!(
                    "TURN Allocate error {code}: {reason}"
                )));
            }
            return Err(io::Error::other("TURN Allocate rejected"));
        }
        let relayed = final_resp
            .xor_addr(ATTR_XOR_RELAYED_ADDRESS)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing XOR-RELAYED-ADDRESS")
            })?;
        *self.inner.relayed_addr.lock() = Some(relayed);
        Ok(relayed)
    }

    pub async fn create_permission(&self, peer: SocketAddr) -> io::Result<()> {
        let mut req = StunMessage::new(MSG_CREATE_PERMISSION_REQUEST);
        let xor_peer = encode_xor_addr(peer, &req.tx_id);
        req.add_attr(ATTR_XOR_PEER_ADDRESS, xor_peer);
        self.inner.attach_auth_attrs(&mut req);
        let resp = self.inner.transact(req, true).await?;
        if resp.msg_type == MSG_CREATE_PERMISSION_ERROR {
            if let Some((code, reason)) = resp.error_code() {
                return Err(io::Error::other(format!(
                    "TURN CreatePermission error {code}: {reason}"
                )));
            }
            return Err(io::Error::other("TURN CreatePermission error"));
        }
        Ok(())
    }

    pub async fn bind_channel(&self, peer: SocketAddr) -> io::Result<u16> {
        if let Some(&ch) = self.inner.peer_to_chan.lock().get(&peer) {
            return Ok(ch);
        }
        let ch = self.inner.next_channel.fetch_add(1, Ordering::Relaxed);
        if ch > CHANNEL_NUM_MAX {
            return Err(io::Error::other("TURN channel numbers exhausted"));
        }
        let mut req = StunMessage::new(MSG_CHANNEL_BIND_REQUEST);
        let mut ch_attr = [0u8; 4];
        ch_attr[..2].copy_from_slice(&ch.to_be_bytes());
        req.add_attr(ATTR_CHANNEL_NUMBER, ch_attr.to_vec());
        let xor_peer = encode_xor_addr(peer, &req.tx_id);
        req.add_attr(ATTR_XOR_PEER_ADDRESS, xor_peer);
        self.inner.attach_auth_attrs(&mut req);

        let resp = self.inner.transact(req, true).await?;
        if resp.msg_type == MSG_CHANNEL_BIND_ERROR {
            if let Some((code, reason)) = resp.error_code() {
                return Err(io::Error::other(format!(
                    "TURN ChannelBind error {code}: {reason}"
                )));
            }
            return Err(io::Error::other("TURN ChannelBind error"));
        }
        self.inner.peer_to_chan.lock().insert(peer, ch);
        self.inner.chan_to_peer.lock().insert(ch, peer);
        Ok(ch)
    }

    pub async fn send_binding_request(&self) -> io::Result<Option<SocketAddr>> {
        let req = StunMessage::new(MSG_BINDING_REQUEST);
        let resp = self.inner.transact(req, false).await?;
        Ok(resp.xor_addr(ATTR_XOR_MAPPED_ADDRESS))
    }

    pub async fn refresh(&self, lifetime_secs: u32) -> io::Result<()> {
        let mut req = StunMessage::new(MSG_REFRESH_REQUEST);
        req.add_attr(ATTR_LIFETIME, lifetime_secs.to_be_bytes().to_vec());
        self.inner.attach_auth_attrs(&mut req);
        let _ = self.inner.transact(req, true).await?;
        Ok(())
    }

    pub fn relay_conn(self: &Arc<Self>) -> TurnRelayConn {
        TurnRelayConn {
            client: Arc::clone(self),
        }
    }

    pub fn relayed_addr(&self) -> Option<SocketAddr> {
        *self.inner.relayed_addr.lock()
    }

    pub fn close(&self) {
        self.inner.mark_closed();
    }
}

impl TurnClientInner {
    fn mark_closed(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.pending.lock().clear();
        self.close_notify.notify_waiters();
    }

    fn update_auth_from_error(&self, resp: &StunMessage) -> io::Result<()> {
        let realm = resp
            .get_attr(ATTR_REALM)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing REALM attribute"))?;
        let nonce = resp
            .get_attr(ATTR_NONCE)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing NONCE attribute"))?;
        let key = derive_long_term_key(&self.username, &realm, &self.password);
        *self.realm.lock() = realm;
        *self.nonce.lock() = nonce;
        *self.integrity_key.lock() = Some(key);
        Ok(())
    }

    fn attach_auth_attrs(&self, msg: &mut StunMessage) {
        let realm = self.realm.lock().clone();
        let nonce = self.nonce.lock().clone();
        if !self.username.is_empty() {
            msg.add_attr(ATTR_USERNAME, self.username.as_bytes().to_vec());
        }
        if !realm.is_empty() {
            msg.add_attr(ATTR_REALM, realm.into_bytes());
        }
        if !nonce.is_empty() {
            msg.add_attr(ATTR_NONCE, nonce.into_bytes());
        }
    }

    async fn transact(&self, msg: StunMessage, authenticated: bool) -> io::Result<StunMessage> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TURN client closed",
            ));
        }
        let tx_id = msg.tx_id;
        let key = if authenticated {
            *self.integrity_key.lock()
        } else {
            None
        };
        let wire = msg.encode(key.as_ref());

        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(tx_id, tx);

        if self.outbound_tx.send(wire).await.is_err() {
            self.pending.lock().remove(&tx_id);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TURN send failed",
            ));
        }

        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TURN channel closed",
            )),
            Err(_) => {
                self.pending.lock().remove(&tx_id);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TURN transaction timeout",
                ))
            }
        }
    }

    async fn dispatch_packet(&self, raw: &[u8], in_tx: &mpsc::Sender<(Vec<u8>, SocketAddr)>) {
        if raw.len() >= 4 {
            let first2 = u16::from_be_bytes([raw[0], raw[1]]);
            if (CHANNEL_NUM_MIN..=CHANNEL_NUM_MAX).contains(&first2) {
                let len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
                if raw.len() >= 4 + len {
                    let peer = self.chan_to_peer.lock().get(&first2).copied();
                    if let Some(addr) = peer {
                        let _ = in_tx.try_send((raw[4..4 + len].to_vec(), addr));
                    }
                }
                return;
            }
        }

        let Ok(msg) = StunMessage::decode(raw) else {
            return;
        };
        if msg.msg_type == MSG_DATA_INDICATION {
            if let (Some(peer), Some(data)) =
                (msg.xor_addr(ATTR_XOR_PEER_ADDRESS), msg.get_attr(ATTR_DATA))
            {
                let _ = in_tx.try_send((data.to_vec(), peer));
            }
            return;
        }
        let waiter = self.pending.lock().remove(&msg.tx_id);
        if let Some(tx) = waiter {
            let _ = tx.send(msg);
        }
    }
}

/// Relay packet connection returned by [`TurnClient::relay_conn`].
#[derive(Clone)]
pub struct TurnRelayConn {
    client: Arc<TurnClient>,
}

impl TurnRelayConn {
    pub async fn ensure_peer(&self, peer: SocketAddr) -> io::Result<Option<u16>> {
        if let Some(&ch) = self.client.inner.peer_to_chan.lock().get(&peer) {
            return Ok(Some(ch));
        }
        if let Ok(ch) = self.client.bind_channel(peer).await {
            return Ok(Some(ch));
        }
        self.client.create_permission(peer).await?;
        Ok(None)
    }

    pub async fn send_datagram(&self, payload: &[u8], peer: SocketAddr) -> io::Result<usize> {
        let existing = self.client.inner.peer_to_chan.lock().get(&peer).copied();
        let ch = match existing {
            Some(c) => Some(c),
            None => self.ensure_peer(peer).await?,
        };
        let wire = if let Some(channel) = ch {
            encode_channel_data(channel, payload, self.client.inner.is_stream)
        } else {
            let mut ind = StunMessage::new(MSG_SEND_INDICATION);
            let xor_peer = encode_xor_addr(peer, &ind.tx_id);
            ind.add_attr(ATTR_XOR_PEER_ADDRESS, xor_peer);
            ind.add_attr(ATTR_DATA, payload.to_vec());
            ind.encode(None)
        };
        self.client
            .inner
            .outbound_tx
            .send(wire)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TURN relay closed"))?;
        Ok(payload.len())
    }
}

#[async_trait]
impl AsyncPacketConn for TurnRelayConn {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.client.inner.inbound_rx.lock().await;
        let (pkt, addr) = rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "TURN relay closed"))?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok((n, addr))
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.send_datagram(buf, target).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.client
            .relayed_addr()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "TURN not allocated"))
    }

    async fn close(&self) -> io::Result<()> {
        self.client.close();
        Ok(())
    }
}

async fn wrap_tls_client(
    tcp: TcpStream,
    host: &str,
    timeout: Duration,
) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    use rustls_pki_types::ServerName;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?;
    // Use empty/system roots if available; accept standard certs.
    let cfg = native.with_root_certificates(roots).with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let sni = ServerName::try_from(host.to_owned())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    tokio::time::timeout(timeout, connector.connect(sni, tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN TLS handshake timeout"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_xor_addr_and_message_roundtrip() {
        let mut msg = StunMessage::new(MSG_ALLOCATE_REQUEST);
        let addr: SocketAddr = "193.203.43.11:19302".parse().unwrap();
        let xor = encode_xor_addr(addr, &msg.tx_id);
        msg.add_attr(ATTR_XOR_PEER_ADDRESS, xor);
        msg.add_attr(ATTR_REQUESTED_TRANSPORT, REQUESTED_TRANSPORT_UDP.to_vec());

        let key = derive_long_term_key("alice", "vk.com", "secret");
        let wire = msg.encode(Some(&key));
        let decoded = StunMessage::decode(&wire).unwrap();
        assert_eq!(decoded.msg_type, MSG_ALLOCATE_REQUEST);
        assert_eq!(decoded.tx_id, msg.tx_id);
        assert_eq!(decoded.xor_addr(ATTR_XOR_PEER_ADDRESS), Some(addr));
        assert!(decoded.get_attr(ATTR_MESSAGE_INTEGRITY).is_some());
        assert!(decoded.get_attr(ATTR_FINGERPRINT).is_some());
    }

    #[test]
    fn channel_data_padding() {
        let wire = encode_channel_data(0x4000, b"abc", true);
        assert_eq!(wire.len(), 8); // 4 header + 3 payload + 1 pad
        assert_eq!(&wire[..4], &[0x40, 0x00, 0x00, 0x03]);
        assert_eq!(&wire[4..7], b"abc");
        let udp_wire = encode_channel_data(0x4000, b"abc", false);
        assert_eq!(udp_wire.len(), 7);
    }
}
