//! Node inbound listeners (`http` CONNECT, `socks` SOCKS5 CONNECT, and
//! `samizdat` server hook).
//!
//! Direct Rust port of Go `node/inbound*.go`.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::node::config::{HttpSettings, SamizdatServerSettings, SocksSettings};
use crate::node::dispatcher::InboundDispatcher;
use crate::node::rules::{Request, NETWORK_TCP};
use crate::node::uri::split_host_port;

/// Inbound listener interface (`node.Inbound`).
#[async_trait]
pub trait Inbound: Send + Sync {
    fn tag(&self) -> &str;
    /// Actual bound local address once listening (useful for ephemeral `:0` tests).
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    async fn start(
        &self,
        dispatcher: Arc<dyn InboundDispatcher>,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<()>;
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// HttpInbound (HTTP/1.1 CONNECT)
// ============================================================================

/// HTTP/1.1 CONNECT proxy inbound with optional Basic Proxy-Authorization.
pub struct HttpInbound {
    tag: String,
    listen: String,
    username: String,
    password: String,
    bound_addr: Mutex<Option<SocketAddr>>,
}

impl HttpInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        settings: &serde_json::Value,
    ) -> io::Result<Self> {
        let tag = tag.into();
        let listen = listen.into();
        let s: HttpSettings = if settings.is_null() {
            HttpSettings::default()
        } else {
            serde_json::from_value(settings.clone()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("http inbound {tag:?} settings: {e}"),
                )
            })?
        };
        if listen.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("http inbound {tag:?}: listen required"),
            ));
        }
        if s.username.is_empty() != s.password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("http inbound {tag:?}: username and password must be set together"),
            ));
        }
        Ok(Self {
            tag,
            listen,
            username: s.username,
            password: s.password,
            bound_addr: Mutex::new(None),
        })
    }

    fn check_auth(&self, headers: &[(String, String)]) -> bool {
        let Some((_, auth)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
        else {
            return false;
        };
        let Some(encoded) = auth.strip_prefix("Basic ") else {
            return false;
        };
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
            return false;
        };
        let Some(colon) = decoded.iter().position(|&b| b == b':') else {
            return false;
        };
        let user = &decoded[..colon];
        let pass = &decoded[colon + 1..];
        constant_time_eq(self.username.as_bytes(), user)
            && constant_time_eq(self.password.as_bytes(), pass)
    }

    async fn handle_conn(
        tag: String,
        username: String,
        password: String,
        mut stream: TcpStream,
        peer: SocketAddr,
        dispatcher: Arc<dyn InboundDispatcher>,
    ) {
        let _ = stream.set_nodelay(true);
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        let header_end = match tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok(pos);
                }
                if buf.len() > 16 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "http request headers too large",
                    ));
                }
            }
        })
        .await
        {
            Ok(Ok(pos)) => pos,
            _ => return,
        };

        let header_bytes = &buf[..header_end];
        let trailing = &buf[header_end + 4..];
        let Ok(header_text) = std::str::from_utf8(header_bytes) else {
            return;
        };
        let mut lines = header_text.split("\r\n");
        let Some(req_line) = lines.next() else {
            return;
        };
        let mut req_parts = req_line.split_whitespace();
        let Some(method) = req_parts.next() else {
            return;
        };
        let Some(target_uri) = req_parts.next() else {
            return;
        };

        let mut headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }

        if !username.is_empty() || !password.is_empty() {
            let helper = HttpInbound {
                tag: String::new(),
                listen: String::new(),
                username,
                password,
                bound_addr: Mutex::new(None),
            };
            if !helper.check_auth(&headers) {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                          Proxy-Authenticate: Basic realm=\"samizdat\"\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await;
                return;
            }
        }

        if !method.eq_ignore_ascii_case("CONNECT") {
            let _ = stream
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }

        let (host, port) = match split_host_port(target_uri) {
            Ok((h, p)) => (h, p),
            Err(_) => {
                if target_uri.contains(':') {
                    let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                    return;
                }
                (target_uri.to_string(), 443)
            }
        };

        let dreq = Request {
            network: NETWORK_TCP.to_string(),
            target_host: host.trim_end_matches('.').to_string(),
            target_port: port,
            source_ip: Some(peer.ip()),
            inbound_tag: tag,
            user: String::new(),
        };

        let Ok(Ok((mut tunnel, _))) =
            tokio::time::timeout(Duration::from_secs(20), dispatcher.dispatch(&dreq)).await
        else {
            let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            return;
        };

        if stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }

        if !trailing.is_empty() && tunnel.write_all(trailing).await.is_err() {
            return;
        }

        let _ = tokio::io::copy_bidirectional(&mut stream, &mut tunnel).await;
    }
}

#[async_trait]
impl Inbound for HttpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn InboundDispatcher>,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let listener = TcpListener::bind(&self.listen).await?;
        *self.bound_addr.lock() = listener.local_addr().ok();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, peer) = accepted?;
                    let tag = self.tag.clone();
                    let username = self.username.clone();
                    let password = self.password.clone();
                    let disp = Arc::clone(&dispatcher);
                    tokio::spawn(async move {
                        Self::handle_conn(tag, username, password, stream, peer, disp).await;
                    });
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
            }
        }
    }
}

// ============================================================================
// SocksInbound (RFC 1928 CONNECT + RFC 1929 multi-account USER/PASS)
// ============================================================================

/// SOCKS5 CONNECT inbound supporting NO AUTH (`0x00`) and multi-user RFC 1929
/// USER/PASS authentication (`0x02`) with authenticated user propagation.
pub struct SocksInbound {
    tag: String,
    listen: String,
    accounts: Arc<HashMap<String, String>>,
    bound_addr: Mutex<Option<SocketAddr>>,
}

impl SocksInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        settings: &serde_json::Value,
    ) -> io::Result<Self> {
        let tag = tag.into();
        let listen = listen.into();
        let s: SocksSettings = if settings.is_null() {
            SocksSettings::default()
        } else {
            serde_json::from_value(settings.clone()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("socks inbound {tag:?} settings: {e}"),
                )
            })?
        };
        if listen.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("socks inbound {tag:?}: listen required"),
            ));
        }
        if s.username.is_empty() != s.password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("socks inbound {tag:?}: legacy username and password must be set together"),
            ));
        }
        let mut accounts = HashMap::new();
        if !s.username.is_empty() {
            accounts.insert(s.username, s.password);
        }
        for (i, acc) in s.accounts.into_iter().enumerate() {
            if acc.username.is_empty() || acc.password.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "socks inbound {tag:?}: accounts[{i}] needs both username and password"
                    ),
                ));
            }
            if accounts.contains_key(&acc.username) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "socks inbound {tag:?}: duplicate account username {:?}",
                        acc.username
                    ),
                ));
            }
            accounts.insert(acc.username, acc.password);
        }
        Ok(Self {
            tag,
            listen,
            accounts: Arc::new(accounts),
            bound_addr: Mutex::new(None),
        })
    }

    async fn handle_conn(
        tag: String,
        accounts: Arc<HashMap<String, String>>,
        mut stream: TcpStream,
        peer: SocketAddr,
        dispatcher: Arc<dyn InboundDispatcher>,
    ) {
        let _ = stream.set_nodelay(true);
        let Ok(Ok((user, mut req))) = tokio::time::timeout(Duration::from_secs(10), async {
            let user = negotiate_socks5(&mut stream, &accounts).await?;
            let req = parse_socks5_request(&mut stream).await?;
            io::Result::Ok((user, req))
        })
        .await
        else {
            return;
        };

        req.source_ip = Some(peer.ip());
        req.inbound_tag = tag;
        req.user = user;

        let Ok(Ok((mut tunnel, _))) =
            tokio::time::timeout(Duration::from_secs(20), dispatcher.dispatch(&req)).await
        else {
            let _ = stream
                .write_all(&[0x05, 0x05, 0, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        };

        if stream
            .write_all(&[0x05, 0x00, 0, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            return;
        }

        let _ = tokio::io::copy_bidirectional(&mut stream, &mut tunnel).await;
    }
}

async fn negotiate_socks5(
    stream: &mut TcpStream,
    accounts: &HashMap<String, String>,
) -> io::Result<String> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not socks5"));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    stream.read_exact(&mut methods).await?;

    let want = if accounts.is_empty() { 0x00 } else { 0x02 };
    if !methods.contains(&want) {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no acceptable method",
        ));
    }
    stream.write_all(&[0x05, want]).await?;
    if want != 0x02 {
        return Ok(String::new());
    }

    // RFC 1929 USER/PASS subnegotiation
    let mut ver = [0u8; 2];
    stream.read_exact(&mut ver).await?;
    if ver[0] != 0x01 {
        let _ = stream.write_all(&[0x01, 0x01]).await;
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad auth ver"));
    }
    let mut uname = vec![0u8; ver[1] as usize];
    stream.read_exact(&mut uname).await?;
    let mut plen = [0u8; 1];
    stream.read_exact(&mut plen).await?;
    let mut pword = vec![0u8; plen[0] as usize];
    stream.read_exact(&mut pword).await?;

    let mut matched = String::new();
    for (u, p) in accounts {
        let u_ok = constant_time_eq(u.as_bytes(), &uname);
        let p_ok = constant_time_eq(p.as_bytes(), &pword);
        if u_ok && p_ok {
            matched = u.clone();
        }
    }
    if matched.is_empty() {
        let _ = stream.write_all(&[0x01, 0x01]).await;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "auth fail"));
    }
    stream.write_all(&[0x01, 0x00]).await?;
    Ok(matched)
}

async fn parse_socks5_request(stream: &mut TcpStream) -> io::Result<Request> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad ver"));
    }
    if hdr[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only CONNECT supported",
        ));
    }
    let host = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b)).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize];
            stream.read_exact(&mut b).await?;
            String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b)).to_string()
        }
        other => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported ATYP {other}"),
            ));
        }
    };
    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);

    Ok(Request {
        network: NETWORK_TCP.to_string(),
        target_host: host,
        target_port: port,
        source_ip: None,
        inbound_tag: String::new(),
        user: String::new(),
    })
}

#[async_trait]
impl Inbound for SocksInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn InboundDispatcher>,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let listener = TcpListener::bind(&self.listen).await?;
        *self.bound_addr.lock() = listener.local_addr().ok();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, peer) = accepted?;
                    let tag = self.tag.clone();
                    let accounts = Arc::clone(&self.accounts);
                    let disp = Arc::clone(&dispatcher);
                    tokio::spawn(async move {
                        Self::handle_conn(tag, accounts, stream, peer, disp).await;
                    });
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
            }
        }
    }
}

// ============================================================================
// SamizdatInbound (validated settings + injectable server hook)
// ============================================================================

/// Validated settings for a `tamizdat`/`samizdat` node inbound.
#[derive(Debug, Clone)]
pub struct ResolvedSamizdatServerConfig {
    pub tag: String,
    pub listen: String,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub settings: SamizdatServerSettings,
}

/// Factory hook injected by `tamizdat-server` to supply a real TLS+H2 inbound.
pub type SamizdatInboundFactory =
    Arc<dyn Fn(&ResolvedSamizdatServerConfig) -> io::Result<Arc<dyn Inbound>> + Send + Sync>;

/// Tamizdat/Samizdat node inbound validating config eagerly and delegating
/// runtime serving to an injected [`SamizdatInboundFactory`].
pub struct SamizdatInbound {
    tag: String,
    config: ResolvedSamizdatServerConfig,
    delegate: Option<Arc<dyn Inbound>>,
}

impl SamizdatInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        settings: &serde_json::Value,
        factory: Option<&SamizdatInboundFactory>,
    ) -> io::Result<Self> {
        let tag = tag.into();
        let listen = listen.into();
        let s: SamizdatServerSettings = if settings.is_null() {
            SamizdatServerSettings::default()
        } else {
            serde_json::from_value(settings.clone()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("samizdat inbound {tag:?} settings: {e}"),
                )
            })?
        };
        if listen.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("samizdat inbound {tag:?}: listen required"),
            ));
        }
        if s.private_key_hex.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("samizdat inbound {tag:?}: private_key_hex required"),
            ));
        }
        let priv_bytes = hex::decode(s.private_key_hex.trim()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("samizdat inbound {tag:?}: private_key_hex must be 64 hex"),
            )
        })?;
        let private_key: [u8; 32] = priv_bytes.try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("samizdat inbound {tag:?}: private_key_hex must be 64 hex"),
            )
        })?;

        if s.shortids_hex.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("samizdat inbound {tag:?}: shortids_hex required"),
            ));
        }
        let mut short_ids = Vec::with_capacity(s.shortids_hex.len());
        for h in &s.shortids_hex {
            let b = hex::decode(h.trim()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("samizdat inbound {tag:?}: shortid {h:?} must be 16 hex"),
                )
            })?;
            let id: [u8; 8] = b.try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("samizdat inbound {tag:?}: shortid {h:?} must be 16 hex"),
                )
            })?;
            short_ids.push(id);
        }
        if s.cert_pem_path.is_empty() || s.key_pem_path.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("samizdat inbound {tag:?}: cert_pem_path and key_pem_path required"),
            ));
        }
        let cert_pem = std::fs::read(&s.cert_pem_path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("samizdat inbound {tag:?}: read cert: {e}"),
            )
        })?;
        let key_pem = std::fs::read(&s.key_pem_path).map_err(|e| {
            io::Error::new(e.kind(), format!("samizdat inbound {tag:?}: read key: {e}"))
        })?;

        let config = ResolvedSamizdatServerConfig {
            tag: tag.clone(),
            listen,
            private_key,
            short_ids,
            cert_pem,
            key_pem,
            settings: s,
        };
        let delegate = match factory {
            Some(f) => Some(f(&config)?),
            None => None,
        };
        Ok(Self {
            tag,
            config,
            delegate,
        })
    }

    pub fn config(&self) -> &ResolvedSamizdatServerConfig {
        &self.config
    }
}

#[async_trait]
impl Inbound for SamizdatInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.delegate.as_ref().and_then(|d| d.local_addr())
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn InboundDispatcher>,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let Some(delegate) = &self.delegate else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "samizdat inbound {:?}: no tamizdat server hook registered",
                    self.tag
                ),
            ));
        };
        delegate.start(dispatcher, shutdown).await
    }
}
