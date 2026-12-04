//! DTLS 1.2 listener and client built on `webrtc-dtls` (1:1 port of Go
//! `pion/dtls/v3` config used by `internal/wgturn` and `internal/wgturnclient`).

use std::any::Any;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tamizdat_core::traits::AsyncPacketConn;
use tokio::net::UdpSocket;
use webrtc_dtls::cipher_suite::CipherSuiteId;
use webrtc_dtls::config::{Config as DtlsConfig, ExtendedMasterSecretType};
use webrtc_dtls::conn::DTLSConn;
use webrtc_dtls::crypto::Certificate;
use webrtc_dtls::listener::listen as dtls_listen;
use webrtc_util::conn::{Conn as WebrtcConn, Listener as WebrtcListener};

pub const WGTURN_UDP_BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// Adapter bridging any `tamizdat_core::traits::AsyncPacketConn` (such as
/// `TurnRelayConn`) to `webrtc_util::Conn` for DTLS-over-TURN sessions.
pub struct PacketConnAdapter {
    inner: Arc<dyn AsyncPacketConn>,
    peer: SocketAddr,
}

impl PacketConnAdapter {
    pub fn new(inner: Arc<dyn AsyncPacketConn>, peer: SocketAddr) -> Arc<Self> {
        Arc::new(Self { inner, peer })
    }
}

#[async_trait]
impl WebrtcConn for PacketConnAdapter {
    async fn connect(&self, _addr: SocketAddr) -> webrtc_util::Result<()> {
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> webrtc_util::Result<usize> {
        let (n, _) = self
            .inner
            .recv_from(buf)
            .await
            .map_err(webrtc_util::Error::from)?;
        Ok(n)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> webrtc_util::Result<(usize, SocketAddr)> {
        self.inner
            .recv_from(buf)
            .await
            .map_err(webrtc_util::Error::from)
    }

    async fn send(&self, buf: &[u8]) -> webrtc_util::Result<usize> {
        self.inner
            .send_to(buf, self.peer)
            .await
            .map_err(webrtc_util::Error::from)
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> webrtc_util::Result<usize> {
        self.inner
            .send_to(buf, target)
            .await
            .map_err(webrtc_util::Error::from)
    }

    fn local_addr(&self) -> webrtc_util::Result<SocketAddr> {
        self.inner.local_addr().map_err(webrtc_util::Error::from)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }

    async fn close(&self) -> webrtc_util::Result<()> {
        self.inner.close().await.map_err(webrtc_util::Error::from)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

pub fn build_server_dtls_config() -> io::Result<DtlsConfig> {
    let cert = Certificate::generate_self_signed(vec!["calls.okcdn.ru".to_owned()])
        .map_err(|e| io::Error::other(format!("dtls self-signed cert: {e}")))?;
    Ok(DtlsConfig {
        certificates: vec![cert],
        extended_master_secret: ExtendedMasterSecretType::Require,
        cipher_suites: vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256],
        ..Default::default()
    })
}

pub fn build_client_dtls_config(sni: &str) -> io::Result<DtlsConfig> {
    let cert = Certificate::generate_self_signed(vec![if sni.is_empty() {
        "calls.okcdn.ru".to_owned()
    } else {
        sni.to_owned()
    }])
    .map_err(|e| io::Error::other(format!("dtls client self-signed cert: {e}")))?;
    Ok(DtlsConfig {
        certificates: vec![cert],
        insecure_skip_verify: true,
        extended_master_secret: ExtendedMasterSecretType::Require,
        cipher_suites: vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256],
        server_name: if sni.is_empty() {
            "calls.okcdn.ru".to_owned()
        } else {
            sni.to_owned()
        },
        ..Default::default()
    })
}

pub async fn listen_dtls(addr: SocketAddr) -> io::Result<impl WebrtcListener> {
    let cfg = build_server_dtls_config()?;
    dtls_listen(addr, cfg)
        .await
        .map_err(|e| io::Error::other(format!("dtls listen {addr}: {e}")))
}

pub async fn dial_dtls_over_packet_conn(
    relay: Arc<dyn AsyncPacketConn>,
    peer: SocketAddr,
    sni: &str,
    timeout: Duration,
) -> io::Result<Arc<DTLSConn>> {
    let cfg = build_client_dtls_config(sni)?;
    let adapter: Arc<dyn WebrtcConn + Send + Sync> = PacketConnAdapter::new(relay, peer);
    let conn = tokio::time::timeout(timeout, DTLSConn::new(adapter, cfg, true, None))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DTLS handshake timeout"))?
        .map_err(|e| io::Error::other(format!("DTLS client handshake: {e}")))?;
    Ok(Arc::new(conn))
}

pub async fn dial_dtls_udp(
    peer: SocketAddr,
    sni: &str,
    timeout: Duration,
) -> io::Result<Arc<DTLSConn>> {
    let bind_addr: SocketAddr = if peer.is_ipv6() {
        "[::]:0".parse().expect("ipv6")
    } else {
        "0.0.0.0:0".parse().expect("ipv4")
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(peer).await?;
    let cfg = build_client_dtls_config(sni)?;
    let conn = tokio::time::timeout(timeout, DTLSConn::new(Arc::new(sock), cfg, true, None))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DTLS handshake timeout"))?
        .map_err(|e| io::Error::other(format!("DTLS client handshake: {e}")))?;
    Ok(Arc::new(conn))
}
