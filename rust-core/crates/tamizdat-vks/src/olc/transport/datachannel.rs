//! Reliable DataChannel carrier (`internal/vks/olc/core/transport/datachannel/transport.go`).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::olc::engine::EngineSession;
use crate::olc::transport::common::TrafficShaper;
use crate::olc::transport::{Features, Transport, TransportConfig};

pub const DEFAULT_MAX_PAYLOAD_SIZE: usize = 12 * 1024;

pub struct DataChannelTransport {
    session: Arc<dyn EngineSession>,
    shaper: TrafficShaper,
}

pub async fn new_transport(cfg: TransportConfig) -> anyhow::Result<Arc<dyn Transport>> {
    let session = cfg.open_engine().await?;
    let base = Features {
        max_payload_size: DEFAULT_MAX_PAYLOAD_SIZE,
        datagram: session.supports_datagrams(),
    };
    let shaper = TrafficShaper::new(&cfg.traffic, base);
    Ok(Arc::new(DataChannelTransport { session, shaper }))
}

#[async_trait]
impl Transport for DataChannelTransport {
    async fn connect(&self) -> anyhow::Result<()> {
        self.session.connect().await
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        self.shaper.check_and_pace(data.len())?;
        self.session.send(data)
    }

    fn close(&self) -> io::Result<()> {
        self.session.close()
    }

    fn set_reconnect_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        self.session.set_reconnect_callback(cb);
    }

    fn set_should_reconnect(&self, f: Arc<dyn Fn() -> bool + Send + Sync>) {
        self.session.set_should_reconnect(f);
    }

    fn set_ended_callback(&self, cb: Arc<dyn Fn(String) + Send + Sync>) {
        self.session.set_ended_callback(cb);
    }

    async fn watch_connection(&self) {
        self.session.watch_connection().await;
    }

    fn can_send(&self) -> bool {
        self.session.can_send()
    }

    fn features(&self) -> Features {
        self.shaper.features(Features {
            max_payload_size: DEFAULT_MAX_PAYLOAD_SIZE,
            datagram: self.session.supports_datagrams(),
        })
    }

    fn reconnect(&self, reason: &str) {
        self.session.reconnect(reason);
    }

    fn supports_peer_routing(&self) -> bool {
        self.session.supports_peer_routing()
    }

    fn send_to(&self, peer_id: &str, data: &[u8]) -> io::Result<()> {
        self.shaper.check_and_pace(data.len())?;
        self.session.send_to(peer_id, data)
    }

    fn send_datagram(&self, data: &[u8]) -> io::Result<()> {
        self.session.send_datagram(data)
    }

    fn send_datagram_to(&self, peer_id: &str, data: &[u8]) -> io::Result<()> {
        self.session.send_datagram_to(peer_id, data)
    }

    fn datagram_can_send(&self) -> bool {
        self.session.datagram_can_send()
    }

    fn local_peer_id(&self) -> String {
        self.session.local_peer_id()
    }

    fn confirm_peer(&self, peer_id: &str) -> anyhow::Result<()> {
        self.session.confirm_peer(peer_id)
    }

    fn reset_peer(&self) {
        self.session.reset_peer();
    }

    async fn wait_for_peer(&self, timeout: Duration) -> anyhow::Result<()> {
        self.session.wait_for_peer(timeout).await
    }
}
