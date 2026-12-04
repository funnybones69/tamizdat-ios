//! Length-prefixed UDP-over-stream packet connection (`uint16 BE len || payload`),
//! implementing `tamizdat_core::traits::AsyncPacketConn`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use tamizdat_core::traits::{AsyncPacketConn, AsyncStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

pub const MAX_UDP_DATAGRAM_PAYLOAD: usize = 65_000;

/// Single-target framed UDP tunnel over a bidirectional byte stream.
pub struct UdpFramedPacketConn {
    reader: Mutex<ReadHalf<Box<dyn AsyncStream>>>,
    writer: Mutex<WriteHalf<Box<dyn AsyncStream>>>,
    target: SocketAddr,
    target_str: String,
    closed: AtomicBool,
}

impl UdpFramedPacketConn {
    pub fn new(stream: Box<dyn AsyncStream>, target: SocketAddr) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(r),
            writer: Mutex::new(w),
            target,
            target_str: target.to_string(),
            closed: AtomicBool::new(false),
        }
    }

    pub fn from_stream_and_addr(stream: Box<dyn AsyncStream>, target_addr: &str) -> Self {
        let parsed = target_addr
            .parse::<SocketAddr>()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(r),
            writer: Mutex::new(w),
            target: parsed,
            target_str: target_addr.to_owned(),
            closed: AtomicBool::new(false),
        }
    }

    pub fn target_str(&self) -> &str {
        &self.target_str
    }
}

#[async_trait]
impl AsyncPacketConn for UdpFramedPacketConn {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "udp tunnel closed",
            ));
        }
        let mut r = self.reader.lock().await;
        let mut hdr = [0u8; 2];
        r.read_exact(&mut hdr).await?;
        let n = u16::from_be_bytes(hdr) as usize;
        if n > buf.len() {
            let mut copied = 0usize;
            let mut remaining = n;
            let mut scratch = [0u8; 4096];
            while remaining > 0 {
                let chunk = remaining.min(scratch.len());
                r.read_exact(&mut scratch[..chunk]).await?;
                if copied < buf.len() {
                    let take = chunk.min(buf.len() - copied);
                    buf[copied..copied + take].copy_from_slice(&scratch[..take]);
                    copied += take;
                }
                remaining -= chunk;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("short buffer for {n}-byte udp datagram"),
            ));
        }
        r.read_exact(&mut buf[..n]).await?;
        Ok((n, self.target))
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "udp tunnel closed",
            ));
        }
        if buf.len() > MAX_UDP_DATAGRAM_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fragpoc: udp datagram too large (>65000)",
            ));
        }
        if self.target.port() != 0 && target != self.target {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fragpoc: udp tunnel is bound to a single target",
            ));
        }
        let mut frame = Vec::with_capacity(2 + buf.len());
        frame.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        frame.extend_from_slice(buf);
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        Ok(buf.len())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
    }

    async fn close(&self) -> io::Result<()> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let mut w = self.writer.lock().await;
        let _ = w.shutdown().await;
        Ok(())
    }
}
