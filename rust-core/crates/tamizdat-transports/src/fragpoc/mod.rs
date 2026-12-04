//! FragPoC short-TCP fragmented UP/DOWN transport — 1:1 wire-compatible port of
//! Go `internal/transport/fragpoc/*.go` and `fragpoc_dynports.go`.

use std::fmt;
use std::io;
use std::time::Duration;

use thiserror::Error;

pub mod buffered_pipe;
pub mod client;
pub mod dynports;
pub mod scheduler;
pub mod secure;
pub mod server;
pub mod udp_packetconn;

pub use buffered_pipe::{buffered_pipe, BufferedPipeConn};
pub use client::{probe_port, Client, ClientConfig, DialFuture, FragpocStream};
pub use dynports::{parse_fragpoc_port_pool, FragPoCPortConfig, FragPoCPortManager};
pub use server::{PortHintHandler, Server, ServerConfig, ServerHandler};
pub use udp_packetconn::UdpFramedPacketConn;

pub const OP_OPEN: u8 = 0x01;
pub const OP_UP: u8 = 0x02;
pub const OP_DOWN: u8 = 0x03;
pub const OP_CLOSE: u8 = 0x04;
pub const OP_PORT_HINT: u8 = 0x05;

pub const ACK_OK: u8 = 0x00;
pub const ACK_ERR: u8 = 0xff;

pub const SID_LEN: usize = 12;
pub const SHORT_ID_LEN: usize = 8;
pub const MAX_PAYLOAD: usize = 480;
/// UP payload ceiling; client sends randomised <=620-byte chunks.
pub const MAX_UP_PAYLOAD: usize = 640;
pub const DOWN_REQUEST_SIZE: usize = 500;
pub const DEFAULT_WORKERS: usize = 64;
pub const MAX_WORKERS: usize = 120;
pub const MAX_DOWN_WINDOW: usize = 16;

pub const UDP_DESTINATION_PREFIX: &str = "udp:";

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum FragpocError {
    #[error("fragpoc: unsupported network: {0}")]
    UnsupportedNetwork(String),
    #[error("fragpoc: UDP is not supported")]
    UnsupportedUdp,
    #[error("fragpoc: auth failed")]
    AuthFailed,
    #[error("fragpoc: protocol error: {0}")]
    Protocol(String),
    #[error("fragpoc: {0}")]
    Config(String),
    #[error("fragpoc: DOWN scheduler abandoned stuck stream")]
    SchedulerStuck,
    #[error("fragpoc: closed")]
    Closed,
    #[error("fragpoc: io: {0}")]
    Io(#[from] io::Error),
}

impl From<FragpocError> for io::Error {
    fn from(err: FragpocError) -> Self {
        match err {
            FragpocError::Io(e) => e,
            FragpocError::AuthFailed => io::Error::new(io::ErrorKind::PermissionDenied, err),
            FragpocError::Closed => io::Error::new(io::ErrorKind::BrokenPipe, err),
            FragpocError::SchedulerStuck => io::Error::new(io::ErrorKind::TimedOut, err),
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        }
    }
}

pub(crate) fn clamp_max_payload(n: usize) -> usize {
    if n == 0 || n > MAX_PAYLOAD {
        MAX_PAYLOAD
    } else {
        n
    }
}

pub(crate) fn clamp_worker_count(n: usize) -> usize {
    if n == 0 {
        DEFAULT_WORKERS
    } else if n > MAX_WORKERS {
        MAX_WORKERS
    } else {
        n
    }
}

pub(crate) fn down_worker_count(workers: usize) -> usize {
    if workers <= 1 {
        return 1;
    }
    let reserve = if workers >= 64 {
        workers / 5
    } else if workers >= 32 {
        workers / 4
    } else if workers >= 8 {
        4
    } else if workers >= 4 {
        2
    } else {
        1
    };
    workers.saturating_sub(reserve).max(1)
}

pub(crate) fn down_window_count(workers: usize, configured: usize) -> usize {
    if configured == 0 {
        return 1;
    }
    let capped = configured.min(MAX_DOWN_WINDOW);
    let down_workers = down_worker_count(clamp_worker_count(workers));
    capped.min(down_workers).max(1)
}

pub(crate) fn duration_or_default(v: Duration, default: Duration) -> Duration {
    if v.is_zero() {
        default
    } else {
        v
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamAddr {
    pub network: String,
    pub address: String,
}

impl fmt::Display for StreamAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.address)
    }
}
