//! VK TURN relay + KCP + stream mux transport — 1:1 port of Go
//! `internal/transport/vkturn/*.go` and `vkturn_export.go`.

use std::io;
use std::time::{Duration, SystemTime};

use thiserror::Error;

pub mod client;
pub mod credstore;
pub mod export;
pub mod kcp_conn;
pub mod mux;
pub mod server;

pub use client::{Client, ClientConfig, VkTurnDialer};
pub use credstore::{
    cred_backoff_duration, cred_expiry, hash_digest, load_persistent_creds, save_persistent_creds,
    PersistentCreds, CREDENTIAL_ACQUIRE_TIMEOUT, DEFAULT_CRED_REUSE,
};
pub use export::{parse_vkturn_hashes, VkTurnClient, VkTurnClientConfig};
pub use kcp_conn::{KcpListener, KcpStream};
pub use mux::{decode_frame, encode_frame, MuxSession, MuxStream, FRAME_HEADER_LEN};
pub use server::{Server, ServerConfig, ServerHandler};

pub const SHORT_ID_LEN: usize = 8;
pub const UDP_DESTINATION_PREFIX: &str = "udp:";

pub const DEFAULT_WORKERS: usize = 12;
pub const MAX_WORKERS: usize = 48;
pub const DEFAULT_MAX_FRAME_PAYLOAD: usize = 1150;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_SESSION_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Error)]
pub enum VkTurnError {
    #[error("vkturn: unsupported network: {0}")]
    UnsupportedNetwork(String),
    #[error("vkturn: UDP is not supported")]
    UnsupportedUdp,
    #[error("vkturn: auth failed")]
    AuthFailed,
    #[error("vkturn: protocol error: {0}")]
    Protocol(String),
    #[error("vkturn: no active relay session")]
    NoSession,
    #[error("vkturn: {0}")]
    Config(String),
    #[error("vkturn: closed")]
    Closed,
    #[error("vkturn: io: {0}")]
    Io(#[from] io::Error),
}

impl From<VkTurnError> for io::Error {
    fn from(err: VkTurnError) -> Self {
        match err {
            VkTurnError::Io(e) => e,
            VkTurnError::AuthFailed => io::Error::new(io::ErrorKind::PermissionDenied, err),
            VkTurnError::Closed => io::Error::new(io::ErrorKind::BrokenPipe, err),
            other => io::Error::other(other),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Credentials {
    pub user: String,
    pub pass: String,
    pub turn_urls: Vec<String>,
    pub lifetime: i64,
    pub fetched: SystemTime,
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

pub(crate) fn clamp_max_frame_payload(n: usize) -> usize {
    if n == 0 || n > DEFAULT_MAX_FRAME_PAYLOAD {
        DEFAULT_MAX_FRAME_PAYLOAD
    } else if n < 256 {
        256
    } else {
        n
    }
}

pub(crate) fn duration_or_default(v: Duration, default: Duration) -> Duration {
    if v.is_zero() {
        default
    } else {
        v
    }
}

pub fn parse_hashes(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let mut h = part.trim();
        if h.is_empty() {
            continue;
        }
        if let Some(idx) = h.find("/call/join/") {
            h = &h[idx + "/call/join/".len()..];
        } else if let Some(idx) = h.rfind('/') {
            h = &h[idx + 1..];
        }
        if let Some(idx) = h.find(['?', '#']) {
            h = &h[..idx];
        }
        let h = h.trim();
        if !h.is_empty() {
            out.push(h.to_owned());
        }
    }
    out
}

pub fn is_dns_destination(address: &str) -> bool {
    let trimmed = address
        .strip_prefix(UDP_DESTINATION_PREFIX)
        .unwrap_or(address);
    trimmed
        .rsplit_once(':')
        .map(|(_, port)| port == "53")
        .unwrap_or(false)
}
