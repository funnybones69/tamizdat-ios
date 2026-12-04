//! Windows Named Pipe JSON-RPC wire protocol, framing codec, and message schemas.
//!
//! 1:1 port of Go `internal/svcipc/protocol.go`.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PIPE_NAME: &str = r"\\.\pipe\tamizdat-svc";
pub const PIPE_SDDL: &str = "O:SYD:(A;;0x12019B;;;SY)(A;;0x12019B;;;BA)(A;;0x12019B;;;AU)";

pub const TYPE_REQUEST: &str = "request";
pub const TYPE_RESPONSE: &str = "response";
pub const TYPE_EVENT: &str = "event";

pub const METHOD_CONNECT: &str = "Connect";
pub const METHOD_DISCONNECT: &str = "Disconnect";
pub const METHOD_GET_STATUS: &str = "GetStatus";
pub const METHOD_GET_STATS: &str = "GetStats";
pub const METHOD_GET_SETTINGS: &str = "GetSettings";
pub const METHOD_SET_SETTINGS: &str = "SetSettings";
pub const METHOD_PING: &str = "Ping";
pub const METHOD_SUBSCRIBE_LOGS: &str = "SubscribeLogs";

pub const EVENT_CONNECTION_STATE_CHANGED: &str = "ConnectionStateChanged";
pub const EVENT_LOG_LINE: &str = "LogLine";
pub const EVENT_LOG_LINES: &str = "LogLines";

pub const STATE_DISCONNECTED: &str = "Disconnected";
pub const STATE_CONNECTING: &str = "Connecting";
pub const STATE_CONNECTED: &str = "Connected";
pub const STATE_DISCONNECTING: &str = "Disconnecting";
pub const STATE_FAILED: &str = "Failed";

pub const MAX_FRAME_BYTES: usize = 32 << 20;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Frame {
    pub id: u32,
    #[serde(rename = "type")]
    pub kind: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

impl Frame {
    pub fn request(id: u32, method: impl Into<String>, payload: Option<Value>) -> Self {
        Self {
            id,
            kind: TYPE_REQUEST.to_string(),
            method: method.into(),
            payload,
            error: String::new(),
        }
    }

    pub fn response(id: u32, method: impl Into<String>, payload: Option<Value>) -> Self {
        Self {
            id,
            kind: TYPE_RESPONSE.to_string(),
            method: method.into(),
            payload,
            error: String::new(),
        }
    }

    pub fn error_response(id: u32, method: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            id,
            kind: TYPE_RESPONSE.to_string(),
            method: method.into(),
            payload: None,
            error: error.into(),
        }
    }

    pub fn event(method: impl Into<String>, payload: Option<Value>) -> Self {
        Self {
            id: 0,
            kind: TYPE_EVENT.to_string(),
            method: method.into(),
            payload,
            error: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectRequest {
    pub config_uri: String,
    pub pool_variant: String,
    pub debug: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub selective_routes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bypass_routes: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub routing_config_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectResponse {
    pub connection_id: String,
    pub server_addr: String,
    pub local_tun_ip: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatusResponse {
    pub state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub server_addr: String,
    pub uptime: i64,
    pub rtt: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatsResponse {
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub tcp_open_total: i64,
    pub tcp_close_total: i64,
    pub udp_open_total: i64,
    pub udp_close_total: i64,
    pub rtt_ms: i64,
    pub last_rtt_ms: i64,
    pub uptime: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bypass_routes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PingResponse {
    pub version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub build_time: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscribeLogsRequest {
    pub tail_from_id: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogLine {
    pub id: u64,
    /// RFC3339 timestamp matching Go `time.Time` JSON encoding.
    pub time: String,
    pub level: String,
    pub source: String,
    pub msg: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionStateChanged {
    pub new_state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Encode a [`Frame`] into 4-byte little-endian length-prefixed JSON wire bytes.
pub fn encode_frame(frame: &Frame) -> io::Result<Vec<u8>> {
    let body =
        serde_json::to_vec(frame).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame too large: {} bytes", body.len()),
        ));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Synchronous 4-byte LE framed JSON write matching Go `svcipc.WriteFrame`.
pub fn write_frame_sync<W: Write>(w: &mut W, frame: &Frame) -> io::Result<()> {
    let wire = encode_frame(frame)?;
    w.write_all(&wire)
}

/// Synchronous 4-byte LE framed JSON read matching Go `svcipc.ReadFrame`.
pub fn read_frame_sync<R: Read>(r: &mut R) -> io::Result<Frame> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr)?;
    let n = u32::from_le_bytes(hdr) as usize;
    if n == 0 || n > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frame length {n}"),
        ));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Asynchronous 4-byte LE framed JSON write.
pub async fn write_frame_async<W: AsyncWrite + Unpin>(w: &mut W, frame: &Frame) -> io::Result<()> {
    let wire = encode_frame(frame)?;
    w.write_all(&wire).await?;
    w.flush().await
}

/// Asynchronous 4-byte LE framed JSON read.
pub async fn read_frame_async<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Frame> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await?;
    let n = u32::from_le_bytes(hdr) as usize;
    if n == 0 || n > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frame length {n}"),
        ));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
