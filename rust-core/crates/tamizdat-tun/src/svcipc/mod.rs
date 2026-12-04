//! Windows Named Pipe JSON-RPC IPC protocol, multiplexed client, service
//! state-machine runtime, log hub, and WinTun verification helpers.
//!
//! 1:1 port of Go `internal/svcipc` + `cmd/tamizdat-svc` runtime/IPC core.

pub mod client;
pub mod protocol;
pub mod server;
pub mod wintun_embed;

#[cfg(windows)]
pub use client::dial_pipe;
pub use client::{is_retryable_pipe_error, IpcClient};
pub use protocol::{
    encode_frame, read_frame_async, read_frame_sync, write_frame_async, write_frame_sync,
    ConnectRequest, ConnectResponse, ConnectionStateChanged, Frame, LogLine, PingResponse,
    Settings, StatsResponse, StatusResponse, SubscribeLogsRequest, EVENT_CONNECTION_STATE_CHANGED,
    EVENT_LOG_LINE, EVENT_LOG_LINES, MAX_FRAME_BYTES, METHOD_CONNECT, METHOD_DISCONNECT,
    METHOD_GET_SETTINGS, METHOD_GET_STATS, METHOD_GET_STATUS, METHOD_PING, METHOD_SET_SETTINGS,
    METHOD_SUBSCRIBE_LOGS, PIPE_NAME, PIPE_SDDL, STATE_CONNECTED, STATE_CONNECTING,
    STATE_DISCONNECTED, STATE_DISCONNECTING, STATE_FAILED, TYPE_EVENT, TYPE_REQUEST, TYPE_RESPONSE,
};
#[cfg(windows)]
pub use server::serve_windows_named_pipe;
pub use server::{
    serve_ipc_stream, stats_from_telemetry, LogHub, ServiceRuntime, TunnelEngine, TunnelSession,
    TunnelStatus,
};
pub use wintun_embed::{
    extract_wintun_to_dir, find_wintun_dll, sha256_hex, verify_wintun_bytes, WINTUN_SHA256,
};
