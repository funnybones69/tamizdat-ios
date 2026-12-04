//! Shared OLC tunnel primitives (`internal/vks/olc/core/tunnelcore` + `runtime`).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::olc::control;
use crate::olc::crypto::KeySet;
use crate::olc::muxconn::{MuxConn, MuxConnPusher};
use crate::olc::smux::{SessionRole, SmuxConfig, SmuxSession};
use crate::olc::transport::Transport;

pub const CONNECT_ACK_OK: u8 = 0x00;
pub const CONNECT_ACK_HOST_UNREACHABLE: u8 = 0x04;

pub fn smux_config_for(tr: &dyn Transport) -> SmuxConfig {
    smux_config_for_with_options(tr, false)
}

pub fn smux_config_for_with_options(tr: &dyn Transport, low_memory: bool) -> SmuxConfig {
    let max_wire = tr.features().max_payload_size;
    let relaxed = tr.has_control_plane() || tr.relaxed_keepalive();
    match (low_memory, relaxed) {
        (true, true) => SmuxConfig::low_memory_long(max_wire),
        (true, false) => SmuxConfig::low_memory_tuned(max_wire),
        (false, true) => SmuxConfig::long(max_wire),
        (false, false) => SmuxConfig::tuned(max_wire),
    }
}

pub fn liveness_timeout(tr: &dyn Transport) -> Duration {
    if tr.has_control_plane() {
        Duration::from_secs(45)
    } else {
        control::DEFAULT_TIMEOUT
    }
}

pub fn connect_ack_timeout(tr: &dyn Transport) -> Duration {
    if tr.has_control_plane() {
        Duration::from_secs(90)
    } else {
        Duration::from_secs(15)
    }
}

/// Pair of data and optional isolated-control smux sessions.
pub struct SessionPair {
    pub data_pusher: MuxConnPusher,
    pub data_session: Arc<SmuxSession>,
    pub control_pusher: Option<MuxConnPusher>,
    pub control_session: Arc<SmuxSession>,
}

impl SessionPair {
    pub fn new(tr: Arc<dyn Transport>, keys: Arc<KeySet>, role: SessionRole) -> Self {
        Self::new_with_options(tr, keys, role, false)
    }

    pub fn new_with_options(
        tr: Arc<dyn Transport>,
        keys: Arc<KeySet>,
        role: SessionRole,
        low_memory: bool,
    ) -> Self {
        let (data_conn, data_pusher) = MuxConn::new(Arc::clone(&tr), Arc::clone(&keys));
        let data_cfg = smux_config_for_with_options(tr.as_ref(), low_memory);
        let data_session = Arc::new(SmuxSession::new(data_conn, role, data_cfg));

        if let Some((ctrl_conn, ctrl_pusher)) = MuxConn::new_control(Arc::clone(&tr), keys) {
            let ctrl_cfg = SmuxConfig::control(tr.features().max_payload_size);
            let ctrl_session = Arc::new(SmuxSession::new(ctrl_conn, role, ctrl_cfg));
            Self {
                data_pusher,
                data_session,
                control_pusher: Some(ctrl_pusher),
                control_session: ctrl_session,
            }
        } else {
            Self {
                data_pusher,
                data_session: Arc::clone(&data_session),
                control_pusher: None,
                control_session: data_session,
            }
        }
    }

    pub fn has_isolated_control(&self) -> bool {
        self.control_pusher.is_some()
    }

    pub fn close(&self) {
        self.data_session.close();
        if !Arc::ptr_eq(&self.control_session, &self.data_session) {
            self.control_session.close();
        }
        self.data_pusher.close();
        if let Some(cp) = &self.control_pusher {
            cp.close();
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CopyCounts {
    pub left_to_right: u64,
    pub right_to_left: u64,
}

/// Bidirectional async stream copy returning `(left_to_right, right_to_left)` byte counts.
pub async fn copy_bidirectional<A, B>(mut left: A, mut right: B) -> io::Result<CopyCounts>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (a_to_b, b_to_a) = tokio::io::copy_bidirectional(&mut left, &mut right).await?;
    Ok(CopyCounts {
        left_to_right: a_to_b,
        right_to_left: b_to_a,
    })
}
