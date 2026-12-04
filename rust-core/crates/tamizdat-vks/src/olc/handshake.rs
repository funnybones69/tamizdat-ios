//! OLC v3 session handshake (`CLIENT_HELLO` / `SERVER_WELCOME` / `SERVER_REJECT`).
//!
//! Exact wire parity with `internal/vks/olc/core/handshake/handshake.go`.

use std::collections::HashMap;
use std::time::Duration;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::olc::framing::{self, FramingError};

pub const PROTO_VERSION: i32 = 3;
pub const CHALLENGE_SIZE: usize = 16;
pub const MAX_MESSAGE_SIZE: usize = 64 * 1024;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

pub const TYPE_HELLO: &str = "CLIENT_HELLO";
pub const TYPE_WELCOME: &str = "SERVER_WELCOME";
pub const TYPE_REJECT: &str = "SERVER_REJECT";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub version: i32,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub device_id: String,
    pub challenge: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<HashMap<String, Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Welcome {
    pub version: i32,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_id: String,
    pub challenge: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reject {
    pub version: i32,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub challenge: String,
}

#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("handshake rejected: {0}")]
    Rejected(String),
    #[error("incompatible protocol version: remote v{remote}, local v{local}")]
    ProtocolVersion { remote: i32, local: i32 },
    #[error("unexpected handshake message: {0:?}")]
    UnexpectedMessage(String),
    #[error("handshake challenge mismatch")]
    ChallengeMismatch,
    #[error("handshake challenge required")]
    ChallengeRequired,
    #[error("framing: {0}")]
    Framing(#[from] FramingError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("auth: {0}")]
    Auth(String),
}

pub type AuthFn =
    dyn Fn(&str, Option<&HashMap<String, Value>>) -> Result<String, String> + Send + Sync;

fn new_challenge() -> String {
    let mut raw = [0u8; CHALLENGE_SIZE];
    rand::thread_rng().fill_bytes(&mut raw);
    hex::encode(raw)
}

fn valid_challenge(challenge: &str) -> bool {
    hex::decode(challenge)
        .map(|b| b.len() == CHALLENGE_SIZE)
        .unwrap_or(false)
}

/// Performs the client side of the OLC handshake, returning `(session_id, peer_id)`.
pub async fn client_handshake<RW: AsyncRead + AsyncWrite + Unpin>(
    rw: &mut RW,
    device_id: &str,
    claims: Option<HashMap<String, Value>>,
) -> Result<(String, String), HandshakeError> {
    let challenge = new_challenge();
    let hello = Hello {
        version: PROTO_VERSION,
        msg_type: TYPE_HELLO.to_owned(),
        device_id: device_id.to_owned(),
        challenge: challenge.clone(),
        claims,
    };
    framing::write_json(rw, &hello, MAX_MESSAGE_SIZE).await?;

    loop {
        let raw = framing::read_bytes(rw, MAX_MESSAGE_SIZE).await?;
        #[derive(Deserialize)]
        struct Probe {
            #[serde(rename = "type", default)]
            msg_type: String,
            #[serde(default)]
            challenge: String,
        }
        let probe: Probe = serde_json::from_slice(&raw)?;
        if probe.challenge != challenge {
            // Skip stale/other-client replies on shared rooms.
            continue;
        }
        match probe.msg_type.as_str() {
            TYPE_WELCOME => {
                let w: Welcome = serde_json::from_slice(&raw)?;
                if w.version != PROTO_VERSION {
                    return Err(HandshakeError::ProtocolVersion {
                        remote: w.version,
                        local: PROTO_VERSION,
                    });
                }
                if w.challenge != challenge {
                    return Err(HandshakeError::ChallengeMismatch);
                }
                return Ok((w.session_id, w.peer_id));
            }
            TYPE_REJECT => {
                let r: Reject = serde_json::from_slice(&raw)?;
                if r.challenge != challenge {
                    return Err(HandshakeError::ChallengeMismatch);
                }
                return Err(HandshakeError::Rejected(r.reason));
            }
            other => return Err(HandshakeError::UnexpectedMessage(other.to_owned())),
        }
    }
}

/// Performs the server side of the OLC handshake, returning `(hello, session_id)`.
pub async fn server_handshake<RW, F>(
    rw: &mut RW,
    auth: F,
    peer_id: &str,
) -> Result<(Hello, String), HandshakeError>
where
    RW: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&str, Option<&HashMap<String, Value>>) -> Result<String, String>,
{
    let raw = framing::read_bytes(rw, MAX_MESSAGE_SIZE).await?;
    let hello: Hello = match serde_json::from_slice(&raw) {
        Ok(h) => h,
        Err(e) => {
            let _ = framing::write_json(
                rw,
                &Reject {
                    version: PROTO_VERSION,
                    msg_type: TYPE_REJECT.to_owned(),
                    reason: "malformed hello".to_owned(),
                    challenge: String::new(),
                },
                MAX_MESSAGE_SIZE,
            )
            .await;
            return Err(HandshakeError::Json(e));
        }
    };

    if hello.msg_type != TYPE_HELLO {
        let _ = framing::write_json(
            rw,
            &Reject {
                version: PROTO_VERSION,
                msg_type: TYPE_REJECT.to_owned(),
                reason: "expected CLIENT_HELLO".to_owned(),
                challenge: String::new(),
            },
            MAX_MESSAGE_SIZE,
        )
        .await;
        return Err(HandshakeError::UnexpectedMessage(hello.msg_type));
    }

    if hello.version != PROTO_VERSION {
        let _ = framing::write_json(
            rw,
            &Reject {
                version: PROTO_VERSION,
                msg_type: TYPE_REJECT.to_owned(),
                reason: "protocol version mismatch".to_owned(),
                challenge: hello.challenge.clone(),
            },
            MAX_MESSAGE_SIZE,
        )
        .await;
        return Err(HandshakeError::ProtocolVersion {
            remote: hello.version,
            local: PROTO_VERSION,
        });
    }

    if !valid_challenge(&hello.challenge) {
        let _ = framing::write_json(
            rw,
            &Reject {
                version: PROTO_VERSION,
                msg_type: TYPE_REJECT.to_owned(),
                reason: "invalid handshake challenge".to_owned(),
                challenge: hello.challenge.clone(),
            },
            MAX_MESSAGE_SIZE,
        )
        .await;
        return Err(HandshakeError::ChallengeRequired);
    }

    let session_id = match auth(&hello.device_id, hello.claims.as_ref()) {
        Ok(sid) => sid,
        Err(reason) => {
            let _ = framing::write_json(
                rw,
                &Reject {
                    version: PROTO_VERSION,
                    msg_type: TYPE_REJECT.to_owned(),
                    reason: reason.clone(),
                    challenge: hello.challenge.clone(),
                },
                MAX_MESSAGE_SIZE,
            )
            .await;
            return Err(HandshakeError::Auth(reason));
        }
    };

    framing::write_json(
        rw,
        &Welcome {
            version: PROTO_VERSION,
            msg_type: TYPE_WELCOME.to_owned(),
            session_id: session_id.clone(),
            peer_id: peer_id.to_owned(),
            challenge: hello.challenge.clone(),
        },
        MAX_MESSAGE_SIZE,
    )
    .await?;

    Ok((hello, session_id))
}
