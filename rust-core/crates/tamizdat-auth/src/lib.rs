//! Tamizdat v1/v2 authentication protocol — 1:1 port of Go `auth.go` and
//! `replay_guard.go`.
//!
//! Wire formats:
//! ```text
//! PSK        = HKDF-SHA256(ikm = X25519 shared secret, salt = shortID(8),
//!                          info = "TAMIZDAT v1") -> 32 bytes
//!
//! SessionID  = shortID(8) || nonce(8) || tag(16)      (32 bytes total)
//! tag        = HMAC-SHA256(PSK, version(1) || shortID(8) || nonce(8)
//!                                  || eph_pub(32))[:16]
//! version    = 0x01 (v1) or 0x02 (v2)
//!
//! replay key = SHA-256(SessionID(32) || eph_pub(32))[:16]
//! ```

pub mod ecdh;
pub mod psk;
pub mod replay;
pub mod sessionid;

pub use ecdh::{
    generate_keypair, public_key_from_private, shared_secret, KeyPair, ZeroSharedSecret,
    X25519_KEY_LEN,
};
pub use psk::{derive_client_psk, derive_psk, derive_server_psk, PskError, AUTH_KEY_LEN};
pub use replay::{legacy_replay_key, replay_key, ReplayGuard, ReplayKey, REPLAY_KEY_LEN};
pub use sessionid::{
    build_session_id, build_session_id_v1, build_session_id_v2, verify_session_id_any,
    verify_session_id_any_version, verify_session_id_exact, SessionId, NONCE_LEN, SESSION_ID_LEN,
    SHORT_ID_LEN, TAG_LEN, VERSION_V1, VERSION_V2,
};
