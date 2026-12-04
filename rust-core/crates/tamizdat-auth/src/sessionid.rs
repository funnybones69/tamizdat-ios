//! SessionID construction and verification (v1 + v2) — port of Go `auth.go`.
//!
//! Layout (32 bytes on the wire, identical for v1 and v2):
//! ```text
//! shortID(8) || nonce(8) || tag(16)
//! tag = HMAC-SHA256(PSK, version(1) || shortID(8) || nonce(8) || eph_pub(32))[:16]
//! ```

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const SHORT_ID_LEN: usize = 8;
pub const NONCE_LEN: usize = 8;
pub const TAG_LEN: usize = 16;
pub const SESSION_ID_LEN: usize = SHORT_ID_LEN + NONCE_LEN + TAG_LEN;

pub const VERSION_V1: u8 = 0x01;
pub const VERSION_V2: u8 = 0x02;

/// A 32-byte Tamizdat authentication SessionID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionId(pub [u8; SESSION_ID_LEN]);

impl SessionId {
    /// Construct from raw wire bytes; returns `None` if length != 32.
    pub fn from_wire(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; SESSION_ID_LEN] = bytes.try_into().ok()?;
        Some(Self(arr))
    }

    pub fn short_id(&self) -> [u8; SHORT_ID_LEN] {
        self.0[..SHORT_ID_LEN].try_into().unwrap()
    }

    pub fn nonce(&self) -> [u8; NONCE_LEN] {
        self.0[SHORT_ID_LEN..SHORT_ID_LEN + NONCE_LEN]
            .try_into()
            .unwrap()
    }

    pub fn tag(&self) -> [u8; TAG_LEN] {
        self.0[SHORT_ID_LEN + NONCE_LEN..].try_into().unwrap()
    }
}

fn session_id_tag(
    psk: &[u8],
    short_id: &[u8; SHORT_ID_LEN],
    nonce: &[u8; NONCE_LEN],
    eph_pub: &[u8],
    version: u8,
) -> [u8; TAG_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(psk).expect("HMAC accepts any key length");
    mac.update(&[version]);
    mac.update(short_id);
    mac.update(nonce);
    mac.update(eph_pub);
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&full[..TAG_LEN]);
    tag
}

/// Build a SessionID. `nonce = None` generates a fresh random 8-byte nonce.
pub fn build_session_id(
    psk: &[u8],
    short_id: &[u8; SHORT_ID_LEN],
    ephemeral_public_key: &[u8],
    nonce: Option<[u8; NONCE_LEN]>,
    version: u8,
) -> SessionId {
    let nonce = nonce.unwrap_or_else(|| {
        let mut n = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut n);
        n
    });
    let tag = session_id_tag(psk, short_id, &nonce, ephemeral_public_key, version);
    let mut out = [0u8; SESSION_ID_LEN];
    out[..SHORT_ID_LEN].copy_from_slice(short_id);
    out[SHORT_ID_LEN..SHORT_ID_LEN + NONCE_LEN].copy_from_slice(&nonce);
    out[SHORT_ID_LEN + NONCE_LEN..].copy_from_slice(&tag);
    SessionId(out)
}

pub fn build_session_id_v1(
    psk: &[u8],
    short_id: &[u8; SHORT_ID_LEN],
    eph_pub: &[u8],
    nonce: Option<[u8; NONCE_LEN]>,
) -> SessionId {
    build_session_id(psk, short_id, eph_pub, nonce, VERSION_V1)
}

pub fn build_session_id_v2(
    psk: &[u8],
    short_id: &[u8; SHORT_ID_LEN],
    eph_pub: &[u8],
    nonce: Option<[u8; NONCE_LEN]>,
) -> SessionId {
    build_session_id(psk, short_id, eph_pub, nonce, VERSION_V2)
}

/// Verify that `session_id` embeds `expected_short_id` and carries a valid
/// HMAC tag for `version`.
pub fn verify_session_id_exact(
    session_id: &SessionId,
    psk: &[u8],
    ephemeral_public_key: &[u8],
    expected_short_id: &[u8; SHORT_ID_LEN],
    version: u8,
) -> bool {
    if &session_id.short_id() != expected_short_id {
        return false;
    }
    let tag = session_id_tag(
        psk,
        &session_id.short_id(),
        &session_id.nonce(),
        ephemeral_public_key,
        version,
    );
    constant_time_eq(&tag, &session_id.tag())
}

/// Try all allowed short-IDs for a fixed wire version.
pub fn verify_session_id_any(
    session_id: &SessionId,
    psk: &[u8],
    ephemeral_public_key: &[u8],
    allowed_short_ids: &[[u8; SHORT_ID_LEN]],
    version: u8,
) -> bool {
    allowed_short_ids.iter().any(|allowed| {
        verify_session_id_exact(session_id, psk, ephemeral_public_key, allowed, version)
    })
}

/// Try each accepted wire version in `[min_accepted, max_accepted]` (clamped to
/// `[VERSION_V1, VERSION_V2]`), returning the matched version on success.
pub fn verify_session_id_any_version(
    session_id: &SessionId,
    psk: &[u8],
    ephemeral_public_key: &[u8],
    expected_short_id: &[u8; SHORT_ID_LEN],
    min_accepted: u8,
    max_accepted: u8,
) -> Option<u8> {
    let min = min_accepted.max(VERSION_V1);
    let max = max_accepted.min(VERSION_V2);
    if min > max {
        return None;
    }
    (min..=max).find(|&v| {
        verify_session_id_exact(session_id, psk, ephemeral_public_key, expected_short_id, v)
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_v1_and_v2() {
        let psk = [7u8; 32];
        let short = *b"user1234";
        let eph_pub = [9u8; 32];
        let nonce = [1, 2, 3, 4, 5, 6, 7, 8];

        let sid1 = build_session_id_v1(&psk, &short, &eph_pub, Some(nonce));
        assert!(verify_session_id_exact(
            &sid1, &psk, &eph_pub, &short, VERSION_V1
        ));
        assert!(!verify_session_id_exact(
            &sid1, &psk, &eph_pub, &short, VERSION_V2
        ));

        let sid2 = build_session_id_v2(&psk, &short, &eph_pub, Some(nonce));
        assert!(verify_session_id_exact(
            &sid2, &psk, &eph_pub, &short, VERSION_V2
        ));
        assert_eq!(
            verify_session_id_any_version(&sid2, &psk, &eph_pub, &short, VERSION_V1, VERSION_V2),
            Some(VERSION_V2)
        );
        assert_ne!(sid1.tag(), sid2.tag());
    }

    #[test]
    fn wrong_short_id_and_tampered_tag_rejected() {
        let psk = [7u8; 32];
        let short = *b"user1234";
        let other = *b"other999";
        let eph_pub = [9u8; 32];
        let mut sid = build_session_id_v1(&psk, &short, &eph_pub, None);

        assert!(!verify_session_id_exact(
            &sid, &psk, &eph_pub, &other, VERSION_V1
        ));
        assert!(verify_session_id_any(
            &sid,
            &psk,
            &eph_pub,
            &[other, short],
            VERSION_V1
        ));

        sid.0[24] ^= 0xFF;
        assert!(!verify_session_id_exact(
            &sid, &psk, &eph_pub, &short, VERSION_V1
        ));
    }
}
