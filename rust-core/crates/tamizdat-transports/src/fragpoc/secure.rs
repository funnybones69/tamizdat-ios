//! FragPoC secure v1 AEAD framing (ChaCha20-Poly1305 + SHA-256 key derivation),
//! byte-for-byte compatible with Go `internal/transport/fragpoc/secure.go`.

use std::io;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{FragpocError, OP_CLOSE, OP_DOWN, OP_OPEN, OP_UP, SHORT_ID_LEN, SID_LEN};

/// Canonical secure opcodes (used in AD derivation and backward-compatible servers).
pub const OP_OPEN_SECURE: u8 = 0x81;
pub const OP_UP_SECURE: u8 = 0x82;
pub const OP_DOWN_SECURE: u8 = 0x83;
pub const OP_CLOSE_SECURE: u8 = 0x84;

/// Historical low-byte aliases accepted by servers.
pub const OP_OPEN_SECURE_COMPAT: u8 = 0x06;
pub const OP_UP_SECURE_COMPAT: u8 = 0x07;
pub const OP_DOWN_SECURE_COMPAT: u8 = 0x08;
pub const OP_CLOSE_SECURE_COMPAT: u8 = 0x09;

pub const SECURE_OVERHEAD: usize = 16;
pub const SECURE_NONCE_LEN: usize = 12;
pub const SECURE_OPEN_MARKER: u8 = b'!';

pub fn is_secure_op(op: u8) -> bool {
    (OP_OPEN_SECURE..=OP_CLOSE_SECURE).contains(&op)
        || (OP_OPEN_SECURE_COMPAT..=OP_CLOSE_SECURE_COMPAT).contains(&op)
}

/// Wire opcode emitted by new clients (reuses plain opcode bytes while AD uses
/// canonical secure opcodes).
pub fn secure_wire_op(op: u8) -> u8 {
    match op {
        OP_OPEN_SECURE => OP_OPEN,
        OP_UP_SECURE => OP_UP,
        OP_DOWN_SECURE => OP_DOWN,
        OP_CLOSE_SECURE => OP_CLOSE,
        other => other,
    }
}

pub fn plain_op_for_secure(op: u8) -> u8 {
    match op {
        OP_OPEN_SECURE | OP_OPEN_SECURE_COMPAT => OP_OPEN,
        OP_UP_SECURE | OP_UP_SECURE_COMPAT => OP_UP,
        OP_DOWN_SECURE | OP_DOWN_SECURE_COMPAT => OP_DOWN,
        OP_CLOSE_SECURE | OP_CLOSE_SECURE_COMPAT => OP_CLOSE,
        other => other,
    }
}

pub fn derive_secure_static_key(short_id: [u8; SHORT_ID_LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tamizdat fragpoc secure static v1\x00");
    h.update(short_id);
    h.finalize().into()
}

pub fn derive_secure_session_key(
    static_key: [u8; 32],
    sid: [u8; SID_LEN],
    open_nonce: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tamizdat fragpoc secure session v1\x00");
    h.update(static_key);
    h.update(sid);
    h.update(open_nonce);
    h.finalize().into()
}

pub fn secure_request_ad(op: u8, id: &[u8]) -> Vec<u8> {
    let mut ad = Vec::with_capacity(2 + id.len());
    ad.push(b'q');
    ad.push(op);
    ad.extend_from_slice(id);
    ad
}

pub fn secure_response_ad(op: u8, id: &[u8]) -> Vec<u8> {
    let mut ad = Vec::with_capacity(2 + id.len());
    ad.push(b'r');
    ad.push(op);
    ad.extend_from_slice(id);
    ad
}

pub fn new_secure_nonce() -> [u8; SECURE_NONCE_LEN] {
    let mut nonce = [0u8; SECURE_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn encode_secure_body_with_nonce(
    key: [u8; 32],
    ad: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, FragpocError> {
    if nonce.len() != SECURE_NONCE_LEN {
        return Err(FragpocError::Protocol(format!(
            "bad secure nonce size {}",
            nonce.len()
        )));
    }
    let cipher = ChaCha20Poly1305::new((&key).into());
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .map_err(|_| FragpocError::Protocol("secure seal failed".into()))?;
    if sealed.len() > u16::MAX as usize {
        return Err(FragpocError::Protocol(format!(
            "secure body too large: {}",
            sealed.len()
        )));
    }
    let mut out = Vec::with_capacity(SECURE_NONCE_LEN + 2 + sealed.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub async fn write_secure_body<W: AsyncWrite + Unpin>(
    w: &mut W,
    key: [u8; 32],
    ad: &[u8],
    plaintext: &[u8],
) -> Result<[u8; SECURE_NONCE_LEN], FragpocError> {
    let nonce = new_secure_nonce();
    let encoded = encode_secure_body_with_nonce(key, ad, &nonce, plaintext)?;
    w.write_all(&encoded).await?;
    Ok(nonce)
}

pub async fn write_secure_body_with_nonce<W: AsyncWrite + Unpin>(
    w: &mut W,
    key: [u8; 32],
    ad: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
) -> Result<(), FragpocError> {
    let encoded = encode_secure_body_with_nonce(key, ad, nonce, plaintext)?;
    w.write_all(&encoded).await?;
    Ok(())
}

pub async fn read_secure_body<R: AsyncRead + Unpin>(
    r: &mut R,
    key: [u8; 32],
    ad: &[u8],
    plaintext_limit: Option<usize>,
) -> Result<(Vec<u8>, [u8; SECURE_NONCE_LEN]), FragpocError> {
    let mut hdr = [0u8; SECURE_NONCE_LEN + 2];
    r.read_exact(&mut hdr).await?;
    let sealed_len =
        u16::from_be_bytes([hdr[SECURE_NONCE_LEN], hdr[SECURE_NONCE_LEN + 1]]) as usize;
    if let Some(limit) = plaintext_limit {
        if sealed_len > limit + SECURE_OVERHEAD {
            return Err(FragpocError::Protocol(format!(
                "secure body too large: {sealed_len}"
            )));
        }
    }
    let mut sealed = vec![0u8; sealed_len];
    r.read_exact(&mut sealed).await?;

    let mut nonce = [0u8; SECURE_NONCE_LEN];
    nonce.copy_from_slice(&hdr[..SECURE_NONCE_LEN]);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &sealed,
                aad: ad,
            },
        )
        .map_err(|_| FragpocError::Protocol("secure open failed".into()))?;
    if let Some(limit) = plaintext_limit {
        if plaintext.len() > limit {
            return Err(FragpocError::Protocol(format!(
                "secure plaintext too large: {}",
                plaintext.len()
            )));
        }
    }
    Ok((plaintext, nonce))
}

pub fn decode_secure_body_sync(
    key: [u8; 32],
    ad: &[u8],
    wire: &[u8],
    plaintext_limit: Option<usize>,
) -> io::Result<(Vec<u8>, [u8; SECURE_NONCE_LEN])> {
    if wire.len() < SECURE_NONCE_LEN + 2 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated secure body",
        ));
    }
    let sealed_len =
        u16::from_be_bytes([wire[SECURE_NONCE_LEN], wire[SECURE_NONCE_LEN + 1]]) as usize;
    if let Some(limit) = plaintext_limit {
        if sealed_len > limit + SECURE_OVERHEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "secure body too large",
            ));
        }
    }
    let body = wire
        .get(SECURE_NONCE_LEN + 2..SECURE_NONCE_LEN + 2 + sealed_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated sealed body"))?;
    let mut nonce = [0u8; SECURE_NONCE_LEN];
    nonce.copy_from_slice(&wire[..SECURE_NONCE_LEN]);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: body, aad: ad })
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "secure open failed"))?;
    Ok((plaintext, nonce))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_and_session_key_derivation_and_roundtrip() {
        let short_id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let sid = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let nonce = [0x42u8; SECURE_NONCE_LEN];

        let static_key = derive_secure_static_key(short_id);
        let session_key = derive_secure_session_key(static_key, sid, &nonce);
        assert_ne!(static_key, [0u8; 32]);
        assert_ne!(session_key, static_key);

        let ad = secure_request_ad(OP_OPEN_SECURE, &short_id);
        assert_eq!(&ad[..2], &[b'q', OP_OPEN_SECURE]);
        assert_eq!(&ad[2..], &short_id);

        let wire = encode_secure_body_with_nonce(static_key, &ad, &nonce, b"example.com:443\0")
            .expect("seal");
        let (plain, got_nonce) =
            decode_secure_body_sync(static_key, &ad, &wire, Some(64)).expect("open");
        assert_eq!(plain, b"example.com:443\0");
        assert_eq!(got_nonce, nonce);

        // Wrong AD must fail authentication.
        let bad_ad = secure_response_ad(OP_OPEN_SECURE, &short_id);
        assert!(decode_secure_body_sync(static_key, &bad_ad, &wire, Some(64)).is_err());
    }
}
