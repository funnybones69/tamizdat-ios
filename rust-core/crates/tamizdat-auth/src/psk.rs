//! PSK derivation: `HKDF-SHA256(ikm = X25519 shared secret, salt = shortID(8),
//! info = "TAMIZDAT v1") -> 32 bytes`.

use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;

use crate::ecdh::{shared_secret, X25519_KEY_LEN};
use crate::sessionid::SHORT_ID_LEN;

/// Length of the derived PSK (Go `authKeyLen`).
pub const AUTH_KEY_LEN: usize = 32;

/// HKDF info label (Go `authLabel`).
const AUTH_LABEL: &[u8] = b"TAMIZDAT v1";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PskError {
    #[error("shared secret length {0}, want 32")]
    BadSharedLen(usize),
    #[error("HKDF expansion failed")]
    Hkdf,
    #[error("ECDH failed (low-order / invalid peer point)")]
    Ecdh,
}

/// Derive the 32-byte PSK from a 32-byte X25519 shared secret and 8-byte short ID.
pub fn derive_psk(
    shared: &[u8],
    short_id: &[u8; SHORT_ID_LEN],
) -> Result<[u8; AUTH_KEY_LEN], PskError> {
    if shared.len() != X25519_KEY_LEN {
        return Err(PskError::BadSharedLen(shared.len()));
    }
    let hk = Hkdf::<Sha256>::new(Some(short_id), shared);
    let mut okm = [0u8; AUTH_KEY_LEN];
    hk.expand(AUTH_LABEL, &mut okm)
        .map_err(|_| PskError::Hkdf)?;
    Ok(okm)
}

/// Derive the PSK on the client side from its ephemeral private key and the
/// server's static public key.
pub fn derive_client_psk(
    ephemeral_private_key: &[u8; X25519_KEY_LEN],
    server_public_key: &[u8; X25519_KEY_LEN],
    short_id: &[u8; SHORT_ID_LEN],
) -> Result<[u8; AUTH_KEY_LEN], PskError> {
    let shared =
        shared_secret(ephemeral_private_key, server_public_key).map_err(|_| PskError::Ecdh)?;
    derive_psk(&shared, short_id)
}

/// Derive the PSK on the server side from its static private key and the
/// client's ephemeral public key.
pub fn derive_server_psk(
    server_private_key: &[u8; X25519_KEY_LEN],
    ephemeral_public_key: &[u8; X25519_KEY_LEN],
    short_id: &[u8; SHORT_ID_LEN],
) -> Result<[u8; AUTH_KEY_LEN], PskError> {
    let shared =
        shared_secret(server_private_key, ephemeral_public_key).map_err(|_| PskError::Ecdh)?;
    derive_psk(&shared, short_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psk_layout_matches_hkdf_convention() {
        let shared = [0x11u8; 32];
        let short: [u8; 8] = *b"short123";
        let psk = derive_psk(&shared, &short).unwrap();
        let hk = Hkdf::<Sha256>::new(Some(&short), &shared);
        let mut expect = [0u8; 32];
        hk.expand(AUTH_LABEL, &mut expect).unwrap();
        assert_eq!(psk, expect);
    }

    #[test]
    fn rejects_wrong_shared_len() {
        assert_eq!(
            derive_psk(&[0u8; 31], &[0u8; 8]),
            Err(PskError::BadSharedLen(31))
        );
    }
}
