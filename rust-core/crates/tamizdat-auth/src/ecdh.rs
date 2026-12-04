//! X25519 ECDH matching Go `crypto/ecdh` semantics (including rejection of
//! low-order points yielding an all-zero shared secret).

use rand::RngCore;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

/// 32-byte X25519 key material length.
pub const X25519_KEY_LEN: usize = 32;

/// A generated X25519 keypair (private scalar + derived public key).
#[derive(Debug, Clone)]
pub struct KeyPair {
    pub private: [u8; X25519_KEY_LEN],
    pub public: [u8; X25519_KEY_LEN],
}

/// Shared secret was all-zero (low-order / invalid peer point).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("x25519 shared secret is all-zero (low-order point)")]
pub struct ZeroSharedSecret;

/// Generate a fresh random X25519 keypair using OS entropy.
pub fn generate_keypair() -> KeyPair {
    let mut private = [0u8; X25519_KEY_LEN];
    rand::rngs::OsRng.fill_bytes(&mut private);
    let public = public_key_from_private(&private);
    KeyPair { private, public }
}

/// Derive the X25519 public key from a raw 32-byte private scalar.
pub fn public_key_from_private(private: &[u8; X25519_KEY_LEN]) -> [u8; X25519_KEY_LEN] {
    let secret = StaticSecret::from(*private);
    PublicKey::from(&secret).to_bytes()
}

/// Compute the X25519 shared secret between `private` and `peer_public`.
///
/// Rejects low-order points (all-zero output), matching Go `crypto/ecdh`.
pub fn shared_secret(
    private: &[u8; X25519_KEY_LEN],
    peer_public: &[u8; X25519_KEY_LEN],
) -> Result<[u8; X25519_KEY_LEN], ZeroSharedSecret> {
    let secret = StaticSecret::from(*private);
    let peer = PublicKey::from(*peer_public);
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(ZeroSharedSecret);
    }
    Ok(shared.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdh_is_symmetric() {
        let a = generate_keypair();
        let b = generate_keypair();
        let s1 = shared_secret(&a.private, &b.public).unwrap();
        let s2 = shared_secret(&b.private, &a.public).unwrap();
        assert_eq!(s1, s2);
        assert_ne!(s1, [0u8; 32]);
        assert_eq!(a.public, public_key_from_private(&a.private));
    }

    #[test]
    fn rejects_low_order_peer() {
        assert_eq!(shared_secret(&[1u8; 32], &[0u8; 32]), Err(ZeroSharedSecret));
    }
}
