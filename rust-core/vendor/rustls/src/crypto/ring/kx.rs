#![allow(clippy::duplicate_mod)]

use alloc::boxed::Box;
use core::fmt;

use super::ring_like::agreement;
use super::ring_like::rand::SystemRandom;
use crate::crypto::{ActiveKeyExchange, FfdheGroup, SharedSecret, SupportedKxGroup};
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::enums::NamedGroup;
use crate::rand::GetRandomFailed;

// TAMIZDAT PATCH (vendored rustls 0.23.44):
// The Tamizdat protocol authenticates clients via a 32-byte SessionID
// carried in the TLS legacy_session_id field. The SessionID is derived
// from the SAME X25519 ephemeral keypair that rustls generates for the
// TLS key_share (mirroring Go's uTLS usage in Tamizdat's client.go).
// To expose the ephemeral secret at ClientHello-build time, X25519 key
// generation for the key_share is done with `x25519-dalek` instead of
// ring's opaque `EphemeralPrivateKey`. Other groups (P-256, P-384) are
// unchanged and still use ring. See `session_id_hook` on ClientConfig.


/// A key-exchange group supported by *ring*.
struct KxGroup {
    /// The IANA "TLS Supported Groups" name of the group
    name: NamedGroup,

    /// The corresponding ring agreement::Algorithm
    agreement_algorithm: &'static agreement::Algorithm,

    /// Whether the algorithm is allowed by FIPS
    ///
    /// `SupportedKxGroup::fips()` is true if and only if the algorithm is allowed,
    /// _and_ the implementation is FIPS-validated.
    fips_allowed: bool,

    /// aws-lc-rs 1.9 and later accepts more formats of public keys than
    /// just uncompressed.
    ///
    /// That is not compatible with TLS:
    /// - TLS1.3 outlaws other encodings,
    /// - TLS1.2 negotiates other encodings (we only offer uncompressed), and
    ///   defaults to uncompressed if negotiation is not done.
    ///
    /// This function should return `true` if the basic shape of its argument
    /// is consistent with an uncompressed point encoding.  It does not need
    /// to verify that the point is on the curve (if the curve requires that
    /// for security); aws-lc-rs/ring must do that.
    pub_key_validator: fn(&[u8]) -> bool,
}

impl SupportedKxGroup for KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        // TAMIZDAT PATCH: X25519 uses x25519-dalek so the narrow
        // `ActiveKeyExchange::tamizdat_ecdh` operation can compute the
        // Tamizdat PSK shared secret from the SAME ephemeral keypair
        // (see crypto/mod.rs and ClientConfig::session_id_hook). All
        // other groups keep ring.
        if self.name == NamedGroup::X25519 {
            // The scalar is generated here and shared with
            // EphemeralSecret::random_from_rng via a one-shot RNG wrapper
            // so both hold identical bytes. Stored in a Zeroizing wrapper;
            // never exposed as raw bytes and never printed.
            use rand_core::{CryptoRng, RngCore};

            struct OneShot(pub [u8; 32], pub bool);
            impl RngCore for OneShot {
                fn next_u32(&mut self) -> u32 {
                    unimplemented!()
                }
                fn next_u64(&mut self) -> u64 {
                    unimplemented!()
                }
                fn fill_bytes(&mut self, dest: &mut [u8]) {
                    assert!(!self.1, "one-shot RNG reused");
                    self.1 = true;
                    dest.copy_from_slice(&self.0[..dest.len()]);
                }
                fn try_fill_bytes(
                    &mut self,
                    dest: &mut [u8],
                ) -> Result<(), rand_core::Error> {
                    self.fill_bytes(dest);
                    Ok(())
                }
            }
            impl CryptoRng for OneShot {}

            let mut raw = zeroize::Zeroizing::new([0u8; 32]);
            rand_core::OsRng.fill_bytes(&mut *raw);
            let secret = x25519_dalek::ReusableSecret::random_from_rng(OneShot(*raw, false));
            let public = x25519_dalek::PublicKey::from(&secret);
            return Ok(Box::new(DalekKeyExchange {
                secret,
                public: public.to_bytes(),
            }));
        }

        let rng = SystemRandom::new();
        let priv_key = agreement::EphemeralPrivateKey::generate(self.agreement_algorithm, &rng)
            .map_err(|_| GetRandomFailed)?;

        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| GetRandomFailed)?;

        Ok(Box::new(KeyExchange {
            name: self.name,
            agreement_algorithm: self.agreement_algorithm,
            priv_key,
            pub_key,
            pub_key_validator: self.pub_key_validator,
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn fips(&self) -> bool {
        self.fips_allowed && super::fips()
    }
}

impl fmt::Debug for KxGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name.fmt(f)
    }
}

/// Ephemeral ECDH on curve25519 (see RFC7748)
pub static X25519: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::X25519,
    agreement_algorithm: &agreement::X25519,

    // "Curves that are included in SP 800-186 but not included in SP 800-56Arev3 are
    //  not approved for key agreement. E.g., the ECDH X25519 and X448 key agreement
    //  schemes (defined in RFC 7748) that use Curve25519 and Curve448, respectively,
    //  are not compliant to SP 800-56Arev3."
    // -- <https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf>
    fips_allowed: false,

    pub_key_validator: |point: &[u8]| point.len() == 32,
};

/// Ephemeral ECDH on secp256r1 (aka NIST-P256)
pub static SECP256R1: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::secp256r1,
    agreement_algorithm: &agreement::ECDH_P256,
    fips_allowed: true,
    pub_key_validator: uncompressed_point,
};

/// Ephemeral ECDH on secp384r1 (aka NIST-P384)
pub static SECP384R1: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::secp384r1,
    agreement_algorithm: &agreement::ECDH_P384,
    fips_allowed: true,
    pub_key_validator: uncompressed_point,
};

fn uncompressed_point(point: &[u8]) -> bool {
    // See `UncompressedPointRepresentation`, which is a retelling of
    // SEC1 section 2.3.3 "Elliptic-Curve-Point-to-Octet-String Conversion"
    // <https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.8.2>
    matches!(point.first(), Some(0x04))
}

/// An in-progress key exchange.  This has the algorithm,
/// our private key, and our public key.
struct KeyExchange {
    name: NamedGroup,
    agreement_algorithm: &'static agreement::Algorithm,
    priv_key: agreement::EphemeralPrivateKey,
    pub_key: agreement::PublicKey,
    pub_key_validator: fn(&[u8]) -> bool,
}

// TAMIZDAT PATCH: X25519 key exchange backed by x25519-dalek. Semantics
// of `complete` are identical to ring's X25519 (RFC 7748 scalar
// multiplication, 32-byte shared secret, low-order peer keys rejected
// via `was_contributory`, mirroring Go's crypto/ecdh). The raw scalar
// is retained in a zeroizing wrapper ONLY so the narrow Tamizdat
// `tamizdat_ecdh` operation can use it; it is never exposed as bytes
// and never included in Debug output.
struct DalekKeyExchange {
    // ReusableSecret (non-consuming DH) is required because the same
    // ephemeral scalar is used twice by design: once for the TLS key
    // exchange (`complete`) and once for the additional Tamizdat ECDH
    // (`tamizdat_ecdh`). This mirrors Go's uTLS client, which reuses
    // ksk.Ecdhe for both ECDH computations. The secret still lives only
    // for the duration of this handshake object. x25519-dalek zeroizes
    // ReusableSecret on drop and deliberately does not expose its bytes;
    // the Tamizdat hook receives only the RESULT of the additional ECDH
    // (a `SharedSecret`), never the key material itself.
    secret: x25519_dalek::ReusableSecret,
    public: [u8; 32],
}

// TAMIZDAT PATCH: hide all fields (including the zeroizing scalar) from
// Debug output.
impl fmt::Debug for DalekKeyExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DalekKeyExchange")
            .field("group", &NamedGroup::X25519)
            .finish_non_exhaustive()
    }
}

impl DalekKeyExchange {
    /// TAMIZDAT PATCH: all-zero shared secret check (RFC 7748 §6.1 /
    /// Go crypto/ecdh parity). `x25519_dalek::SharedSecret::was_contributory`
    /// rejects the all-zero output and the low-order input points that
    /// would produce degenerate results.
    fn shared_ok(contributory: bool) -> Result<(), Error> {
        if contributory {
            Ok(())
        } else {
            Err(PeerMisbehaved::InvalidKeyShare.into())
        }
    }
}

impl ActiveKeyExchange for DalekKeyExchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let peer_arr: [u8; 32] = match peer.try_into() {
            Ok(p) => p,
            Err(_) => return Err(PeerMisbehaved::InvalidKeyShare.into()),
        };
        let shared = self.secret.diffie_hellman(&peer_arr.into());
        Self::shared_ok(shared.was_contributory())?;
        Ok(SharedSecret::from(&shared.to_bytes()[..]))
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn tamizdat_ecdh(
        &self,
        server_static_pub: &[u8; 32],
    ) -> Option<Result<SharedSecret, Error>> {
        // Reject the all-zero shared secret (low-order server point)
        // exactly like `complete` does.
        let peer_arr = x25519_dalek::PublicKey::from(*server_static_pub);
        let shared = self.secret.diffie_hellman(&peer_arr);
        if let Err(e) = Self::shared_ok(shared.was_contributory()) {
            return Some(Err(e));
        }
        Some(Ok(SharedSecret::from(&shared.to_bytes()[..])))
    }
}

impl ActiveKeyExchange for KeyExchange {
    /// Completes the key exchange, given the peer's public key.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if !(self.pub_key_validator)(peer) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let peer_key = agreement::UnparsedPublicKey::new(self.agreement_algorithm, peer);
        super::ring_shim::agree_ephemeral(self.priv_key, &peer_key)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare.into())
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    /// Return the group being used.
    fn group(&self) -> NamedGroup {
        self.name
    }

    /// Return the public key being used.
    fn pub_key(&self) -> &[u8] {
        self.pub_key.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use std::format;

    #[test]
    fn kxgroup_fmt_yields_name() {
        assert_eq!("X25519", format!("{:?}", super::X25519));
    }
}

#[cfg(bench)]
mod benchmarks {
    #[bench]
    fn bench_x25519(b: &mut test::Bencher) {
        bench_any(b, super::X25519);
    }

    #[bench]
    fn bench_ecdh_p256(b: &mut test::Bencher) {
        bench_any(b, super::SECP256R1);
    }

    #[bench]
    fn bench_ecdh_p384(b: &mut test::Bencher) {
        bench_any(b, super::SECP384R1);
    }

    fn bench_any(b: &mut test::Bencher, kxg: &dyn super::SupportedKxGroup) {
        b.iter(|| {
            let akx = kxg.start().unwrap();
            let pub_key = akx.pub_key().to_vec();
            test::black_box(akx.complete(&pub_key).unwrap());
        });
    }
}
