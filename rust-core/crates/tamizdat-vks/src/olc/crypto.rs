//! `olc` v2 encrypted record layer (exact wire parity with `olc/core/crypto/chacha.go`).
//!
//! Record layout:
//!   `magic "OLC2" (4B) | counter u64 BE (8B) | sender prefix (16B) | ciphertext | tag (16B)`
//! Nonce (24B XChaCha20-Poly1305):
//!   `sender prefix (16B) | counter u64 BE (8B)`
//! Key derivation:
//!   HKDF-SHA256(ikm=psk, salt=none, info="olcrtc/v2/client-to-server" | "olcrtc/v2/server-to-client")

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use lru::LruCache;
use parking_lot::Mutex;
use rand::RngCore;
use sha2::Sha256;
use thiserror::Error;

pub const CLIENT_TO_SERVER_LABEL: &str = "olcrtc/v2/client-to-server";
pub const SERVER_TO_CLIENT_LABEL: &str = "olcrtc/v2/server-to-client";
pub const RECORD_MAGIC: &[u8; 4] = b"OLC2";
pub const NONCE_PREFIX_SIZE: usize = 16;
pub const RECORD_HEADER_SIZE: usize = 4 + 8 + NONCE_PREFIX_SIZE; // 28
pub const TAG_OVERHEAD: usize = 16;
/// Fixed wire overhead: magic(4) + counter(8) + prefix(16) + Poly1305 tag(16) = 44 bytes.
pub const WIRE_OVERHEAD: usize = RECORD_HEADER_SIZE + TAG_OVERHEAD;
pub const KEY_SIZE: usize = 32;
const REPLAY_WINDOW_SIZE: u64 = 64;
const MAX_REPLAY_SENDERS: usize = 256;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid key size: got {0}, want 32")]
    InvalidKeySize(usize),
    #[error("record too short: got {0}")]
    RecordTooShort(usize),
    #[error("bad record magic")]
    BadRecordMagic,
    #[error("invalid record counter (zero)")]
    InvalidCounter,
    #[error("record authentication failed")]
    Authentication,
    #[error("duplicate record")]
    ReplayDuplicate,
    #[error("record too old")]
    ReplayTooOld,
    #[error("record counter exhausted")]
    CounterExhausted,
    #[error("hkdf expand failed")]
    HkdfExpand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Role::Client => f.write_str("client"),
            Role::Server => f.write_str("server"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReplayKey {
    prefix: [u8; NONCE_PREFIX_SIZE],
    lane: Vec<u8>,
}

struct ReplayState {
    highest: u64,
    seen: u64,
}

struct ReplayCache {
    lru: LruCache<ReplayKey, ReplayState>,
}

impl ReplayCache {
    fn new() -> Self {
        Self {
            lru: LruCache::new(NonZeroUsize::new(MAX_REPLAY_SENDERS).expect("non-zero")),
        }
    }

    fn accept(
        &mut self,
        prefix: [u8; NONCE_PREFIX_SIZE],
        lane: &[u8],
        counter: u64,
    ) -> Result<(), CryptoError> {
        let key = ReplayKey {
            prefix,
            lane: lane.to_vec(),
        };
        if let Some(state) = self.lru.get_mut(&key) {
            if counter > state.highest {
                let shift = counter - state.highest;
                if shift >= REPLAY_WINDOW_SIZE {
                    state.seen = 1;
                } else {
                    state.seen = (state.seen << shift) | 1;
                }
                state.highest = counter;
                return Ok(());
            }
            let age = state.highest - counter;
            if age >= REPLAY_WINDOW_SIZE {
                return Err(CryptoError::ReplayTooOld);
            }
            let mask = 1u64 << age;
            if (state.seen & mask) != 0 {
                return Err(CryptoError::ReplayDuplicate);
            }
            state.seen |= mask;
            Ok(())
        } else {
            self.lru.put(
                key,
                ReplayState {
                    highest: counter,
                    seen: 1,
                },
            );
            Ok(())
        }
    }
}

/// Directional XChaCha20-Poly1305 key set with per-(prefix, lane) replay protection.
pub struct KeySet {
    send_aead: XChaCha20Poly1305,
    send_prefix: [u8; NONCE_PREFIX_SIZE],
    send_counter: AtomicU64,
    recv_aead: XChaCha20Poly1305,
    replay: Mutex<ReplayCache>,
}

impl KeySet {
    /// Derives independent directional keys from a 32-byte PSK.
    pub fn new(psk: &[u8], role: Role) -> Result<Self, CryptoError> {
        if psk.len() != KEY_SIZE {
            return Err(CryptoError::InvalidKeySize(psk.len()));
        }
        let client_key = derive_key(psk, CLIENT_TO_SERVER_LABEL)?;
        let server_key = derive_key(psk, SERVER_TO_CLIENT_LABEL)?;
        let (send_key, recv_key) = match role {
            Role::Client => (client_key, server_key),
            Role::Server => (server_key, client_key),
        };
        let mut prefix = [0u8; NONCE_PREFIX_SIZE];
        rand::thread_rng().fill_bytes(&mut prefix);
        Ok(Self {
            send_aead: XChaCha20Poly1305::new((&send_key).into()),
            send_prefix: prefix,
            send_counter: AtomicU64::new(0),
            recv_aead: XChaCha20Poly1305::new((&recv_key).into()),
            replay: Mutex::new(ReplayCache::new()),
        })
    }

    /// Convenience constructor decoding a 64-character hex PSK.
    pub fn from_hex(key_hex: &str, role: Role) -> Result<Self, CryptoError> {
        let raw = hex::decode(key_hex.trim()).map_err(|_| CryptoError::InvalidKeySize(0))?;
        Self::new(&raw, role)
    }

    fn next_counter(&self) -> Result<u64, CryptoError> {
        let mut cur = self.send_counter.load(Ordering::Relaxed);
        loop {
            if cur == u64::MAX {
                return Err(CryptoError::CounterExhausted);
            }
            match self.send_counter.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(cur + 1),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Seals one v2 record with the given AAD.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let counter = self.next_counter()?;
        let mut nonce_bytes = [0u8; 24];
        nonce_bytes[..NONCE_PREFIX_SIZE].copy_from_slice(&self.send_prefix);
        nonce_bytes[NONCE_PREFIX_SIZE..].copy_from_slice(&counter.to_be_bytes());
        let nonce = XNonce::from_slice(&nonce_bytes);

        let ct = self
            .send_aead
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Authentication)?;

        let mut out = Vec::with_capacity(RECORD_HEADER_SIZE + ct.len());
        out.extend_from_slice(RECORD_MAGIC);
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&self.send_prefix);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Authenticates and opens one v2 record, checking replay protection only after AEAD verification.
    pub fn open(&self, record: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if record.len() < WIRE_OVERHEAD {
            return Err(CryptoError::RecordTooShort(record.len()));
        }
        if &record[..4] != RECORD_MAGIC {
            return Err(CryptoError::BadRecordMagic);
        }
        let counter = u64::from_be_bytes(record[4..12].try_into().expect("8 bytes"));
        if counter == 0 {
            return Err(CryptoError::InvalidCounter);
        }
        let mut prefix = [0u8; NONCE_PREFIX_SIZE];
        prefix.copy_from_slice(&record[12..RECORD_HEADER_SIZE]);

        let mut nonce_bytes = [0u8; 24];
        nonce_bytes[..NONCE_PREFIX_SIZE].copy_from_slice(&prefix);
        nonce_bytes[NONCE_PREFIX_SIZE..].copy_from_slice(&counter.to_be_bytes());
        let nonce = XNonce::from_slice(&nonce_bytes);

        let plaintext = self
            .recv_aead
            .decrypt(
                nonce,
                Payload {
                    msg: &record[RECORD_HEADER_SIZE..],
                    aad,
                },
            )
            .map_err(|_| CryptoError::Authentication)?;

        self.replay.lock().accept(prefix, aad, counter)?;
        Ok(plaintext)
    }
}

fn derive_key(psk: &[u8], label: &str) -> Result<[u8; KEY_SIZE], CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, psk);
    let mut key = [0u8; KEY_SIZE];
    hk.expand(label.as_bytes(), &mut key)
        .map_err(|_| CryptoError::HkdfExpand)?;
    Ok(key)
}
