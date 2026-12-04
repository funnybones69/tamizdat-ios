//! Per-`(server_addr, shortID)` SessionID v2 nonce cache — 1:1 port of Go
//! `sessionid_cache.go` (review-C tell #12).
//!
//! Hands out 8-byte nonces formatted as `stable_random(6) || counter(u16 be)`
//! with jittered TTL in `[30 min, 120 min]`. Counter exhaustion (`u16::MAX`) or
//! TTL expiry reseeds the 6-byte stable prefix.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// Per-entry TTL floor (30 min).
pub const TTL_MIN: Duration = Duration::from_secs(30 * 60);
/// Per-entry TTL ceiling (120 min).
pub const TTL_MAX: Duration = Duration::from_secs(120 * 60);
/// Bytes of the nonce kept stable across reconnects within TTL.
pub const STABLE_RANDOM_LEN: usize = 6;
/// Total SessionID nonce length.
pub const NONCE_LEN: usize = 8;

/// Wall-clock abstraction allowing deterministic time control in tests.
pub trait Clock: Send + Sync {
    fn now(&self) -> SystemTime;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Deterministic clock for unit tests.
#[derive(Debug)]
pub struct ManualClock(Mutex<SystemTime>);

impl ManualClock {
    pub fn new(unix_secs: u64) -> Self {
        Self(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(unix_secs),
        ))
    }

    pub fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

/// Entropy source matching Go's `io.Reader` (`rand.Reader`).
pub trait NonceRng: Send + Sync {
    fn fill(&self, buf: &mut [u8]) -> io::Result<()>;
}

#[derive(Debug, Default)]
pub struct OsNonceRng;

impl NonceRng for OsNonceRng {
    fn fill(&self, buf: &mut [u8]) -> io::Result<()> {
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(buf);
        Ok(())
    }
}

/// Deterministic repeating RNG for unit tests.
#[derive(Debug)]
pub struct FixedRng {
    pattern: Vec<u8>,
    idx: Mutex<usize>,
}

impl FixedRng {
    pub fn new(pattern: &[u8]) -> Self {
        let pattern = if pattern.is_empty() {
            vec![0xAA]
        } else {
            pattern.to_vec()
        };
        Self {
            pattern,
            idx: Mutex::new(0),
        }
    }
}

impl NonceRng for FixedRng {
    fn fill(&self, buf: &mut [u8]) -> io::Result<()> {
        let mut idx = self.idx.lock().unwrap();
        for slot in buf.iter_mut() {
            *slot = self.pattern[*idx % self.pattern.len()];
            *idx += 1;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    server_addr: String,
    short_id: [u8; 8],
}

struct CacheEntry {
    stable_random: [u8; STABLE_RANDOM_LEN],
    counter: u16,
    expires_at: SystemTime,
}

/// Thread-safe SessionID v2 nonce cache keyed by `(server_addr, short_id)`.
pub struct SessionIdCache {
    entries: Mutex<HashMap<CacheKey, CacheEntry>>,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn NonceRng>,
}

impl Default for SessionIdCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionIdCache {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            clock: Arc::new(SystemClock),
            rng: Arc::new(OsNonceRng),
        }
    }

    pub fn with_clock_and_rng(clock: Arc<dyn Clock>, rng: Arc<dyn NonceRng>) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            clock,
            rng,
        }
    }

    /// Acquire the next 8-byte nonce (`stable_random(6) || counter(u16 be)`).
    pub fn acquire(&self, server_addr: &str, short_id: [u8; 8]) -> io::Result<[u8; NONCE_LEN]> {
        let mut entries = self.entries.lock().unwrap();
        let key = CacheKey {
            server_addr: server_addr.to_string(),
            short_id,
        };
        let now = self.clock.now();
        let need_reseed = match entries.get(&key) {
            None => true,
            Some(e) => now > e.expires_at || e.counter == u16::MAX,
        };
        if need_reseed {
            let mut stable_random = [0u8; STABLE_RANDOM_LEN];
            self.rng.fill(&mut stable_random)?;
            let ttl = self.random_ttl()?;
            entries.insert(
                key.clone(),
                CacheEntry {
                    stable_random,
                    counter: 0,
                    expires_at: now + ttl,
                },
            );
        }

        let entry = entries.get_mut(&key).expect("entry inserted above");
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..STABLE_RANDOM_LEN].copy_from_slice(&entry.stable_random);
        nonce[STABLE_RANDOM_LEN..].copy_from_slice(&entry.counter.to_be_bytes());
        entry.counter = entry.counter.wrapping_add(1);
        Ok(nonce)
    }

    /// Return the currently cached 6-byte stable prefix if present and unexpired.
    pub fn peek_stable_random(
        &self,
        server_addr: &str,
        short_id: [u8; 8],
    ) -> Option<[u8; STABLE_RANDOM_LEN]> {
        let entries = self.entries.lock().unwrap();
        let key = CacheKey {
            server_addr: server_addr.to_string(),
            short_id,
        };
        let entry = entries.get(&key)?;
        if self.clock.now() > entry.expires_at {
            return None;
        }
        Some(entry.stable_random)
    }

    /// Drop any cached entry for `(server_addr, short_id)` so the next dial reseeds.
    pub fn forget(&self, server_addr: &str, short_id: [u8; 8]) {
        let mut entries = self.entries.lock().unwrap();
        entries.remove(&CacheKey {
            server_addr: server_addr.to_string(),
            short_id,
        });
    }

    fn random_ttl(&self) -> io::Result<Duration> {
        let mut buf = [0u8; 8];
        self.rng.fill(&mut buf)?;
        let span = (TTL_MAX - TTL_MIN).as_nanos() as u64;
        if span == 0 {
            return Ok(TTL_MIN);
        }
        let jitter = Duration::from_nanos(u64::from_be_bytes(buf) % span);
        Ok(TTL_MIN + jitter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn reuses_stable_prefix_and_increments_counter_until_ttl_or_forget() {
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let rng = Arc::new(FixedRng::new(&[
            1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 9, 8, 7, 6, 5, 4,
        ]));
        let cache = SessionIdCache::with_clock_and_rng(clock.clone(), rng);
        let sid = *b"short123";

        let n0 = cache.acquire("srv:443", sid).unwrap();
        let n1 = cache.acquire("srv:443", sid).unwrap();
        assert_eq!(&n0[..6], &n1[..6]);
        assert_eq!(u16::from_be_bytes([n0[6], n0[7]]), 0);
        assert_eq!(u16::from_be_bytes([n1[6], n1[7]]), 1);
        assert_eq!(
            cache.peek_stable_random("srv:443", sid),
            Some([1, 2, 3, 4, 5, 6])
        );

        // Advance past max TTL -> must reseed.
        clock.advance(TTL_MAX + Duration::from_secs(1));
        assert_eq!(cache.peek_stable_random("srv:443", sid), None);
        let n2 = cache.acquire("srv:443", sid).unwrap();
        assert_ne!(&n2[..6], &n0[..6]);
        assert_eq!(u16::from_be_bytes([n2[6], n2[7]]), 0);

        cache.forget("srv:443", sid);
        assert_eq!(cache.peek_stable_random("srv:443", sid), None);
    }

    #[test]
    fn concurrent_acquires_yield_unique_nonces() {
        let cache = Arc::new(SessionIdCache::new());
        let sid = *b"conc1234";
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let cache = cache.clone();
                std::thread::spawn(move || {
                    (0..64)
                        .map(|_| cache.acquire("srv:443", sid).unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut seen = HashSet::new();
        for h in handles {
            for nonce in h.join().unwrap() {
                assert!(seen.insert(nonce), "duplicate nonce under concurrency");
            }
        }
        assert_eq!(seen.len(), 512);
    }
}
