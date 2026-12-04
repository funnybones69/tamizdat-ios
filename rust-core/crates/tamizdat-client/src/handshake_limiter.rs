//! Client-side per-server sliding-window handshake rate limiter —
//! 1:1 port of Go `handshake_limiter.go` (incl. J-RR-1 jitter).

use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lru::LruCache;
use rand::RngCore;
use thiserror::Error;

pub const DEFAULT_HANDSHAKE_LIMIT: usize = 3;
pub const DEFAULT_HANDSHAKE_WINDOW: Duration = Duration::from_secs(20);
pub const CLIENT_LIMITER_MAP_CAP: usize = 1024;
const WAIT_JITTER_MAX_MS: u64 = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("tamizdat: handshake rate limited")]
pub struct HandshakeRateLimited;

/// Bounded LRU per-server sliding-window handshake limiter.
pub struct HandshakeLimiter {
    limit: usize,
    window: Duration,
    events: Mutex<LruCache<String, Vec<Instant>>>,
}

impl Default for HandshakeLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakeLimiter {
    pub fn new() -> Self {
        Self::with_config(DEFAULT_HANDSHAKE_LIMIT, DEFAULT_HANDSHAKE_WINDOW)
    }

    pub fn with_config(limit: usize, window: Duration) -> Self {
        let limit = if limit == 0 {
            DEFAULT_HANDSHAKE_LIMIT
        } else {
            limit
        };
        let window = if window.is_zero() {
            DEFAULT_HANDSHAKE_WINDOW
        } else {
            window
        };
        let cap = NonZeroUsize::new(CLIENT_LIMITER_MAP_CAP).unwrap();
        Self {
            limit,
            window,
            events: Mutex::new(LruCache::new(cap)),
        }
    }

    /// Wait until a handshake slot opens for `key` (or until `timeout` elapses,
    /// if provided). Adds `[0, 200] ms` CSPRNG jitter on throttle sleeps.
    pub async fn wait(&self, key: &str) {
        let key = if key.is_empty() { "default" } else { key };
        loop {
            let delay = self.reserve_or_delay(key, Instant::now());
            if delay.is_zero() {
                return;
            }
            let jitter = Duration::from_millis(crypto_rand_u64(WAIT_JITTER_MAX_MS + 1));
            tokio::time::sleep(delay + jitter).await;
        }
    }

    /// Wait with a bounded timeout, returning [`HandshakeRateLimited`] on expiry.
    pub async fn wait_timeout(
        &self,
        key: &str,
        budget: Duration,
    ) -> Result<(), HandshakeRateLimited> {
        tokio::time::timeout(budget, self.wait(key))
            .await
            .map_err(|_| HandshakeRateLimited)
    }

    /// Reserve a slot immediately (`Duration::ZERO`) or return the remaining
    /// wait duration until the oldest event leaves the sliding window.
    pub fn reserve_or_delay(&self, key: &str, now: Instant) -> Duration {
        let mut map = self.events.lock().unwrap();
        let entry = if let Some(v) = map.get_mut(key) {
            v
        } else {
            map.put(key.to_string(), Vec::with_capacity(self.limit));
            map.get_mut(key).unwrap()
        };

        entry.retain(|&ts| now.saturating_duration_since(ts) < self.window);
        if entry.len() < self.limit {
            entry.push(now);
            return Duration::ZERO;
        }
        let oldest = entry[0];
        self.window
            .saturating_sub(now.saturating_duration_since(oldest))
    }
}

fn crypto_rand_u64(bound: u64) -> u64 {
    if bound == 0 {
        return 0;
    }
    let mut buf = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    u64::from_be_bytes(buf) % bound
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_throttles_after_limit_and_recovers() {
        let limiter = HandshakeLimiter::with_config(2, Duration::from_secs(10));
        let t0 = Instant::now();
        assert_eq!(limiter.reserve_or_delay("srv:443", t0), Duration::ZERO);
        assert_eq!(
            limiter.reserve_or_delay("srv:443", t0 + Duration::from_secs(1)),
            Duration::ZERO
        );
        let delay = limiter.reserve_or_delay("srv:443", t0 + Duration::from_secs(2));
        assert_eq!(delay, Duration::from_secs(8));

        // Once the first event expires at t0+10s, a new slot opens immediately.
        assert_eq!(
            limiter.reserve_or_delay("srv:443", t0 + Duration::from_secs(10)),
            Duration::ZERO
        );
    }

    #[tokio::test]
    async fn wait_timeout_errors_when_budget_exceeded() {
        let limiter = HandshakeLimiter::with_config(1, Duration::from_secs(5));
        limiter.wait("a:443").await;
        let res = limiter
            .wait_timeout("a:443", Duration::from_millis(30))
            .await;
        assert_eq!(res, Err(HandshakeRateLimited));
    }
}
