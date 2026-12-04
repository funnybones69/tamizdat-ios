//! Sliding-window replay guard — port of Go `replay_guard.go` (SPEC.md §3.4).
//!
//! * v2 replay key = `SHA-256(SessionID(32) || eph_pub(32))[:16]`
//! * legacy v1 replay key = `SHA-256(SessionID)[:16]`
//! * default 5-minute window, hard cap 65 536 entries (evicts oldest first).

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

pub const REPLAY_KEY_LEN: usize = 16;
const DEFAULT_WINDOW: Duration = Duration::from_secs(5 * 60);
const REPLAY_HARD_CAP: usize = 65_536;

/// 16-byte truncated SHA-256 replay key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplayKey([u8; REPLAY_KEY_LEN]);

impl ReplayKey {
    pub const fn from_bytes(bytes: [u8; REPLAY_KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn zero() -> Self {
        Self([0; REPLAY_KEY_LEN])
    }

    pub fn as_bytes(&self) -> &[u8; REPLAY_KEY_LEN] {
        &self.0
    }
}

/// v2 replay key: `SHA-256(SessionID(32) || eph_pub(32))[:16]`.
pub fn replay_key(session_id: &[u8; 32], eph_pub: &[u8; 32]) -> ReplayKey {
    let mut h = Sha256::new();
    h.update(session_id);
    h.update(eph_pub);
    let digest = h.finalize();
    ReplayKey(digest[..REPLAY_KEY_LEN].try_into().unwrap())
}

/// Legacy replay key: `SHA-256(SessionID)[:16]`.
pub fn legacy_replay_key(session_id: &[u8]) -> ReplayKey {
    let digest = Sha256::digest(session_id);
    ReplayKey(digest[..REPLAY_KEY_LEN].try_into().unwrap())
}

#[derive(Clone, Copy)]
struct HeapEntry {
    instant: Instant,
    key: ReplayKey,
}

impl PartialEq for HeapEntry {
    fn eq(&self, other: &Self) -> bool {
        self.instant == other.instant
    }
}
impl Eq for HeapEntry {}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.instant.cmp(&other.instant).reverse()
    }
}

pub struct ReplayGuard {
    seen: HashMap<ReplayKey, Instant>,
    heap: BinaryHeap<HeapEntry>,
    window: Duration,
    cap: usize,
    last_reap: Option<Instant>,
    hits: u64,
    evictions: u64,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ReplayGuard {
    pub fn new(window: Option<Duration>) -> Self {
        Self::with_capacity(window, REPLAY_HARD_CAP)
    }

    pub fn with_capacity(window: Option<Duration>, cap: usize) -> Self {
        Self {
            seen: HashMap::new(),
            heap: BinaryHeap::new(),
            window: window.filter(|w| !w.is_zero()).unwrap_or(DEFAULT_WINDOW),
            cap: cap.max(1),
            last_reap: None,
            hits: 0,
            evictions: 0,
        }
    }

    /// Return `true` if `key` is already in the active window (does not insert).
    pub fn seen(&mut self, key: ReplayKey, now: Instant) -> bool {
        self.reap(now, true);
        if let Some(&ts) = self.seen.get(&key) {
            if now.saturating_duration_since(ts) <= self.window {
                self.hits += 1;
                return true;
            }
            self.seen.remove(&key);
            self.evictions += 1;
        }
        false
    }

    /// Record `key` at timestamp `now`.
    pub fn insert(&mut self, key: ReplayKey, now: Instant) {
        self.reap(now, true);
        self.seen.insert(key, now);
        self.heap.push(HeapEntry { instant: now, key });
        self.evict_over_cap();
    }

    /// Atomic check-and-mark: returns `true` if fresh (now recorded), `false` on replay.
    pub fn check(&mut self, key: ReplayKey, now: Instant) -> bool {
        self.reap(now, true);
        if let Some(&ts) = self.seen.get(&key) {
            if now.saturating_duration_since(ts) <= self.window {
                self.hits += 1;
                return false;
            }
            self.seen.remove(&key);
            self.evictions += 1;
        }
        self.seen.insert(key, now);
        self.heap.push(HeapEntry { instant: now, key });
        self.evict_over_cap();
        true
    }

    pub fn size(&self) -> usize {
        self.seen.len()
    }

    pub fn hits(&self) -> u64 {
        self.hits
    }

    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    fn reap(&mut self, now: Instant, throttle: bool) {
        if throttle {
            if let Some(last) = self.last_reap {
                if now.saturating_duration_since(last) <= self.window / 4 {
                    return;
                }
            }
        }
        let mut evicted = 0u64;
        self.seen.retain(|_, t| {
            let keep = now.saturating_duration_since(*t) <= self.window;
            if !keep {
                evicted += 1;
            }
            keep
        });
        while let Some(front) = self.heap.peek() {
            if now.saturating_duration_since(front.instant) <= self.window {
                break;
            }
            self.heap.pop();
        }
        self.last_reap = Some(now);
        self.evictions += evicted;
    }

    fn evict_over_cap(&mut self) {
        while self.seen.len() > self.cap {
            let Some(oldest) = self.heap.pop() else {
                break;
            };
            let still_current = self
                .seen
                .get(&oldest.key)
                .is_some_and(|t| *t == oldest.instant);
            if still_current {
                self.seen.remove(&oldest.key);
                self.evictions += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u32) -> ReplayKey {
        let mut b = [0u8; REPLAY_KEY_LEN];
        b[..4].copy_from_slice(&n.to_be_bytes());
        ReplayKey(b)
    }

    #[test]
    fn basic_check_and_replay() {
        let mut g = ReplayGuard::new(None);
        let t0 = Instant::now();
        assert!(g.check(key(1), t0));
        assert!(!g.check(key(1), t0));
        assert!(g.seen(key(1), t0));
        assert!(g.check(key(2), t0));
        assert_eq!(g.size(), 2);
        assert_eq!(g.hits(), 2);
    }

    #[test]
    fn window_expiry() {
        let mut g = ReplayGuard::new(Some(Duration::from_millis(10)));
        let t0 = Instant::now();
        assert!(g.check(key(1), t0));
        let t1 = t0 + Duration::from_millis(20);
        assert!(g.check(key(1), t1));
    }

    #[test]
    fn hard_cap_evicts_oldest_unique_keys() {
        let mut g = ReplayGuard::with_capacity(None, 32);
        let t0 = Instant::now();
        for i in 0..42u32 {
            g.insert(key(i), t0 + Duration::from_micros(i as u64));
        }
        assert_eq!(g.size(), 32);
        assert_eq!(g.evictions(), 10);
        assert!(!g.seen(key(0), t0 + Duration::from_micros(50)));
        assert!(g.seen(key(41), t0 + Duration::from_micros(50)));
    }

    #[test]
    fn throttled_reap_skips_full_scan_and_still_honors_window_expiry() {
        let mut g = ReplayGuard::new(Some(Duration::from_secs(40)));
        let t0 = Instant::now();
        assert!(g.check(key(1), t0));
        assert_eq!(g.last_reap, Some(t0));

        // Within window/4 (10s), check() and seen() throttle full-table reap.
        let t1 = t0 + Duration::from_secs(5);
        assert!(g.check(key(2), t1));
        assert!(g.seen(key(1), t1));
        assert_eq!(g.last_reap, Some(t0));

        // Trigger a reap at t0 + 38s so last_reap advances close to key(1)'s expiry.
        let t2 = t0 + Duration::from_secs(38);
        assert!(g.check(key(3), t2));
        assert_eq!(g.last_reap, Some(t2));

        // At t0 + 41s, key(1) is expired (>40s) even though (t3 - last_reap) = 3s <= 10s
        // skips full-table reap: seen() and check() must still treat key(1) as expired.
        let t3 = t0 + Duration::from_secs(41);
        assert!(!g.seen(key(1), t3));
        assert_eq!(g.last_reap, Some(t2));
        assert!(g.check(key(1), t3));
        // key(2) was inserted at t0 + 5s (age 36s <= 40s), so it is still a replay.
        assert!(!g.check(key(2), t3));
    }
}
