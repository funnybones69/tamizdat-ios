//! Downlink WireGuard transport-counter resequencer — 1:1 port of Go
//! `internal/wgturnclient/reorder.go`.

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicI64, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

pub const WG_TRANSPORT_DATA_TYPE: u8 = 4;
pub const WG_COUNTER_OFFSET: usize = 8;
pub const REORDER_MAX_HOLD: Duration = Duration::from_millis(40);
pub const REORDER_HEAP_CAP: usize = 8192;
pub const REORDER_REKEY_JUMP_BACK: u64 = 1 << 40;

#[derive(Debug, Clone, Eq, PartialEq)]
struct ReorderPkt {
    counter: u64,
    data: Vec<u8>,
}

impl Ord for ReorderPkt {
    fn cmp(&self, other: &Self) -> Ordering {
        self.counter.cmp(&other.counter)
    }
}

impl PartialOrd for ReorderPkt {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Resequences out-of-order WireGuard transport data packets (type 4) by their
/// little-endian u64 nonce counter before forwarding to the local WireGuard socket.
pub struct WgReorderer {
    heap: BinaryHeap<Reverse<ReorderPkt>>,
    next: u64,
    started: bool,
    last_deliv: Instant,
    dropped_dup: AtomicI64,
    reordered: AtomicI64,
}

impl Default for WgReorderer {
    fn default() -> Self {
        Self::new()
    }
}

impl WgReorderer {
    pub fn new() -> Self {
        Self {
            heap: BinaryHeap::new(),
            next: 0,
            started: false,
            last_deliv: Instant::now(),
            dropped_dup: AtomicI64::new(0),
            reordered: AtomicI64::new(0),
        }
    }

    pub fn dropped_dup(&self) -> i64 {
        self.dropped_dup.load(AtomicOrdering::Relaxed)
    }

    pub fn reordered(&self) -> i64 {
        self.reordered.load(AtomicOrdering::Relaxed)
    }

    /// Ingest one decrypted WireGuard packet and return zero or more packets
    /// ready to be delivered in order.
    pub fn handle(&mut self, pkt: Vec<u8>) -> Vec<Vec<u8>> {
        if pkt.len() < 16 || pkt[0] != WG_TRANSPORT_DATA_TYPE {
            self.last_deliv = Instant::now();
            return vec![pkt];
        }
        let counter = u64::from_le_bytes(
            pkt[WG_COUNTER_OFFSET..WG_COUNTER_OFFSET + 8]
                .try_into()
                .expect("8 bytes"),
        );
        if !self.started {
            self.started = true;
            self.next = counter;
        }
        let mut out = Vec::new();
        if counter.saturating_add(REORDER_REKEY_JUMP_BACK) < self.next {
            self.flush_all_into(&mut out);
            self.next = counter;
        }
        match counter.cmp(&self.next) {
            Ordering::Less => {
                self.dropped_dup.fetch_add(1, AtomicOrdering::Relaxed);
            }
            Ordering::Equal => {
                out.push(pkt);
                self.last_deliv = Instant::now();
                self.next = self.next.wrapping_add(1);
                self.drain_into(&mut out);
            }
            Ordering::Greater => {
                self.heap.push(Reverse(ReorderPkt { counter, data: pkt }));
                self.reordered.fetch_add(1, AtomicOrdering::Relaxed);
                if self.heap.len() > REORDER_HEAP_CAP {
                    self.flush_all_into(&mut out);
                }
            }
        }
        out
    }

    pub fn flush_gap_if_stale(&mut self) -> Vec<Vec<u8>> {
        if self.heap.is_empty() || self.last_deliv.elapsed() < REORDER_MAX_HOLD {
            return Vec::new();
        }
        self.flush_gap()
    }

    pub fn flush_gap(&mut self) -> Vec<Vec<u8>> {
        let Some(Reverse(first)) = self.heap.peek() else {
            return Vec::new();
        };
        self.next = first.counter;
        let mut out = Vec::new();
        self.drain_into(&mut out);
        out
    }

    fn drain_into(&mut self, out: &mut Vec<Vec<u8>>) {
        while let Some(Reverse(top)) = self.heap.peek() {
            if top.counter != self.next {
                break;
            }
            let Reverse(item) = self.heap.pop().expect("peeked");
            out.push(item.data);
            self.last_deliv = Instant::now();
            self.next = self.next.wrapping_add(1);
        }
    }

    fn flush_all_into(&mut self, out: &mut Vec<Vec<u8>>) {
        while let Some(Reverse(item)) = self.heap.pop() {
            out.push(item.data);
            self.last_deliv = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_wg_pkt(counter: u64) -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[0] = WG_TRANSPORT_DATA_TYPE;
        b[8..16].copy_from_slice(&counter.to_le_bytes());
        b
    }

    #[test]
    fn resequences_out_of_order_and_drops_duplicates() {
        let mut r = WgReorderer::new();
        assert_eq!(r.handle(make_wg_pkt(0)).len(), 1);
        assert!(r.handle(make_wg_pkt(2)).is_empty());
        assert!(r.handle(make_wg_pkt(3)).is_empty());
        let batch = r.handle(make_wg_pkt(1));
        let counters: Vec<u64> = batch
            .iter()
            .map(|p| u64::from_le_bytes(p[8..16].try_into().unwrap()))
            .collect();
        assert_eq!(counters, vec![1, 2, 3]);
        assert!(r.handle(make_wg_pkt(1)).is_empty());
        assert_eq!(r.dropped_dup(), 1);
        assert_eq!(r.reordered(), 2);
    }

    #[test]
    fn passes_handshakes_through_immediately() {
        let mut r = WgReorderer::new();
        let hs = vec![1u8; 148];
        assert_eq!(r.handle(hs.clone()), vec![hs]);
    }
}
