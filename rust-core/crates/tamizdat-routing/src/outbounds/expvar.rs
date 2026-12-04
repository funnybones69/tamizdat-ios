//! Per-outbound live/peak stream tracker and exact `tamizdat_outbounds` expvar
//! JSON snapshot (`PANEL_CONTRACT.md` §2.1, Go `outbound_stream_tracker.go` +
//! `outbound_expvar.go`).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

#[derive(Debug, Default)]
struct OutboundStreamCounts {
    tcp: u64,
    udp: u64,
    peak_total: u64,
    peak_tcp: u64,
    peak_udp: u64,
    dial_failed_tcp: u64,
    dial_failed_udp: u64,
    last_failed_at: i64,
    last_failed_net: String,
    last_failed_err: String,
}

/// Peak counts returned by [`OutboundStreamTracker::acquire`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboundStreamPeak {
    pub total: u64,
    pub tcp: u64,
    pub udp: u64,
    pub advanced: bool,
}

/// Point-in-time live + failure counts for one outbound tag.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundStreamSnapshot {
    pub live_total: u64,
    pub live_tcp: u64,
    pub live_udp: u64,
    pub peak_total: u64,
    pub peak_tcp: u64,
    pub peak_udp: u64,
    pub dial_failed_tcp: u64,
    pub dial_failed_udp: u64,
    pub last_failed_at: i64,
    pub last_failed_net: String,
    pub last_failed_err: String,
}

/// Exact JSON entry emitted under `/debug/vars` -> `tamizdat_outbounds.<tag>`.
///
/// Field names match `PANEL_CONTRACT.md` §2.1 verbatim.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundExpvarEntry {
    pub tag: String,
    pub kind: String,
    pub h2_live_streams: u64,
    pub h2_live_tcp_streams: u64,
    pub h2_live_udp_streams: u64,
    pub h2_peak_streams: i64,
    pub h2_peak_tcp_streams: i64,
    pub h2_peak_udp_streams: i64,
    pub h2_peak_at: i64,
    pub h2_dial_failed_tcp_streams: u64,
    pub h2_dial_failed_udp_streams: u64,
    pub h2_dial_failed_at: i64,
    pub h2_dial_failed_network: String,
    pub h2_dial_failed_error: String,
}

/// RAII stream guard returned by [`OutboundStreamTracker::acquire`].
pub struct OutboundStreamGuard {
    tracker: Arc<OutboundStreamTracker>,
    tag: String,
    is_udp: bool,
    released: AtomicBool,
}

impl OutboundStreamGuard {
    pub fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.tracker.release(&self.tag, self.is_udp);
        }
    }
}

impl Drop for OutboundStreamGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Thread-safe per-outbound live/peak stream and dial-failure tracker.
#[derive(Debug, Default)]
pub struct OutboundStreamTracker {
    by_tag: Mutex<HashMap<String, OutboundStreamCounts>>,
}

impl OutboundStreamTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Increment live stream count for `(tag, network)` and return an RAII guard
    /// plus updated peak info.
    pub fn acquire(
        self: &Arc<Self>,
        tag: &str,
        network: &str,
    ) -> (OutboundStreamGuard, OutboundStreamPeak) {
        let is_udp = network.eq_ignore_ascii_case("udp");
        let peak = if tag.is_empty() {
            OutboundStreamPeak::default()
        } else {
            let mut map = self.by_tag.lock();
            let c = map.entry(tag.to_string()).or_default();
            if is_udp {
                c.udp += 1;
            } else {
                c.tcp += 1;
            }
            let total = c.tcp + c.udp;
            let mut advanced = false;
            if total > c.peak_total {
                c.peak_total = total;
                advanced = true;
            }
            if c.tcp > c.peak_tcp {
                c.peak_tcp = c.tcp;
                advanced = true;
            }
            if c.udp > c.peak_udp {
                c.peak_udp = c.udp;
                advanced = true;
            }
            OutboundStreamPeak {
                total: c.peak_total,
                tcp: c.peak_tcp,
                udp: c.peak_udp,
                advanced,
            }
        };

        let guard = OutboundStreamGuard {
            tracker: Arc::clone(self),
            tag: tag.to_string(),
            is_udp,
            released: AtomicBool::new(false),
        };
        (guard, peak)
    }

    fn release(&self, tag: &str, is_udp: bool) {
        if tag.is_empty() {
            return;
        }
        let mut map = self.by_tag.lock();
        if let Some(c) = map.get_mut(tag) {
            if is_udp {
                c.udp = c.udp.saturating_sub(1);
            } else {
                c.tcp = c.tcp.saturating_sub(1);
            }
        }
    }

    /// Record a dial failure for `(tag, network)` (truncating error string to 240 chars).
    pub fn record_dial_failure(&self, tag: &str, network: &str, err: Option<&str>) {
        if tag.is_empty() {
            return;
        }
        let mut map = self.by_tag.lock();
        let c = map.entry(tag.to_string()).or_default();
        if network.eq_ignore_ascii_case("udp") {
            c.dial_failed_udp += 1;
        } else {
            c.dial_failed_tcp += 1;
        }
        c.last_failed_at = unix_now();
        c.last_failed_net = network.to_string();
        c.last_failed_err = err
            .map(|e| e.chars().take(240).collect())
            .unwrap_or_default();
    }

    /// Snapshot live & failure stats for `tag`.
    pub fn snapshot(&self, tag: &str) -> OutboundStreamSnapshot {
        if tag.is_empty() {
            return OutboundStreamSnapshot::default();
        }
        let map = self.by_tag.lock();
        let Some(c) = map.get(tag) else {
            return OutboundStreamSnapshot::default();
        };
        OutboundStreamSnapshot {
            live_total: c.tcp + c.udp,
            live_tcp: c.tcp,
            live_udp: c.udp,
            peak_total: c.peak_total,
            peak_tcp: c.peak_tcp,
            peak_udp: c.peak_udp,
            dial_failed_tcp: c.dial_failed_tcp,
            dial_failed_udp: c.dial_failed_udp,
            last_failed_at: c.last_failed_at,
            last_failed_net: c.last_failed_net.clone(),
            last_failed_err: c.last_failed_err.clone(),
        }
    }
}

/// Persist new outbound stream peaks into SQLite `outbounds` (`persistOutboundStreamPeak`).
pub fn persist_outbound_stream_peak(
    conn: &Connection,
    tag: &str,
    peak: OutboundStreamPeak,
) -> Result<(), rusqlite::Error> {
    if tag.is_empty() || !peak.advanced {
        return Ok(());
    }
    let now = unix_now();
    let total = peak.total as i64;
    let tcp = peak.tcp as i64;
    let udp = peak.udp as i64;
    conn.execute(
        "UPDATE outbounds SET
            h2_peak_streams = MAX(COALESCE(h2_peak_streams, 0), ?1),
            h2_peak_tcp_streams = MAX(COALESCE(h2_peak_tcp_streams, 0), ?2),
            h2_peak_udp_streams = MAX(COALESCE(h2_peak_udp_streams, 0), ?3),
            h2_peak_at = ?4,
            updated_at = ?5
         WHERE tag = ?6
           AND (?1 > COALESCE(h2_peak_streams, 0)
             OR ?2 > COALESCE(h2_peak_tcp_streams, 0)
             OR ?3 > COALESCE(h2_peak_udp_streams, 0))",
        params![total, tcp, udp, now, now, tag],
    )?;
    Ok(())
}

/// Build the exact `tamizdat_outbounds` expvar JSON map from SQLite + live tracker.
pub fn outbound_expvar_snapshot(
    conn: &Connection,
    tracker: Option<&OutboundStreamTracker>,
) -> BTreeMap<String, OutboundExpvarEntry> {
    let mut out = BTreeMap::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT tag, kind,
                COALESCE(h2_peak_streams, 0),
                COALESCE(h2_peak_tcp_streams, 0),
                COALESCE(h2_peak_udp_streams, 0),
                COALESCE(h2_peak_at, 0)
         FROM outbounds ORDER BY tag",
    ) else {
        return out;
    };

    let Ok(mut rows) = stmt.query([]) else {
        return out;
    };
    while let Ok(Some(row)) = rows.next() {
        let Ok(tag) = row.get::<_, String>(0) else {
            continue;
        };
        let Ok(kind) = row.get::<_, String>(1) else {
            continue;
        };
        let peak = row.get::<_, i64>(2).unwrap_or(0);
        let peak_tcp = row.get::<_, i64>(3).unwrap_or(0);
        let peak_udp = row.get::<_, i64>(4).unwrap_or(0);
        let peak_at = row.get::<_, i64>(5).unwrap_or(0);

        let snap = tracker.map(|t| t.snapshot(&tag)).unwrap_or_default();
        out.insert(
            tag.clone(),
            OutboundExpvarEntry {
                tag,
                kind,
                h2_live_streams: snap.live_total,
                h2_live_tcp_streams: snap.live_tcp,
                h2_live_udp_streams: snap.live_udp,
                h2_peak_streams: peak,
                h2_peak_tcp_streams: peak_tcp,
                h2_peak_udp_streams: peak_udp,
                h2_peak_at: peak_at,
                h2_dial_failed_tcp_streams: snap.dial_failed_tcp,
                h2_dial_failed_udp_streams: snap.dial_failed_udp,
                h2_dial_failed_at: snap.last_failed_at,
                h2_dial_failed_network: snap.last_failed_net,
                h2_dial_failed_error: snap.last_failed_err,
            },
        );
    }
    out
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
