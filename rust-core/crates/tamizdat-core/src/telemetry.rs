//! Shared atomic telemetry counters and `/debug/vars` JSON snapshot helper —
//! 1:1 key parity with Go `telemetry.go` and `PANEL_CONTRACT.md` §2.2.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::OnceLock;

use serde_json::{Map, Value};

/// Process-wide telemetry counters published via `/debug/vars`.
#[derive(Debug, Default)]
pub struct TelemetryCounters {
    pub connect_total: AtomicI64,
    pub connect_auth_ok: AtomicI64,
    pub connect_auth_fail: AtomicI64,
    pub connect_replay_rejected: AtomicI64,
    pub connect_masquerade_dispatched: AtomicI64,
    pub masquerade_rate_limited: AtomicI64,
    pub connect_shortid_rate_limited: AtomicI64,

    pub tunnels_tcp_opened: AtomicI64,
    pub tunnels_tcp_closed: AtomicI64,
    pub tunnels_udp_opened: AtomicI64,
    pub tunnels_udp_closed: AtomicI64,

    pub ssrf_rejected_tcp: AtomicI64,
    pub ssrf_rejected_udp: AtomicI64,

    pub bundle_received_total: AtomicI64,
    pub bundle_applied_total: AtomicI64,
    pub bundle_fetch_errors_total: AtomicI64,

    pub bytes_client_to_target: AtomicI64,
    pub bytes_target_to_client: AtomicI64,
    pub masquerade_bytes_forwarded: AtomicI64,

    pub bytes_per_flow_sub_5kb: AtomicI64,
    pub bytes_per_flow_5_15kb: AtomicI64,
    pub bytes_per_flow_15_50kb: AtomicI64,
    pub bytes_per_flow_50kb_1mb: AtomicI64,
    pub bytes_per_flow_above_1mb: AtomicI64,

    pub handshake_duration_nanos_sum: AtomicI64,
    pub handshake_duration_nanos_count: AtomicI64,

    pub pool_transports_bulk_alive: AtomicI64,

    pub cert_padding_applied: AtomicI64,
    pub cert_padding_skipped_natural_chain: AtomicI64,
    pub cert_padding_skipped_disabled: AtomicI64,
    pub cert_padding_errors: AtomicI64,

    pub replay_hits: AtomicI64,
    pub replay_window_size: AtomicI64,
    pub replay_evictions: AtomicI64,
}

static GLOBAL: OnceLock<TelemetryCounters> = OnceLock::new();

/// Process-global telemetry counter registry.
pub fn global_telemetry() -> &'static TelemetryCounters {
    GLOBAL.get_or_init(TelemetryCounters::default)
}

impl TelemetryCounters {
    /// Attribute a closed flow's total byte count to its histogram bucket
    /// (Go `observeFlowBytes`).
    pub fn observe_flow_bytes(&self, n: i64) {
        let bucket = if n < 5 * 1024 {
            &self.bytes_per_flow_sub_5kb
        } else if n < 15 * 1024 {
            &self.bytes_per_flow_5_15kb
        } else if n < 50 * 1024 {
            &self.bytes_per_flow_15_50kb
        } else if n < 1024 * 1024 {
            &self.bytes_per_flow_50kb_1mb
        } else {
            &self.bytes_per_flow_above_1mb
        };
        bucket.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a completed handshake duration in nanoseconds.
    pub fn observe_handshake_nanos(&self, nanos: i64) {
        self.handshake_duration_nanos_sum
            .fetch_add(nanos.max(0), Ordering::Relaxed);
        self.handshake_duration_nanos_count
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Update the bulk H2 transport alive gauge.
    pub fn set_pool_bulk_alive(&self, alive: i64) {
        self.pool_transports_bulk_alive
            .store(alive, Ordering::Relaxed);
    }

    /// Snapshot all scalar counters into an expvar-compatible JSON map with
    /// exact Go key names (`PANEL_CONTRACT.md` §2.2).
    pub fn snapshot_json(&self) -> Map<String, Value> {
        let load = |a: &AtomicI64| Value::from(a.load(Ordering::Relaxed));
        let mut m = Map::new();
        m.insert("tamizdat.connect.total".into(), load(&self.connect_total));
        m.insert(
            "tamizdat.connect.auth_ok".into(),
            load(&self.connect_auth_ok),
        );
        m.insert(
            "tamizdat.connect.auth_fail".into(),
            load(&self.connect_auth_fail),
        );
        m.insert(
            "tamizdat.connect.replay_rejected".into(),
            load(&self.connect_replay_rejected),
        );
        m.insert(
            "tamizdat.connect.masquerade_dispatched".into(),
            load(&self.connect_masquerade_dispatched),
        );
        m.insert(
            "tamizdat.masquerade.rate_limited".into(),
            load(&self.masquerade_rate_limited),
        );
        m.insert(
            "tamizdat.connect.shortid_rate_limited".into(),
            load(&self.connect_shortid_rate_limited),
        );

        m.insert(
            "tamizdat.tunnels.tcp.opened".into(),
            load(&self.tunnels_tcp_opened),
        );
        m.insert(
            "tamizdat.tunnels.tcp.closed".into(),
            load(&self.tunnels_tcp_closed),
        );
        m.insert(
            "tamizdat.tunnels.udp.opened".into(),
            load(&self.tunnels_udp_opened),
        );
        m.insert(
            "tamizdat.tunnels.udp.closed".into(),
            load(&self.tunnels_udp_closed),
        );

        m.insert(
            "tamizdat.ssrf.rejected_tcp".into(),
            load(&self.ssrf_rejected_tcp),
        );
        m.insert(
            "tamizdat.ssrf.rejected_udp".into(),
            load(&self.ssrf_rejected_udp),
        );

        m.insert(
            "tamizdat_bundle_received_total".into(),
            load(&self.bundle_received_total),
        );
        m.insert(
            "tamizdat_bundle_applied_total".into(),
            load(&self.bundle_applied_total),
        );
        m.insert(
            "tamizdat_bundle_fetch_errors_total".into(),
            load(&self.bundle_fetch_errors_total),
        );

        m.insert(
            "tamizdat.bytes.client_to_target".into(),
            load(&self.bytes_client_to_target),
        );
        m.insert(
            "tamizdat.bytes.target_to_client".into(),
            load(&self.bytes_target_to_client),
        );
        m.insert(
            "tamizdat.masquerade.bytes_forwarded".into(),
            load(&self.masquerade_bytes_forwarded),
        );

        m.insert(
            "tamizdat.bytes_per_flow.sub_5kb".into(),
            load(&self.bytes_per_flow_sub_5kb),
        );
        m.insert(
            "tamizdat.bytes_per_flow.5_15kb".into(),
            load(&self.bytes_per_flow_5_15kb),
        );
        m.insert(
            "tamizdat.bytes_per_flow.15_50kb".into(),
            load(&self.bytes_per_flow_15_50kb),
        );
        m.insert(
            "tamizdat.bytes_per_flow.50kb_1mb".into(),
            load(&self.bytes_per_flow_50kb_1mb),
        );
        m.insert(
            "tamizdat.bytes_per_flow.above_1mb".into(),
            load(&self.bytes_per_flow_above_1mb),
        );

        m.insert(
            "tamizdat.handshake.duration_nanos_sum".into(),
            load(&self.handshake_duration_nanos_sum),
        );
        m.insert(
            "tamizdat.handshake.duration_nanos_count".into(),
            load(&self.handshake_duration_nanos_count),
        );
        m.insert(
            "tamizdat.pool.transports.bulk.alive".into(),
            load(&self.pool_transports_bulk_alive),
        );

        m.insert(
            "tamizdat.cert_padding.applied".into(),
            load(&self.cert_padding_applied),
        );
        m.insert(
            "tamizdat.cert_padding.skipped_natural_chain".into(),
            load(&self.cert_padding_skipped_natural_chain),
        );
        m.insert(
            "tamizdat.cert_padding.skipped_disabled".into(),
            load(&self.cert_padding_skipped_disabled),
        );
        m.insert(
            "tamizdat.cert_padding.errors".into(),
            load(&self.cert_padding_errors),
        );

        m.insert("tamizdat.replay.hits".into(), load(&self.replay_hits));
        m.insert(
            "tamizdat.replay.window_size".into(),
            load(&self.replay_window_size),
        );
        m.insert(
            "tamizdat.replay.evictions".into(),
            load(&self.replay_evictions),
        );
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_and_expvar_keys_match_contract() {
        let t = TelemetryCounters::default();
        t.observe_flow_bytes(1024);
        t.observe_flow_bytes(10 * 1024);
        t.observe_flow_bytes(30 * 1024);
        t.observe_flow_bytes(200 * 1024);
        t.observe_flow_bytes(2 * 1024 * 1024);
        t.observe_handshake_nanos(5_000_000);
        t.set_pool_bulk_alive(3);

        let snap = t.snapshot_json();
        assert_eq!(snap["tamizdat.bytes_per_flow.sub_5kb"], 1);
        assert_eq!(snap["tamizdat.bytes_per_flow.5_15kb"], 1);
        assert_eq!(snap["tamizdat.bytes_per_flow.15_50kb"], 1);
        assert_eq!(snap["tamizdat.bytes_per_flow.50kb_1mb"], 1);
        assert_eq!(snap["tamizdat.bytes_per_flow.above_1mb"], 1);
        assert_eq!(snap["tamizdat.handshake.duration_nanos_sum"], 5_000_000);
        assert_eq!(snap["tamizdat.handshake.duration_nanos_count"], 1);
        assert_eq!(snap["tamizdat.pool.transports.bulk.alive"], 3);
        assert!(snap.contains_key("tamizdat_bundle_received_total"));
        assert!(snap.contains_key("tamizdat.replay.window_size"));
    }
}
