//! Atomic traffic & connection counters for `wgturnclient` — 1:1 port of Go
//! `internal/wgturnclient/stats.go`.

use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

#[derive(Debug, Default)]
pub struct Stats {
    pub active_connections: AtomicI32,
    pub reconnects: AtomicI64,
    pub total_bytes_up: AtomicI64,
    pub total_bytes_down: AtomicI64,
    pub creds_errors: AtomicI64,
}

impl Stats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub async fn run_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(Duration::from_secs(3));
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = ticker.tick() => {
                    let active = self.active_connections.load(Ordering::Relaxed);
                    let up = self.total_bytes_up.load(Ordering::Relaxed);
                    let down = self.total_bytes_down.load(Ordering::Relaxed);
                    let total_mb = (up + down) as f64 / (1024.0 * 1024.0);
                    tracing::debug!(active, total_mb = format_args!("{total_mb:.2}"), "[wgturnclient-stats]");
                }
            }
        }
    }
}
