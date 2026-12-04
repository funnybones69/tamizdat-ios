//! Tunnel RTT probe with sliding ring buffer and p50/consecutive-failure stats
//! — port of Go `rtt_probe.go`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::traits::AsyncDialer;

/// Snapshot of RTT probe statistics (`-1` when no samples have been recorded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RttProbeStats {
    pub p50_ms: i64,
    pub count: usize,
    pub last_ms: i64,
    pub consec_fails: usize,
}

impl Default for RttProbeStats {
    fn default() -> Self {
        Self {
            p50_ms: -1,
            count: 0,
            last_ms: -1,
            consec_fails: 0,
        }
    }
}

#[derive(Default)]
struct State {
    samples: Vec<Duration>,
    consec_fails: usize,
}

/// Periodically dials a fixed reference target through an [`AsyncDialer`] and
/// tracks connect latency as a tunnel-RTT proxy.
pub struct RttProbe {
    target: String,
    period: Duration,
    dial_timeout: Duration,
    max_samples: usize,
    state: Mutex<State>,
}

impl RttProbe {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            period: Duration::from_secs(1),
            dial_timeout: Duration::from_secs(3),
            max_samples: 60,
            state: Mutex::new(State::default()),
        }
    }

    pub fn with_timing(mut self, period: Duration, dial_timeout: Duration) -> Self {
        self.period = period;
        self.dial_timeout = dial_timeout;
        self
    }

    pub fn with_max_samples(mut self, max_samples: usize) -> Self {
        self.max_samples = max_samples.max(1);
        self
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    /// Record a successful RTT measurement.
    pub fn record_sample(&self, rtt: Duration) {
        let mut st = self.state.lock().unwrap();
        st.consec_fails = 0;
        st.samples.push(rtt);
        if st.samples.len() > self.max_samples {
            let excess = st.samples.len() - self.max_samples;
            st.samples.drain(..excess);
        }
    }

    /// Record a failed probe attempt without overwriting healthy samples.
    pub fn record_failure(&self) {
        self.state.lock().unwrap().consec_fails += 1;
    }

    /// Run one dial probe against `dialer`.
    pub async fn probe_once(&self, dialer: &dyn AsyncDialer) -> bool {
        let start = Instant::now();
        match timeout(self.dial_timeout, dialer.dial_tcp(&self.target)).await {
            Ok(Ok(_stream)) => {
                self.record_sample(start.elapsed());
                true
            }
            _ => {
                self.record_failure();
                false
            }
        }
    }

    /// Spawn a background ticker probing `dialer` until the handle is aborted.
    pub fn spawn(self: &Arc<Self>, dialer: Arc<dyn AsyncDialer>) -> JoinHandle<()> {
        let probe = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(probe.period);
            tick.tick().await; // skip immediate first tick (matches Go time.NewTicker)
            loop {
                tick.tick().await;
                let _ = probe.probe_once(dialer.as_ref()).await;
            }
        })
    }

    /// Return current p50, sample count, last sample, and consecutive failures.
    pub fn snapshot(&self) -> RttProbeStats {
        let st = self.state.lock().unwrap();
        let mut out = RttProbeStats {
            p50_ms: -1,
            count: st.samples.len(),
            last_ms: -1,
            consec_fails: st.consec_fails,
        };
        if let Some(&last) = st.samples.last() {
            out.p50_ms = percentile_ms(&st.samples, 50);
            out.last_ms = last.as_millis() as i64;
        }
        out
    }
}

fn percentile_ms(samples: &[Duration], p: usize) -> i64 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = ((sorted.len() * p) / 100).min(sorted.len() - 1);
    sorted[idx].as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_tracks_ring_p50_and_consec_fails() {
        let probe = RttProbe::new("1.1.1.1:80").with_max_samples(3);
        assert_eq!(probe.snapshot(), RttProbeStats::default());

        probe.record_sample(Duration::from_millis(10));
        probe.record_sample(Duration::from_millis(50));
        probe.record_sample(Duration::from_millis(30));
        probe.record_sample(Duration::from_millis(90)); // evicts 10ms -> [50, 30, 90]

        let snap = probe.snapshot();
        assert_eq!(snap.count, 3);
        assert_eq!(snap.p50_ms, 50);
        assert_eq!(snap.last_ms, 90);
        assert_eq!(snap.consec_fails, 0);

        probe.record_failure();
        probe.record_failure();
        assert_eq!(probe.snapshot().consec_fails, 2);

        probe.record_sample(Duration::from_millis(20));
        assert_eq!(probe.snapshot().consec_fails, 0);
    }
}
