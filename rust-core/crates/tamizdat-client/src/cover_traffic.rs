//! Background cover-traffic generator — 1:1 port of Go `cover_traffic.go`.
//!
//! Opens periodic H2 CONNECT streams to curated RKN-whitelist CDN/analytics
//! endpoints, emits a 5-byte TLS record header + 32 random bytes, reads up to
//! 4 KiB within 3 seconds, and closes so the H2 stream-size distribution blends
//! with normal browser background traffic.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rand::RngCore;
use tamizdat_core::AsyncDialer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

pub const DEFAULT_COVER_GAP_MIN: Duration = Duration::from_secs(30);
pub const DEFAULT_COVER_GAP_MAX: Duration = Duration::from_secs(90);
const COVER_READ_BUDGET: usize = 4096;
const COVER_READ_DEADLINE: Duration = Duration::from_secs(3);
const COVER_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Curated RKN-whitelist cover destinations matching Go `defaultCoverTargets`.
pub fn default_cover_targets() -> Vec<String> {
    vec![
        "mc.yandex.ru:443".into(),
        "an.yandex.ru:443".into(),
        "yastatic.net:443".into(),
        "top-fwz1.mail.ru:443".into(),
        "clck.yandex.ru:443".into(),
        "sun9-1.userapi.com:443".into(),
        "api-maps.yandex.ru:443".into(),
        "id.vk.com:443".into(),
    ]
}

/// Runtime handle for the background cover-traffic driver.
pub struct CoverDriver {
    targets: Arc<ArcSwap<Vec<String>>>,
    gap_min_ms: Arc<AtomicI64>,
    gap_max_ms: Arc<AtomicI64>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl CoverDriver {
    /// Start the background cover-traffic loop over `dialer`.
    pub fn start(dialer: Arc<dyn AsyncDialer>, initial_targets: Vec<String>) -> Self {
        let list = if initial_targets.is_empty() {
            default_cover_targets()
        } else {
            initial_targets
        };
        let targets = Arc::new(ArcSwap::from_pointee(list));
        let gap_min_ms = Arc::new(AtomicI64::new(DEFAULT_COVER_GAP_MIN.as_millis() as i64));
        let gap_max_ms = Arc::new(AtomicI64::new(DEFAULT_COVER_GAP_MAX.as_millis() as i64));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let t_targets = targets.clone();
        let t_min = gap_min_ms.clone();
        let t_max = gap_max_ms.clone();
        let task = tokio::spawn(async move {
            loop {
                let min_ms = t_min.load(Ordering::Relaxed).max(1) as u64;
                let max_ms = (t_max.load(Ordering::Relaxed).max(1) as u64).max(min_ms);
                let gap_ms = if max_ms > min_ms {
                    min_ms + crypto_rand_u64(max_ms - min_ms)
                } else {
                    min_ms
                };
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            return;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(gap_ms)) => {}
                }
                if *stop_rx.borrow() {
                    return;
                }
                let snap = t_targets.load();
                if snap.is_empty() {
                    continue;
                }
                let idx = crypto_rand_u64(snap.len() as u64) as usize;
                let target = snap[idx].clone();
                cover_once(dialer.as_ref(), &target).await;
            }
        });

        Self {
            targets,
            gap_min_ms,
            gap_max_ms,
            stop_tx,
            task,
        }
    }

    pub fn replace_targets(&self, new_targets: Vec<String>) {
        if !new_targets.is_empty() {
            self.targets.store(Arc::new(new_targets));
        }
    }

    pub fn replace_gap(&self, min: Duration, max: Duration) {
        if min.is_zero() || max.is_zero() || min > max {
            return;
        }
        self.gap_min_ms
            .store(min.as_millis() as i64, Ordering::Relaxed);
        self.gap_max_ms
            .store(max.as_millis() as i64, Ordering::Relaxed);
    }

    pub fn current_targets(&self) -> Vec<String> {
        (**self.targets.load()).clone()
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
        self.task.abort();
    }
}

impl Drop for CoverDriver {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Issue one best-effort cover request through `dialer`.
pub async fn cover_once(dialer: &dyn AsyncDialer, target: &str) {
    let Ok(Ok(mut stream)) = timeout(COVER_DIAL_TIMEOUT, dialer.dial_tcp(target)).await else {
        return;
    };
    let mut opening = [0u8; 37];
    opening[..5].copy_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x20]);
    rand::rngs::OsRng.fill_bytes(&mut opening[5..]);
    let _ = stream.write_all(&opening).await;

    let mut discard = [0u8; 1024];
    let mut remaining = COVER_READ_BUDGET;
    let _ = timeout(COVER_READ_DEADLINE, async {
        while remaining > 0 {
            let chunk = remaining.min(discard.len());
            match stream.read(&mut discard[..chunk]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => remaining -= n,
            }
        }
    })
    .await;
    let _ = stream.shutdown().await;
}

fn crypto_rand_u64(bound: u64) -> u64 {
    if bound == 0 {
        return 0;
    }
    let mut b = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut b);
    u64::from_be_bytes(b) % bound
}
