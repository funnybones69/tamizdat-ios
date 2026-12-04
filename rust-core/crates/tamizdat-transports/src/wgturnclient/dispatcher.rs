//! Multi-worker round-robin UDP packet dispatcher with downlink WireGuard
//! resequencing — 1:1 port of Go `internal/wgturnclient/dispatcher.go`.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

use super::reorder::WgReorderer;
use super::stats::Stats;

const RETURN_CH_BUF: usize = 384;
const READ_BUF_SIZE: usize = 1600;

pub type OnWorkerCountFn = Arc<dyn Fn(usize) + Send + Sync>;

pub struct WorkerSlot {
    pub id: usize,
    pub send_tx: mpsc::Sender<Vec<u8>>,
}

struct DispatcherInner {
    workers: Vec<Arc<WorkerSlot>>,
    rr_index: usize,
    count_generation: u64,
}

pub struct Dispatcher {
    local_sock: Arc<UdpSocket>,
    client_addr: Mutex<Option<SocketAddr>>,
    inner: Mutex<DispatcherInner>,
    return_tx: mpsc::Sender<Vec<u8>>,
    stats: Arc<Stats>,
    on_worker_count: Mutex<Option<OnWorkerCountFn>>,
    notify_state: Mutex<u64>,
    stop_tx: watch::Sender<bool>,
}

impl Dispatcher {
    pub fn start(local_sock: Arc<UdpSocket>, stats: Arc<Stats>) -> Arc<Self> {
        let (return_tx, mut return_rx) = mpsc::channel::<Vec<u8>>(RETURN_CH_BUF);
        let (stop_tx, stop_rx) = watch::channel(false);

        let disp = Arc::new(Self {
            local_sock,
            client_addr: Mutex::new(None),
            inner: Mutex::new(DispatcherInner {
                workers: Vec::new(),
                rr_index: 0,
                count_generation: 0,
            }),
            return_tx,
            stats,
            on_worker_count: Mutex::new(None),
            notify_state: Mutex::new(0),
            stop_tx,
        });

        // Read loop: local WireGuard UDP -> round-robin worker slots.
        {
            let d = Arc::clone(&disp);
            let mut rx_stop = stop_rx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; READ_BUF_SIZE];
                loop {
                    tokio::select! {
                        _ = rx_stop.changed() => return,
                        res = d.local_sock.recv_from(&mut buf) => {
                            let Ok((n, addr)) = res else {
                                if *rx_stop.borrow() {
                                    return;
                                }
                                tokio::time::sleep(Duration::from_millis(10)).await;
                                continue;
                            };
                            *d.client_addr.lock() = Some(addr);
                            d.stats.total_bytes_up.fetch_add(n as i64, Ordering::Relaxed);
                            let pkt = buf[..n].to_vec();
                            d.dispatch_uplink(pkt);
                        }
                    }
                }
            });
        }

        // Write loop: worker downlink -> WgReorderer -> local WireGuard UDP.
        {
            let d = Arc::clone(&disp);
            let mut rx_stop = stop_rx;
            tokio::spawn(async move {
                let mut reorderer = WgReorderer::new();
                let mut gap_tick = tokio::time::interval(Duration::from_millis(10));
                loop {
                    tokio::select! {
                        _ = rx_stop.changed() => return,
                        maybe_pkt = return_rx.recv() => {
                            let Some(pkt) = maybe_pkt else { return };
                            for ready in reorderer.handle(pkt) {
                                d.deliver_downlink(&ready).await;
                            }
                        }
                        _ = gap_tick.tick() => {
                            for ready in reorderer.flush_gap_if_stale() {
                                d.deliver_downlink(&ready).await;
                            }
                        }
                    }
                }
            });
        }

        disp
    }

    pub fn set_on_worker_count(&self, cb: Option<OnWorkerCountFn>) {
        *self.on_worker_count.lock() = cb;
    }

    pub fn return_sender(&self) -> mpsc::Sender<Vec<u8>> {
        self.return_tx.clone()
    }

    pub fn register(&self, slot: Arc<WorkerSlot>) {
        let (generation, count) = {
            let mut inner = self.inner.lock();
            inner.workers.push(Arc::clone(&slot));
            inner.count_generation += 1;
            (inner.count_generation, inner.workers.len())
        };
        self.notify_worker_count(generation, count);
        tracing::debug!(worker = slot.id, total = count, "[disp] worker registered");
    }

    pub fn unregister(&self, slot: &Arc<WorkerSlot>) {
        let (removed, generation, remaining) = {
            let mut inner = self.inner.lock();
            let before = inner.workers.len();
            inner.workers.retain(|w| !Arc::ptr_eq(w, slot));
            let removed = inner.workers.len() != before;
            if removed {
                inner.count_generation += 1;
            }
            (removed, inner.count_generation, inner.workers.len())
        };
        if removed {
            self.notify_worker_count(generation, remaining);
        }
        tracing::debug!(worker = slot.id, remaining, "[disp] worker unregistered");
    }

    pub fn worker_count(&self) -> usize {
        self.inner.lock().workers.len()
    }

    pub fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
    }

    fn notify_worker_count(&self, generation: u64, count: usize) {
        let cb = self.on_worker_count.lock().clone();
        if let Some(cb) = cb {
            let mut last = self.notify_state.lock();
            if generation <= *last {
                return;
            }
            *last = generation;
            drop(last);
            cb(count);
        }
    }

    fn dispatch_uplink(&self, pkt: Vec<u8>) {
        let mut inner = self.inner.lock();
        let nw = inner.workers.len();
        if nw == 0 {
            return;
        }
        let start = inner.rr_index % nw;
        let mut pkt = pkt;
        for i in 0..nw {
            let idx = (start + i) % nw;
            match inner.workers[idx].send_tx.try_send(pkt) {
                Ok(()) => {
                    inner.rr_index = (idx + 1) % nw;
                    return;
                }
                Err(mpsc::error::TrySendError::Full(returned))
                | Err(mpsc::error::TrySendError::Closed(returned)) => {
                    pkt = returned;
                }
            }
        }
        inner.rr_index = (start + 1) % nw;
    }

    async fn deliver_downlink(&self, pkt: &[u8]) {
        let target = *self.client_addr.lock();
        if let Some(addr) = target {
            if self.local_sock.send_to(pkt, addr).await.is_ok() {
                self.stats
                    .total_bytes_down
                    .fetch_add(pkt.len() as i64, Ordering::Relaxed);
            }
        }
    }
}
