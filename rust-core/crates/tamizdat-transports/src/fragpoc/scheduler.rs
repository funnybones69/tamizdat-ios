//! Adaptive round-robin DOWN poll scheduler with anti-stick reapers,
//! porting Go `internal/transport/fragpoc/scheduler.go`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::Notify;

use super::client::ConnShared;

pub const SCHEDULER_IDLE_INITIAL: Duration = Duration::from_millis(100);
pub const SCHEDULER_IDLE_MAX: Duration = Duration::from_secs(2);
pub const SCHEDULER_ERROR_INITIAL: Duration = Duration::from_millis(100);
pub const SCHEDULER_ERROR_MAX: Duration = Duration::from_secs(2);

/// Bounds how long a stream may receive only transient DOWN failures before the
/// scheduler abandons it (anti-stick).
pub const SCHEDULER_STUCK_TIMEOUT: Duration = Duration::from_secs(75);

/// Bounds how long a stream may succeed with only empty idle DOWNs without
/// receiving real payload before the scheduler abandons it.
pub const SCHEDULER_APP_STUCK_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownPollOutcome {
    Data,
    Idle,
    Eof,
    Transient,
    Fatal,
    Closed,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SchedulerStats {
    pub active_conns: usize,
    pub queued_conns: usize,
    pub total_in_flight: usize,
}

struct SchedEntry {
    conn: Arc<ConnShared>,
    in_flight: usize,
    window: usize,
    next_poll: Option<Instant>,
    idle_delay: Duration,
    error_delay: Duration,
    last_progress: Instant,
    last_payload: Option<Instant>,
}

struct SchedulerInner {
    closed: bool,
    next: usize,
    order: Vec<u64>,
    entries: HashMap<u64, SchedEntry>,
    down_window: usize,
    stuck_timeout: Duration,
    app_stuck_timeout: Duration,
}

pub struct DownScheduler {
    inner: Mutex<SchedulerInner>,
    notify: Notify,
    closed: AtomicBool,
}

impl DownScheduler {
    pub fn start(down_workers: usize, down_window: usize) -> Arc<Self> {
        Self::start_with_timeouts(
            down_workers,
            down_window,
            SCHEDULER_STUCK_TIMEOUT,
            SCHEDULER_APP_STUCK_TIMEOUT,
        )
    }

    pub fn start_with_timeouts(
        down_workers: usize,
        down_window: usize,
        stuck_timeout: Duration,
        app_stuck_timeout: Duration,
    ) -> Arc<Self> {
        let sched = Arc::new(Self {
            inner: Mutex::new(SchedulerInner {
                closed: false,
                next: 0,
                order: Vec::new(),
                entries: HashMap::new(),
                down_window: down_window.max(1),
                stuck_timeout,
                app_stuck_timeout,
            }),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
        });
        for _ in 0..down_workers.max(1) {
            let s = Arc::clone(&sched);
            tokio::spawn(async move {
                s.worker_loop().await;
            });
        }
        sched
    }

    pub fn add_conn(&self, conn: Arc<ConnShared>) {
        if self.closed.load(Ordering::Acquire) || conn.is_closed_or_eof() {
            return;
        }
        let id = conn.id();
        {
            let mut inner = self.inner.lock();
            if inner.closed || inner.entries.contains_key(&id) {
                return;
            }
            inner.entries.insert(
                id,
                SchedEntry {
                    conn,
                    in_flight: 0,
                    window: 1,
                    next_poll: None,
                    idle_delay: SCHEDULER_IDLE_INITIAL,
                    error_delay: SCHEDULER_ERROR_INITIAL,
                    last_progress: Instant::now(),
                    last_payload: None,
                },
            );
            inner.order.push(id);
        }
        self.notify.notify_waiters();
    }

    pub fn remove_conn(&self, id: u64) {
        {
            let mut inner = self.inner.lock();
            if inner.entries.remove(&id).is_none() {
                return;
            }
            if let Some(pos) = inner.order.iter().position(|&k| k == id) {
                remove_at_locked(&mut inner, pos);
            }
        }
        self.notify.notify_waiters();
    }

    pub fn stats(&self) -> SchedulerStats {
        let inner = self.inner.lock();
        let total_in_flight = inner.entries.values().map(|e| e.in_flight).sum();
        SchedulerStats {
            active_conns: inner.entries.len(),
            queued_conns: inner.order.len(),
            total_in_flight,
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        {
            let mut inner = self.inner.lock();
            inner.closed = true;
            inner.entries.clear();
            inner.order.clear();
            inner.next = 0;
        }
        self.notify.notify_waiters();
    }

    async fn worker_loop(self: Arc<Self>) {
        while let Some(conn) = self.pick().await {
            let id = conn.id();
            let outcome = conn.run_scheduled_down_poll().await;
            self.finish(id, &conn, outcome);
        }
    }

    async fn pick(&self) -> Option<Arc<ConnShared>> {
        loop {
            let sleep_dur: Option<Duration>;
            let notified = self.notify.notified();
            tokio::pin!(notified);
            {
                let mut inner = self.inner.lock();
                if inner.closed {
                    return None;
                }
                if inner.order.is_empty() {
                    sleep_dur = None;
                } else {
                    let now = Instant::now();
                    let mut earliest: Option<Instant> = None;
                    let mut scanned = 0usize;
                    let mut total = inner.order.len();
                    let max_win = inner.down_window;
                    while scanned < total && !inner.order.is_empty() {
                        let idx = (inner.next + scanned) % inner.order.len();
                        let id = inner.order[idx];
                        let remove_dead = match inner.entries.get(&id) {
                            None => true,
                            Some(e) => e.conn.is_closed_or_eof(),
                        };
                        if remove_dead {
                            inner.entries.remove(&id);
                            remove_at_locked(&mut inner, idx);
                            total = total.saturating_sub(1);
                            continue;
                        }

                        let entry = inner.entries.get_mut(&id).expect("present");
                        if entry.window == 0 {
                            entry.window = 1;
                        }
                        if entry.window > max_win {
                            entry.window = max_win;
                        }
                        if entry.in_flight >= entry.window {
                            scanned += 1;
                            continue;
                        }
                        if entry.conn.down_queue_len() + entry.in_flight
                            >= entry.conn.down_queue_cap()
                        {
                            scanned += 1;
                            continue;
                        }
                        if let Some(next_at) = entry.next_poll {
                            if next_at > now {
                                earliest = Some(match earliest {
                                    None => next_at,
                                    Some(prev) => prev.min(next_at),
                                });
                                scanned += 1;
                                continue;
                            }
                        }

                        entry.in_flight += 1;
                        let conn = Arc::clone(&entry.conn);
                        inner.next = (idx + 1) % inner.order.len();
                        return Some(conn);
                    }

                    if let Some(target) = earliest {
                        sleep_dur = Some(target.saturating_duration_since(now));
                    } else {
                        let any_in_flight = inner.entries.values().any(|e| e.in_flight > 0);
                        if any_in_flight {
                            sleep_dur = None;
                        } else {
                            // All conns backpressured with zero in-flight; re-check briefly.
                            sleep_dur = Some(SCHEDULER_IDLE_INITIAL);
                        }
                    }
                }
            }

            match sleep_dur {
                None => notified.await,
                Some(d) if d.is_zero() => tokio::task::yield_now().await,
                Some(d) => {
                    tokio::select! {
                        _ = notified => {}
                        _ = tokio::time::sleep(d) => {}
                    }
                }
            }
        }
    }

    fn finish(&self, id: u64, conn: &Arc<ConnShared>, outcome: DownPollOutcome) {
        let mut stuck = false;
        {
            let mut inner = self.inner.lock();
            let down_window = inner.down_window;
            let stuck_timeout = inner.stuck_timeout;
            let app_stuck_timeout = inner.app_stuck_timeout;
            let mut remove_entry = false;

            if let Some(entry) = inner.entries.get_mut(&id) {
                entry.in_flight = entry.in_flight.saturating_sub(1);
                let now = Instant::now();
                match outcome {
                    DownPollOutcome::Data => {
                        if entry.window == 0 {
                            entry.window = 1;
                        }
                        if entry.window < down_window {
                            entry.window += 1;
                        }
                        entry.idle_delay = SCHEDULER_IDLE_INITIAL;
                        entry.error_delay = SCHEDULER_ERROR_INITIAL;
                        entry.next_poll = Some(now);
                        entry.last_progress = now;
                        entry.last_payload = Some(now);
                    }
                    DownPollOutcome::Idle => {
                        entry.window = 1;
                        entry.error_delay = SCHEDULER_ERROR_INITIAL;
                        let delay = if entry.idle_delay.is_zero() {
                            SCHEDULER_IDLE_INITIAL
                        } else {
                            entry.idle_delay
                        };
                        entry.next_poll = Some(now + delay);
                        entry.idle_delay = grow_delay(delay, SCHEDULER_IDLE_MAX);
                        entry.last_progress = now;
                        let last_payload = *entry.last_payload.get_or_insert(now);
                        if !app_stuck_timeout.is_zero()
                            && now.saturating_duration_since(last_payload) >= app_stuck_timeout
                        {
                            stuck = true;
                            remove_entry = true;
                        }
                    }
                    DownPollOutcome::Transient => {
                        if !stuck_timeout.is_zero()
                            && now.saturating_duration_since(entry.last_progress) >= stuck_timeout
                        {
                            stuck = true;
                            remove_entry = true;
                        } else {
                            entry.window = 1;
                            entry.idle_delay = SCHEDULER_IDLE_INITIAL;
                            let delay = if entry.error_delay.is_zero() {
                                SCHEDULER_ERROR_INITIAL
                            } else {
                                entry.error_delay
                            };
                            entry.next_poll = Some(now + delay);
                            entry.error_delay = grow_delay(delay, SCHEDULER_ERROR_MAX);
                        }
                    }
                    DownPollOutcome::Eof | DownPollOutcome::Fatal | DownPollOutcome::Closed => {
                        remove_entry = true;
                    }
                }
            }
            if remove_entry {
                inner.entries.remove(&id);
                if let Some(pos) = inner.order.iter().position(|&k| k == id) {
                    remove_at_locked(&mut inner, pos);
                }
            }
        }
        self.notify.notify_waiters();

        if stuck {
            conn.fail_stuck();
        }
    }
}

fn remove_at_locked(inner: &mut SchedulerInner, i: usize) {
    if i >= inner.order.len() {
        return;
    }
    inner.order.remove(i);
    if inner.order.is_empty() {
        inner.next = 0;
        return;
    }
    if inner.next > i {
        inner.next -= 1;
    }
    if inner.next >= inner.order.len() {
        inner.next = 0;
    }
}

fn grow_delay(current: Duration, max: Duration) -> Duration {
    let base = if current.is_zero() {
        SCHEDULER_IDLE_INITIAL
    } else {
        current
    };
    (base.saturating_mul(2)).min(max)
}
