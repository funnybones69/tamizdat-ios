//! Ordered profile failover supervisor (`internal/vks/olc/core/supervisor/supervisor.go`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use thiserror::Error;
use tokio::sync::watch;

pub const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(2);
pub const DEFAULT_HISTORY_LIMIT: usize = 20;
pub const EVENT_PROFILE_START: &str = "profile_start";
pub const EVENT_PROFILE_END: &str = "profile_end";

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("supervisor: no profiles configured")]
    NoProfiles,
    #[error("supervisor: max failover cycles exceeded after {cycles} cycle(s): {last_error}")]
    MaxCyclesExceeded { cycles: usize, last_error: String },
}

#[derive(Debug, Clone)]
pub struct Profile<C> {
    pub name: String,
    pub config: C,
}

#[derive(Debug, Clone)]
pub struct ProfileStatus {
    pub name: String,
    pub starts: usize,
    pub failures: usize,
    pub clean_ends: usize,
    pub last_started: Option<SystemTime>,
    pub last_ended: Option<SystemTime>,
    pub last_error: String,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub time: SystemTime,
    pub event_type: String,
    pub profile: String,
    pub cycle: usize,
    pub error: String,
}

#[derive(Debug, Clone)]
pub struct Status {
    pub cycle: usize,
    pub active_profile: String,
    pub active_profile_index: isize,
    pub profiles: Vec<ProfileStatus>,
    pub history: Vec<Event>,
    pub last_error: String,
}

pub struct SupervisorConfig<C> {
    pub profiles: Vec<Profile<C>>,
    pub retry_delay: Duration,
    pub max_cycles: usize,
    pub history_limit: usize,
    pub on_status: Option<Arc<dyn Fn(Status) + Send + Sync>>,
}

impl<C> SupervisorConfig<C> {
    pub fn new(profiles: Vec<Profile<C>>) -> Self {
        Self {
            profiles,
            retry_delay: DEFAULT_RETRY_DELAY,
            max_cycles: 0,
            history_limit: DEFAULT_HISTORY_LIMIT,
            on_status: None,
        }
    }
}

pub type ProfileRunner<C> = Arc<
    dyn Fn(C, watch::Receiver<bool>) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>
        + Send
        + Sync,
>;

/// Runs profiles in order, advancing with `retry_delay` whenever a profile exits while active.
pub async fn run_supervisor<C: Clone + Send + 'static>(
    mut cfg: SupervisorConfig<C>,
    runner: ProfileRunner<C>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), SupervisorError> {
    if cfg.profiles.is_empty() {
        return Err(SupervisorError::NoProfiles);
    }
    if cfg.retry_delay.is_zero() {
        cfg.retry_delay = DEFAULT_RETRY_DELAY;
    }
    let history_limit = if cfg.history_limit == 0 {
        DEFAULT_HISTORY_LIMIT
    } else {
        cfg.history_limit
    };

    let mut status = Status {
        cycle: 0,
        active_profile: String::new(),
        active_profile_index: -1,
        profiles: cfg
            .profiles
            .iter()
            .map(|p| ProfileStatus {
                name: p.name.clone(),
                starts: 0,
                failures: 0,
                clean_ends: 0,
                last_started: None,
                last_ended: None,
                last_error: String::new(),
            })
            .collect(),
        history: Vec::new(),
        last_error: String::new(),
    };

    let push_event = |st: &mut Status, ev: Event| {
        st.history.push(ev);
        if st.history.len() > history_limit {
            let drain = st.history.len() - history_limit;
            st.history.drain(..drain);
        }
        if let Some(cb) = &cfg.on_status {
            cb(st.clone());
        }
    };

    for cycle in 1usize.. {
        for (idx, profile) in cfg.profiles.iter().enumerate() {
            if *shutdown.borrow() {
                return Ok(());
            }
            let now = SystemTime::now();
            status.cycle = cycle;
            status.active_profile = profile.name.clone();
            status.active_profile_index = idx as isize;
            status.profiles[idx].starts += 1;
            status.profiles[idx].last_started = Some(now);
            push_event(
                &mut status,
                Event {
                    time: now,
                    event_type: EVENT_PROFILE_START.to_owned(),
                    profile: profile.name.clone(),
                    cycle,
                    error: String::new(),
                },
            );

            let res = runner(profile.config.clone(), shutdown.clone()).await;
            if *shutdown.borrow() {
                return Ok(());
            }

            let end_now = SystemTime::now();
            status.profiles[idx].last_ended = Some(end_now);
            let err_str = match &res {
                Ok(()) => {
                    status.profiles[idx].clean_ends += 1;
                    status.profiles[idx].last_error.clear();
                    "profile ended".to_owned()
                }
                Err(e) => {
                    let s = e.to_string();
                    status.profiles[idx].failures += 1;
                    status.profiles[idx].last_error = s.clone();
                    status.last_error = s.clone();
                    s
                }
            };
            push_event(
                &mut status,
                Event {
                    time: end_now,
                    event_type: EVENT_PROFILE_END.to_owned(),
                    profile: profile.name.clone(),
                    cycle,
                    error: if res.is_err() {
                        err_str.clone()
                    } else {
                        String::new()
                    },
                },
            );

            if cfg.max_cycles > 0 && cycle >= cfg.max_cycles && idx + 1 == cfg.profiles.len() {
                return Err(SupervisorError::MaxCyclesExceeded {
                    cycles: cycle,
                    last_error: format!("profile {:?}: {}", profile.name, err_str),
                });
            }

            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(cfg.retry_delay) => {}
            }
        }
    }
    Ok(())
}
