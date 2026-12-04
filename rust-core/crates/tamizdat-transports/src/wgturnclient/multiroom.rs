//! Multi-room worker group planning and per-room credential cache — 1:1 port
//! of Go `internal/wgturnclient/multiroom.go`.

use std::time::Instant;

use super::creds::Credentials;

pub const WORKERS_PER_GROUP: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerGroupPlan {
    pub hash_index: usize,
    pub worker_count: usize,
}

#[derive(Debug, Clone)]
pub struct RoomCredentialCacheEntry {
    pub creds: Credentials,
    pub expires_at: Instant,
}

pub fn build_worker_group_plans(
    total_workers: usize,
    room_count: usize,
    workers_per_room: usize,
) -> Vec<WorkerGroupPlan> {
    if room_count == 0 {
        return Vec::new();
    }
    let mut plans = Vec::new();
    if workers_per_room > 0 {
        for room in 0..room_count {
            let mut remaining = workers_per_room;
            while remaining > 0 {
                let count = remaining.min(WORKERS_PER_GROUP);
                plans.push(WorkerGroupPlan {
                    hash_index: room,
                    worker_count: count,
                });
                remaining -= count;
            }
        }
        return plans;
    }

    let mut remaining = total_workers;
    let mut group = 0usize;
    while remaining > 0 {
        let count = remaining.min(WORKERS_PER_GROUP);
        plans.push(WorkerGroupPlan {
            hash_index: group % room_count,
            worker_count: count,
        });
        remaining -= count;
        group += 1;
    }
    plans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_single_and_multi_room() {
        let p = build_worker_group_plans(20, 2, 0);
        assert_eq!(
            p,
            vec![
                WorkerGroupPlan {
                    hash_index: 0,
                    worker_count: 12
                },
                WorkerGroupPlan {
                    hash_index: 1,
                    worker_count: 8
                },
            ]
        );
        let p2 = build_worker_group_plans(0, 2, 16);
        assert_eq!(
            p2,
            vec![
                WorkerGroupPlan {
                    hash_index: 0,
                    worker_count: 12
                },
                WorkerGroupPlan {
                    hash_index: 0,
                    worker_count: 4
                },
                WorkerGroupPlan {
                    hash_index: 1,
                    worker_count: 12
                },
                WorkerGroupPlan {
                    hash_index: 1,
                    worker_count: 4
                },
            ]
        );
    }
}
