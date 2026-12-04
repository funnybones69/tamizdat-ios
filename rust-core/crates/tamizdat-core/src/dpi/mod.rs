//! Client-side DPI-evasion transforms — port of Go `fragmenter.go`,
//! `fingerprint.go`, `shaper.go`, and `geneva.go`.

use std::time::Duration;

use rand::{Rng, RngCore};

pub mod fingerprint;
pub mod fragmenter;
pub mod geneva;
pub mod shaper;
pub mod sni;

/// Random integer in `[min, max)`; returns `min` when `min >= max`.
pub fn random_int(min: usize, max: usize) -> usize {
    if min >= max {
        return min;
    }
    rand::thread_rng().gen_range(min..max)
}

/// Random [`Duration`] in `[min, max)` backed by OS CSPRNG (`OsRng`).
pub fn random_duration(min: Duration, max: Duration) -> Duration {
    if min >= max {
        return min;
    }
    let span = (max - min).as_nanos() as u64;
    let mut buf = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    min + Duration::from_nanos(u64::from_le_bytes(buf) % span)
}
