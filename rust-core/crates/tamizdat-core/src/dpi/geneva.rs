//! Adaptive Geneva-style ClientHello fragmentation strategies and per-server
//! Thompson-Sampling multi-armed bandit — port of Go `geneva.go`.

use std::collections::HashMap;
use std::f64::consts::PI;
use std::sync::Mutex;

use rand::RngCore;

use super::sni::find_sni_split_point;

/// Named ClientHello segmentation strategies (order matches Go `fragStrategies`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Strategy {
    SniSplit,
    FirstByte,
    Midpoint,
    TwoThirds,
    HeaderThenBody,
}

impl Strategy {
    pub const ALL: [Strategy; 5] = [
        Strategy::SniSplit,
        Strategy::FirstByte,
        Strategy::Midpoint,
        Strategy::TwoThirds,
        Strategy::HeaderThenBody,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Strategy::SniSplit => "sni_split",
            Strategy::FirstByte => "first_byte",
            Strategy::Midpoint => "midpoint",
            Strategy::TwoThirds => "two_thirds",
            Strategy::HeaderThenBody => "hdr_then_body",
        }
    }

    pub fn from_name(name: &str) -> Self {
        match name {
            "sni_split" => Strategy::SniSplit,
            "first_byte" => Strategy::FirstByte,
            "midpoint" => Strategy::Midpoint,
            "two_thirds" => Strategy::TwoThirds,
            "hdr_then_body" => Strategy::HeaderThenBody,
            _ => Strategy::SniSplit,
        }
    }

    /// Split a raw ClientHello record into segments to send as separate writes.
    pub fn split(self, data: &[u8]) -> Vec<&[u8]> {
        match self {
            Strategy::SniSplit => match find_sni_split_point(data) {
                Some(sp) if sp > 0 && sp < data.len() => vec![&data[..sp], &data[sp..]],
                _ => Strategy::Midpoint.split(data),
            },
            Strategy::FirstByte => {
                if data.len() < 2 {
                    vec![data]
                } else {
                    vec![&data[..1], &data[1..]]
                }
            }
            Strategy::Midpoint => {
                if data.len() < 2 {
                    vec![data]
                } else {
                    let mid = data.len() / 2;
                    vec![&data[..mid], &data[mid..]]
                }
            }
            Strategy::TwoThirds => {
                if data.len() < 3 {
                    vec![data]
                } else {
                    let sp = data.len() * 2 / 3;
                    vec![&data[..sp], &data[sp..]]
                }
            }
            Strategy::HeaderThenBody => {
                if data.len() <= 5 {
                    vec![data]
                } else {
                    vec![&data[..5], &data[5..]]
                }
            }
        }
    }
}

#[derive(Default)]
struct ServerStats {
    wins: [u64; 5],
    losses: [u64; 5],
}

impl ServerStats {
    fn index(s: Strategy) -> usize {
        match s {
            Strategy::SniSplit => 0,
            Strategy::FirstByte => 1,
            Strategy::Midpoint => 2,
            Strategy::TwoThirds => 3,
            Strategy::HeaderThenBody => 4,
        }
    }
}

/// Per-server Thompson-Sampling multi-armed bandit over [`Strategy::ALL`].
pub struct GenevaBandit {
    stats: Mutex<HashMap<String, ServerStats>>,
    deterministic_greedy: bool,
}

impl Default for GenevaBandit {
    fn default() -> Self {
        Self::new()
    }
}

impl GenevaBandit {
    pub fn new() -> Self {
        Self {
            stats: Mutex::new(HashMap::new()),
            deterministic_greedy: false,
        }
    }

    /// Create a greedy (non-exploring) bandit matching Go's `epsilon == 0` mode.
    pub fn greedy() -> Self {
        Self {
            stats: Mutex::new(HashMap::new()),
            deterministic_greedy: true,
        }
    }

    /// Pick a fragmentation strategy for `server`.
    pub fn pick(&self, server: &str) -> Strategy {
        let mut map = self.stats.lock().unwrap();
        let st = map.entry(server.to_string()).or_default();

        let mut best = Strategy::SniSplit;
        let mut best_score = -1.0f64;

        for s in Strategy::ALL {
            let idx = ServerStats::index(s);
            let wins = st.wins[idx] as f64;
            let losses = st.losses[idx] as f64;
            let score = if self.deterministic_greedy {
                (wins + 1.0) / (wins + losses + 2.0)
            } else {
                sample_beta(wins + 1.0, losses + 1.0)
            };
            if score > best_score {
                best_score = score;
                best = s;
            }
        }
        best
    }

    /// Record whether `strategy` succeeded (`won = true`) or failed on `server`.
    pub fn report_outcome(&self, server: &str, strategy: Strategy, won: bool) {
        let mut map = self.stats.lock().unwrap();
        let st = map.entry(server.to_string()).or_default();
        let idx = ServerStats::index(strategy);
        if won {
            st.wins[idx] += 1;
        } else {
            st.losses[idx] += 1;
        }
    }
}

fn rand_f64_01() -> f64 {
    let mut b = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut b);
    ((u64::from_be_bytes(b) >> 11) as f64) / ((1u64 << 53) as f64)
}

fn rand_f64_pos() -> f64 {
    let x = rand_f64_01();
    if x == 0.0 {
        1e-12
    } else {
        x
    }
}

fn std_normal() -> f64 {
    let u1 = rand_f64_pos();
    let u2 = rand_f64_01();
    (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos()
}

fn sample_gamma(k: f64) -> f64 {
    if k < 1.0 {
        return sample_gamma(k + 1.0) * rand_f64_pos().powf(1.0 / k);
    }
    let d = k - 1.0 / 3.0;
    let c = 1.0 / (9.0 * d).sqrt();
    loop {
        let x = std_normal();
        let v = 1.0 + c * x;
        if v <= 0.0 {
            continue;
        }
        let v = v * v * v;
        let u = rand_f64_01();
        if u < 1.0 - 0.0331 * x * x * x * x {
            return d * v;
        }
        if u > 0.0 && u.ln() < 0.5 * x * x + d * (1.0 - v + v.ln()) {
            return d * v;
        }
    }
}

fn sample_beta(alpha: f64, beta: f64) -> f64 {
    let x = sample_gamma(alpha);
    let y = sample_gamma(beta);
    if x + y == 0.0 {
        0.5
    } else {
        x / (x + y)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_strategies_preserve_bytes() {
        let payload: Vec<u8> = (0u8..64).collect();
        for s in Strategy::ALL {
            let parts = s.split(&payload);
            let joined: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
            assert_eq!(joined, payload, "strategy {}", s.as_str());
            assert_eq!(Strategy::from_name(s.as_str()), s);
        }
        assert_eq!(Strategy::HeaderThenBody.split(&payload)[0].len(), 5);
        assert_eq!(Strategy::FirstByte.split(&payload)[0].len(), 1);
    }

    #[test]
    fn bandit_converges_on_winning_strategy() {
        let bandit = GenevaBandit::greedy();
        for _ in 0..10 {
            bandit.report_outcome("srv:443", Strategy::TwoThirds, true);
            bandit.report_outcome("srv:443", Strategy::SniSplit, false);
        }
        assert_eq!(bandit.pick("srv:443"), Strategy::TwoThirds);

        let thompson = GenevaBandit::new();
        for _ in 0..50 {
            thompson.report_outcome("srv:443", Strategy::FirstByte, true);
            for other in [
                Strategy::SniSplit,
                Strategy::Midpoint,
                Strategy::TwoThirds,
                Strategy::HeaderThenBody,
            ] {
                thompson.report_outcome("srv:443", other, false);
            }
        }
        let wins = (0..50)
            .filter(|_| thompson.pick("srv:443") == Strategy::FirstByte)
            .count();
        assert!(
            wins >= 40,
            "expected Thompson sampling convergence, got {wins}/50"
        );
    }
}
