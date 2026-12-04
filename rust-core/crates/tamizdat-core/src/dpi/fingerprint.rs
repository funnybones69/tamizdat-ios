//! TLS ClientHello fingerprint pinning and server-pool selection —
//! 1:1 port of Go `fingerprint.go` (Reviews B-1..B-4).

use rand::Rng;
use sha2::{Digest, Sha256};

use crate::bundle::FingerprintEntry;

use super::random_int;

/// High-level browser TLS 1.3 ClientHello family mapped onto vendored `rustls`
/// `BrowserFingerprint` in `tamizdat-client`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrowserProfile {
    Chrome,
    Safari,
    Ios,
    Firefox,
    Edge,
}

/// Known browser TLS ClientHello profile aliases (matching Go `fingerprintIDLookup`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FingerprintId {
    ChromeAuto,
    Chrome131,
    Chrome120Pq,
    Chrome120,
    Chrome115Pq,
    Chrome106Shuffle,
    Chrome100,
    Firefox120,
    Firefox105,
    Firefox102,
    Safari160,
    Ios14,
    Ios13,
    Ios121,
    Edge106,
    Edge85,
}

impl FingerprintId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChromeAuto => "chrome_auto",
            Self::Chrome131 => "chrome_131",
            Self::Chrome120Pq => "chrome_120_pq",
            Self::Chrome120 => "chrome_120",
            Self::Chrome115Pq => "chrome_115_pq",
            Self::Chrome106Shuffle => "chrome_106_shuffle",
            Self::Chrome100 => "chrome_100",
            Self::Firefox120 => "firefox_120",
            Self::Firefox105 => "firefox_105",
            Self::Firefox102 => "firefox_102",
            Self::Safari160 => "safari_16_0",
            Self::Ios14 => "ios_14",
            Self::Ios13 => "ios_13",
            Self::Ios121 => "ios_12_1",
            Self::Edge106 => "edge_106",
            Self::Edge85 => "edge_85",
        }
    }

    /// Resolve a server-pushed `fingerprint_pool` ID; unknown IDs return `None`.
    pub fn lookup(id: &str) -> Option<Self> {
        match id {
            "chrome_auto" => Some(Self::ChromeAuto),
            "chrome_131" => Some(Self::Chrome131),
            "chrome_120_pq" => Some(Self::Chrome120Pq),
            "chrome_120" => Some(Self::Chrome120),
            "chrome_115_pq" => Some(Self::Chrome115Pq),
            "chrome_106_shuffle" => Some(Self::Chrome106Shuffle),
            "chrome_100" => Some(Self::Chrome100),
            "firefox_120" => Some(Self::Firefox120),
            "firefox_105" => Some(Self::Firefox105),
            "firefox_102" => Some(Self::Firefox102),
            "safari_16_0" => Some(Self::Safari160),
            "ios_14" => Some(Self::Ios14),
            "ios_13" => Some(Self::Ios13),
            "ios_12_1" => Some(Self::Ios121),
            "edge_106" => Some(Self::Edge106),
            "edge_85" => Some(Self::Edge85),
            _ => None,
        }
    }

    /// Whether this profile requires an Apple TCP stack (`darwin`/`ios`) to
    /// avoid JA4/p0f OS-fingerprint collisions (Review B-2).
    pub const fn is_apple_only(self) -> bool {
        matches!(
            self,
            Self::Safari160 | Self::Ios14 | Self::Ios13 | Self::Ios121
        )
    }

    /// Map this specific profile ID to its browser TLS ClientHello family.
    pub const fn browser_profile(self) -> BrowserProfile {
        match self {
            Self::ChromeAuto
            | Self::Chrome131
            | Self::Chrome120Pq
            | Self::Chrome120
            | Self::Chrome115Pq
            | Self::Chrome106Shuffle
            | Self::Chrome100 => BrowserProfile::Chrome,
            Self::Firefox120 | Self::Firefox105 | Self::Firefox102 => BrowserProfile::Firefox,
            Self::Safari160 => BrowserProfile::Safari,
            Self::Ios14 | Self::Ios13 | Self::Ios121 => BrowserProfile::Ios,
            Self::Edge106 | Self::Edge85 => BrowserProfile::Edge,
        }
    }
}

/// Reports whether the target runtime is macOS or iOS.
pub const fn is_apple_platform() -> bool {
    cfg!(any(target_os = "macos", target_os = "ios"))
}

/// Deterministically pinned per-install fingerprint selector (Review B-1).
#[derive(Debug, Clone)]
pub struct FingerprintRotator {
    pool: Vec<FingerprintId>,
    pinned: FingerprintId,
}

impl FingerprintRotator {
    /// Build the family pool for `mode` and deterministically pin one entry
    /// from `seed` (typically the user's 8-byte `master_short_id`).
    pub fn new(mode: &str, seed: &[u8]) -> Self {
        Self::new_for_platform(mode, seed, is_apple_platform())
    }

    pub fn new_for_platform(mode: &str, seed: &[u8], apple_platform: bool) -> Self {
        let mode_norm = mode.trim().to_ascii_lowercase();
        let force_random = mode_norm == "random";

        // Allow direct exact-ID selection (e.g. "chrome_131", "ios_14", "firefox_120")
        // while keeping Apple-only OS gating on non-Apple hosts.
        if let Some(exact) = FingerprintId::lookup(&mode_norm) {
            if !exact.is_apple_only() || apple_platform {
                return Self {
                    pool: vec![exact],
                    pinned: exact,
                };
            }
        }

        let mut pool = match mode_norm.as_str() {
            "" | "mix" | "auto" | "rotate" => {
                let mut v = vec![
                    FingerprintId::ChromeAuto,
                    FingerprintId::Chrome131,
                    FingerprintId::Chrome120Pq,
                    FingerprintId::Chrome120,
                    FingerprintId::Firefox120,
                ];
                if apple_platform {
                    v.push(FingerprintId::Safari160);
                }
                v
            }
            "random" => {
                let mut v = vec![
                    FingerprintId::ChromeAuto,
                    FingerprintId::Chrome131,
                    FingerprintId::Chrome120,
                    FingerprintId::Firefox120,
                    FingerprintId::Edge106,
                ];
                if apple_platform {
                    v.push(FingerprintId::Safari160);
                    v.push(FingerprintId::Ios14);
                }
                v
            }
            "firefox" => vec![
                FingerprintId::Firefox120,
                FingerprintId::Firefox105,
                FingerprintId::Firefox102,
            ],
            "safari" if apple_platform => vec![
                FingerprintId::Safari160,
                FingerprintId::Ios14,
                FingerprintId::Ios13,
            ],
            "ios" if apple_platform => vec![
                FingerprintId::Ios14,
                FingerprintId::Ios13,
                FingerprintId::Ios121,
            ],
            "edge" => vec![FingerprintId::Edge85],
            _ => vec![
                FingerprintId::ChromeAuto,
                FingerprintId::Chrome131,
                FingerprintId::Chrome120Pq,
                FingerprintId::Chrome120,
            ],
        };

        if pool.is_empty() {
            pool.push(FingerprintId::ChromeAuto);
        }

        let idx = if !force_random && seed.len() >= 4 {
            let digest = Sha256::digest(seed);
            let n = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) as usize;
            n % pool.len()
        } else {
            random_int(0, pool.len())
        };
        let pinned = pool[idx];
        Self { pool, pinned }
    }

    /// Return the deterministically pinned fingerprint.
    pub fn pick(&self) -> FingerprintId {
        self.pinned
    }

    pub fn pool(&self) -> &[FingerprintId] {
        &self.pool
    }
}

/// Weighted-random pick from a server-pushed `fingerprint_pool`, silently
/// skipping unknown IDs and Apple-only IDs on non-Apple platforms.
pub fn pick_weighted_fingerprint(
    entries: &[FingerprintEntry],
    apple_platform: bool,
) -> Option<FingerprintId> {
    let valid: Vec<(FingerprintId, u64)> = entries
        .iter()
        .filter_map(|e| {
            let id = FingerprintId::lookup(e.id.trim())?;
            if id.is_apple_only() && !apple_platform {
                return None;
            }
            let w = u64::try_from(e.weight).unwrap_or(0);
            Some((id, w))
        })
        .collect();
    if valid.is_empty() {
        return None;
    }
    let total: u64 = valid.iter().map(|(_, w)| *w).sum();
    if total == 0 {
        return Some(valid[0].0);
    }
    let target = rand::rngs::OsRng.gen_range(0..total);
    let mut cum = 0u64;
    for (id, w) in &valid {
        cum += *w;
        if target < cum {
            return Some(*id);
        }
    }
    valid.last().map(|(id, _)| *id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_pin_and_apple_os_gating() {
        let seed = b"short123";
        let r1 = FingerprintRotator::new_for_platform("mix", seed, false);
        let r2 = FingerprintRotator::new_for_platform("mix", seed, false);
        assert_eq!(r1.pick(), r2.pick());
        assert!(!r1.pool().iter().any(|id| id.is_apple_only()));

        let safari_non_apple = FingerprintRotator::new_for_platform("safari", seed, false);
        assert!(!safari_non_apple.pick().is_apple_only());

        let safari_apple = FingerprintRotator::new_for_platform("safari", seed, true);
        assert!(safari_apple.pick().is_apple_only());
    }

    #[test]
    fn lookup_and_weighted_pool_skip_unknowns() {
        assert_eq!(
            FingerprintId::lookup("chrome_auto"),
            Some(FingerprintId::ChromeAuto)
        );
        assert_eq!(FingerprintId::lookup("future_browser_999"), None);

        let entries = vec![
            FingerprintEntry {
                id: "future_unknown".into(),
                weight: 100,
            },
            FingerprintEntry {
                id: "safari_16_0".into(),
                weight: 100,
            },
            FingerprintEntry {
                id: "firefox_120".into(),
                weight: 10,
            },
        ];
        assert_eq!(
            pick_weighted_fingerprint(&entries, false),
            Some(FingerprintId::Firefox120)
        );
    }

    #[test]
    fn browser_profile_mapping_and_random_mode() {
        assert_eq!(
            FingerprintId::ChromeAuto.browser_profile(),
            BrowserProfile::Chrome
        );
        assert_eq!(
            FingerprintId::Safari160.browser_profile(),
            BrowserProfile::Safari
        );
        assert_eq!(FingerprintId::Ios14.browser_profile(), BrowserProfile::Ios);
        assert_eq!(
            FingerprintId::Firefox120.browser_profile(),
            BrowserProfile::Firefox
        );
        assert_eq!(
            FingerprintId::Edge106.browser_profile(),
            BrowserProfile::Edge
        );

        let rand_non_apple = FingerprintRotator::new_for_platform("random", b"seed1234", false);
        assert!(!rand_non_apple.pick().is_apple_only());
        assert!(rand_non_apple.pool().contains(&FingerprintId::Edge106));

        let rand_apple = FingerprintRotator::new_for_platform("random", b"seed1234", true);
        assert!(rand_apple.pool().contains(&FingerprintId::Safari160));
        assert!(rand_apple.pool().contains(&FingerprintId::Ios14));

        let exact_ios = FingerprintRotator::new_for_platform("ios_14", b"seed1234", true);
        assert_eq!(exact_ios.pick(), FingerprintId::Ios14);
    }
}
