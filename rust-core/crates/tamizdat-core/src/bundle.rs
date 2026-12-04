//! Server-pushed cover-config bundle schema, validation, wire marshalling,
//! and stable ETag calculation — 1:1 port of Go `cover_config.go`.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum wire size of a serialized config bundle (8 KiB).
pub const MAX_COVER_CONFIG_BUNDLE_BYTES: usize = 8192;

/// Hard wire size cap enforced by legacy iOS clients (`cover_config.go:16`).
pub const LEGACY_IOS_MAX_COVER_CONFIG_BUNDLE_BYTES: usize = 4096;

#[derive(Debug, Error)]
pub enum BundleError {
    #[error("read cover config: {0}")]
    Io(#[from] std::io::Error),
    #[error("cover config too large: {size} > {limit} bytes")]
    TooLarge { size: usize, limit: usize },
    #[error("cover config JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cover config: {0}")]
    Validation(String),
}

/// Weighted entry in the server-pushed `sni_pool` (Go `SNIEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SniEntry {
    pub sni: String,
    pub weight: i64,
}

/// Weighted entry in the server-pushed `fingerprint_pool` (Go `FingerprintEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FingerprintEntry {
    pub id: String,
    pub weight: i64,
}

/// One-shot user-facing message delivered via the bundle (Go `NotificationEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NotificationEntry {
    pub code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub locale: String,
}

/// TURN relay credentials obtained by the server (Go `TURNCredsEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TurnCredsEntry {
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub lifetime: i64,
}

/// Operator-pushed per-user TURN room profile (Go `TURNProfileEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TurnProfileEntry {
    pub version: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub room_link: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub room_hash: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub wgturn_port: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_none_or_zero_i64(v: &Option<i64>) -> bool {
    matches!(v, None | Some(0))
}

fn is_none_or_empty_str(v: &Option<String>) -> bool {
    match v {
        None => true,
        Some(s) => s.is_empty(),
    }
}

fn is_none_or_empty_vec<T>(v: &Option<Vec<T>>) -> bool {
    match v {
        None => true,
        Some(items) => items.is_empty(),
    }
}

/// Server-pushed cover-config bundle JSON v1 (Go `CoverConfigBundle`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ConfigBundle {
    pub version: i64,
    #[serde(default, skip_serializing_if = "is_none_or_zero_i64")]
    pub ttl_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "is_none_or_zero_i64")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "is_none_or_empty_vec")]
    pub sni_pool: Option<Vec<SniEntry>>,
    #[serde(default, skip_serializing_if = "is_none_or_empty_vec")]
    pub fingerprint_pool: Option<Vec<FingerprintEntry>>,
    #[serde(default, skip_serializing_if = "is_none_or_empty_vec")]
    pub cover_targets: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "is_none_or_zero_i64")]
    pub cover_gap_min_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "is_none_or_zero_i64")]
    pub cover_gap_max_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "is_none_or_empty_str")]
    pub pool_variant: Option<String>,
    #[serde(default, skip_serializing_if = "is_none_or_zero_i64")]
    pub min_transports: Option<i64>,
    #[serde(default, skip_serializing_if = "is_none_or_zero_i64")]
    pub max_transports: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification: Option<NotificationEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_creds: Option<TurnCredsEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_profile: Option<TurnProfileEntry>,
}

impl ConfigBundle {
    /// Load and validate a cover config bundle from disk.
    pub fn load(
        path: impl AsRef<Path>,
        masq_pool: Option<&HashMap<String, String>>,
    ) -> Result<Self, BundleError> {
        let buf = std::fs::read(path)?;
        if buf.len() > MAX_COVER_CONFIG_BUNDLE_BYTES {
            return Err(BundleError::TooLarge {
                size: buf.len(),
                limit: MAX_COVER_CONFIG_BUNDLE_BYTES,
            });
        }
        let bundle: Self = serde_json::from_slice(&buf)?;
        bundle.validate(masq_pool)?;
        Ok(bundle)
    }

    /// Validate bundle invariants matching Go `(*CoverConfigBundle).Validate`.
    pub fn validate(&self, masq_pool: Option<&HashMap<String, String>>) -> Result<(), BundleError> {
        if self.version != 1 {
            return Err(BundleError::Validation(format!(
                "version must be 1, got {}",
                self.version
            )));
        }
        if let Some(pool) = masq_pool {
            if let Some(entries) = &self.sni_pool {
                for e in entries {
                    if e.sni.trim().is_empty() {
                        return Err(BundleError::Validation(
                            "sni_pool contains empty sni".into(),
                        ));
                    }
                    if !pool.contains_key(&e.sni) {
                        return Err(BundleError::Validation(format!(
                            "sni_pool entry {:?} is not present in masquerade pool",
                            e.sni
                        )));
                    }
                }
            }
        }
        if let Some(targets) = &self.cover_targets {
            for target in targets {
                validate_host_port(target).map_err(|msg| {
                    BundleError::Validation(format!("cover_target {target:?}: {msg}"))
                })?;
            }
        }
        let min_gap = self.cover_gap_min_ms.unwrap_or(0);
        let max_gap = self.cover_gap_max_ms.unwrap_or(0);
        if min_gap != 0 || max_gap != 0 {
            if !(1..=600_000).contains(&min_gap) {
                return Err(BundleError::Validation(format!(
                    "cover_gap_min_ms {min_gap} out of range [1,600000]"
                )));
            }
            if !(1..=600_000).contains(&max_gap) {
                return Err(BundleError::Validation(format!(
                    "cover_gap_max_ms {max_gap} out of range [1,600000]"
                )));
            }
            if min_gap > max_gap {
                return Err(BundleError::Validation(
                    "cover_gap_min_ms greater than cover_gap_max_ms".into(),
                ));
            }
        }
        let ttl = self.ttl_seconds.unwrap_or(0);
        if ttl < 0 {
            return Err(BundleError::Validation(format!(
                "ttl_seconds must be non-negative, got {ttl}"
            )));
        }
        if ttl > 86_400 {
            return Err(BundleError::Validation(format!(
                "ttl_seconds {ttl} out of range [0,86400]"
            )));
        }
        let min_t = self.min_transports.unwrap_or(0);
        let max_t = self.max_transports.unwrap_or(0);
        if min_t < 0 {
            return Err(BundleError::Validation(format!(
                "min_transports must be non-negative, got {min_t}"
            )));
        }
        if max_t < 0 {
            return Err(BundleError::Validation(format!(
                "max_transports must be non-negative, got {max_t}"
            )));
        }
        if min_t > 0 && max_t > 0 && max_t < min_t {
            return Err(BundleError::Validation(
                "max_transports below min_transports".into(),
            ));
        }
        if let Some(fps) = &self.fingerprint_pool {
            for fp in fps {
                if fp.id.trim().is_empty() {
                    return Err(BundleError::Validation(
                        "fingerprint_pool entry has empty id".into(),
                    ));
                }
                if fp.weight < 0 {
                    return Err(BundleError::Validation(format!(
                        "fingerprint_pool entry {:?} has negative weight {}",
                        fp.id, fp.weight
                    )));
                }
            }
        }
        if let Some(n) = &self.notification {
            if n.code.trim().is_empty() {
                return Err(BundleError::Validation(
                    "notification.code is required when notification is set".into(),
                ));
            }
        }
        if let Some(p) = &self.turn_profile {
            if p.version < 0 {
                return Err(BundleError::Validation(
                    "turn_profile.version must be non-negative".into(),
                ));
            }
            let prov = p.provider.trim();
            if !prov.is_empty() && prov != "vk" && prov != "yandex" {
                return Err(BundleError::Validation(
                    "turn_profile.provider must be vk or yandex".into(),
                ));
            }
            if p.room_link.trim().is_empty() && p.room_hash.trim().is_empty() {
                return Err(BundleError::Validation(
                    "turn_profile requires room_link or room_hash".into(),
                ));
            }
            if p.wgturn_port != 0 && !(1..=65_535).contains(&p.wgturn_port) {
                return Err(BundleError::Validation(
                    "turn_profile.wgturn_port out of range".into(),
                ));
            }
        }
        Ok(())
    }

    /// Trim optional pool entries (`cover_targets`, `fingerprint_pool`, and
    /// extra `sni_pool` entries) until the serialized wire JSON fits within
    /// `max_bytes`, while always preserving `notification`, `turn_creds`,
    /// `turn_profile`, and at least 1 `sni_pool` entry (if present).
    ///
    /// Returns `true` if the bundle now serializes to `<= max_bytes` bytes.
    pub fn fit_within_bytes(&mut self, max_bytes: usize) -> bool {
        let wire_len = |b: &Self| serde_json::to_vec(b).ok().map(|v| v.len());

        if wire_len(self).is_some_and(|n| n <= max_bytes) {
            return true;
        }

        // 1. Drop cover_targets from the tail first.
        while wire_len(self).is_some_and(|n| n > max_bytes) {
            let empty_after = match self.cover_targets.as_mut() {
                Some(targets) if !targets.is_empty() => {
                    targets.pop();
                    targets.is_empty()
                }
                _ => break,
            };
            if empty_after {
                self.cover_targets = None;
            }
        }

        // 2. Drop fingerprint_pool entries from the tail (legacy iOS ignores them).
        while wire_len(self).is_some_and(|n| n > max_bytes) {
            let empty_after = match self.fingerprint_pool.as_mut() {
                Some(fps) if !fps.is_empty() => {
                    fps.pop();
                    fps.is_empty()
                }
                _ => break,
            };
            if empty_after {
                self.fingerprint_pool = None;
            }
        }

        // 3. Drop extra sni_pool entries from the tail, ALWAYS keeping at least 1 SNI.
        while wire_len(self).is_some_and(|n| n > max_bytes) {
            match self.sni_pool.as_mut() {
                Some(entries) if entries.len() > 1 => {
                    entries.pop();
                }
                _ => break,
            }
        }

        // 4. If cover_targets were emptied and we still exceed budget, drop cover_gap_*.
        if wire_len(self).is_some_and(|n| n > max_bytes) && self.cover_targets.is_none() {
            self.cover_gap_min_ms = None;
            self.cover_gap_max_ms = None;
        }

        wire_len(self).is_some_and(|n| n <= max_bytes)
    }

    /// Serialize bundle to JSON and enforce `MAX_COVER_CONFIG_BUNDLE_BYTES`.
    pub fn marshal_for_wire(&self) -> Result<Vec<u8>, BundleError> {
        let buf = serde_json::to_vec(self)?;
        if buf.len() > MAX_COVER_CONFIG_BUNDLE_BYTES {
            return Err(BundleError::TooLarge {
                size: buf.len(),
                limit: MAX_COVER_CONFIG_BUNDLE_BYTES,
            });
        }
        Ok(buf)
    }

    /// Serialize bundle with `expires_at` rewritten to `now + ttl_seconds`
    /// when `ttl_seconds > 0`.
    pub fn marshal_for_wire_with_expiry(&self, now: SystemTime) -> Result<Vec<u8>, BundleError> {
        let mut clone = self.clone();
        if let Some(ttl) = clone.ttl_seconds.filter(|&t| t > 0) {
            let exp = now
                .checked_add(Duration::from_secs(ttl as u64))
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            clone.expires_at = Some(exp);
        }
        clone.marshal_for_wire()
    }

    /// Strong quoted ETag over the static fields (excluding `expires_at`).
    pub fn etag(&self) -> String {
        let mut clone = self.clone();
        clone.expires_at = None;
        let Ok(buf) = serde_json::to_vec(&clone) else {
            return String::new();
        };
        let sum = Sha256::digest(&buf);
        format!("\"{}\"", hex::encode(&sum[..16]))
    }
}

fn validate_host_port(s: &str) -> Result<(), String> {
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once("]:") else {
            return Err("missing closing bracket or port".into());
        };
        (h, tail)
    } else {
        let Some((h, p)) = s.rsplit_once(':') else {
            return Err("missing port".into());
        };
        if h.contains(':') {
            return Err("too many colons in address".into());
        }
        (h, p)
    };
    if host.is_empty() {
        return Err("empty host".into());
    }
    let port: i32 = port_str
        .parse()
        .map_err(|_| format!("invalid port {port_str:?}"))?;
    if !(1..=65_535).contains(&port) {
        return Err(format!("port {port} out of range [1,65535]"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_validates_and_roundtrips_go_json_fields() {
        let raw = r#"{
            "version": 1,
            "ttl_seconds": 3600,
            "sni_pool": [{"sni": "yandex.ru", "weight": 100}],
            "fingerprint_pool": [{"id": "chrome_auto", "weight": 50}],
            "cover_targets": ["yandex.ru:443", "[2001:db8::1]:443"],
            "cover_gap_min_ms": 100,
            "cover_gap_max_ms": 500,
            "min_transports": 2,
            "max_transports": 4,
            "notification": {"code": "quota_exhausted", "title": "Quota"},
            "turn_creds": {"username": "u", "password": "p", "urls": ["turn:1.2.3.4:3478"], "lifetime": 600},
            "turn_profile": {"version": 3, "provider": "vk", "room_link": "https://vk.com/call/join/abc", "wgturn_port": 51820}
        }"#;
        let bundle: ConfigBundle = serde_json::from_str(raw).unwrap();
        let mut masq = HashMap::new();
        masq.insert("yandex.ru".to_string(), "yandex.ru".to_string());
        bundle.validate(Some(&masq)).unwrap();
        assert_eq!(bundle.sni_pool.as_ref().unwrap()[0].sni, "yandex.ru");
        assert!(bundle.etag().starts_with('"') && bundle.etag().ends_with('"'));

        let wire = bundle
            .marshal_for_wire_with_expiry(UNIX_EPOCH + Duration::from_secs(1_000))
            .unwrap();
        let reparsed: ConfigBundle = serde_json::from_slice(&wire).unwrap();
        assert_eq!(reparsed.expires_at, Some(4_600));
        assert_eq!(reparsed.etag(), bundle.etag());
    }

    #[test]
    fn bundle_rejects_invalid_version_and_turn_profile() {
        let b = ConfigBundle {
            version: 2,
            ..Default::default()
        };
        assert!(b.validate(None).is_err());

        let bad_turn = ConfigBundle {
            version: 1,
            turn_profile: Some(TurnProfileEntry {
                version: 1,
                provider: "invalid".into(),
                room_link: "abc".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(bad_turn.validate(None).is_err());
    }

    #[test]
    fn omitempty_and_etag_match_go_wire_format() {
        let minimal = ConfigBundle {
            version: 1,
            ..Default::default()
        };
        let with_zero_and_empty = ConfigBundle {
            version: 1,
            ttl_seconds: Some(0),
            expires_at: Some(0),
            sni_pool: Some(Vec::new()),
            fingerprint_pool: Some(Vec::new()),
            cover_targets: Some(Vec::new()),
            cover_gap_min_ms: Some(0),
            cover_gap_max_ms: Some(0),
            pool_variant: Some(String::new()),
            min_transports: Some(0),
            max_transports: Some(0),
            ..Default::default()
        };
        assert_eq!(minimal.marshal_for_wire().unwrap(), br#"{"version":1}"#);
        assert_eq!(
            with_zero_and_empty.marshal_for_wire().unwrap(),
            br#"{"version":1}"#
        );
        // Go: sha256(`{"version":1}`)[:16]
        let expected_sum = Sha256::digest(br#"{"version":1}"#);
        let expected_etag = format!("\"{}\"", hex::encode(&expected_sum[..16]));
        assert_eq!(minimal.etag(), expected_etag);
        assert_eq!(with_zero_and_empty.etag(), expected_etag);
    }

    #[test]
    fn fit_within_bytes_caps_oversized_pool_at_4096_and_preserves_critical_fields() {
        let mut bundle = ConfigBundle {
            version: 1,
            ttl_seconds: Some(3600),
            expires_at: Some(1_700_003_600),
            sni_pool: Some(
                (0..60)
                    .map(|i| SniEntry {
                        sni: format!("edge-{i:02}.very-long-cover-domain.example.ru"),
                        weight: 100 - i as i64,
                    })
                    .collect(),
            ),
            fingerprint_pool: Some(
                (0..30)
                    .map(|i| FingerprintEntry {
                        id: format!("chrome_profile_{i:02}"),
                        weight: 50,
                    })
                    .collect(),
            ),
            cover_targets: Some(
                (0..50)
                    .map(|i| format!("cover-{i:02}.cdn-static.example.ru:443"))
                    .collect(),
            ),
            cover_gap_min_ms: Some(100),
            cover_gap_max_ms: Some(500),
            notification: Some(NotificationEntry {
                code: "admin_message".into(),
                title: "Сообщение администратора".into(),
                body: "Плановые работы в 03:00 МСК.".into(),
                locale: "ru".into(),
            }),
            turn_creds: Some(TurnCredsEntry {
                username: "turn-user-123".into(),
                password: "turn-pass-456".into(),
                urls: vec!["turn:1.2.3.4:3478?transport=udp".into()],
                lifetime: 3600,
            }),
            turn_profile: Some(TurnProfileEntry {
                version: 7,
                provider: "vk".into(),
                room_link: "https://vk.com/call/join/abcdef123456".into(),
                room_hash: "abcdef123456".into(),
                wgturn_port: 443,
            }),
            ..Default::default()
        };

        // Parser cap stays 8192 B and accepts the untrimmed >4096 B bundle.
        assert_eq!(MAX_COVER_CONFIG_BUNDLE_BYTES, 8192);
        let raw_before = bundle.marshal_for_wire().expect("fits under 8192 B");
        assert!(
            raw_before.len() > LEGACY_IOS_MAX_COVER_CONFIG_BUNDLE_BYTES,
            "test bundle must exceed 4096 B before trimming, got {}",
            raw_before.len()
        );

        let notif_before = bundle.notification.clone();
        let turn_creds_before = bundle.turn_creds.clone();
        let turn_profile_before = bundle.turn_profile.clone();

        assert!(bundle.fit_within_bytes(LEGACY_IOS_MAX_COVER_CONFIG_BUNDLE_BYTES));
        let wire = bundle.marshal_for_wire().expect("trimmed marshal");
        assert!(
            wire.len() <= LEGACY_IOS_MAX_COVER_CONFIG_BUNDLE_BYTES,
            "trimmed wire JSON must be <= 4096 B, got {}",
            wire.len()
        );
        bundle.validate(None).expect("trimmed bundle stays valid");
        assert_eq!(bundle.notification, notif_before);
        assert_eq!(bundle.turn_creds, turn_creds_before);
        assert_eq!(bundle.turn_profile, turn_profile_before);
        let kept_snis = bundle.sni_pool.as_ref().expect("sni_pool preserved");
        assert!(!kept_snis.is_empty(), "must always keep at least 1 SNI");
        assert_eq!(
            kept_snis[0].sni,
            "edge-00.very-long-cover-domain.example.ru"
        );
    }

    #[test]
    fn fit_within_bytes_never_removes_last_sni_or_notification() {
        let mut bundle = ConfigBundle {
            version: 1,
            sni_pool: Some(
                (0..150)
                    .map(|i| SniEntry {
                        sni: format!("sni-{i:03}.extremely-long-host-label.example.ru"),
                        weight: 10,
                    })
                    .collect(),
            ),
            notification: Some(NotificationEntry {
                code: "expired".into(),
                title: "Срок действия истёк".into(),
                body: "Срок действия вашей учётной записи истёк. Обратитесь к администратору."
                    .into(),
                locale: "ru".into(),
            }),
            ..Default::default()
        };

        assert!(bundle.fit_within_bytes(LEGACY_IOS_MAX_COVER_CONFIG_BUNDLE_BYTES));
        let wire = bundle.marshal_for_wire().expect("trimmed marshal");
        assert!(wire.len() <= LEGACY_IOS_MAX_COVER_CONFIG_BUNDLE_BYTES);
        assert!(bundle.notification.is_some());
        assert!(!bundle.sni_pool.as_ref().unwrap().is_empty());
    }
}
