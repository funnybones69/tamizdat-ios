//! Xray/V2Ray `.dat` GeoIP & GeoSite protobuf decoder, curated in-tree
//! fallback datasets, mtime-cached loader, and periodic HTTP updater.
//!
//! Direct Rust port of Go `node/geo_dat.go`, `node/geoip_curated.go`,
//! `node/geodata_updater.go`, and the mtime cache helpers from
//! `cmd/tamizdat-server/main.go`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use parking_lot::Mutex;
use regex::{Regex, RegexBuilder};
use thiserror::Error;
use time::format_description::well_known::Rfc2822;
use time::OffsetDateTime;
use tracing::{info, warn};

/// Default Loyalsoldier Xray/V2Ray GeoIP release asset URL.
pub const DEFAULT_GEOIP_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat";

/// Default Loyalsoldier Xray/V2Ray GeoSite release asset URL.
pub const DEFAULT_GEOSITE_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat";

/// Default on-disk directory where downloaded `.dat` files live.
pub const DEFAULT_GEODATA_DIR: &str = "/etc/tamizdat";

/// Default periodic refresh cadence (7 days, matching Go `DefaultGeoDataInterval`).
pub const DEFAULT_GEODATA_INTERVAL: Duration = Duration::from_secs(7 * 24 * 3600);

/// Default per-request HTTP timeout (5 minutes).
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// User-Agent sent when downloading geodata assets.
const USER_AGENT: &str = "tamizdat-geodata-updater/1";

/// Maximum indexed multi-source files probed (`geoip-1.dat` .. `geoip-32.dat`).
pub const MAX_GEO_MULTI_SOURCES: usize = 32;

/// Errors returned while decoding or updating geodata files.
#[derive(Debug, Error)]
pub enum GeoError {
    #[error("io error on {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("protobuf decode error: {0}")]
    Proto(String),
    #[error("invalid domain rule: {0}")]
    InvalidRule(String),
    #[error("http error: {0}")]
    Http(String),
    #[error("geodata updater already started")]
    AlreadyStarted,
}

/// Xray/V2Ray `Domain.Type` enum values (wire values 0..=3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainRuleType {
    /// Substring keyword match (proto enum `0` = `Plain`).
    Plain,
    /// Regular expression match (proto enum `1` = `Regex`).
    Regex,
    /// Root domain / suffix match (proto enum `2` = `RootDomain` / `Domain`).
    RootDomain,
    /// Exact full domain match (proto enum `3` = `Full`).
    Full,
}

impl DomainRuleType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Plain => "Plain",
            Self::Regex => "Regex",
            Self::RootDomain => "RootDomain",
            Self::Full => "Full",
        }
    }

    pub fn to_proto_num(self) -> u64 {
        match self {
            Self::Plain => 0,
            Self::Regex => 1,
            Self::RootDomain => 2,
            Self::Full => 3,
        }
    }

    pub fn from_proto_num(v: u64) -> Result<Self, GeoError> {
        match v {
            0 => Ok(Self::Plain),
            1 => Ok(Self::Regex),
            2 => Ok(Self::RootDomain),
            3 => Ok(Self::Full),
            other => Err(GeoError::Proto(format!(
                "unknown domain rule type number {other}"
            ))),
        }
    }

    pub fn parse_name(s: &str) -> Result<Self, GeoError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "plain" => Ok(Self::Plain),
            "regex" | "regexp" => Ok(Self::Regex),
            "rootdomain" | "domain" => Ok(Self::RootDomain),
            "full" => Ok(Self::Full),
            other => Err(GeoError::InvalidRule(format!(
                "unknown domain rule type {other:?}"
            ))),
        }
    }
}

/// Optional Xray/V2Ray `Domain.Attribute` attached to a geosite entry (e.g. `@cn`, `@ads`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainAttribute {
    pub key: String,
    pub value: AttributeValue,
}

/// Typed attribute value in Xray `Domain.Attribute`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AttributeValue {
    Bool(bool),
    Int(i64),
}

/// A single domain rule inside a GeoSite entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainRule {
    pub rule_type: DomainRuleType,
    pub value: String,
    pub attributes: Vec<DomainAttribute>,
}

impl DomainRule {
    pub fn new(rule_type: DomainRuleType, value: impl Into<String>) -> Self {
        Self {
            rule_type,
            value: value.into(),
            attributes: Vec::new(),
        }
    }

    pub fn with_bool_attr(mut self, key: impl Into<String>, val: bool) -> Self {
        self.attributes.push(DomainAttribute {
            key: key.into().to_ascii_lowercase(),
            value: AttributeValue::Bool(val),
        });
        self
    }

    /// Returns true if this rule satisfies an attribute filter like `cn` or `!cn`.
    pub fn matches_attribute(&self, raw_attr: &str) -> bool {
        let trimmed = raw_attr.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return true;
        }
        let (negate, key) = match trimmed.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, trimmed.as_str()),
        };
        if key.is_empty() {
            return true;
        }
        let has_attr = self.attributes.iter().any(|a| {
            a.key.eq_ignore_ascii_case(key)
                && match a.value {
                    AttributeValue::Bool(b) => b,
                    AttributeValue::Int(i) => i != 0,
                }
        });
        if negate {
            !has_attr
        } else {
            has_attr
        }
    }
}

/// Compiled domain matcher used by both `GeoDB` and `node::rules`.
#[derive(Debug, Clone)]
pub enum DomainMatcher {
    Full(String),
    Suffix(String),
    Keyword(String),
    Regex(Regex),
}

impl DomainMatcher {
    /// Non-allocating host matcher (expects `host` already lowercased without trailing `.`).
    pub fn matches(&self, host: &str) -> bool {
        match self {
            Self::Full(s) => host == s,
            Self::Suffix(s) => {
                if host == s {
                    return true;
                }
                if host.len() < s.len() + 1 {
                    return false;
                }
                let boundary = host.len() - s.len() - 1;
                host.as_bytes()[boundary] == b'.' && &host[boundary + 1..] == s
            }
            Self::Keyword(s) => host.contains(s.as_str()),
            Self::Regex(re) => re.is_match(host),
        }
    }
}

/// Convert a [`DomainRule`] into a compiled [`DomainMatcher`].
///
/// Regex patterns preserve their original case (so `\D`, `\S`, `\W`, `\A`, `\Z`
/// remain intact) and enable case-insensitive matching via `RegexBuilder`.
pub fn domain_rule_to_matcher(rule: &DomainRule) -> Result<DomainMatcher, GeoError> {
    let raw = rule.value.trim();
    if raw.is_empty() {
        return Err(GeoError::InvalidRule("empty domain rule value".into()));
    }
    match rule.rule_type {
        DomainRuleType::Plain => Ok(DomainMatcher::Keyword(raw.to_ascii_lowercase())),
        DomainRuleType::RootDomain => Ok(DomainMatcher::Suffix(raw.to_ascii_lowercase())),
        DomainRuleType::Regex => RegexBuilder::new(raw)
            .case_insensitive(true)
            .size_limit(4 * 1024 * 1024)
            .dfa_size_limit(512 * 1024)
            .build()
            .map(DomainMatcher::Regex)
            .map_err(|e| GeoError::InvalidRule(format!("regex compile {raw:?}: {e}"))),
        DomainRuleType::Full => Ok(DomainMatcher::Full(raw.to_ascii_lowercase())),
    }
}

/// Decoded GeoIP entry from a `.dat` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoIP {
    pub country_code: String,
    pub cidr: Vec<IpNet>,
}

/// Decoded GeoSite entry from a `.dat` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoSite {
    pub country_code: String,
    pub domain: Vec<DomainRule>,
}

/// In-memory GeoIP + GeoSite database loaded from one or more `.dat` files.
#[derive(Debug, Clone, Default)]
pub struct GeoDB {
    geoip: HashMap<String, Vec<IpNet>>,
    geosite: HashMap<String, Vec<DomainRule>>,
}

impl GeoDB {
    /// Create an empty `GeoDB`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a `GeoDB` directly from pre-built maps (useful for tests).
    pub fn from_parts(
        geoip: HashMap<String, Vec<IpNet>>,
        geosite: HashMap<String, Vec<DomainRule>>,
    ) -> Self {
        Self { geoip, geosite }
    }

    /// Single-source backward-compatible loader (`node.LoadGeoDB`).
    pub fn load(
        geoip_path: Option<&Path>,
        geosite_path: Option<&Path>,
    ) -> Result<Option<Self>, GeoError> {
        let ip_paths: Vec<PathBuf> = geoip_path
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| vec![p.to_path_buf()])
            .unwrap_or_default();
        let site_paths: Vec<PathBuf> = geosite_path
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| vec![p.to_path_buf()])
            .unwrap_or_default();
        Self::load_multi(&ip_paths, &site_paths)
    }

    /// Multi-source merging loader (`node.LoadGeoDBMulti`).
    ///
    /// Missing files log a warning and are skipped. Returns `Ok(None)` when no
    /// files contributed any entries.
    pub fn load_multi<P1: AsRef<Path>, P2: AsRef<Path>>(
        geoip_paths: &[P1],
        geosite_paths: &[P2],
    ) -> Result<Option<Self>, GeoError> {
        let mut db = Self::new();
        let mut loaded = false;

        for p in geoip_paths {
            let path = p.as_ref();
            if path.to_string_lossy().trim().is_empty() {
                continue;
            }
            if db.load_geoip_dat_merge(path)? {
                loaded = true;
            }
        }
        for p in geosite_paths {
            let path = p.as_ref();
            if path.to_string_lossy().trim().is_empty() {
                continue;
            }
            if db.load_geosite_dat_merge(path)? {
                loaded = true;
            }
        }
        if !loaded {
            return Ok(None);
        }
        Ok(Some(db))
    }

    /// Selective multi-source loader: reads only the requested `needed_geoip` and
    /// `needed_geosite` category names from `.dat` files, skipping every unused
    /// protobuf entry without decoding or allocating its `Cidr`/`DomainRule` list.
    ///
    /// Returns `Ok(None)` when both `needed` sets are empty or no files contributed.
    pub fn load_selective<P1: AsRef<Path>, P2: AsRef<Path>>(
        geoip_paths: &[P1],
        geosite_paths: &[P2],
        needed_geoip: &HashSet<String>,
        needed_geosite: &HashSet<String>,
    ) -> Result<Option<Self>, GeoError> {
        let mut db = Self::new();
        let mut loaded = false;

        if !needed_geoip.is_empty() {
            let norm_ip: HashSet<String> = needed_geoip
                .iter()
                .map(|s| normalize_geo_base_name(s))
                .filter(|s| !s.is_empty())
                .collect();
            if !norm_ip.is_empty() {
                for p in geoip_paths {
                    let path = p.as_ref();
                    if path.to_string_lossy().trim().is_empty() {
                        continue;
                    }
                    if db.load_geoip_dat_merge_selective(path, &norm_ip)? {
                        loaded = true;
                    }
                }
            }
        }

        if !needed_geosite.is_empty() {
            let norm_site: HashSet<String> = needed_geosite
                .iter()
                .map(|s| normalize_geo_base_name(s))
                .filter(|s| !s.is_empty())
                .collect();
            if !norm_site.is_empty() {
                for p in geosite_paths {
                    let path = p.as_ref();
                    if path.to_string_lossy().trim().is_empty() {
                        continue;
                    }
                    if db.load_geosite_dat_merge_selective(path, &norm_site)? {
                        loaded = true;
                    }
                }
            }
        }

        if !loaded {
            return Ok(None);
        }
        for v in db.geoip.values_mut() {
            v.shrink_to_fit();
        }
        db.geoip.shrink_to_fit();
        for v in db.geosite.values_mut() {
            v.shrink_to_fit();
        }
        db.geosite.shrink_to_fit();
        Ok(Some(db))
    }

    fn load_geoip_dat_merge_selective(
        &mut self,
        path: &Path,
        needed: &HashSet<String>,
    ) -> Result<bool, GeoError> {
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!(
                    "configured geoip.dat at {:?} not found, falling back to curated in-tree shortlist",
                    path
                );
                return Ok(false);
            }
            Err(e) => {
                return Err(GeoError::Io {
                    path: path.display().to_string(),
                    source: e,
                });
            }
        };
        let entries = parse_geoip_list_selective(&data, needed)
            .map_err(|e| GeoError::Proto(format!("parse geoip dat {:?}: {e}", path)))?;
        for entry in entries {
            let key = normalize_geo_name(&entry.country_code);
            if key.is_empty() {
                continue;
            }
            let bucket = self.geoip.entry(key).or_default();
            let mut seen: HashSet<IpNet> = bucket.iter().copied().collect();
            for prefix in entry.cidr {
                if seen.insert(prefix) {
                    bucket.push(prefix);
                }
            }
        }
        Ok(true)
    }

    fn load_geosite_dat_merge_selective(
        &mut self,
        path: &Path,
        needed: &HashSet<String>,
    ) -> Result<bool, GeoError> {
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!(
                    "configured geosite.dat at {:?} not found, falling back to curated in-tree shortlist",
                    path
                );
                return Ok(false);
            }
            Err(e) => {
                return Err(GeoError::Io {
                    path: path.display().to_string(),
                    source: e,
                });
            }
        };
        let entries = parse_geosite_list_selective(&data, needed)
            .map_err(|e| GeoError::Proto(format!("parse geosite dat {:?}: {e}", path)))?;
        for entry in entries {
            let key = normalize_geo_name(&entry.country_code);
            if key.is_empty() {
                continue;
            }
            let bucket = self.geosite.entry(key).or_default();
            let mut index_by_key: HashMap<(DomainRuleType, String), usize> = bucket
                .iter()
                .enumerate()
                .map(|(i, r)| ((r.rule_type, r.value.clone()), i))
                .collect();
            for rule in entry.domain {
                let rk = (rule.rule_type, rule.value.clone());
                if let Some(&idx) = index_by_key.get(&rk) {
                    for attr in rule.attributes {
                        if !bucket[idx].attributes.contains(&attr) {
                            bucket[idx].attributes.push(attr);
                        }
                    }
                } else {
                    let idx = bucket.len();
                    bucket.push(rule);
                    index_by_key.insert(rk, idx);
                }
            }
        }
        Ok(true)
    }

    fn load_geoip_dat_merge(&mut self, path: &Path) -> Result<bool, GeoError> {
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!(
                    "configured geoip.dat at {:?} not found, falling back to curated in-tree shortlist",
                    path
                );
                return Ok(false);
            }
            Err(e) => {
                return Err(GeoError::Io {
                    path: path.display().to_string(),
                    source: e,
                });
            }
        };
        let entries = parse_geoip_list(&data)
            .map_err(|e| GeoError::Proto(format!("parse geoip dat {:?}: {e}", path)))?;
        for entry in entries {
            let key = normalize_geo_name(&entry.country_code);
            if key.is_empty() {
                continue;
            }
            let bucket = self.geoip.entry(key).or_default();
            let mut seen: HashSet<IpNet> = bucket.iter().copied().collect();
            for prefix in entry.cidr {
                if seen.insert(prefix) {
                    bucket.push(prefix);
                }
            }
        }
        Ok(true)
    }

    fn load_geosite_dat_merge(&mut self, path: &Path) -> Result<bool, GeoError> {
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!(
                    "configured geosite.dat at {:?} not found, falling back to curated in-tree shortlist",
                    path
                );
                return Ok(false);
            }
            Err(e) => {
                return Err(GeoError::Io {
                    path: path.display().to_string(),
                    source: e,
                });
            }
        };
        let entries = parse_geosite_list(&data)
            .map_err(|e| GeoError::Proto(format!("parse geosite dat {:?}: {e}", path)))?;
        for entry in entries {
            let key = normalize_geo_name(&entry.country_code);
            if key.is_empty() {
                continue;
            }
            let bucket = self.geosite.entry(key).or_default();
            // Deduplicate by (rule_type, value) matching Go loadGeositeDatMerge,
            // merging attributes if the same (type, value) appears again.
            let mut index_by_key: HashMap<(DomainRuleType, String), usize> = bucket
                .iter()
                .enumerate()
                .map(|(i, r)| ((r.rule_type, r.value.clone()), i))
                .collect();
            for rule in entry.domain {
                let rk = (rule.rule_type, rule.value.clone());
                if let Some(&idx) = index_by_key.get(&rk) {
                    for attr in rule.attributes {
                        if !bucket[idx].attributes.contains(&attr) {
                            bucket[idx].attributes.push(attr);
                        }
                    }
                } else {
                    let idx = bucket.len();
                    bucket.push(rule);
                    index_by_key.insert(rk, idx);
                }
            }
        }
        Ok(true)
    }

    /// Look up GeoIP CIDRs for `name` (falling back to curated in-tree CIDRs).
    pub fn geoip_cidrs(&self, name: &str) -> Vec<IpNet> {
        let key = normalize_geo_name(name);
        if let Some(cidrs) = self.geoip.get(&key) {
            if !cidrs.is_empty() {
                return cidrs.clone();
            }
        }
        curated_geoip_cidrs(&key)
    }

    /// Loaded GeoIP group names in deterministic sorted order (excludes curated fallback).
    pub fn geoip_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.geoip.keys().cloned().collect();
        names.sort();
        names
    }

    /// Loaded GeoSite group names in deterministic sorted order (excludes curated fallback).
    pub fn geosite_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.geosite.keys().cloned().collect();
        names.sort();
        names
    }

    /// Concrete domain-like values for a geosite group (supports `@attr` / `@!attr`).
    /// Regex rules are skipped, values are lowercased and trimmed of `.`, and deduplicated.
    pub fn geosite_domain_values(&self, name: &str) -> Vec<String> {
        let Some(rules) = geosite_rules_for(Some(self), name) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(rules.len());
        let mut seen = HashSet::with_capacity(rules.len());
        for rule in rules {
            if rule.rule_type == DomainRuleType::Regex {
                continue;
            }
            let val = rule
                .value
                .trim()
                .to_ascii_lowercase()
                .trim_matches('.')
                .to_string();
            if val.is_empty() {
                continue;
            }
            if seen.insert(val.clone()) {
                out.push(val);
            }
        }
        out
    }

    /// Raw domain rules for a geosite group (supports `@attr` / `@!attr`), with curated fallback.
    pub fn geosite_domain_rules(&self, name: &str) -> Vec<DomainRule> {
        geosite_rules_for(Some(self), name).unwrap_or_default()
    }

    /// Compiled domain matchers for a geosite group (supports `@attr` / `@!attr`).
    pub fn geosite_matchers(&self, name: &str) -> Vec<DomainMatcher> {
        geosite_matchers_for(Some(self), name)
            .ok()
            .flatten()
            .unwrap_or_default()
    }
}

/// Look up GeoIP CIDRs on an `Option<&GeoDB>`, seamlessly using curated fallback when `None`.
pub fn geoip_cidrs_opt(db: Option<&GeoDB>, name: &str) -> Vec<IpNet> {
    if let Some(d) = db {
        d.geoip_cidrs(name)
    } else {
        curated_geoip_cidrs(&normalize_geo_name(name))
    }
}

/// Look up GeoSite domain values on an `Option<&GeoDB>`, seamlessly using curated fallback.
pub fn geosite_domain_values_opt(db: Option<&GeoDB>, name: &str) -> Vec<String> {
    if let Some(d) = db {
        d.geosite_domain_values(name)
    } else {
        let empty = GeoDB::new();
        empty.geosite_domain_values(name)
    }
}

/// Look up raw [`DomainRule`] entries for a geosite tag, supporting `tag@attr` and `tag@!attr`.
pub fn geosite_rules_for(db: Option<&GeoDB>, name: &str) -> Option<Vec<DomainRule>> {
    let norm = normalize_geo_name(name);
    let (base, attrs) = split_geo_attrs(&norm);

    let mut rules = if let Some(d) = db {
        d.geosite
            .get(base)
            .filter(|r| !r.is_empty())
            .cloned()
            .or_else(|| curated_geosite_rules(base))
    } else {
        curated_geosite_rules(base)
    }?;

    if !attrs.is_empty() {
        rules.retain(|r| attrs.iter().all(|a| r.matches_attribute(a)));
    }
    if rules.is_empty() {
        None
    } else {
        Some(rules)
    }
}

/// Compile matchers for a geosite tag (returns `Ok(None)` when tag not found).
pub fn geosite_matchers_for(
    db: Option<&GeoDB>,
    name: &str,
) -> Result<Option<Vec<DomainMatcher>>, GeoError> {
    let Some(rules) = geosite_rules_for(db, name) else {
        return Ok(None);
    };
    let mut matchers = Vec::with_capacity(rules.len());
    for rule in &rules {
        matchers.push(domain_rule_to_matcher(rule)?);
    }
    Ok(Some(matchers))
}

/// Split `google@cn@!ads` into `("google", vec!["cn", "!ads"])`.
fn split_geo_attrs(norm: &str) -> (&str, Vec<&str>) {
    let mut parts = norm.split('@');
    let base = parts.next().unwrap_or("").trim();
    let attrs: Vec<&str> = parts.map(str::trim).filter(|s| !s.is_empty()).collect();
    (base, attrs)
}

/// Normalize a geo group name (trim, lowercase, strip leading `geoip:` / `geosite:`).
pub fn normalize_geo_name(name: &str) -> String {
    let mut s = name.trim().to_ascii_lowercase();
    if let Some((left, right)) = s.split_once(':') {
        if left == "geoip" || left == "geosite" {
            s = right.trim().to_string();
        }
    }
    s
}

/// Normalize a geo group name and strip any `@attr` suffix (`geosite:google@cn` -> `"google"`).
pub fn normalize_geo_base_name(name: &str) -> String {
    let norm = normalize_geo_name(name);
    let (base, _) = split_geo_attrs(&norm);
    base.to_string()
}

/// Selectively load only the requested GeoIP categories from `paths`, skipping
/// all unneeded protobuf entries without decoding or allocating their CIDRs.
pub fn load_geoip_categories<P: AsRef<Path>>(
    paths: &[P],
    needed: &HashSet<String>,
) -> Result<HashMap<String, Vec<IpNet>>, GeoError> {
    let empty: &[PathBuf] = &[];
    let empty_site = HashSet::new();
    Ok(GeoDB::load_selective(paths, empty, needed, &empty_site)?
        .map(|db| db.geoip)
        .unwrap_or_default())
}

/// Selectively load only the requested GeoSite categories from `paths`, skipping
/// all unneeded protobuf entries without decoding or allocating their rules.
pub fn load_geosite_categories<P: AsRef<Path>>(
    paths: &[P],
    needed: &HashSet<String>,
) -> Result<HashMap<String, Vec<DomainRule>>, GeoError> {
    let empty: &[PathBuf] = &[];
    let empty_ip = HashSet::new();
    Ok(GeoDB::load_selective(empty, paths, &empty_ip, needed)?
        .map(|db| db.geosite)
        .unwrap_or_default())
}

// ============================================================================
// Curated In-Tree Fallback (port of `node/geoip_curated.go`)
// ============================================================================

/// Returns curated fallback GeoIP CIDRs for `private`, `telegram`, `cloudflare`, `google`.
pub fn curated_geoip_cidrs(key: &str) -> Vec<IpNet> {
    let raw: &[&str] = match key {
        "private" => &[
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ],
        "telegram" => &[
            "91.105.192.0/23",
            "91.108.4.0/22",
            "91.108.8.0/22",
            "91.108.12.0/22",
            "91.108.16.0/22",
            "91.108.20.0/22",
            "91.108.56.0/22",
            "95.161.64.0/20",
            "149.154.160.0/20",
            "149.154.164.0/22",
            "149.154.168.0/22",
            "149.154.172.0/22",
            "185.76.151.0/24",
            "2001:67c:4e8::/48",
            "2001:b28:f23c::/47",
            "2001:b28:f23f::/48",
            "2a0a:f280:200::/40",
        ],
        "cloudflare" => &[
            "173.245.48.0/20",
            "103.21.244.0/22",
            "103.22.200.0/22",
            "103.31.4.0/22",
            "141.101.64.0/18",
            "108.162.192.0/18",
            "190.93.240.0/20",
            "188.114.96.0/20",
            "197.234.240.0/22",
            "198.41.128.0/17",
            "162.158.0.0/15",
            "104.16.0.0/13",
            "104.24.0.0/14",
            "172.64.0.0/13",
            "131.0.72.0/22",
            "2400:cb00::/32",
            "2606:4700::/32",
            "2803:f800::/32",
            "2405:b500::/32",
            "2405:8100::/32",
            "2a06:98c0::/29",
            "2c0f:f248::/32",
        ],
        "google" => &[
            "8.8.8.0/24",
            "8.8.4.0/24",
            "34.0.0.0/8",
            "35.0.0.0/8",
            "64.233.160.0/19",
            "66.102.0.0/20",
            "66.249.80.0/20",
            "72.14.192.0/18",
            "74.125.0.0/16",
            "108.177.8.0/21",
            "142.250.0.0/15",
            "172.217.0.0/16",
            "216.58.192.0/19",
            "2001:4860::/32",
        ],
        _ => return Vec::new(),
    };
    raw.iter()
        .map(|s| s.parse::<IpNet>().expect("valid curated CIDR"))
        .collect()
}

/// Returns curated fallback GeoSite rules for `openai`, `telegram`, `google`, `cloudflare`.
pub fn curated_geosite_rules(key: &str) -> Option<Vec<DomainRule>> {
    let domains: &[&str] = match key {
        "openai" => &[
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "openaiapi-site.azureedge.net",
        ],
        "telegram" => &["telegram.org", "t.me", "tdesktop.com", "telegra.ph"],
        "google" => &[
            "google.com",
            "gstatic.com",
            "googleapis.com",
            "googleusercontent.com",
            "youtube.com",
            "gvt1.com",
        ],
        "cloudflare" => &["cloudflare.com", "cloudflare-dns.com", "workers.dev"],
        _ => return None,
    };
    Some(
        domains
            .iter()
            .map(|d| DomainRule::new(DomainRuleType::RootDomain, *d))
            .collect(),
    )
}

// ============================================================================
// Zero-Dep Protobuf Wire Decoder & Encoder for Xray/V2Ray .dat Files
// ============================================================================

struct ProtoField<'a> {
    num: u32,
    wire_type: u8,
    bytes: &'a [u8],
    varint: u64,
}

fn decode_uvarint(data: &[u8]) -> Result<(u64, usize), GeoError> {
    let mut x: u64 = 0;
    let mut s: u32 = 0;
    for (i, &b) in data.iter().enumerate() {
        if i == 10 {
            return Err(GeoError::Proto("varint overflow".into()));
        }
        if b < 0x80 {
            if i == 9 && b > 1 {
                return Err(GeoError::Proto("varint overflow".into()));
            }
            return Ok((x | ((b as u64) << s), i + 1));
        }
        x |= ((b & 0x7f) as u64) << s;
        s += 7;
    }
    Err(GeoError::Proto("truncated varint".into()))
}

fn next_proto_field(mut data: &[u8]) -> Result<(ProtoField<'_>, &[u8]), GeoError> {
    let (key, n) =
        decode_uvarint(data).map_err(|_| GeoError::Proto("invalid protobuf field key".into()))?;
    data = &data[n..];
    let num = (key >> 3) as u32;
    let wire_type = (key & 0x7) as u8;
    if num == 0 {
        return Err(GeoError::Proto("invalid protobuf field number 0".into()));
    }
    match wire_type {
        0 => {
            let (varint, n) = decode_uvarint(data)
                .map_err(|_| GeoError::Proto(format!("invalid protobuf varint for field {num}")))?;
            Ok((
                ProtoField {
                    num,
                    wire_type,
                    bytes: &[],
                    varint,
                },
                &data[n..],
            ))
        }
        1 => {
            if data.len() < 8 {
                return Err(GeoError::Proto(format!(
                    "truncated protobuf fixed64 for field {num}"
                )));
            }
            Ok((
                ProtoField {
                    num,
                    wire_type,
                    bytes: &data[..8],
                    varint: 0,
                },
                &data[8..],
            ))
        }
        2 => {
            let (len, n) = decode_uvarint(data)
                .map_err(|_| GeoError::Proto(format!("invalid protobuf length for field {num}")))?;
            data = &data[n..];
            let len = usize::try_from(len)
                .map_err(|_| GeoError::Proto(format!("length overflow for field {num}")))?;
            if len > data.len() {
                return Err(GeoError::Proto(format!(
                    "truncated protobuf length-delimited field {num}"
                )));
            }
            Ok((
                ProtoField {
                    num,
                    wire_type,
                    bytes: &data[..len],
                    varint: 0,
                },
                &data[len..],
            ))
        }
        5 => {
            if data.len() < 4 {
                return Err(GeoError::Proto(format!(
                    "truncated protobuf fixed32 for field {num}"
                )));
            }
            Ok((
                ProtoField {
                    num,
                    wire_type,
                    bytes: &data[..4],
                    varint: 0,
                },
                &data[4..],
            ))
        }
        other => Err(GeoError::Proto(format!(
            "unsupported protobuf wire type {other} for field {num}"
        ))),
    }
}

/// Fast scan of a `GeoIP` / `GeoSite` entry protobuf message for field 1 (`country_code`).
///
/// In Xray/V2Ray `.dat` files field 1 appears first, so skipping an unneeded
/// entry inspects only a few bytes and performs zero allocations for its body.
fn peek_entry_country_code(mut data: &[u8]) -> Result<Option<&[u8]>, GeoError> {
    while !data.is_empty() {
        let (field, rest) = next_proto_field(data)?;
        data = rest;
        if field.num == 1 && field.wire_type == 2 {
            return Ok(Some(field.bytes));
        }
    }
    Ok(None)
}

/// Decode an Xray/V2Ray `GeoIPList` protobuf payload.
pub fn parse_geoip_list(mut data: &[u8]) -> Result<Vec<GeoIP>, GeoError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (field, rest) = next_proto_field(data)?;
        data = rest;
        if field.num == 1 && field.wire_type == 2 {
            out.push(parse_geoip_message(field.bytes)?);
        }
    }
    Ok(out)
}

/// Selectively decode only `GeoIP` entries whose normalized `country_code` is in `needed`.
pub fn parse_geoip_list_selective(
    mut data: &[u8],
    needed: &HashSet<String>,
) -> Result<Vec<GeoIP>, GeoError> {
    if needed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    while !data.is_empty() {
        let (field, rest) = next_proto_field(data)?;
        data = rest;
        if field.num == 1 && field.wire_type == 2 {
            if let Some(code_bytes) = peek_entry_country_code(field.bytes)? {
                let code = normalize_geo_name(&String::from_utf8_lossy(code_bytes));
                if needed.contains(&code) {
                    out.push(parse_geoip_message(field.bytes)?);
                }
            }
        }
    }
    Ok(out)
}

fn parse_geoip_message(mut data: &[u8]) -> Result<GeoIP, GeoError> {
    let mut country_code = String::new();
    let mut cidr = Vec::new();
    while !data.is_empty() {
        let (field, rest) = next_proto_field(data)?;
        data = rest;
        match (field.num, field.wire_type) {
            (1, 2) => {
                country_code = String::from_utf8_lossy(field.bytes).into_owned();
            }
            (2, 2) => {
                cidr.push(parse_cidr_message(field.bytes)?);
            }
            _ => {}
        }
    }
    Ok(GeoIP { country_code, cidr })
}

fn parse_cidr_message(mut data: &[u8]) -> Result<IpNet, GeoError> {
    let mut ip_bytes: &[u8] = &[];
    let mut prefix_bits: u64 = 0;
    while !data.is_empty() {
        let (field, rest) = next_proto_field(data)?;
        data = rest;
        match (field.num, field.wire_type) {
            (1, 2) => ip_bytes = field.bytes,
            (2, 0) => prefix_bits = field.varint,
            _ => {}
        }
    }
    let addr = match ip_bytes.len() {
        4 => IpAddr::V4(Ipv4Addr::new(
            ip_bytes[0],
            ip_bytes[1],
            ip_bytes[2],
            ip_bytes[3],
        )),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(ip_bytes);
            let v6 = Ipv6Addr::from(octets);
            // Match Go `addr.Unmap()`: turn IPv4-mapped IPv6 into IPv4.
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        n => {
            return Err(GeoError::Proto(format!("invalid CIDR IP bytes length {n}")));
        }
    };
    let max_bits: u8 = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix_bits > max_bits as u64 {
        return Err(GeoError::Proto(format!(
            "invalid prefix length {prefix_bits} for {addr}"
        )));
    }
    let prefix = prefix_bits as u8;
    let net = match addr {
        IpAddr::V4(v4) => IpNet::V4(
            Ipv4Net::new(v4, prefix)
                .map_err(|e| GeoError::Proto(format!("invalid v4 prefix: {e}")))?
                .trunc(),
        ),
        IpAddr::V6(v6) => IpNet::V6(
            Ipv6Net::new(v6, prefix)
                .map_err(|e| GeoError::Proto(format!("invalid v6 prefix: {e}")))?
                .trunc(),
        ),
    };
    Ok(net)
}

/// Decode an Xray/V2Ray `GeoSiteList` protobuf payload.
pub fn parse_geosite_list(mut data: &[u8]) -> Result<Vec<GeoSite>, GeoError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (field, rest) = next_proto_field(data)?;
        data = rest;
        if field.num == 1 && field.wire_type == 2 {
            out.push(parse_geosite_message(field.bytes)?);
        }
    }
    Ok(out)
}

/// Selectively decode only `GeoSite` entries whose normalized `country_code` is in `needed`.
pub fn parse_geosite_list_selective(
    mut data: &[u8],
    needed: &HashSet<String>,
) -> Result<Vec<GeoSite>, GeoError> {
    if needed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    while !data.is_empty() {
        let (field, rest) = next_proto_field(data)?;
        data = rest;
        if field.num == 1 && field.wire_type == 2 {
            if let Some(code_bytes) = peek_entry_country_code(field.bytes)? {
                let code = normalize_geo_name(&String::from_utf8_lossy(code_bytes));
                if needed.contains(&code) {
                    out.push(parse_geosite_message(field.bytes)?);
                }
            }
        }
    }
    Ok(out)
}

fn parse_geosite_message(mut data: &[u8]) -> Result<GeoSite, GeoError> {
    let mut country_code = String::new();
    let mut domain = Vec::new();
    while !data.is_empty() {
        let (field, rest) = next_proto_field(data)?;
        data = rest;
        match (field.num, field.wire_type) {
            (1, 2) => {
                country_code = String::from_utf8_lossy(field.bytes).into_owned();
            }
            (2, 2) => {
                domain.push(parse_domain_rule_message(field.bytes)?);
            }
            _ => {}
        }
    }
    Ok(GeoSite {
        country_code,
        domain,
    })
}

fn parse_domain_rule_message(mut data: &[u8]) -> Result<DomainRule, GeoError> {
    let mut rule_type = DomainRuleType::Plain;
    let mut value = String::new();
    let mut attributes = Vec::new();
    while !data.is_empty() {
        let (field, rest) = next_proto_field(data)?;
        data = rest;
        match (field.num, field.wire_type) {
            (1, 0) => {
                rule_type = DomainRuleType::from_proto_num(field.varint)?;
            }
            (2, 2) => {
                value = String::from_utf8_lossy(field.bytes).into_owned();
            }
            (3, 2) => {
                if let Some(attr) = parse_attribute_message(field.bytes)? {
                    attributes.push(attr);
                }
            }
            _ => {}
        }
    }
    Ok(DomainRule {
        rule_type,
        value,
        attributes,
    })
}

fn parse_attribute_message(mut data: &[u8]) -> Result<Option<DomainAttribute>, GeoError> {
    let mut key = String::new();
    let mut value: Option<AttributeValue> = None;
    while !data.is_empty() {
        let (field, rest) = next_proto_field(data)?;
        data = rest;
        match (field.num, field.wire_type) {
            (1, 2) => {
                key = String::from_utf8_lossy(field.bytes).to_ascii_lowercase();
            }
            (2, 0) => {
                value = Some(AttributeValue::Bool(field.varint != 0));
            }
            (3, 0) => {
                value = Some(AttributeValue::Int(field.varint as i64));
            }
            _ => {}
        }
    }
    if key.is_empty() {
        return Ok(None);
    }
    Ok(Some(DomainAttribute {
        key,
        value: value.unwrap_or(AttributeValue::Bool(true)),
    }))
}

/// Validate that `data` is a non-empty valid `GeoIPList` protobuf.
pub fn validate_geoip_dat(data: &[u8]) -> Result<(), GeoError> {
    let entries = parse_geoip_list(data)?;
    if entries.is_empty() {
        return Err(GeoError::Proto("zero geoip entries".into()));
    }
    Ok(())
}

/// Validate that `data` is a non-empty valid `GeoSiteList` protobuf.
pub fn validate_geosite_dat(data: &[u8]) -> Result<(), GeoError> {
    let entries = parse_geosite_list(data)?;
    if entries.is_empty() {
        return Err(GeoError::Proto("zero geosite entries".into()));
    }
    Ok(())
}

// ---- Protobuf encoders (for tests and tooling round-trip) ----

fn push_uvarint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn push_varint_field(out: &mut Vec<u8>, field: u32, v: u64) {
    push_uvarint(out, (field as u64) << 3);
    push_uvarint(out, v);
}

fn push_len_field(out: &mut Vec<u8>, field: u32, payload: &[u8]) {
    push_uvarint(out, ((field as u64) << 3) | 2);
    push_uvarint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

/// Encode `GeoIP` entries into Xray/V2Ray `GeoIPList` wire bytes.
pub fn encode_geoip_list(entries: &[GeoIP]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let mut msg = Vec::new();
        push_len_field(&mut msg, 1, entry.country_code.as_bytes());
        for net in &entry.cidr {
            let mut cidr_msg = Vec::new();
            match net {
                IpNet::V4(v4) => {
                    push_len_field(&mut cidr_msg, 1, &v4.network().octets());
                    push_varint_field(&mut cidr_msg, 2, v4.prefix_len() as u64);
                }
                IpNet::V6(v6) => {
                    push_len_field(&mut cidr_msg, 1, &v6.network().octets());
                    push_varint_field(&mut cidr_msg, 2, v6.prefix_len() as u64);
                }
            }
            push_len_field(&mut msg, 2, &cidr_msg);
        }
        push_len_field(&mut out, 1, &msg);
    }
    out
}

/// Encode `GeoSite` entries into Xray/V2Ray `GeoSiteList` wire bytes.
pub fn encode_geosite_list(entries: &[GeoSite]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let mut msg = Vec::new();
        push_len_field(&mut msg, 1, entry.country_code.as_bytes());
        for rule in &entry.domain {
            let mut rmsg = Vec::new();
            push_varint_field(&mut rmsg, 1, rule.rule_type.to_proto_num());
            push_len_field(&mut rmsg, 2, rule.value.as_bytes());
            for attr in &rule.attributes {
                let mut amsg = Vec::new();
                push_len_field(&mut amsg, 1, attr.key.as_bytes());
                match attr.value {
                    AttributeValue::Bool(b) => push_varint_field(&mut amsg, 2, u64::from(b)),
                    AttributeValue::Int(i) => push_varint_field(&mut amsg, 3, i as u64),
                }
                push_len_field(&mut rmsg, 3, &amsg);
            }
            push_len_field(&mut msg, 2, &rmsg);
        }
        push_len_field(&mut out, 1, &msg);
    }
    out
}

// ============================================================================
// URL Parsing, Multi-File Discovery, and mtime-Cached Loader
// ============================================================================

/// Parse newline-separated multi-URL settings (`inbound_geoip_url` /
/// `inbound_geosite_url`), skipping blanks and `#` comment lines.
pub fn split_geo_urls(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToString::to_string)
        .collect()
}

/// Discover `<dir>/<base>.dat` plus existing `<dir>/<base>-1.dat`..`<base>-32.dat`.
pub fn collect_geo_dat_paths(dir: impl AsRef<Path>, base: &str) -> Vec<PathBuf> {
    let dir = dir.as_ref();
    let mut out = vec![dir.join(format!("{base}.dat"))];
    for idx in 1..=MAX_GEO_MULTI_SOURCES {
        let p = dir.join(format!("{base}-{idx}.dat"));
        if p.exists() {
            out.push(p);
        }
    }
    out
}

/// Target on-disk filename for the `index`-th URL of a geodata side.
pub fn target_for_index(dir: impl AsRef<Path>, base: &str, index: usize) -> PathBuf {
    let dir = dir.as_ref();
    if index == 0 {
        dir.join(format!("{base}.dat"))
    } else {
        dir.join(format!("{base}-{index}.dat"))
    }
}

/// Computes a deterministic fingerprint over file paths, sizes, and mtimes.
pub fn geo_cache_fingerprint(geoip_paths: &[PathBuf], geosite_paths: &[PathBuf]) -> String {
    let mut out = String::new();
    for path in geoip_paths.iter().chain(geosite_paths.iter()) {
        match std::fs::metadata(path) {
            Ok(meta) => {
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                out.push_str(&format!("{}|{}|{}\n", path.display(), meta.len(), mtime_ns));
            }
            Err(_) => {
                out.push_str(&format!("{}|MISS\n", path.display()));
            }
        }
    }
    out
}

struct GeoDBCacheInner {
    fingerprint: String,
    db: Option<Arc<GeoDB>>,
    last_err_at: Option<Instant>,
}

/// Thread-safe mtime-cached `GeoDB` loader (port of `loadGeoDBCached`).
///
/// Reuses the previously parsed `Arc<GeoDB>` until any source file's size or
/// mtime changes, and allows [`clear`](Self::clear) to immediately release
/// memory when an operator disables geodata by setting an empty URL.
pub struct GeoDBCache {
    inner: Mutex<GeoDBCacheInner>,
}

impl Default for GeoDBCache {
    fn default() -> Self {
        Self::new()
    }
}

impl GeoDBCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(GeoDBCacheInner {
                fingerprint: String::new(),
                db: None,
                last_err_at: None,
            }),
        }
    }

    /// Return the cached `Arc<GeoDB>`, reloading only if paths/sizes/mtimes changed.
    /// When both path lists are empty, clears the cache and frees memory.
    pub fn load_cached(
        &self,
        geoip_paths: &[PathBuf],
        geosite_paths: &[PathBuf],
    ) -> Option<Arc<GeoDB>> {
        if geoip_paths.is_empty() && geosite_paths.is_empty() {
            self.clear();
            return None;
        }
        let fp = geo_cache_fingerprint(geoip_paths, geosite_paths);
        let mut guard = self.inner.lock();
        if !guard.fingerprint.is_empty() && guard.fingerprint == fp {
            return guard.db.clone();
        }
        match GeoDB::load_multi(geoip_paths, geosite_paths) {
            Ok(opt_db) => {
                guard.fingerprint = fp;
                guard.db = opt_db.map(Arc::new);
                guard.db.clone()
            }
            Err(err) => {
                let should_log = guard
                    .last_err_at
                    .map(|t| t.elapsed() > Duration::from_secs(60))
                    .unwrap_or(true);
                if should_log {
                    warn!("load geo DB (cached): {err} (using curated fallback)");
                    guard.last_err_at = Some(Instant::now());
                }
                guard.fingerprint = fp;
                guard.db = None;
                None
            }
        }
    }

    /// Return a selectively cached `Arc<GeoDB>` containing ONLY `needed_geoip` and
    /// `needed_geosite` categories, reloading only when relevant file sizes/mtimes
    /// or the needed category sets change.
    ///
    /// When both `needed` sets are empty (or both path lists are empty), clears the
    /// cache and returns `None` without touching disk.
    pub fn load_cached_selective(
        &self,
        geoip_paths: &[PathBuf],
        geosite_paths: &[PathBuf],
        needed_geoip: &HashSet<String>,
        needed_geosite: &HashSet<String>,
    ) -> Option<Arc<GeoDB>> {
        let active_ip_paths: &[PathBuf] = if needed_geoip.is_empty() {
            &[]
        } else {
            geoip_paths
        };
        let active_site_paths: &[PathBuf] = if needed_geosite.is_empty() {
            &[]
        } else {
            geosite_paths
        };
        if active_ip_paths.is_empty() && active_site_paths.is_empty() {
            self.clear();
            return None;
        }
        let mut ip_keys: Vec<String> = needed_geoip
            .iter()
            .map(|s| normalize_geo_base_name(s))
            .filter(|s| !s.is_empty())
            .collect();
        ip_keys.sort();
        ip_keys.dedup();
        let mut site_keys: Vec<String> = needed_geosite
            .iter()
            .map(|s| normalize_geo_base_name(s))
            .filter(|s| !s.is_empty())
            .collect();
        site_keys.sort();
        site_keys.dedup();

        let mut fp = geo_cache_fingerprint(active_ip_paths, active_site_paths);
        fp.push_str("#ip:");
        for k in &ip_keys {
            fp.push_str(k);
            fp.push(',');
        }
        fp.push_str("\n#site:");
        for k in &site_keys {
            fp.push_str(k);
            fp.push(',');
        }
        fp.push('\n');

        let mut guard = self.inner.lock();
        if !guard.fingerprint.is_empty() && guard.fingerprint == fp {
            return guard.db.clone();
        }
        match GeoDB::load_selective(
            active_ip_paths,
            active_site_paths,
            needed_geoip,
            needed_geosite,
        ) {
            Ok(opt_db) => {
                guard.fingerprint = fp;
                guard.db = opt_db.map(Arc::new);
                guard.db.clone()
            }
            Err(err) => {
                let should_log = guard
                    .last_err_at
                    .map(|t| t.elapsed() > Duration::from_secs(60))
                    .unwrap_or(true);
                if should_log {
                    warn!("load geo DB (selective cached): {err} (using curated fallback)");
                    guard.last_err_at = Some(Instant::now());
                }
                guard.fingerprint = fp;
                guard.db = None;
                None
            }
        }
    }

    /// Explicitly drop the cached `GeoDB` and release its memory.
    pub fn clear(&self) {
        let mut guard = self.inner.lock();
        guard.fingerprint.clear();
        guard.db = None;
    }

    /// Returns `true` if a parsed `GeoDB` is currently resident in memory.
    pub fn is_loaded(&self) -> bool {
        self.inner.lock().db.is_some()
    }
}

// ============================================================================
// Periodic HTTP GeoDataUpdater (port of `node/geodata_updater.go`)
// ============================================================================

/// Controls URL selection for one geodata side (`geoip` or `geosite`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoSourceConfig {
    /// Use the default Loyalsoldier release URL.
    Default,
    /// Explicitly disabled (empty URL configured) — skips downloads and clears memory.
    Disabled,
    /// One or more explicit URLs (`index 0` → `<base>.dat`, `index N` → `<base>-N.dat`).
    Urls(Vec<String>),
}

impl GeoSourceConfig {
    /// Build a source config from an operator setting string (newline-separated URLs).
    /// `None` uses the built-in default; `Some("")` (or comments-only) disables downloads.
    pub fn from_setting(setting: Option<&str>) -> Self {
        match setting {
            None => Self::Default,
            Some(raw) => {
                let urls = split_geo_urls(raw);
                if urls.is_empty() {
                    Self::Disabled
                } else {
                    Self::Urls(urls)
                }
            }
        }
    }

    pub fn resolve(&self, default_url: &str) -> Vec<String> {
        match self {
            Self::Default => vec![default_url.to_string()],
            Self::Disabled => Vec::new(),
            Self::Urls(urls) => urls
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect(),
        }
    }
}

/// Callback invoked whenever a `.dat` file is updated on disk.
pub type OnGeoRefresh = Arc<dyn Fn(&Path) + Send + Sync>;

/// Periodic HTTP downloader for Xray/V2Ray `geoip.dat` & `geosite.dat` files.
///
/// Uses `HEAD` with `ETag` (persisted in `<target>.etag`) and `Last-Modified`
/// comparison against local file mtime, downloads to `<target>.tmp`, validates
/// the protobuf structure before atomically renaming over `<target>`, and
/// optionally clears a [`GeoDBCache`] when a side is disabled via empty URL.
pub struct GeoDataUpdater {
    pub dir: PathBuf,
    pub geoip_source: GeoSourceConfig,
    pub geosite_source: GeoSourceConfig,
    /// `None` => [`DEFAULT_GEODATA_INTERVAL`]; `Some(Duration::ZERO)` => startup pass only.
    pub update_interval: Option<Duration>,
    pub http_client: Option<reqwest::Client>,
    pub on_refresh: Option<OnGeoRefresh>,
    pub cache: Option<Arc<GeoDBCache>>,

    started: Mutex<bool>,
}

impl fmt::Debug for GeoDataUpdater {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeoDataUpdater")
            .field("dir", &self.dir)
            .field("geoip_source", &self.geoip_source)
            .field("geosite_source", &self.geosite_source)
            .field("update_interval", &self.update_interval)
            .finish()
    }
}

impl GeoDataUpdater {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            geoip_source: GeoSourceConfig::Default,
            geosite_source: GeoSourceConfig::Default,
            update_interval: None,
            http_client: None,
            on_refresh: None,
            cache: None,
            started: Mutex::new(false),
        }
    }

    fn effective_dir(&self) -> PathBuf {
        if self.dir.as_os_str().is_empty() {
            PathBuf::from(DEFAULT_GEODATA_DIR)
        } else {
            self.dir.clone()
        }
    }

    /// On-disk target paths for the effective GeoIP URLs.
    pub fn geoip_paths(&self) -> Vec<PathBuf> {
        let dir = self.effective_dir();
        let urls = self.geoip_source.resolve(DEFAULT_GEOIP_URL);
        (0..urls.len())
            .map(|i| target_for_index(&dir, "geoip", i))
            .collect()
    }

    /// On-disk target paths for the effective GeoSite URLs.
    pub fn geosite_paths(&self) -> Vec<PathBuf> {
        let dir = self.effective_dir();
        let urls = self.geosite_source.resolve(DEFAULT_GEOSITE_URL);
        (0..urls.len())
            .map(|i| target_for_index(&dir, "geosite", i))
            .collect()
    }

    fn client(&self) -> reqwest::Client {
        if let Some(c) = &self.http_client {
            return c.clone();
        }
        reqwest::Client::builder()
            .timeout(DOWNLOAD_TIMEOUT)
            .user_agent(USER_AGENT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    }

    /// Run the initial best-effort download synchronously, then spawn a periodic
    /// refresh task (when interval > 0) cancelled by dropping/notifying `shutdown`.
    pub async fn start(
        self: &Arc<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Option<tokio::task::JoinHandle<()>>, GeoError> {
        {
            let mut started = self.started.lock();
            if *started {
                return Err(GeoError::AlreadyStarted);
            }
            *started = true;
        }

        let dir = self.effective_dir();
        std::fs::create_dir_all(&dir).map_err(|e| GeoError::Io {
            path: dir.display().to_string(),
            source: e,
        })?;

        self.refresh_now().await;

        let interval = self.update_interval.unwrap_or(DEFAULT_GEODATA_INTERVAL);
        if interval.is_zero() {
            return Ok(None);
        }

        let this = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate first tick since we just ran refresh_now().
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        this.refresh_now().await;
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                    }
                }
            }
        });
        Ok(Some(handle))
    }

    /// Execute one immediate refresh pass (best-effort; errors are logged).
    ///
    /// If both `geoip_source` and `geosite_source` resolve to empty URL lists,
    /// any attached [`GeoDBCache`] is cleared to release memory immediately.
    pub async fn refresh_now(&self) {
        let dir = self.effective_dir();
        let geoip_urls = self.geoip_source.resolve(DEFAULT_GEOIP_URL);
        let geosite_urls = self.geosite_source.resolve(DEFAULT_GEOSITE_URL);

        if geoip_urls.is_empty() && geosite_urls.is_empty() {
            if let Some(cache) = &self.cache {
                cache.clear();
            }
            return;
        }

        let client = self.client();
        for (idx, url) in geoip_urls.iter().enumerate() {
            let target = target_for_index(&dir, "geoip", idx);
            self.maybe_download(
                &client,
                &format!("geoip[{idx}]"),
                url,
                &target,
                validate_geoip_dat,
            )
            .await;
        }
        for (idx, url) in geosite_urls.iter().enumerate() {
            let target = target_for_index(&dir, "geosite", idx);
            self.maybe_download(
                &client,
                &format!("geosite[{idx}]"),
                url,
                &target,
                validate_geosite_dat,
            )
            .await;
        }
    }

    async fn maybe_download(
        &self,
        client: &reqwest::Client,
        name: &str,
        url: &str,
        target: &Path,
        validator: fn(&[u8]) -> Result<(), GeoError>,
    ) {
        let want = match self.has_update(client, url, target).await {
            Ok(w) => w,
            Err(err) => {
                warn!("geodata {name}: HEAD {url} failed: {err} (will try GET anyway)");
                true
            }
        };
        if !want {
            info!("geodata {name}: up-to-date ({})", target.display());
            return;
        }
        if let Err(err) = self.download_one(client, url, target, validator).await {
            warn!(
                "geodata {name}: refresh failed: {err} (keeping existing {})",
                target.display()
            );
            return;
        }
        info!("geodata {name}: refreshed {} from {url}", target.display());
        if let Some(cb) = &self.on_refresh {
            cb(target);
        }
    }

    async fn has_update(
        &self,
        client: &reqwest::Client,
        url: &str,
        target: &Path,
    ) -> Result<bool, GeoError> {
        let meta = match std::fs::metadata(target) {
            Ok(m) => m,
            Err(_) => return Ok(true),
        };

        let resp = client
            .head(url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .send()
            .await
            .map_err(|e| GeoError::Http(format!("HEAD {url}: {e}")))?;

        if resp.status().as_u16() >= 400 {
            return Err(GeoError::Http(format!("HEAD {url}: {}", resp.status())));
        }

        // Check ETag first when both server and sidecar have one.
        if let Some(remote_etag) = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Ok(local_etag) = std::fs::read_to_string(etag_path_for(target)) {
                if local_etag.trim() == remote_etag {
                    return Ok(false);
                }
                return Ok(true);
            }
        }

        // Fall back to Last-Modified vs local mtime comparison (matches Go).
        let Some(lm_raw) = resp
            .headers()
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
        else {
            return Ok(true);
        };
        let Some(remote_time) = parse_http_time(lm_raw) else {
            return Ok(true);
        };
        let local_mtime = match meta.modified() {
            Ok(t) => t,
            Err(_) => return Ok(true),
        };
        Ok(remote_time > local_mtime)
    }

    async fn download_one(
        &self,
        client: &reqwest::Client,
        url: &str,
        target: &Path,
        validator: fn(&[u8]) -> Result<(), GeoError>,
    ) -> Result<(), GeoError> {
        let tmp = tmp_path_for(target);
        let _ = std::fs::remove_file(&tmp);

        let resp = client
            .get(url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .send()
            .await
            .map_err(|e| GeoError::Http(format!("GET {url}: {e}")))?;

        if resp.status() != reqwest::StatusCode::OK {
            return Err(GeoError::Http(format!("GET {url}: {}", resp.status())));
        }

        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| GeoError::Http(format!("read body {url}: {e}")))?;
        if bytes.is_empty() {
            return Err(GeoError::Http(format!("empty download from {url}")));
        }

        std::fs::write(&tmp, &bytes).map_err(|e| GeoError::Io {
            path: tmp.display().to_string(),
            source: e,
        })?;

        if let Err(err) = validator(&bytes) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }

        // On Windows, `std::fs::rename` fails if destination exists; handle both platforms cleanly.
        atomic_replace(&tmp, target)?;

        if let Some(etag_val) = etag {
            let _ = std::fs::write(etag_path_for(target), etag_val);
        }
        Ok(())
    }
}

fn tmp_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".tmp");
    PathBuf::from(os)
}

fn etag_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".etag");
    PathBuf::from(os)
}

fn atomic_replace(tmp: &Path, target: &Path) -> Result<(), GeoError> {
    match std::fs::rename(tmp, target) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            #[cfg(windows)]
            {
                if target.exists() {
                    let _ = std::fs::remove_file(target);
                    if std::fs::rename(tmp, target).is_ok() {
                        return Ok(());
                    }
                }
            }
            let _ = std::fs::remove_file(tmp);
            Err(GeoError::Io {
                path: format!("{} -> {}", tmp.display(), target.display()),
                source: first_err,
            })
        }
    }
}

/// Parse HTTP-date (`RFC 1123` / `RFC 2822`, e.g. `Mon, 02 Jan 2006 15:04:05 GMT`).
pub fn parse_http_time(raw: &str) -> Option<SystemTime> {
    let trimmed = raw.trim();
    // `time`'s RFC2822 handles `GMT` and numeric offsets cleanly.
    let dt = OffsetDateTime::parse(trimmed, &Rfc2822).ok()?;
    let secs = dt.unix_timestamp();
    if secs >= 0 {
        Some(UNIX_EPOCH + Duration::from_secs(secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    }
}
