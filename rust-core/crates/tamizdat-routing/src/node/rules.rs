//! Rule compilation and request matching engine (`node/rules.go`).
//!
//! Supports domain (`domain:`, `full:`, `keyword:`, `regexp:`, bare suffix),
//! IP/CIDR, source CIDR, port/range, network (`tcp`, `udp`, `tcp,udp`),
//! `inbound_tag`, `user`, `geoip:` and `geosite:` (including `@attr` / `@!attr`)
//! matchers, plus flat-text include file expansion.

use std::borrow::Cow;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use thiserror::Error;
use tracing::warn;

use crate::geo_dat::{
    geoip_cidrs_opt, geosite_rules_for, normalize_geo_base_name, normalize_geo_name, DomainMatcher,
    DomainRule, DomainRuleType, GeoDB,
};
use crate::node::config::Rule;

const REGEX_SIZE_LIMIT: usize = 4 * 1024 * 1024;
const REGEX_DFA_SIZE_LIMIT: usize = 512 * 1024;
use crate::node::uri::join_host_port;

/// Network constant for TCP traffic.
pub const NETWORK_TCP: &str = "tcp";
/// Network constant for UDP traffic.
pub const NETWORK_UDP: &str = "udp";

/// Routing decision input passed by an inbound or server handler into the dispatcher.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// `"tcp"` or `"udp"`.
    pub network: String,
    /// Destination domain or literal IP.
    pub target_host: String,
    /// Destination port (`1..=65535`).
    pub target_port: u16,
    /// Optional peer source IP.
    pub source_ip: Option<IpAddr>,
    /// Tag of the inbound that produced this request.
    pub inbound_tag: String,
    /// Authenticated username (empty if unauthenticated).
    pub user: String,
}

impl Request {
    /// Returns `"host:port"` (bracketing IPv6 literals) suitable for dialing.
    pub fn address(&self) -> String {
        join_host_port(&self.target_host, self.target_port)
    }
}

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("{0}")]
    Invalid(String),
    #[error("io error reading include file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortRange {
    lo: u16,
    hi: u16,
}

/// Pre-compiled routing rule ready for lock-free hot-path evaluation.
///
/// Uses O(1) exact domain hash sets, O(label_depth) suffix hash sets, merged
/// sorted IPv4/IPv6 CIDR interval tables (`O(log N)` binary search), and
/// batched case-insensitive `RegexSet`s to avoid O(N) linear scans and per-rule
/// regex NFA/DFA bloat.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub(crate) tag: String,
    full_domains: HashSet<String>,
    suffix_domains: HashSet<String>,
    keywords: Vec<String>,
    regex_sets: Vec<RegexSet>,
    fallback_regexes: Vec<Regex>,
    has_domain_rules: bool,
    v4_cidrs: Vec<(u32, u32)>,
    v6_cidrs: Vec<(u128, u128)>,
    has_ip_rules: bool,
    src_v4_cidrs: Vec<(u32, u32)>,
    src_v6_cidrs: Vec<(u128, u128)>,
    has_src_ip_rules: bool,
    port_ranges: Vec<PortRange>,
    network: String,
    inbound_tags: HashSet<String>,
    users: HashSet<String>,
}

impl CompiledRule {
    /// Target outbound tag when this rule matches.
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Evaluate whether `req` matches all populated rule categories (AND across
    /// categories, OR within each list).
    pub fn matches(&self, req: &Request) -> bool {
        if !self.network.is_empty() && !network_matches(&self.network, &req.network) {
            return false;
        }
        if !self.inbound_tags.is_empty() && !self.inbound_tags.contains(&req.inbound_tag) {
            return false;
        }
        if !self.users.is_empty() && !self.users.contains(&req.user) {
            return false;
        }
        if !self.port_ranges.is_empty() && !port_in_ranges(req.target_port, &self.port_ranges) {
            return false;
        }
        if self.has_src_ip_rules {
            let Some(src) = req.source_ip else {
                return false;
            };
            if !ranges_contain_ip(&self.src_v4_cidrs, &self.src_v6_cidrs, src) {
                return false;
            }
        }

        if self.has_domain_rules {
            let trimmed = req.target_host.trim_end_matches('.');
            let host: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(trimmed.to_ascii_lowercase())
            } else {
                Cow::Borrowed(trimmed)
            };
            if !self.matches_domain(host.as_ref()) {
                return false;
            }
        }

        if self.has_ip_rules {
            let Ok(ip) = req.target_host.parse::<IpAddr>() else {
                return false;
            };
            if !ranges_contain_ip(&self.v4_cidrs, &self.v6_cidrs, ip) {
                return false;
            }
        }

        true
    }

    fn matches_domain(&self, host: &str) -> bool {
        if !self.full_domains.is_empty() && self.full_domains.contains(host) {
            return true;
        }
        if !self.suffix_domains.is_empty() && matches_suffix_set(&self.suffix_domains, host) {
            return true;
        }
        if !self.keywords.is_empty() && self.keywords.iter().any(|k| host.contains(k.as_str())) {
            return true;
        }
        if !self.regex_sets.is_empty() && self.regex_sets.iter().any(|rs| rs.is_match(host)) {
            return true;
        }
        if !self.fallback_regexes.is_empty()
            && self.fallback_regexes.iter().any(|re| re.is_match(host))
        {
            return true;
        }
        false
    }
}

/// Collect the deduplicated base `geoip` and `geosite` category names referenced
/// by `rules` (stripping `@attr` filters so selective `.dat` loaders decode only
/// the required categories).
pub fn collect_needed_geo_categories(rules: &[Rule]) -> (HashSet<String>, HashSet<String>) {
    let mut geoip = HashSet::new();
    let mut geosite = HashSet::new();
    for r in rules {
        for name in &r.geoip {
            let base = normalize_geo_base_name(name);
            if !base.is_empty() {
                geoip.insert(base);
            }
        }
        for name in &r.geosite {
            let base = normalize_geo_base_name(name);
            if !base.is_empty() {
                geosite.insert(base);
            }
        }
        for d in &r.domain {
            if let Some(name) = geo_prefix_value(d, "geosite") {
                let base = normalize_geo_base_name(&name);
                if !base.is_empty() {
                    geosite.insert(base);
                }
            } else if let Some(name) = geo_prefix_value(d, "geoip") {
                let base = normalize_geo_base_name(&name);
                if !base.is_empty() {
                    geoip.insert(base);
                }
            }
        }
        for c in &r.ip {
            if let Some(name) = geo_prefix_value(c, "geoip") {
                let base = normalize_geo_base_name(&name);
                if !base.is_empty() {
                    geoip.insert(base);
                }
            }
        }
    }
    (geoip, geosite)
}

/// Compile rules using only the curated in-tree geo fallback.
pub fn compile_rules(rules: &[Rule]) -> Result<Vec<CompiledRule>, RuleError> {
    compile_rules_with_geodb(rules, None)
}

/// Compile rules using an optional parsed `.dat` [`GeoDB`] plus curated fallback.
pub fn compile_rules_with_geodb(
    rules: &[Rule],
    geo_db: Option<&GeoDB>,
) -> Result<Vec<CompiledRule>, RuleError> {
    let mut out = Vec::with_capacity(rules.len());
    for (i, r) in rules.iter().enumerate() {
        let compiled =
            compile_rule(r, geo_db).map_err(|e| RuleError::Invalid(format!("rules[{i}]: {e}")))?;
        out.push(compiled);
    }
    Ok(out)
}

#[derive(Default)]
struct RuleBuilder {
    full_domains: HashSet<String>,
    suffix_domains: HashSet<String>,
    keyword_set: HashSet<String>,
    keywords: Vec<String>,
    regex_patterns: Vec<String>,
    regex_pattern_set: HashSet<String>,
    has_reserved_never_domain: bool,
    raw_cidrs: Vec<IpNet>,
    raw_src_cidrs: Vec<IpNet>,
}

impl RuleBuilder {
    fn push_full(&mut self, val: String) {
        let norm = val.trim_end_matches('.');
        if !norm.is_empty() {
            self.full_domains.insert(norm.to_string());
        }
    }

    fn push_suffix(&mut self, val: String) {
        let norm = val.trim_end_matches('.');
        if !norm.is_empty() {
            self.suffix_domains.insert(norm.to_string());
        }
    }

    fn push_keyword(&mut self, val: String) {
        if !val.is_empty() && self.keyword_set.insert(val.clone()) {
            self.keywords.push(val);
        }
    }

    fn push_regex_pattern(&mut self, pattern: String) {
        if !pattern.is_empty() && self.regex_pattern_set.insert(pattern.clone()) {
            self.regex_patterns.push(pattern);
        }
    }

    fn push_domain_rule(&mut self, rule: &DomainRule) {
        let raw = rule.value.trim();
        if raw.is_empty() {
            return;
        }
        match rule.rule_type {
            DomainRuleType::Plain => self.push_keyword(raw.to_ascii_lowercase()),
            DomainRuleType::RootDomain => self.push_suffix(raw.to_ascii_lowercase()),
            DomainRuleType::Full => self.push_full(raw.to_ascii_lowercase()),
            DomainRuleType::Regex => self.push_regex_pattern(raw.to_string()),
        }
    }
}

fn compile_rule(r: &Rule, geo_db: Option<&GeoDB>) -> Result<CompiledRule, RuleError> {
    let mut b = RuleBuilder::default();
    let mut port_ranges = Vec::new();
    let mut network = String::new();
    let mut inbound_tags = HashSet::new();
    let mut users = HashSet::new();

    for name in &r.geoip {
        append_geoip_cidrs(&mut b, geo_db, name);
    }
    for name in &r.geosite {
        append_geosite_rules(&mut b, geo_db, name);
    }

    for d in &r.domain {
        if let Some(name) = geo_prefix_value(d, "geosite") {
            append_geosite_rules(&mut b, geo_db, &name);
            continue;
        }
        if let Some(name) = geo_prefix_value(d, "geoip") {
            append_geoip_cidrs(&mut b, geo_db, &name);
            continue;
        }
        add_inline_domain_spec(&mut b, d)
            .map_err(|e| RuleError::Invalid(format!("domain {d:?}: {e}")))?;
    }

    for c in &r.ip {
        if let Some(name) = geo_prefix_value(c, "geoip") {
            append_geoip_cidrs(&mut b, geo_db, &name);
            continue;
        }
        let p = parse_cidr(c).map_err(|e| RuleError::Invalid(format!("ip {c:?}: {e}")))?;
        b.raw_cidrs.push(p);
    }

    for c in &r.source {
        let p = parse_cidr(c).map_err(|e| RuleError::Invalid(format!("source {c:?}: {e}")))?;
        b.raw_src_cidrs.push(p);
    }

    if !r.port.is_empty() {
        port_ranges = parse_port_spec(&r.port)
            .map_err(|e| RuleError::Invalid(format!("port {:?}: {e}", r.port)))?;
    }

    if !r.network.is_empty() {
        let nw = r.network.trim().to_ascii_lowercase();
        match nw.as_str() {
            "tcp" | "udp" | "tcp,udp" | "udp,tcp" => network = nw,
            _ => {
                return Err(RuleError::Invalid(format!(
                    "network {:?}: must be tcp|udp|tcp,udp",
                    r.network
                )));
            }
        }
    }

    for tag in &r.inbound_tag {
        inbound_tags.insert(tag.clone());
    }
    for user in &r.user {
        users.insert(user.clone());
    }

    let (regex_sets, fallback_regexes) = compile_regex_patterns(&b.regex_patterns);
    let (v4_cidrs, v6_cidrs) = merge_cidrs(&b.raw_cidrs);
    let (src_v4_cidrs, src_v6_cidrs) = merge_cidrs(&b.raw_src_cidrs);

    let has_domain_rules = b.has_reserved_never_domain
        || !b.full_domains.is_empty()
        || !b.suffix_domains.is_empty()
        || !b.keywords.is_empty()
        || !regex_sets.is_empty()
        || !fallback_regexes.is_empty();
    let has_ip_rules = !v4_cidrs.is_empty() || !v6_cidrs.is_empty();
    let has_src_ip_rules = !src_v4_cidrs.is_empty() || !src_v6_cidrs.is_empty();

    b.full_domains.shrink_to_fit();
    b.suffix_domains.shrink_to_fit();
    b.keywords.shrink_to_fit();

    Ok(CompiledRule {
        tag: r.outbound.clone(),
        full_domains: b.full_domains,
        suffix_domains: b.suffix_domains,
        keywords: b.keywords,
        regex_sets,
        fallback_regexes,
        has_domain_rules,
        v4_cidrs,
        v6_cidrs,
        has_ip_rules,
        src_v4_cidrs,
        src_v6_cidrs,
        has_src_ip_rules,
        port_ranges,
        network,
        inbound_tags,
        users,
    })
}

fn compile_regex_patterns(patterns: &[String]) -> (Vec<RegexSet>, Vec<Regex>) {
    if patterns.is_empty() {
        return (Vec::new(), Vec::new());
    }
    if let Ok(rs) = RegexSetBuilder::new(patterns)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
    {
        return (vec![rs], Vec::new());
    }

    // Fallback: filter out any invalid individual patterns and batch valid ones
    // into bounded RegexSet chunks (falling back to individual Regexes if needed).
    let mut valid_patterns = Vec::with_capacity(patterns.len());
    for pat in patterns {
        match RegexBuilder::new(pat)
            .case_insensitive(true)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
            .build()
        {
            Ok(_) => valid_patterns.push(pat.as_str()),
            Err(err) => {
                warn!("routing: skipping invalid geosite regex {pat:?}: {err}");
            }
        }
    }
    if valid_patterns.is_empty() {
        return (Vec::new(), Vec::new());
    }
    if let Ok(rs) = RegexSetBuilder::new(&valid_patterns)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
    {
        return (vec![rs], Vec::new());
    }

    // Size limit exceeded when combined: split into smaller RegexSet chunks.
    let mut sets = Vec::new();
    let mut singles = Vec::new();
    for chunk in valid_patterns.chunks(64) {
        if let Ok(rs) = RegexSetBuilder::new(chunk)
            .case_insensitive(true)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
            .build()
        {
            sets.push(rs);
        } else {
            for pat in chunk {
                if let Ok(re) = RegexBuilder::new(pat)
                    .case_insensitive(true)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                    .build()
                {
                    singles.push(re);
                }
            }
        }
    }
    (sets, singles)
}

fn add_inline_domain_spec(b: &mut RuleBuilder, raw: &str) -> Result<(), RuleError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(RuleError::Invalid("empty domain pattern".into()));
    }
    if let Some((typ, val)) = s.split_once(':') {
        if !typ.is_empty() {
            let trimmed_val = val.trim();
            match typ.to_ascii_lowercase().as_str() {
                "domain" => {
                    b.push_suffix(trimmed_val.to_ascii_lowercase());
                    return Ok(());
                }
                "full" => {
                    b.push_full(trimmed_val.to_ascii_lowercase());
                    return Ok(());
                }
                "keyword" => {
                    b.push_keyword(trimmed_val.to_ascii_lowercase());
                    return Ok(());
                }
                "regexp" | "regex" => {
                    // Validate explicit inline regexes immediately without lowercasing.
                    RegexBuilder::new(trimmed_val)
                        .case_insensitive(true)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                        .build()
                        .map_err(|e| RuleError::Invalid(format!("regex compile: {e}")))?;
                    b.push_regex_pattern(trimmed_val.to_string());
                    return Ok(());
                }
                "geosite" | "geoip" => {
                    b.has_reserved_never_domain = true;
                    return Ok(());
                }
                _ => {}
            }
        }
    }
    b.push_suffix(s.to_ascii_lowercase());
    Ok(())
}

fn append_geoip_cidrs(b: &mut RuleBuilder, geo_db: Option<&GeoDB>, name: &str) {
    let cidrs = geoip_cidrs_opt(geo_db, name);
    if cidrs.is_empty() {
        warn!(
            "routing: geoip {:?} not found in .dat files or curated fallback — group skipped, rule kept without it",
            normalize_geo_name(name)
        );
        return;
    }
    b.raw_cidrs.extend(cidrs);
}

fn append_geosite_rules(b: &mut RuleBuilder, geo_db: Option<&GeoDB>, name: &str) {
    match geosite_rules_for(geo_db, name) {
        Some(rules) if !rules.is_empty() => {
            for rule in &rules {
                b.push_domain_rule(rule);
            }
        }
        _ => {
            warn!(
                "routing: geosite {:?} not found in .dat files or curated fallback — group skipped, rule kept without it",
                normalize_geo_name(name)
            );
        }
    }
}

fn matches_suffix_set(suffixes: &HashSet<String>, host: &str) -> bool {
    if suffixes.contains(host) {
        return true;
    }
    let bytes = host.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'.' && i + 1 < bytes.len() && suffixes.contains(&host[i + 1..]) {
            return true;
        }
    }
    false
}

type MergedCidrRanges = (Vec<(u32, u32)>, Vec<(u128, u128)>);

fn merge_cidrs(cidrs: &[IpNet]) -> MergedCidrRanges {
    let mut v4: Vec<(u32, u32)> = Vec::new();
    let mut v6: Vec<(u128, u128)> = Vec::new();
    for net in cidrs {
        match net {
            IpNet::V4(n) => {
                let t = n.trunc();
                v4.push((u32::from(t.network()), u32::from(t.broadcast())));
            }
            IpNet::V6(n) => {
                let t = n.trunc();
                if let (Some(lo), Some(hi)) = (t.network().to_ipv4_mapped(), t.broadcast().to_ipv4_mapped()) {
                    v4.push((u32::from(lo), u32::from(hi)));
                } else {
                    v6.push((u128::from(t.network()), u128::from(t.broadcast())));
                }
            }
        }
    }
    let merged_v4 = merge_u32_ranges(v4);
    let merged_v6 = merge_u128_ranges(v6);
    (merged_v4, merged_v6)
}

fn merge_u32_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(start, end)| (start, end));
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = out.last_mut() {
            if start <= last.1.saturating_add(1) {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        out.push((start, end));
    }
    out.shrink_to_fit();
    out
}

fn merge_u128_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(start, end)| (start, end));
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = out.last_mut() {
            if start <= last.1.saturating_add(1) {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        out.push((start, end));
    }
    out.shrink_to_fit();
    out
}

fn ranges_contain_ip(v4: &[(u32, u32)], v6: &[(u128, u128)], ip: IpAddr) -> bool {
    match unmap_ip(ip) {
        IpAddr::V4(addr) => {
            if v4.is_empty() {
                return false;
            }
            let n = u32::from(addr);
            let idx = v4.partition_point(|&(start, _)| start <= n);
            idx > 0 && n <= v4[idx - 1].1
        }
        IpAddr::V6(addr) => {
            if v6.is_empty() {
                return false;
            }
            let n = u128::from(addr);
            let idx = v6.partition_point(|&(start, _)| start <= n);
            idx > 0 && n <= v6[idx - 1].1
        }
    }
}

fn geo_prefix_value(s: &str, prefix: &str) -> Option<String> {
    let (left, right) = s.trim().split_once(':')?;
    if !left.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let norm = normalize_geo_name(right);
    if norm.is_empty() {
        None
    } else {
        Some(norm)
    }
}

/// Parse `"type:value"` or bare pattern (treated as suffix match matching Go).
///
/// Preserves regex case (`\D`, `\S`, `\W`, `\A`, `\Z`) and compiles with
/// case-insensitive matching via `RegexBuilder`.
pub fn parse_domain_matcher(raw: &str) -> Result<DomainMatcher, RuleError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(RuleError::Invalid("empty domain pattern".into()));
    }
    if let Some((typ, val)) = s.split_once(':') {
        if !typ.is_empty() {
            let trimmed_val = val.trim();
            match typ.to_ascii_lowercase().as_str() {
                "domain" => return Ok(DomainMatcher::Suffix(trimmed_val.to_ascii_lowercase())),
                "full" => return Ok(DomainMatcher::Full(trimmed_val.to_ascii_lowercase())),
                "keyword" => return Ok(DomainMatcher::Keyword(trimmed_val.to_ascii_lowercase())),
                "regexp" | "regex" => {
                    let re = RegexBuilder::new(trimmed_val)
                        .case_insensitive(true)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                        .build()
                        .map_err(|e| RuleError::Invalid(format!("regex compile: {e}")))?;
                    return Ok(DomainMatcher::Regex(re));
                }
                "geosite" | "geoip" => {
                    // Reserved fallback: match nothing.
                    let never = Regex::new("^\x00$").expect("valid constant regex");
                    return Ok(DomainMatcher::Regex(never));
                }
                _ => {}
            }
        }
    }
    // Bare pattern = suffix match (domain itself + every subdomain).
    Ok(DomainMatcher::Suffix(s.to_ascii_lowercase()))
}

/// Parse either a CIDR (`10.0.0.0/8`) or bare IP (`1.2.3.4` -> `/32`, `::1` -> `/128`).
pub fn parse_cidr(raw: &str) -> Result<IpNet, RuleError> {
    let s = raw.trim();
    if !s.contains('/') {
        let addr: IpAddr = s
            .parse()
            .map_err(|e| RuleError::Invalid(format!("invalid ip {s:?}: {e}")))?;
        return Ok(match unmap_ip(addr) {
            IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 32).expect("valid /32")),
            IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, 128).expect("valid /128")),
        });
    }
    let net: IpNet = s
        .parse()
        .map_err(|e| RuleError::Invalid(format!("invalid cidr {s:?}: {e}")))?;
    Ok(net.trunc())
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
    }
}

fn network_matches(spec: &str, nw: &str) -> bool {
    if spec.is_empty() {
        return true;
    }
    let nw_lower = nw.trim().to_ascii_lowercase();
    if spec == nw_lower {
        return true;
    }
    !nw_lower.is_empty() && spec.contains(',') && spec.split(',').any(|p| p.trim() == nw_lower)
}

fn parse_port_spec(raw: &str) -> Result<Vec<PortRange>, RuleError> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((lo_s, hi_s)) = part.split_once('-') {
            let lo: u32 = lo_s
                .trim()
                .parse()
                .map_err(|_| RuleError::Invalid(format!("bad range {part:?}")))?;
            let hi: u32 = hi_s
                .trim()
                .parse()
                .map_err(|_| RuleError::Invalid(format!("bad range {part:?}")))?;
            if lo < 1 || hi > 65535 || lo > hi {
                return Err(RuleError::Invalid(format!("bad range {part:?}")));
            }
            out.push(PortRange {
                lo: lo as u16,
                hi: hi as u16,
            });
        } else {
            let p: u32 = part
                .parse()
                .map_err(|_| RuleError::Invalid(format!("bad port {part:?}")))?;
            if !(1..=65535).contains(&p) {
                return Err(RuleError::Invalid(format!("bad port {part:?}")));
            }
            out.push(PortRange {
                lo: p as u16,
                hi: p as u16,
            });
        }
    }
    if out.is_empty() {
        return Err(RuleError::Invalid("empty port spec".into()));
    }
    Ok(out)
}

fn port_in_ranges(port: u16, ranges: &[PortRange]) -> bool {
    ranges.iter().any(|r| port >= r.lo && port <= r.hi)
}

/// Expand `include_domain_file` and `include_ip_file` entries into inline lists.
pub fn expand_rule_includes(rule: &mut Rule, base_dir: &Path) -> Result<(), RuleError> {
    for raw in rule.include_domain_file.clone() {
        let path = resolve_include_path(&raw, base_dir);
        let lines = read_non_comment_lines(&path)?;
        rule.domain.extend(lines);
    }
    for raw in rule.include_ip_file.clone() {
        let path = resolve_include_path(&raw, base_dir);
        let lines = read_non_comment_lines(&path)?;
        rule.ip.extend(lines);
    }
    Ok(())
}

/// Resolve an include or `.dat` path relative to `base_dir` if not already absolute.
pub fn resolve_include_path(raw: &str, base_dir: &Path) -> PathBuf {
    if raw.is_empty() {
        return PathBuf::new();
    }
    let p = Path::new(raw);
    if p.is_absolute() || base_dir.as_os_str().is_empty() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn read_non_comment_lines(path: &Path) -> Result<Vec<String>, RuleError> {
    let data = std::fs::read_to_string(path).map_err(|e| RuleError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    Ok(data
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToString::to_string)
        .collect())
}
