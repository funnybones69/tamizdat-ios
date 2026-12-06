//! Local router ingress routing policy compiler, CIDR normalizer, ChinaDNS
//! group coalescer, and deterministic classifier fingerprinting.
//!
//! 1:1 port of Go `internal/localtun/policy.go`.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use sha2::{Digest, Sha256};

/// OpenWrt ChinaDNS-NG exposes 6 user-group slots.
pub const MAX_CHINA_DNS_GROUPS: usize = 6;

/// Safe per-rule static prefix ceiling for OpenWrt `nft` interval sets.
pub const MAX_STATIC_PREFIXES_PER_RULE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IngressAction {
    Direct,
    Tunnel,
    Block,
}

impl IngressAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Tunnel => "tunnel",
            Self::Block => "block",
        }
    }
}

impl fmt::Display for IngressAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IngressPortRange {
    pub lo: u16,
    pub hi: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressRule {
    pub index: usize,
    pub action: IngressAction,
    pub ipv4: Vec<Ipv4Net>,
    pub ipv6: Vec<Ipv6Net>,
    pub domains: Vec<String>,
    pub source4: Vec<Ipv4Net>,
    pub source6: Vec<Ipv6Net>,
    pub network: String,
    pub ports: Vec<IngressPortRange>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngressPolicy {
    pub rules: Vec<IngressRule>,
    pub dynamic_groups: usize,
    pub tunnel_tag: String,
}

/// GeoSite domain entry resolved from a geodata provider (`geo_dat` parity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoSiteEntry {
    pub kind: String, // "plain", "domain", "full", "regex"/"regexp"
    pub value: String,
}

/// Abstract GeoIP/GeoSite provider so `tamizdat-tun` stays decoupled from
/// `tamizdat-routing`'s concrete `.dat` reader while accepting it directly.
pub trait GeoProvider: Send + Sync {
    fn geoip_cidrs(&self, name: &str) -> Vec<IpNet>;
    fn geosite_domains(&self, name: &str) -> Vec<GeoSiteEntry>;
}

/// Single routing rule match specification (matches Go `rulesdb.RuleMatch`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleMatchSpec {
    pub geoip: Vec<String>,
    pub geosite: Vec<String>,
    pub ip: Vec<String>,
    pub domain: Vec<String>,
    pub source: Vec<String>,
    pub port: String,
    pub network: String,
    pub inbound_tag: Vec<String>,
    pub user: Vec<String>,
}

/// Single loaded routing rule in evaluation order (matches Go `rulesdb.LoadedRule`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedRule {
    pub priority: i64,
    pub outbound_tag: String,
    pub r#match: RuleMatchSpec,
}

/// Immutable routing snapshot consumed by `localtun` (`rulesdb.Snapshot` parity).
#[derive(Clone, Default)]
pub struct PolicySnapshot {
    pub rules: Vec<LoadedRule>,
    pub geodb: Option<Arc<dyn GeoProvider>>,
}

impl fmt::Debug for PolicySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicySnapshot")
            .field("rules", &self.rules)
            .field("has_geodb", &self.geodb.is_some())
            .finish()
    }
}

/// Returns every tunnel (non-direct/block) outbound tag selected by rules
/// applicable to `user_name` on inbound `"local-tun"`, in rule-priority order.
pub fn distinct_tunnel_tags(
    snap: Option<&PolicySnapshot>,
    user_name: &str,
) -> Result<Vec<String>, String> {
    let Some(snap) = snap else {
        return Ok(Vec::new());
    };
    let user_name = user_name.trim();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for loaded in &snap.rules {
        let m = &loaded.r#match;
        if !list_allows(&m.user, user_name) || !list_allows(&m.inbound_tag, "local-tun") {
            continue;
        }
        let tag = loaded.outbound_tag.trim();
        if tag.is_empty() {
            return Err(format!(
                "local rule priority {} has no outbound",
                loaded.priority
            ));
        }
        if tag == "direct" || tag == "block" {
            continue;
        }
        if seen.insert(tag.to_string()) {
            out.push(tag.to_string());
        }
    }
    Ok(out)
}

/// Returns the first tunnel outbound tag in rule-priority order.
pub fn local_tunnel_outbound(
    snap: Option<&PolicySnapshot>,
    user_name: &str,
) -> Result<String, String> {
    let tags = distinct_tunnel_tags(snap, user_name)?;
    Ok(tags.into_iter().next().unwrap_or_default())
}

/// Compiles a [`PolicySnapshot`] into an [`IngressPolicy`] for nftables/ChinaDNS/fake-ip.
pub fn build_ingress_policy(
    snap: Option<&PolicySnapshot>,
    user_name: &str,
) -> Result<IngressPolicy, String> {
    let mut out = IngressPolicy::default();
    let user_name = user_name.trim();
    let Some(snap) = snap else {
        return Ok(out);
    };
    if snap.rules.is_empty() {
        return Ok(out);
    }
    out.tunnel_tag = local_tunnel_outbound(Some(snap), user_name)?;

    for loaded in &snap.rules {
        let m = &loaded.r#match;
        if !list_allows(&m.user, user_name) || !list_allows(&m.inbound_tag, "local-tun") {
            continue;
        }
        let tag = loaded.outbound_tag.trim();
        let action = match tag {
            "direct" => IngressAction::Direct,
            "block" => IngressAction::Block,
            "" => {
                return Err(format!(
                    "local rule priority {} has no outbound",
                    loaded.priority
                ));
            }
            _ => IngressAction::Tunnel,
        };

        let network = m.network.trim().to_ascii_lowercase();
        match network.as_str() {
            "" | "tcp" | "udp" | "tcp,udp" | "udp,tcp" => {}
            _ => {
                return Err(format!(
                    "local rule priority {}: invalid network {:?}",
                    loaded.priority, m.network
                ));
            }
        }
        let ports = parse_ingress_ports(&m.port)
            .map_err(|e| format!("local rule priority {}: {e}", loaded.priority))?;

        let mut rule = IngressRule {
            index: out.rules.len(),
            action,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            domains: Vec::new(),
            source4: Vec::new(),
            source6: Vec::new(),
            network,
            ports,
        };

        for raw in &m.source {
            let p = parse_ingress_prefix(raw).map_err(|e| {
                format!(
                    "local rule priority {} source {:?}: {e}",
                    loaded.priority, raw
                )
            })?;
            match p {
                IpNet::V4(v4) => rule.source4.push(v4),
                IpNet::V6(v6) => rule.source6.push(v6),
            }
        }

        for name in &m.geoip {
            append_geo_prefixes(&mut rule, snap.geodb.as_deref(), name)
                .map_err(|e| format!("local rule priority {}: {e}", loaded.priority))?;
        }
        for raw in &m.ip {
            if let Some(name) = geo_token(raw, "geoip") {
                append_geo_prefixes(&mut rule, snap.geodb.as_deref(), name)
                    .map_err(|e| format!("local rule priority {}: {e}", loaded.priority))?;
                continue;
            }
            let p = parse_ingress_prefix(raw).map_err(|e| {
                format!("local rule priority {} ip {:?}: {e}", loaded.priority, raw)
            })?;
            match p {
                IpNet::V4(v4) => rule.ipv4.push(v4),
                IpNet::V6(v6) => rule.ipv6.push(v6),
            }
        }

        let mut domain_seen = HashSet::new();
        for name in &m.geosite {
            append_geo_domains(&mut rule, snap.geodb.as_deref(), name, &mut domain_seen)
                .map_err(|e| format!("local rule priority {}: {e}", loaded.priority))?;
        }
        for raw in &m.domain {
            if let Some(name) = geo_token(raw, "geosite") {
                append_geo_domains(&mut rule, snap.geodb.as_deref(), name, &mut domain_seen)
                    .map_err(|e| format!("local rule priority {}: {e}", loaded.priority))?;
                continue;
            }
            if let Some(name) = geo_token(raw, "geoip") {
                append_geo_prefixes(&mut rule, snap.geodb.as_deref(), name)
                    .map_err(|e| format!("local rule priority {}: {e}", loaded.priority))?;
                continue;
            }
            let domain = ingress_domain(raw).map_err(|e| {
                format!(
                    "local rule priority {} domain {:?}: {e}",
                    loaded.priority, raw
                )
            })?;
            if domain_seen.insert(domain.clone()) {
                rule.domains.push(domain);
            }
        }

        rule.ipv4 = normalize_ipv4_prefixes(rule.ipv4);
        rule.ipv6 = normalize_ipv6_prefixes(rule.ipv6);
        rule.source4 = normalize_ipv4_prefixes(rule.source4);
        rule.source6 = normalize_ipv6_prefixes(rule.source6);

        if !rule.domains.is_empty() && !(rule.ipv4.is_empty() && rule.ipv6.is_empty()) {
            return Err(format!(
                "local rule priority {} combines domain and IP categories; split it into two ordered rules",
                loaded.priority
            ));
        }
        let max_prefixes = std::env::var("TAMIZDAT_LOCALTUN_MAX_PREFIXES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(MAX_STATIC_PREFIXES_PER_RULE);
        let prefix_count = rule.ipv4.len() + rule.ipv6.len();
        if prefix_count > max_prefixes {
            return Err(format!(
                "local rule priority {} has {} static prefixes (safe limit {}); use geosite/ChinaDNS",
                loaded.priority, prefix_count, max_prefixes
            ));
        }

        // Coalesce adjacent domain-only rules sharing action + non-destination matches.
        if !rule.domains.is_empty() {
            if let Some(previous) = out.rules.last_mut() {
                if mergeable_domain_rules(previous, &rule) {
                    append_unique_domains(&mut previous.domains, &rule.domains);
                    continue;
                }
            }
            out.dynamic_groups += 1;
        }
        out.rules.push(rule);
    }

    Ok(out)
}

/// Rejects policies whose merged domain groups exceed ChinaDNS-NG's 6 slots.
/// Applies only to real-IP (ChinaDNS) mode, not fake-ip mode.
pub fn enforce_china_dns_group_limit(policy: &IngressPolicy) -> Result<(), String> {
    if policy.dynamic_groups > MAX_CHINA_DNS_GROUPS {
        return Err(format!(
            "local routing needs {} ChinaDNS groups; maximum is {}",
            policy.dynamic_groups, MAX_CHINA_DNS_GROUPS
        ));
    }
    Ok(())
}

fn mergeable_domain_rules(a: &IngressRule, b: &IngressRule) -> bool {
    !a.domains.is_empty()
        && !b.domains.is_empty()
        && a.ipv4.is_empty()
        && a.ipv6.is_empty()
        && b.ipv4.is_empty()
        && b.ipv6.is_empty()
        && a.action == b.action
        && a.network == b.network
        && a.ports == b.ports
        && a.source4 == b.source4
        && a.source6 == b.source6
}

fn append_unique_domains(dst: &mut Vec<String>, src: &[String]) {
    let mut seen: HashSet<String> = dst.iter().cloned().collect();
    for d in src {
        if seen.insert(d.clone()) {
            dst.push(d.clone());
        }
    }
}

fn list_allows(values: &[String], wanted: &str) -> bool {
    if values.is_empty() {
        return true;
    }
    values.iter().any(|v| v.trim().eq_ignore_ascii_case(wanted))
}

fn geo_token<'a>(raw: &'a str, kind: &str) -> Option<&'a str> {
    let (left, right) = raw.trim().split_once(':')?;
    if !left.trim().eq_ignore_ascii_case(kind) {
        return None;
    }
    let right = right.trim();
    (!right.is_empty()).then_some(right)
}

fn append_geo_prefixes(
    rule: &mut IngressRule,
    db: Option<&dyn GeoProvider>,
    name: &str,
) -> Result<(), String> {
    let db = db.ok_or_else(|| format!("geoip {name:?} requires loaded geodata"))?;
    let prefixes = db.geoip_cidrs(name);
    if prefixes.is_empty() {
        return Err(format!("geoip {name:?} not found"));
    }
    for p in prefixes {
        match p {
            IpNet::V4(v4) => rule.ipv4.push(v4.trunc()),
            IpNet::V6(v6) => rule.ipv6.push(v6.trunc()),
        }
    }
    Ok(())
}

fn append_geo_domains(
    rule: &mut IngressRule,
    db: Option<&dyn GeoProvider>,
    name: &str,
    seen: &mut HashSet<String>,
) -> Result<(), String> {
    let db = db.ok_or_else(|| format!("geosite {name:?} requires loaded geodata"))?;
    let raw_rules = db.geosite_domains(name);
    if raw_rules.is_empty() {
        return Err(format!("geosite {name:?} not found"));
    }
    let before = rule.domains.len();
    for raw in raw_rules {
        let typ = raw.kind.trim().to_ascii_lowercase();
        if typ == "regex" || typ == "regexp" {
            continue;
        }
        let value = normalize_ingress_domain(&raw.value);
        if value.is_empty() {
            continue;
        }
        if typ == "plain" && !value.contains('.') {
            continue;
        }
        if seen.insert(value.clone()) {
            rule.domains.push(value);
        }
    }
    if rule.domains.len() == before {
        return Err(format!(
            "geosite {name:?} has no ChinaDNS-compatible domains"
        ));
    }
    Ok(())
}

pub fn ingress_domain(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if let Some((left, right)) = raw.split_once(':') {
        let kind = left.trim().to_ascii_lowercase();
        let right = right.trim();
        match kind.as_str() {
            "domain" | "full" => {
                let value = normalize_ingress_domain(right);
                if value.is_empty() {
                    return Err("invalid domain suffix".to_string());
                }
                return Ok(value);
            }
            "keyword" => {
                let val = right.to_ascii_lowercase();
                if val.is_empty() {
                    return Err("empty keyword match".to_string());
                }
                return Ok(format!("keyword:{val}"));
            }
            "regexp" | "regex" => {
                if right.is_empty() {
                    return Err("empty regexp match".to_string());
                }
                regex::Regex::new(right).map_err(|e| format!("invalid regexp {right:?}: {e}"))?;
                return Ok(format!("regexp:{right}"));
            }
            _ => {}
        }
    }
    let value = normalize_ingress_domain(raw);
    if value.is_empty() {
        return Err("invalid domain suffix".to_string());
    }
    Ok(value)
}

pub fn normalize_ingress_domain(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    let s = s.trim_end_matches('.');
    if s.is_empty()
        || s.len() > 253
        || s.bytes().any(|b| {
            matches!(
                b,
                b' ' | b'\t'
                    | b'\r'
                    | b'\n'
                    | b'/'
                    | b'\\'
                    | b'['
                    | b']'
                    | b'('
                    | b')'
                    | b'^'
                    | b'$'
                    | b'*'
                    | b'+'
                    | b'?'
                    | b'{'
                    | b'}'
                    | b'|'
            )
        })
    {
        return String::new();
    }
    s.to_string()
}

pub fn parse_ingress_prefix(raw: &str) -> Result<IpNet, String> {
    let raw = raw.trim();
    if !raw.contains('/') {
        let addr: IpAddr = raw.parse().map_err(|e| format!("parse IP: {e}"))?;
        return Ok(match addr {
            IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 32).expect("valid /32")),
            IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, 128).expect("valid /128")),
        });
    }
    let net: IpNet = raw.parse().map_err(|e| format!("parse CIDR: {e}"))?;
    Ok(net.trunc())
}

pub fn parse_ingress_ports(raw: &str) -> Result<Vec<IngressPortRange>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (lo, hi): (i32, i32) = if let Some((l, r)) = part.split_once('-') {
            let l = l
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range {part:?}"))?;
            let r = r
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range {part:?}"))?;
            (l, r)
        } else {
            let v: i32 = part
                .parse()
                .map_err(|_| format!("invalid port range {part:?}"))?;
            (v, v)
        };
        if !(1..=65535).contains(&lo) || !(1..=65535).contains(&hi) || lo > hi {
            return Err(format!("invalid port range {part:?}"));
        }
        out.push(IngressPortRange {
            lo: lo as u16,
            hi: hi as u16,
        });
    }
    if out.is_empty() {
        return Err("empty port specification".to_string());
    }
    Ok(out)
}

/// Remove duplicate and already-covered IPv4 CIDRs before handing sets to `nft`.
pub fn normalize_ipv4_prefixes(mut values: Vec<Ipv4Net>) -> Vec<Ipv4Net> {
    if values.len() < 2 {
        for p in &mut values {
            *p = p.trunc();
        }
        return values;
    }
    for p in &mut values {
        *p = p.trunc();
    }
    values.sort_by(|a, b| {
        a.addr()
            .cmp(&b.addr())
            .then_with(|| a.prefix_len().cmp(&b.prefix_len()))
    });
    let mut out: Vec<Ipv4Net> = Vec::with_capacity(values.len());
    for cand in values {
        let covered = out
            .iter()
            .rev()
            .any(|prior| prior.prefix_len() <= cand.prefix_len() && prior.contains(&cand.addr()));
        if !covered {
            out.push(cand);
        }
    }
    out
}

/// Remove duplicate and already-covered IPv6 CIDRs before handing sets to `nft`.
pub fn normalize_ipv6_prefixes(mut values: Vec<Ipv6Net>) -> Vec<Ipv6Net> {
    if values.len() < 2 {
        for p in &mut values {
            *p = p.trunc();
        }
        return values;
    }
    for p in &mut values {
        *p = p.trunc();
    }
    values.sort_by(|a, b| {
        a.addr()
            .cmp(&b.addr())
            .then_with(|| a.prefix_len().cmp(&b.prefix_len()))
    });
    let mut out: Vec<Ipv6Net> = Vec::with_capacity(values.len());
    for cand in values {
        let covered = out
            .iter()
            .rev()
            .any(|prior| prior.prefix_len() <= cand.prefix_len() && prior.contains(&cand.addr()));
        if !covered {
            out.push(cand);
        }
    }
    out
}

/// Stable SHA-256 hash over the compiled ingress classifier (excluding outbound tags).
pub fn classify_fingerprint(
    snap: Option<&PolicySnapshot>,
    user_name: &str,
) -> Result<String, String> {
    let policy = build_ingress_policy(snap, user_name)?;
    Ok(fingerprint_ingress_policy(&policy))
}

/// Infallible classifier fingerprint hashing compilation error text on invalid snapshots.
pub fn snapshot_classifier_fingerprint(snap: Option<&PolicySnapshot>, user_name: &str) -> String {
    match classify_fingerprint(snap, user_name) {
        Ok(fp) => fp,
        Err(err) => format!("invalid:{err}"),
    }
}

pub fn fingerprint_ingress_policy(policy: &IngressPolicy) -> String {
    use std::fmt::Write;
    let mut buf = String::new();
    let _ = writeln!(buf, "groups={}", policy.dynamic_groups);
    for rule in &policy.rules {
        let _ = write!(
            buf,
            "rule={} action={} network={}",
            rule.index, rule.action, rule.network
        );
        for port in &rule.ports {
            let _ = write!(buf, " port={}-{}", port.lo, port.hi);
        }
        for p in &rule.ipv4 {
            let _ = write!(buf, " ipv4={}", p.trunc());
        }
        for p in &rule.ipv6 {
            let _ = write!(buf, " ipv6={}", p.trunc());
        }
        for p in &rule.source4 {
            let _ = write!(buf, " source4={}", p.trunc());
        }
        for p in &rule.source6 {
            let _ = write!(buf, " source6={}", p.trunc());
        }
        for d in &rule.domains {
            let _ = write!(buf, " domain={d}");
        }
        buf.push('\n');
    }
    let mut hasher = Sha256::new();
    hasher.update(buf.as_bytes());
    hex::encode(hasher.finalize())
}
