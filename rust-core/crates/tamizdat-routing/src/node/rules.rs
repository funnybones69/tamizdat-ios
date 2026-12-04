//! Rule compilation and request matching engine (`node/rules.go`).
//!
//! Supports domain (`domain:`, `full:`, `keyword:`, `regexp:`, bare suffix),
//! IP/CIDR, source CIDR, port/range, network (`tcp`, `udp`, `tcp,udp`),
//! `inbound_tag`, `user`, `geoip:` and `geosite:` (including `@attr` / `@!attr`)
//! matchers, plus flat-text include file expansion.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use regex::Regex;
use thiserror::Error;
use tracing::warn;

use crate::geo_dat::{
    geoip_cidrs_opt, geosite_matchers_for, normalize_geo_name, DomainMatcher, GeoDB,
};
use crate::node::config::Rule;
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
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub(crate) tag: String,
    domains: Vec<DomainMatcher>,
    cidrs: Vec<IpNet>,
    src_cidrs: Vec<IpNet>,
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
        if !self.src_cidrs.is_empty() {
            let Some(src) = req.source_ip else {
                return false;
            };
            if !cidrs_contain(&self.src_cidrs, src) {
                return false;
            }
        }

        if !self.domains.is_empty() {
            let host = req.target_host.trim_end_matches('.').to_ascii_lowercase();
            if !self.domains.iter().any(|m| m.matches(&host)) {
                return false;
            }
        }

        if !self.cidrs.is_empty() {
            let Ok(ip) = req.target_host.parse::<IpAddr>() else {
                return false;
            };
            if !cidrs_contain(&self.cidrs, ip) {
                return false;
            }
        }

        true
    }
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

fn compile_rule(r: &Rule, geo_db: Option<&GeoDB>) -> Result<CompiledRule, RuleError> {
    let mut cr = CompiledRule {
        tag: r.outbound.clone(),
        domains: Vec::new(),
        cidrs: Vec::new(),
        src_cidrs: Vec::new(),
        port_ranges: Vec::new(),
        network: String::new(),
        inbound_tags: HashSet::new(),
        users: HashSet::new(),
    };

    for name in &r.geoip {
        append_geoip_cidrs(&mut cr, geo_db, name);
    }
    for name in &r.geosite {
        append_geosite_matchers(&mut cr, geo_db, name)?;
    }

    for d in &r.domain {
        if let Some(name) = geo_prefix_value(d, "geosite") {
            append_geosite_matchers(&mut cr, geo_db, &name)?;
            continue;
        }
        if let Some(name) = geo_prefix_value(d, "geoip") {
            append_geoip_cidrs(&mut cr, geo_db, &name);
            continue;
        }
        let m = parse_domain_matcher(d)
            .map_err(|e| RuleError::Invalid(format!("domain {d:?}: {e}")))?;
        cr.domains.push(m);
    }

    for c in &r.ip {
        if let Some(name) = geo_prefix_value(c, "geoip") {
            append_geoip_cidrs(&mut cr, geo_db, &name);
            continue;
        }
        let p = parse_cidr(c).map_err(|e| RuleError::Invalid(format!("ip {c:?}: {e}")))?;
        cr.cidrs.push(p);
    }

    for c in &r.source {
        let p = parse_cidr(c).map_err(|e| RuleError::Invalid(format!("source {c:?}: {e}")))?;
        cr.src_cidrs.push(p);
    }

    if !r.port.is_empty() {
        cr.port_ranges = parse_port_spec(&r.port)
            .map_err(|e| RuleError::Invalid(format!("port {:?}: {e}", r.port)))?;
    }

    if !r.network.is_empty() {
        let nw = r.network.trim().to_ascii_lowercase();
        match nw.as_str() {
            "tcp" | "udp" | "tcp,udp" | "udp,tcp" => cr.network = nw,
            _ => {
                return Err(RuleError::Invalid(format!(
                    "network {:?}: must be tcp|udp|tcp,udp",
                    r.network
                )));
            }
        }
    }

    for tag in &r.inbound_tag {
        cr.inbound_tags.insert(tag.clone());
    }
    for user in &r.user {
        cr.users.insert(user.clone());
    }

    Ok(cr)
}

fn append_geoip_cidrs(cr: &mut CompiledRule, geo_db: Option<&GeoDB>, name: &str) {
    let cidrs = geoip_cidrs_opt(geo_db, name);
    if cidrs.is_empty() {
        warn!(
            "routing: geoip {:?} not found in .dat files or curated fallback — group skipped, rule kept without it",
            normalize_geo_name(name)
        );
        return;
    }
    cr.cidrs.extend(cidrs);
}

fn append_geosite_matchers(
    cr: &mut CompiledRule,
    geo_db: Option<&GeoDB>,
    name: &str,
) -> Result<(), RuleError> {
    let maybe = geosite_matchers_for(geo_db, name)
        .map_err(|e| RuleError::Invalid(format!("geosite {:?}: {e}", normalize_geo_name(name))))?;
    match maybe {
        Some(matchers) if !matchers.is_empty() => {
            cr.domains.extend(matchers);
        }
        _ => {
            warn!(
                "routing: geosite {:?} not found in .dat files or curated fallback — group skipped, rule kept without it",
                normalize_geo_name(name)
            );
        }
    }
    Ok(())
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
pub fn parse_domain_matcher(raw: &str) -> Result<DomainMatcher, RuleError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(RuleError::Invalid("empty domain pattern".into()));
    }
    if let Some((typ, val)) = s.split_once(':') {
        if !typ.is_empty() {
            let val = val.trim().to_ascii_lowercase();
            match typ.to_ascii_lowercase().as_str() {
                "domain" => return Ok(DomainMatcher::Suffix(val)),
                "full" => return Ok(DomainMatcher::Full(val)),
                "keyword" => return Ok(DomainMatcher::Keyword(val)),
                "regexp" | "regex" => {
                    let re = Regex::new(&val)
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

fn cidrs_contain(cidrs: &[IpNet], ip: IpAddr) -> bool {
    let ip = unmap_ip(ip);
    cidrs.iter().any(|net| net.contains(&ip))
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
