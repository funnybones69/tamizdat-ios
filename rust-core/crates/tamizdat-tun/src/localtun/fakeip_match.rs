//! Fake-IP domain matcher derived from [`IngressPolicy`] + upstream proxy
//! bypass domain guard.
//!
//! 1:1 port of Go `internal/localtun/fakeip_match.go` and
//! `selectiveRouteController.fakeDomainMatcher`.

use std::collections::HashSet;

use regex::Regex;

use super::policy::IngressPolicy;

#[derive(Debug, Clone)]
enum PatternKind {
    Domain(String),
    Full(String),
    Keyword(String),
    Regexp(Regex),
}

/// Matches ruled domains (tunnel, direct, and block alike) for the fake-IP DNS
/// plane so every ruled domain receives a synthetic A answer and enters the TUN
/// where userspace recovers the domain and runs full per-flow rules.
#[derive(Debug, Clone, Default)]
pub struct PolicyDomainMatcher {
    patterns: Vec<PatternKind>,
    bypass_domains: Vec<String>,
}

impl PolicyDomainMatcher {
    /// Build a matcher from every domain rule in `policy` (ignoring bypasses).
    pub fn from_policy(policy: &IngressPolicy) -> Self {
        Self::from_policy_with_bypass(policy, &[])
    }

    /// Build a matcher from `policy`, excluding `bypass_domains` (upstream proxy
    /// server hostnames that must NEVER receive fake answers or router-originated
    /// tunnel dials would recurse into the fake pool).
    pub fn from_policy_with_bypass(policy: &IngressPolicy, bypass_domains: &[String]) -> Self {
        let mut patterns = Vec::new();
        for rule in &policy.rules {
            if rule.domains.is_empty() {
                continue;
            }
            for raw in &rule.domains {
                let d = raw.trim().to_ascii_lowercase();
                if d.is_empty() {
                    continue;
                }
                if let Some((kind, val)) = d.split_once(':') {
                    let val = val.trim();
                    match kind {
                        "full" => patterns.push(PatternKind::Full(val.to_string())),
                        "domain" => patterns.push(PatternKind::Domain(val.to_string())),
                        "keyword" => patterns.push(PatternKind::Keyword(val.to_string())),
                        "regexp" | "regex" => {
                            if let Ok(re) = Regex::new(val) {
                                patterns.push(PatternKind::Regexp(re));
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                patterns.push(PatternKind::Domain(d));
            }
        }
        let bypass_domains = bypass_domains
            .iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        Self {
            patterns,
            bypass_domains,
        }
    }

    /// Returns `true` if `domain` should be answered with a fake IPv4 address.
    pub fn matches(&self, domain: &str) -> bool {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return false;
        }
        if self
            .bypass_domains
            .iter()
            .any(|b| domain == *b || domain.ends_with(&format!(".{b}")))
        {
            return false;
        }
        for pat in &self.patterns {
            let hit = match pat {
                PatternKind::Full(val) => domain == *val,
                PatternKind::Keyword(val) => domain.contains(val.as_str()),
                PatternKind::Regexp(re) => re.is_match(&domain),
                PatternKind::Domain(val) => domain == *val || domain.ends_with(&format!(".{val}")),
            };
            if hit {
                return true;
            }
        }
        false
    }

    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }
}

pub fn domain_matcher_for_policy(policy: &IngressPolicy) -> PolicyDomainMatcher {
    PolicyDomainMatcher::from_policy(policy)
}

#[derive(Debug, Clone)]
struct RealRuleMatcher {
    rule_index: usize,
    constrained: bool,
    full: HashSet<String>,
    domains: HashSet<String>,
    keywords: Vec<String>,
    regexps: Vec<Regex>,
}

impl RealRuleMatcher {
    fn matches(&self, domain: &str) -> bool {
        if self.full.contains(domain) {
            return true;
        }
        if !self.domains.is_empty() {
            let mut rest = domain;
            loop {
                if self.domains.contains(rest) {
                    return true;
                }
                match rest.split_once('.') {
                    Some((_, suffix)) if !suffix.is_empty() => rest = suffix,
                    _ => break,
                }
            }
        }
        if self.keywords.iter().any(|k| domain.contains(k.as_str())) {
            return true;
        }
        if self.regexps.iter().any(|re| re.is_match(domain)) {
            return true;
        }
        false
    }
}

/// Ordered per-rule O(1)-suffix domain classifier for the real-IP DNS plane.
/// Constrained rules (with `source`/`network`/`port`) accumulate and keep
/// evaluating lower-priority rules so both per-client overrides (e.g. Mark PC
/// YouTube allow) and catch-all rules (LAN YouTube block) receive the IPs.
#[derive(Debug, Clone, Default)]
pub struct RealIpDomainClassifier {
    rules: Vec<RealRuleMatcher>,
}

impl RealIpDomainClassifier {
    pub fn from_policy(policy: &IngressPolicy) -> Self {
        let mut rules = Vec::new();
        for rule in &policy.rules {
            if rule.domains.is_empty() {
                continue;
            }
            let mut full = HashSet::new();
            let mut domains = HashSet::new();
            let mut keywords = Vec::new();
            let mut regexps = Vec::new();
            for raw in &rule.domains {
                let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
                if d.is_empty() {
                    continue;
                }
                if let Some((kind, val)) = d.split_once(':') {
                    let val = val.trim().trim_end_matches('.');
                    if val.is_empty() {
                        continue;
                    }
                    match kind {
                        "full" => {
                            full.insert(val.to_string());
                        }
                        "domain" => {
                            domains.insert(val.to_string());
                        }
                        "keyword" => keywords.push(val.to_string()),
                        "regexp" | "regex" => {
                            if let Ok(re) = Regex::new(val) {
                                regexps.push(re);
                            }
                        }
                        _ => {}
                    }
                } else {
                    domains.insert(d);
                }
            }
            let constrained = !rule.source4.is_empty()
                || !rule.source6.is_empty()
                || !rule.network.is_empty()
                || !rule.ports.is_empty();
            rules.push(RealRuleMatcher {
                rule_index: rule.index,
                constrained,
                full,
                domains,
                keywords,
                regexps,
            });
        }
        Self { rules }
    }

    pub fn match_rule_indices(&self, domain: &str) -> Vec<usize> {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for rule in &self.rules {
            if rule.matches(&domain) {
                hits.push(rule.rule_index);
                if !rule.constrained {
                    break;
                }
            }
        }
        hits
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}
