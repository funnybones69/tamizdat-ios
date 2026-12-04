//! Fake-IP domain matcher derived from [`IngressPolicy`] + upstream proxy
//! bypass domain guard.
//!
//! 1:1 port of Go `internal/localtun/fakeip_match.go` and
//! `selectiveRouteController.fakeDomainMatcher`.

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
