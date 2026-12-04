//! SQLite hierarchical folder routing-rules loader and lock-free `Store`.
//!
//! Direct Rust port of Go `internal/rulesdb/rulesdb.go`. Implements
//! [`tamizdat_core::traits::RoutingResolver`] so `tamizdat-server` and
//! `tamizdat-tun` can query live SIGHUP-swapped snapshots without locking.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use tamizdat_core::traits::{AsyncStream, RoutingResolver};
use thiserror::Error;

use crate::geo_dat::GeoDB;
use crate::node::config::Rule;
use crate::node::dispatcher::{DispatchError, Dispatcher, NodeOutbound};
use crate::node::rules::{
    collect_needed_geo_categories, compile_rules_with_geodb, Request, NETWORK_TCP,
};

/// Errors returned while loading or compiling `routing_rules` from SQLite.
#[derive(Debug, Error)]
pub enum RulesDbError {
    #[error("sqlite error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("routing_rules {context}: parse match_json: {source}")]
    MatchJson {
        context: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("compile routing_rules: {0}")]
    Compile(String),
}

/// JSON payload stored in `routing_rules.match_json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Match {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub geoip: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub geosite: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound_tag: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user: Vec<String>,
}

/// Loaded `routing_rules` row paired with parsed [`Match`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedRule {
    pub priority: i64,
    pub outbound_tag: String,
    pub r#match: Match,
}

/// Placeholder outbound for routing-only dispatchers (`rulesdb.tagStub`).
struct TagStub {
    tag: String,
}

#[async_trait]
impl NodeOutbound for TagStub {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, _req: &Request) -> Result<Box<dyn AsyncStream>, DispatchError> {
        Err(DispatchError::Io(std::io::Error::other(format!(
            "rulesdb.TagStub.dial_tcp: routing-only outbound {:?} has no dialer",
            self.tag
        ))))
    }
}

/// Exact hierarchical CTE query matching `PANEL_CONTRACT.md` §1.2 and Go `rulesdb.Load`.
const HIERARCHICAL_QUERY: &str = r#"
WITH ungrouped AS (
  SELECT outbound_tag, match_json,
         priority AS gp, 0 AS ip, id
  FROM routing_rules
  WHERE enabled=1 AND folder_id IS NULL
), grouped AS (
  SELECT r.outbound_tag, r.match_json,
         f.priority AS gp, r.priority AS ip, r.id
  FROM routing_rules r
  JOIN routing_folders f ON r.folder_id = f.id
  WHERE r.enabled=1 AND f.enabled=1
)
SELECT outbound_tag, match_json, gp, ip, id FROM (
  SELECT * FROM ungrouped UNION ALL SELECT * FROM grouped
) ORDER BY gp ASC, ip ASC, id ASC
"#;

const FLAT_QUERY: &str = r#"
SELECT priority, outbound_tag, match_json
FROM routing_rules
WHERE enabled=1
ORDER BY priority ASC, id ASC
"#;

/// Load enabled `routing_rules` using hierarchical folder priority ordering,
/// falling back to the legacy flat query if `routing_folders` / `folder_id`
/// does not exist yet (and returning empty `Vec` if `routing_rules` is absent).
pub fn load(conn: &Connection) -> Result<Vec<LoadedRule>, RulesDbError> {
    let mut stmt = match conn.prepare(HIERARCHICAL_QUERY) {
        Ok(s) => s,
        Err(err) => {
            let msg = err.to_string().to_ascii_lowercase();
            if msg.contains("no such table") {
                if msg.contains("routing_rules") && !msg.contains("routing_folders") {
                    return Ok(Vec::new());
                }
                return load_flat(conn);
            }
            if msg.contains("no such column") {
                return load_flat(conn);
            }
            return Err(RulesDbError::Sql(err));
        }
    };

    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let tag_raw: String = row.get(0)?;
        let raw_json: String = row.get(1)?;
        let gp: i64 = row.get(2)?;
        let _ip: i64 = row.get(3)?;
        let id: i64 = row.get(4)?;

        let tag = tag_raw.trim().to_string();
        if tag.is_empty() {
            continue;
        }
        let m = if raw_json.trim().is_empty() {
            Match::default()
        } else {
            serde_json::from_str::<Match>(&raw_json).map_err(|e| RulesDbError::MatchJson {
                context: format!("id={id}"),
                source: e,
            })?
        };
        out.push(LoadedRule {
            priority: gp,
            outbound_tag: tag,
            r#match: m,
        });
    }
    Ok(out)
}

fn load_flat(conn: &Connection) -> Result<Vec<LoadedRule>, RulesDbError> {
    let mut stmt = match conn.prepare(FLAT_QUERY) {
        Ok(s) => s,
        Err(err) => {
            if err
                .to_string()
                .to_ascii_lowercase()
                .contains("no such table")
            {
                return Ok(Vec::new());
            }
            return Err(RulesDbError::Sql(err));
        }
    };

    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let pr: i64 = row.get(0)?;
        let tag_raw: String = row.get(1)?;
        let raw_json: String = row.get(2)?;
        let tag = tag_raw.trim().to_string();
        if tag.is_empty() {
            continue;
        }
        let m = if raw_json.trim().is_empty() {
            Match::default()
        } else {
            serde_json::from_str::<Match>(&raw_json).map_err(|e| RulesDbError::MatchJson {
                context: format!("priority={pr}"),
                source: e,
            })?
        };
        out.push(LoadedRule {
            priority: pr,
            outbound_tag: tag,
            r#match: m,
        });
    }
    Ok(out)
}

/// Scan `rules` and collect the exact base `geoip` and `geosite` category names
/// required to compile them (stripping any `@attr` filters).
pub fn collect_needed_geo_tags(rules: &[LoadedRule]) -> (HashSet<String>, HashSet<String>) {
    let nrules: Vec<Rule> = rules
        .iter()
        .map(|r| Rule {
            geoip: r.r#match.geoip.clone(),
            geosite: r.r#match.geosite.clone(),
            ip: r.r#match.ip.clone(),
            domain: r.r#match.domain.clone(),
            ..Rule::default()
        })
        .collect();
    collect_needed_geo_categories(&nrules)
}

/// Compile loaded rules using only curated in-tree geo fallback.
pub fn build(
    rules: &[LoadedRule],
    known_tags: &[String],
    default_tag: &str,
) -> Result<Option<Arc<Dispatcher>>, RulesDbError> {
    build_with_geodb(rules, known_tags, default_tag, None)
}

/// Compile loaded rules with an optional parsed [`GeoDB`].
///
/// Returns `Ok(None)` when `rules` is empty (matching Go `rulesdb.BuildWithGeoDB`).
pub fn build_with_geodb(
    rules: &[LoadedRule],
    known_tags: &[String],
    default_tag: &str,
    geo_db: Option<&GeoDB>,
) -> Result<Option<Arc<Dispatcher>>, RulesDbError> {
    if rules.is_empty() {
        return Ok(None);
    }

    let mut tag_set: HashSet<String> = HashSet::with_capacity(known_tags.len() + rules.len() + 2);
    for t in known_tags {
        if !t.is_empty() {
            tag_set.insert(t.clone());
        }
    }
    for r in rules {
        tag_set.insert(r.outbound_tag.clone());
    }
    if !default_tag.is_empty() {
        tag_set.insert(default_tag.to_string());
    }
    // "block" sentinel is always allowed even without an explicit outbounds row.
    tag_set.insert("block".to_string());

    let mut sorted_tags: Vec<String> = tag_set.into_iter().collect();
    sorted_tags.sort();
    let first_tag = sorted_tags.first().cloned().unwrap_or_default();

    let mut outbounds: HashMap<String, Arc<dyn NodeOutbound>> =
        HashMap::with_capacity(sorted_tags.len());
    for t in sorted_tags {
        outbounds.insert(t.clone(), Arc::new(TagStub { tag: t }));
    }

    let nrules: Vec<Rule> = rules
        .iter()
        .map(|r| Rule {
            geoip: r.r#match.geoip.clone(),
            geosite: r.r#match.geosite.clone(),
            ip: r.r#match.ip.clone(),
            domain: r.r#match.domain.clone(),
            source: r.r#match.source.clone(),
            port: r.r#match.port.clone(),
            network: r.r#match.network.clone(),
            inbound_tag: r.r#match.inbound_tag.clone(),
            user: r.r#match.user.clone(),
            outbound: r.outbound_tag.clone(),
            ..Rule::default()
        })
        .collect();

    let compiled = compile_rules_with_geodb(&nrules, geo_db)
        .map_err(|e| RulesDbError::Compile(e.to_string()))?;

    let resolved_default = if !default_tag.is_empty() && outbounds.contains_key(default_tag) {
        default_tag.to_string()
    } else {
        first_tag.clone()
    };

    let disp = Dispatcher::new(outbounds, compiled, resolved_default, first_tag, "AsIs")
        .map_err(|e| RulesDbError::Compile(e.to_string()))?;

    Ok(Some(Arc::new(disp)))
}

/// Published immutable routing snapshot stored atomically inside [`Store`].
pub struct Snapshot {
    pub dispatcher: Option<Arc<Dispatcher>>,
    pub default_tag: String,
    pub rules: Vec<LoadedRule>,
    pub geo_db: Option<Arc<GeoDB>>,
}

impl Snapshot {
    /// Apply rules to a complete [`Request`] (falling back to `default_tag`).
    pub fn resolve_request(&self, req: &Request) -> String {
        let Some(disp) = &self.dispatcher else {
            return String::new();
        };
        let (tag, _) = disp.resolve(req);
        tag
    }

    /// Apply only explicit routing rules; returns `""` if no rule matches.
    pub fn resolve_matched_request(&self, req: &Request) -> String {
        let Some(disp) = &self.dispatcher else {
            return String::new();
        };
        match disp.resolve_rule(req) {
            Some((tag, _)) => tag,
            None => String::new(),
        }
    }

    /// Synthesize a [`Request`] and resolve it (matching Go `rulesdb.Resolve`).
    pub fn resolve_target(
        &self,
        network: &str,
        host: &str,
        port: u16,
        inbound_tag: &str,
        user: &str,
    ) -> String {
        if self.dispatcher.is_none() {
            return String::new();
        }
        let req = Request {
            network: network.to_string(),
            target_host: host.to_string(),
            target_port: port,
            source_ip: None,
            inbound_tag: inbound_tag.to_string(),
            user: user.to_string(),
        };
        self.resolve_request(&req)
    }

    /// Synthesize a [`Request`] and evaluate ONLY explicit routing rules,
    /// returning `(tag, matched)`. When no rule matched, returns `("", false)`.
    pub fn resolve_matched_target(
        &self,
        network: &str,
        host: &str,
        port: u16,
        inbound_tag: &str,
        user: &str,
    ) -> (String, bool) {
        if self.dispatcher.is_none() {
            return (String::new(), false);
        }
        let req = Request {
            network: network.to_string(),
            target_host: host.to_string(),
            target_port: port,
            source_ip: None,
            inbound_tag: inbound_tag.to_string(),
            user: user.to_string(),
        };
        let tag = self.resolve_matched_request(&req);
        if tag.is_empty() {
            (String::new(), false)
        } else {
            (tag, true)
        }
    }

    /// Historical TCP-only helper matching Go `rulesdb.ResolveTCP`.
    pub fn resolve_tcp(&self, host: &str, port: u16, inbound_tag: &str, user: &str) -> String {
        self.resolve_target(NETWORK_TCP, host, port, inbound_tag, user)
    }
}

impl RoutingResolver for Snapshot {
    fn resolve(
        &self,
        network: &str,
        host: &str,
        port: u16,
        inbound_tag: &str,
        user: &str,
    ) -> String {
        self.resolve_target(network, host, port, inbound_tag, user)
    }
}

/// Lock-free atomic holder for [`Snapshot`] swapped on SIGHUP / geodata refresh.
#[derive(Default)]
pub struct Store {
    inner: ArcSwapOption<Snapshot>,
}

impl Store {
    pub fn new() -> Self {
        Self {
            inner: ArcSwapOption::empty(),
        }
    }

    /// Load the latest published snapshot (`None` => no routing layer).
    pub fn load(&self) -> Option<Arc<Snapshot>> {
        self.inner.load_full()
    }

    /// Atomically publish a new snapshot (or `None` to clear).
    pub fn store(&self, snap: Option<Arc<Snapshot>>) {
        self.inner.store(snap);
    }

    /// Apply published rules to a full [`Request`] (includes default fallback).
    pub fn resolve_request(&self, req: &Request) -> String {
        match self.load() {
            Some(snap) => snap.resolve_request(req),
            None => String::new(),
        }
    }

    /// Apply only explicit rules to a full [`Request`] (`""` when no rule matches).
    pub fn resolve_matched_request(&self, req: &Request) -> String {
        match self.load() {
            Some(snap) => snap.resolve_matched_request(req),
            None => String::new(),
        }
    }

    /// Apply only explicit rules to a synthesized target request, returning
    /// `(tag, matched)` where `matched == false` means no rule matched.
    pub fn resolve_matched_target(
        &self,
        network: &str,
        host: &str,
        port: u16,
        inbound_tag: &str,
        user: &str,
    ) -> (String, bool) {
        match self.load() {
            Some(snap) => snap.resolve_matched_target(network, host, port, inbound_tag, user),
            None => (String::new(), false),
        }
    }

    /// Resolve a TCP request against the current snapshot.
    pub fn resolve_tcp(&self, host: &str, port: u16, inbound_tag: &str, user: &str) -> String {
        self.resolve(NETWORK_TCP, host, port, inbound_tag, user)
    }
}

impl RoutingResolver for Store {
    fn resolve(
        &self,
        network: &str,
        host: &str,
        port: u16,
        inbound_tag: &str,
        user: &str,
    ) -> String {
        match self.load() {
            Some(snap) => snap.resolve_target(network, host, port, inbound_tag, user),
            None => String::new(),
        }
    }
}

/// Free function equivalent to Go `rulesdb.ResolveRequest`.
pub fn resolve_request(snap: Option<&Snapshot>, req: &Request) -> String {
    snap.map(|s| s.resolve_request(req)).unwrap_or_default()
}

/// Free function equivalent to Go `rulesdb.ResolveMatchedRequest`.
pub fn resolve_matched_request(snap: Option<&Snapshot>, req: &Request) -> String {
    snap.map(|s| s.resolve_matched_request(req))
        .unwrap_or_default()
}

/// Free function equivalent to Go `rulesdb.Resolve`.
pub fn resolve(
    snap: Option<&Snapshot>,
    network: &str,
    host: &str,
    port: u16,
    inbound_tag: &str,
    user: &str,
) -> String {
    snap.map(|s| s.resolve_target(network, host, port, inbound_tag, user))
        .unwrap_or_default()
}
