//! Rule-based request dispatcher (`node/dispatcher.go`).
//!
//! Maps [`Request`] -> outbound tag + [`NodeOutbound`], supporting `AsIs`,
//! `IPIfNonMatch`, and `IPOnDemand` domain strategies (including H-RR-2 multi-IP
//! priority-preserving resolution).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use tamizdat_core::traits::{AsyncPacketConn, AsyncStream};
use thiserror::Error;

use crate::node::rules::{CompiledRule, Request};

/// Error returned when an outbound does not support UDP packet relaying.
#[derive(Debug, Error)]
pub enum DispatchError {
    #[error("no outbounds configured")]
    NoOutbounds,
    #[error("default_outbound {0:?} not in outbounds")]
    MissingDefaultOutbound(String),
    #[error("no outbound {0:?}")]
    UnknownOutbound(String),
    #[error("outbound does not support UDP")]
    UdpUnsupported,
    #[error("blackholed")]
    Blackholed,
    #[error("io: {0}")]
    Io(#[from] io::Error),
}

/// Outbound dialer interface implemented by node outbounds (`freedom`,
/// `blackhole`, `socks`, `samizdat`, and routing-only stubs in `rulesdb`).
#[async_trait]
pub trait NodeOutbound: Send + Sync {
    fn tag(&self) -> &str;
    async fn dial_tcp(&self, req: &Request) -> Result<Box<dyn AsyncStream>, DispatchError>;
    async fn dial_udp(&self, _req: &Request) -> Result<Box<dyn AsyncPacketConn>, DispatchError> {
        Err(DispatchError::UdpUnsupported)
    }
    async fn close(&self) -> Result<(), DispatchError> {
        Ok(())
    }
}

/// Subset of [`Dispatcher`] passed to inbounds.
#[async_trait]
pub trait InboundDispatcher: Send + Sync {
    async fn dispatch(
        &self,
        req: &Request,
    ) -> Result<(Box<dyn AsyncStream>, String), DispatchError>;
    async fn dispatch_packet(
        &self,
        req: &Request,
    ) -> Result<(Box<dyn AsyncPacketConn>, String), DispatchError>;
}

/// Optional DNS resolver override for `IPIfNonMatch` / `IPOnDemand` tests.
pub type HostResolverFn = Arc<dyn Fn(&str) -> Vec<IpAddr> + Send + Sync>;

/// Ordered rule evaluator and outbound router.
pub struct Dispatcher {
    rules: ArcSwap<Vec<CompiledRule>>,
    default_outbound: String,
    first_outbound_tag: String,
    outbounds: HashMap<String, Arc<dyn NodeOutbound>>,
    domain_strategy: String,
    resolver_override: Option<HostResolverFn>,
}

impl Dispatcher {
    /// Construct a new [`Dispatcher`].
    pub fn new(
        outbounds: HashMap<String, Arc<dyn NodeOutbound>>,
        rules: Vec<CompiledRule>,
        default_outbound: impl Into<String>,
        first_outbound_tag: impl Into<String>,
        domain_strategy: impl Into<String>,
    ) -> Result<Self, DispatchError> {
        if outbounds.is_empty() {
            return Err(DispatchError::NoOutbounds);
        }
        let default_outbound = default_outbound.into();
        if !default_outbound.is_empty() && !outbounds.contains_key(&default_outbound) {
            return Err(DispatchError::MissingDefaultOutbound(default_outbound));
        }
        let mut first_outbound_tag = first_outbound_tag.into();
        if first_outbound_tag.is_empty() {
            let mut tags: Vec<&str> = outbounds.keys().map(String::as_str).collect();
            tags.sort_unstable();
            first_outbound_tag = tags.first().copied().unwrap_or_default().to_string();
        }
        let mut domain_strategy = domain_strategy.into();
        if domain_strategy.is_empty() {
            domain_strategy = "AsIs".to_string();
        }
        Ok(Self {
            rules: ArcSwap::from_pointee(rules),
            default_outbound,
            first_outbound_tag,
            outbounds,
            domain_strategy,
            resolver_override: None,
        })
    }

    /// Override DNS resolution used by `IPIfNonMatch` / `IPOnDemand` (for deterministic tests).
    pub fn with_resolver(mut self, resolver: HostResolverFn) -> Self {
        self.resolver_override = Some(resolver);
        self
    }

    /// Atomically replace the rule slice on a live dispatcher.
    pub fn set_rules(&self, rules: Vec<CompiledRule>) {
        self.rules.store(Arc::new(rules));
    }

    /// Synchronous rule-only resolution (no default fallback; returns `None` when
    /// no explicit rule matches). Uses DNS only when `domain_strategy` is
    /// `IPIfNonMatch` or `IPOnDemand`.
    pub fn resolve_rule(&self, req: &Request) -> Option<(String, Arc<dyn NodeOutbound>)> {
        let rules = self.rules.load();
        for rule in rules.iter() {
            if rule.matches(req) {
                let tag = rule.tag.clone();
                if let Some(ob) = self.outbounds.get(&tag) {
                    return Some((tag, Arc::clone(ob)));
                }
            }
        }

        if self.domain_strategy == "IPIfNonMatch" || self.domain_strategy == "IPOnDemand" {
            let ips = self.try_resolve_all(&req.target_host);
            if !ips.is_empty() {
                // H-RR-2: iterate rules in priority order (outer) and all resolved IPs (inner).
                for rule in rules.iter() {
                    for &ip in &ips {
                        let mut alt = req.clone();
                        alt.target_host = ip.to_string();
                        if rule.matches(&alt) {
                            let tag = rule.tag.clone();
                            if let Some(ob) = self.outbounds.get(&tag) {
                                return Some((tag, Arc::clone(ob)));
                            }
                        }
                    }
                }
            }
        }

        None
    }

    /// Resolve `req` to `(tag, outbound)`, falling back to `default_outbound`
    /// or `first_outbound_tag` when no explicit rule matches.
    pub fn resolve(&self, req: &Request) -> (String, Option<Arc<dyn NodeOutbound>>) {
        if let Some((tag, ob)) = self.resolve_rule(req) {
            return (tag, Some(ob));
        }
        let tag = if !self.default_outbound.is_empty() {
            self.default_outbound.clone()
        } else {
            self.first_outbound_tag.clone()
        };
        let ob = self.outbounds.get(&tag).cloned();
        (tag, ob)
    }

    fn try_resolve_all(&self, host: &str) -> Vec<IpAddr> {
        if host.is_empty() {
            return Vec::new();
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![ip];
        }
        if let Some(resolver) = &self.resolver_override {
            return resolver(host);
        }
        match (host, 0u16).to_socket_addrs() {
            Ok(iter) => iter.map(|sa| sa.ip()).collect(),
            Err(_) => Vec::new(),
        }
    }
}

#[async_trait]
impl InboundDispatcher for Dispatcher {
    async fn dispatch(
        &self,
        req: &Request,
    ) -> Result<(Box<dyn AsyncStream>, String), DispatchError> {
        let (tag, ob) = self.resolve(req);
        let Some(ob) = ob else {
            return Err(DispatchError::UnknownOutbound(tag));
        };
        let stream = ob.dial_tcp(req).await?;
        Ok((stream, tag))
    }

    async fn dispatch_packet(
        &self,
        req: &Request,
    ) -> Result<(Box<dyn AsyncPacketConn>, String), DispatchError> {
        let (tag, ob) = self.resolve(req);
        let Some(ob) = ob else {
            return Err(DispatchError::UnknownOutbound(tag));
        };
        let pkt = ob.dial_udp(req).await?;
        Ok((pkt, tag))
    }
}
