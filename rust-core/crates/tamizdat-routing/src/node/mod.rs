//! Config-driven multi-protocol proxy node (`node/`).
//!
//! Direct Rust port of Go `node/{config,dispatcher,node,rules,uri,inbound*,outbound*}.go`.

pub mod config;
pub mod dispatcher;
pub mod inbounds;
pub mod outbounds;
pub mod rules;
pub mod uri;

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing::warn;

use crate::geo_dat::GeoDB;
pub use config::{
    duration_ms, Config, HttpSettings, InboundConfig, LogConfig, NodeConfigError, OutboundConfig,
    RoutingConfig, Rule, SamizdatClientSettings, SamizdatServerSettings, SocksAccount,
    SocksOutSettings, SocksSettings,
};
pub use dispatcher::{DispatchError, Dispatcher, HostResolverFn, InboundDispatcher, NodeOutbound};
pub use inbounds::{
    HttpInbound, Inbound, ResolvedSamizdatServerConfig, SamizdatInbound, SamizdatInboundFactory,
    SocksInbound,
};
pub use outbounds::{
    is_unsafe_ip, resolve_and_validate_destination, BlackholeOutbound, FreedomOutbound,
    ResolvedSamizdatClientConfig, SamizdatOutbound, SamizdatOutboundFactory, SocksOutbound,
};
pub use rules::{
    compile_rules, compile_rules_with_geodb, expand_rule_includes, parse_cidr,
    parse_domain_matcher, resolve_include_path, CompiledRule, Request, RuleError, NETWORK_TCP,
    NETWORK_UDP,
};
pub use uri::{parse_uri, Profile, UriError};

/// Optional factory hooks injected by higher crates (`tamizdat-server` /
/// `tamizdat-client`) to back `tamizdat`/`samizdat` inbounds and outbounds.
#[derive(Default, Clone)]
pub struct NodeHooks {
    pub samizdat_inbound: Option<SamizdatInboundFactory>,
    pub samizdat_outbound: Option<SamizdatOutboundFactory>,
    /// Override SSRF guard on `freedom` outbounds (default `true` = enforced).
    pub enforce_ssrf_guard: Option<bool>,
}

/// Top-level proxy node owning live inbounds, outbounds, and [`Dispatcher`].
pub struct Node {
    cfg: Config,
    dispatcher: Arc<Dispatcher>,
    inbounds: Vec<Arc<dyn Inbound>>,
    outbounds: HashMap<String, Arc<dyn NodeOutbound>>,
}

impl Node {
    /// Build a [`Node`] from `cfg` using default hooks.
    pub fn new(cfg: Config) -> Result<Self, anyhow::Error> {
        Self::new_with_hooks(cfg, NodeHooks::default())
    }

    /// Build a [`Node`] from `cfg` with optional `samizdat` inbound/outbound hooks.
    pub fn new_with_hooks(cfg: Config, hooks: NodeHooks) -> Result<Self, anyhow::Error> {
        cfg.validate()?;

        let mut outbounds: HashMap<String, Arc<dyn NodeOutbound>> =
            HashMap::with_capacity(cfg.outbounds.len());
        let mut first_tag = String::new();
        for (i, oc) in cfg.outbounds.iter().enumerate() {
            let ob = build_outbound(oc, &hooks)
                .map_err(|e| anyhow::anyhow!("outbounds[{i}] {:?}: {e}", oc.tag))?;
            if i == 0 {
                first_tag = oc.tag.clone();
            }
            outbounds.insert(oc.tag.clone(), ob);
        }

        let mut expanded_rules = cfg.routing.rules.clone();
        for (i, r) in expanded_rules.iter_mut().enumerate() {
            expand_rule_includes(r, &cfg.base_dir)
                .map_err(|e| anyhow::anyhow!("expand rule includes rules[{i}]: {e}"))?;
        }

        let geoip_path = resolve_include_path(&cfg.geoip_dat_path, &cfg.base_dir);
        let geosite_path = resolve_include_path(&cfg.geosite_dat_path, &cfg.base_dir);
        let geo_db = GeoDB::load(
            (!geoip_path.as_os_str().is_empty()).then_some(geoip_path.as_path()),
            (!geosite_path.as_os_str().is_empty()).then_some(geosite_path.as_path()),
        )?;

        let compiled = compile_rules_with_geodb(&expanded_rules, geo_db.as_ref())?;
        let dispatcher = Arc::new(Dispatcher::new(
            outbounds.clone(),
            compiled,
            cfg.routing.default_outbound.clone(),
            first_tag,
            cfg.routing.domain_strategy.clone(),
        )?);

        let mut inbounds: Vec<Arc<dyn Inbound>> = Vec::with_capacity(cfg.inbounds.len());
        for (i, ic) in cfg.inbounds.iter().enumerate() {
            let inbound = build_inbound(ic, &hooks)
                .map_err(|e| anyhow::anyhow!("inbounds[{i}] {:?}: {e}", ic.tag))?;
            inbounds.push(inbound);
        }

        Ok(Self {
            cfg,
            dispatcher,
            inbounds,
            outbounds,
        })
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn dispatcher(&self) -> &Arc<Dispatcher> {
        &self.dispatcher
    }

    pub fn inbounds(&self) -> &[Arc<dyn Inbound>] {
        &self.inbounds
    }

    /// Launch all inbound listeners concurrently until `shutdown` triggers or
    /// any inbound exits with an error.
    pub async fn start(&self, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
        let (inner_tx, inner_rx) = watch::channel(false);
        let mut handles = Vec::with_capacity(self.inbounds.len());
        let (err_tx, mut err_rx) =
            tokio::sync::mpsc::channel::<io::Error>(self.inbounds.len().max(1));

        for inbound in &self.inbounds {
            let inbound = Arc::clone(inbound);
            let disp: Arc<dyn InboundDispatcher> = self.dispatcher.clone();
            let rx = inner_rx.clone();
            let err_tx = err_tx.clone();
            let cancel_tx = inner_tx.clone();
            handles.push(tokio::spawn(async move {
                if let Err(err) = inbound.start(disp, rx).await {
                    warn!("[node] inbound {:?} stopped: {err}", inbound.tag());
                    let _ = err_tx
                        .send(io::Error::new(
                            err.kind(),
                            format!("inbound {:?}: {err}", inbound.tag()),
                        ))
                        .await;
                    let _ = cancel_tx.send(true);
                }
            }));
        }
        drop(err_tx);

        tokio::select! {
            _ = shutdown.changed() => {
                let _ = inner_tx.send(true);
            }
            first_err = err_rx.recv() => {
                let _ = inner_tx.send(true);
                for h in handles {
                    let _ = h.await;
                }
                if let Some(e) = first_err {
                    return Err(e);
                }
                return Ok(());
            }
        }

        for h in handles {
            let _ = h.await;
        }
        if let Ok(err) = err_rx.try_recv() {
            return Err(err);
        }
        Ok(())
    }

    /// Close all outbounds.
    pub async fn close(&self) {
        for ob in self.outbounds.values() {
            let _ = ob.close().await;
        }
    }
}

fn build_outbound(oc: &OutboundConfig, hooks: &NodeHooks) -> io::Result<Arc<dyn NodeOutbound>> {
    match oc.protocol.as_str() {
        "freedom" => {
            let mut f = FreedomOutbound::new(&oc.tag, Duration::ZERO);
            if let Some(enforce) = hooks.enforce_ssrf_guard {
                f = f.with_ssrf_guard(enforce);
            }
            Ok(Arc::new(f))
        }
        "blackhole" => Ok(Arc::new(BlackholeOutbound::new(&oc.tag))),
        "socks" => Ok(Arc::new(SocksOutbound::new(&oc.tag, &oc.settings)?)),
        "tamizdat" | "samizdat" => Ok(Arc::new(SamizdatOutbound::new(
            &oc.tag,
            &oc.settings,
            hooks.samizdat_outbound.as_ref(),
        )?)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown outbound protocol {other:?}"),
        )),
    }
}

fn build_inbound(ic: &InboundConfig, hooks: &NodeHooks) -> io::Result<Arc<dyn Inbound>> {
    match ic.protocol.as_str() {
        "socks" => Ok(Arc::new(SocksInbound::new(
            &ic.tag,
            &ic.listen,
            &ic.settings,
        )?)),
        "http" => Ok(Arc::new(HttpInbound::new(
            &ic.tag,
            &ic.listen,
            &ic.settings,
        )?)),
        "tamizdat" | "samizdat" => Ok(Arc::new(SamizdatInbound::new(
            &ic.tag,
            &ic.listen,
            &ic.settings,
            hooks.samizdat_inbound.as_ref(),
        )?)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown inbound protocol {other:?}"),
        )),
    }
}
