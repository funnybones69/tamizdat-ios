//! Thin [`RequestProxyClient`] bridge over `tamizdat_routing::node::{Node, Dispatcher}`
//! for `--routing-config` in `tamizdat-tun-windows` and `req.routing_config_path`
//! in `tamizdat-svc`.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tamizdat_client::{Client, ClientConfig};
use tamizdat_core::traits::{AsyncPacketConn, AsyncStream};
use tamizdat_routing::geo_dat::GeoDB;
use tamizdat_routing::node::{
    compile_rules_with_geodb, expand_rule_includes, resolve_include_path, BlackholeOutbound,
    Config as NodeConfig, Dispatcher, FreedomOutbound, InboundDispatcher, NodeOutbound,
    OutboundConfig, Request as NodeRequest, ResolvedSamizdatClientConfig, SamizdatOutbound,
    SamizdatOutboundFactory, SocksOutbound, NETWORK_TCP, NETWORK_UDP,
};
use tamizdat_routing::outbounds::TamizdatClient;

use crate::tunengine::options::{FlowRequest, NetworkKind, RequestProxyClient};

fn build_samizdat_outbound_factory() -> SamizdatOutboundFactory {
    Arc::new(|resolved: &ResolvedSamizdatClientConfig| {
        let primary_sni = resolved
            .server_names
            .first()
            .cloned()
            .unwrap_or_else(|| resolved.server_addr.clone());
        let master_short_id = resolved.short_ids.first().copied().unwrap_or([0u8; 8]);
        let cfg = ClientConfig {
            server_addr: resolved.server_addr.clone(),
            server_name: primary_sni.clone(),
            primary_sni,
            server_names: resolved.server_names.clone(),
            public_key: resolved.public_key,
            master_short_id,
            fingerprint: resolved.fingerprint.clone(),
            pool_variant: resolved.pool_variant.clone(),
            min_transports: resolved.min_transports as usize,
            max_transports: resolved.max_transports as usize,
            rotation_overlap_allowance: resolved.rotation_overlap_allowance as i32,
            bytes_per_transport_soft_cap: resolved.bytes_per_transport_soft_cap,
            cover_traffic_enabled: resolved.cover_traffic_enabled,
            cover_traffic_targets: resolved.cover_traffic_targets.clone(),
            idle_timeout: if resolved.idle_timeout.is_zero() {
                ClientConfig::default().idle_timeout
            } else {
                resolved.idle_timeout
            },
            connect_timeout: if resolved.connect_timeout.is_zero() {
                ClientConfig::default().connect_timeout
            } else {
                resolved.connect_timeout
            },
            ..ClientConfig::default()
        };
        let client = Client::new(cfg).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(client as Arc<dyn TamizdatClient>)
    })
}

fn build_outbound_from_cfg(
    oc: &OutboundConfig,
    factory: &SamizdatOutboundFactory,
) -> io::Result<Arc<dyn NodeOutbound>> {
    match oc.protocol.as_str() {
        "freedom" => Ok(Arc::new(FreedomOutbound::new(
            oc.tag.clone(),
            Duration::from_secs(10),
        ))),
        "blackhole" => Ok(Arc::new(BlackholeOutbound::new(oc.tag.clone()))),
        "socks" => Ok(Arc::new(SocksOutbound::new(oc.tag.clone(), &oc.settings)?)),
        "tamizdat" | "samizdat" => Ok(Arc::new(SamizdatOutbound::new(
            oc.tag.clone(),
            &oc.settings,
            Some(factory),
        )?)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown outbound protocol {other:?}"),
        )),
    }
}

/// [`RequestProxyClient`] backed by a compiled `tamizdat_routing::node::Dispatcher`
/// loaded from a JSON `--routing-config` file.
pub struct NodeRoutingProxyClient {
    dispatcher: Arc<Dispatcher>,
}

impl NodeRoutingProxyClient {
    /// Load a JSON node routing config file (supporting both full `node::Config`
    /// with `inbounds` and client-side `outbounds` + `routing` configs).
    pub fn from_file(path: impl AsRef<Path>) -> io::Result<Arc<Self>> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path)
            .map_err(|e| io::Error::new(e.kind(), format!("read {}: {e}", path.display())))?;
        let mut cfg: NodeConfig = serde_json::from_str(&raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("parse {}: {e}", path.display()),
            )
        })?;
        cfg.base_dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        if cfg.outbounds.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "routing config requires at least one outbound",
            ));
        }

        let factory = build_samizdat_outbound_factory();
        let mut outbounds: HashMap<String, Arc<dyn NodeOutbound>> =
            HashMap::with_capacity(cfg.outbounds.len());
        let mut first_tag = String::new();
        for (i, oc) in cfg.outbounds.iter().enumerate() {
            if oc.tag.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("outbounds[{i}]: tag required"),
                ));
            }
            let ob = build_outbound_from_cfg(oc, &factory)?;
            if i == 0 {
                first_tag = oc.tag.clone();
            }
            outbounds.insert(oc.tag.clone(), ob);
        }

        let mut expanded_rules = cfg.routing.rules.clone();
        for (i, r) in expanded_rules.iter_mut().enumerate() {
            expand_rule_includes(r, &cfg.base_dir).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("expand routing rules[{i}]: {e}"),
                )
            })?;
        }

        let geoip_path = resolve_include_path(&cfg.geoip_dat_path, &cfg.base_dir);
        let geosite_path = resolve_include_path(&cfg.geosite_dat_path, &cfg.base_dir);
        let geo_db = GeoDB::load(
            (!geoip_path.as_os_str().is_empty()).then_some(geoip_path.as_path()),
            (!geosite_path.as_os_str().is_empty()).then_some(geosite_path.as_path()),
        )
        .map_err(|e| io::Error::other(format!("load geodata: {e}")))?;

        let compiled = compile_rules_with_geodb(&expanded_rules, geo_db.as_ref()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("compile rules: {e}"))
        })?;

        let dispatcher = Dispatcher::new(
            outbounds,
            compiled,
            cfg.routing.default_outbound,
            first_tag,
            cfg.routing.domain_strategy,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("dispatcher: {e}")))?;

        Ok(Arc::new(Self {
            dispatcher: Arc::new(dispatcher),
        }))
    }
}

fn to_node_request(req: &FlowRequest) -> NodeRequest {
    NodeRequest {
        network: match req.network {
            NetworkKind::Tcp => NETWORK_TCP.to_string(),
            NetworkKind::Udp => NETWORK_UDP.to_string(),
        },
        target_host: req.target_host.clone(),
        target_port: req.target_port,
        source_ip: req.source_ip,
        inbound_tag: req.inbound_tag.clone(),
        user: req.user.clone(),
    }
}

#[async_trait]
impl RequestProxyClient for NodeRoutingProxyClient {
    async fn dial_request(&self, req: &FlowRequest) -> io::Result<Box<dyn AsyncStream>> {
        let node_req = to_node_request(req);
        let (stream, _tag) = self
            .dispatcher
            .dispatch(&node_req)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        Ok(stream)
    }

    async fn dial_packet_request(&self, req: &FlowRequest) -> io::Result<Box<dyn AsyncPacketConn>> {
        let node_req = to_node_request(req);
        let (pkt, _tag) = self
            .dispatcher
            .dispatch_packet(&node_req)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        Ok(pkt)
    }

    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}
