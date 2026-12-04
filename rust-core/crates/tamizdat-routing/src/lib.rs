//! Tamizdat routing engine, Xray/V2Ray geodata `.dat` parser & HTTP updater,
//! protocol sniffer (TLS SNI / HTTP Host), SQLite hierarchical `rulesdb`,
//! multi-outbound `outbounds` registry & balancer, `node` multi-protocol
//! dispatcher, and Windows/cross-platform OS route table management.

pub mod geo_dat;
pub mod node;
pub mod os_route;
pub mod outbounds;
pub mod rulesdb;
pub mod sniff;

pub use geo_dat::{
    collect_geo_dat_paths, curated_geoip_cidrs, curated_geosite_rules, encode_geoip_list,
    encode_geosite_list, load_geoip_categories, load_geosite_categories, parse_geoip_list,
    parse_geoip_list_selective, parse_geosite_list, parse_geosite_list_selective, split_geo_urls,
    DomainAttribute, DomainMatcher, DomainRule, DomainRuleType, GeoDB, GeoDBCache, GeoDataUpdater,
    GeoError, GeoIP, GeoSite, GeoSourceConfig,
};
pub use node::{Config as NodeConfig, Dispatcher, Node, NodeHooks, Request};
pub use outbounds::{
    ensure_schema as ensure_outbounds_schema, open_sqlite as open_outbounds_sqlite,
    outbound_expvar_snapshot, persist_outbound_stream_peak, BalancerConfig, BalancerDialer,
    BlackholeDialer, ClientFactory, DirectDialer, LeasedDialer, OutboundDialer,
    OutboundExpvarEntry, OutboundStreamTracker, Registry as OutboundRegistry, RttSnapshot,
    SocksDialer, TamizdatClient, TamizdatDialer,
};
pub use rulesdb::{
    LoadedRule, Match as RuleMatch, Snapshot as RoutingSnapshot, Store as RoutingStore,
};
pub use sniff::{
    default_sniffers, http_host, peek_stream, peek_stream_with_timeout, tls_client_hello,
    BufferedStream, SniffError, Sniffer, MAX_PEEK_BYTES, PEEK_TIMEOUT,
};
