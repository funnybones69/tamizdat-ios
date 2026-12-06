//! Router transparent local TUN plane: policy compiler, DNS forwarder,
//! ChinaDNS cache, dnsmasq state, fake-IP domain matching & recovery,
//! selective nftables hot-reload + rollback, and `tamizdat_local_tun` expvar.
//!
//! 1:1 port of Go `internal/localtun`.

pub mod chinadns_cache;
pub mod client;
pub mod dns_forwarder;
pub mod dnsmasq_state;
pub mod dnsplan;
pub mod fakeip_match;
pub mod manager;
pub mod policy;
pub mod selective;

pub use chinadns_cache::{
    build_dns_question, decode_dns_qname, managed_dns_cache_fingerprint, parse_china_dns_cache,
    prepare_china_dns_cache, warm_managed_dns_cache, ChinaDnsCacheQuery,
};
pub use client::{
    DirectUdpResolver, FakeClass, FakeDirectPacketConn, LocalTunClient, OutboundResolver, TagPlan,
    ERR_UNKNOWN_FAKE_IP,
};
pub use dns_forwarder::{
    default_dns_upstreams, managed_dns_upstream_semantics, parse_dns_fallback_servers,
    DnsForwarder, DEFAULT_DNS_FORWARDER_UPSTREAMS,
};
pub use dnsmasq_state::{
    clean_dnsmasq_snapshot, read_dnsmasq_state, read_dnsmasq_state_from, unique_strings,
    DnsmasqSnapshot,
};
pub use dnsplan::dns_plan_fingerprint;
pub use fakeip_match::{domain_matcher_for_policy, PolicyDomainMatcher};
pub use manager::{
    build_status_json, current_local_tun_expvar_json, engine_options_for_config,
    load_or_create_fake_table_with_legacy, prepare_enabled_config, preserve_evidence,
    set_local_tun_expvar_json, tag_plan_for_config, validate_config, FakeTableLoadOutcome,
    LocalTunConfig, LocalTunManager, DEFAULT_TUN_ADDRESS, DEFAULT_TUN_MTU, DEFAULT_TUN_NAME,
};
pub use policy::{
    build_ingress_policy, classify_fingerprint, distinct_tunnel_tags,
    enforce_china_dns_group_limit, fingerprint_ingress_policy, ingress_domain,
    local_tunnel_outbound, normalize_ingress_domain, normalize_ipv4_prefixes,
    normalize_ipv6_prefixes, parse_ingress_ports, parse_ingress_prefix,
    snapshot_classifier_fingerprint, GeoProvider, GeoSiteEntry, IngressAction, IngressPolicy,
    IngressPortRange, IngressRule, LoadedRule, PolicySnapshot, RuleMatchSpec, MAX_CHINA_DNS_GROUPS,
    MAX_STATIC_PREFIXES_PER_RULE,
};
pub use selective::{
    fallback_uses_tunnel, is_command_not_found, nft_interface_expr, nft_network_expr,
    nft_rule_lines, render_selective_nft_config, render_selective_nft_config_active,
    simple_nft_config, ChinaDnsUpdateHook, CommandError, CommandRunner, NftElementBatcher,
    SelectiveRouteController, SwappableFakeDnsServer, SwappableRealDnsServer, SystemCommandRunner,
    LOCAL_NFT_TABLE, LOCAL_PRIORITY, LOCAL_RULE_MARK, LOCAL_TABLE_ID,
};
