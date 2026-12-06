//! Linux selective nftables/ip-rule dataplane controller, atomic hot-reload +
//! rollback, fail-closed killswitch, and fake-IP DNS server integration.
//!
//! 1:1 port of Go `internal/localtun/route_linux.go` and `selective_linux.go`.
//! Kept cross-platform via [`CommandRunner`] so nftables script generation,
//! dry-run/apply/rollback, and fake-IP matcher swap are unit-tested on all OSes.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::{Mutex, RwLock};
use tamizdat_fakeip::{answer_query, Table as FakeIpTable};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{oneshot, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::dns_forwarder::{read_tcp_message, write_tcp_message, DnsForwarder};
use super::dnsmasq_state::{
    clean_dnsmasq_snapshot, read_dnsmasq_state, unique_strings, DnsmasqSnapshot,
    LEGACY_LOCAL_DNS_STATE, LOCAL_DNS_STATE,
};
use super::dnsplan::dns_plan_fingerprint;
use super::fakeip_match::{PolicyDomainMatcher, RealIpDomainClassifier};
use super::manager::{is_safe_interface_name, LocalTunConfig};
use super::policy::{
    build_ingress_policy, enforce_china_dns_group_limit, IngressAction, IngressPolicy,
    IngressPortRange, IngressRule,
};

pub const LOCAL_NFT_TABLE: &str = "tamizdat_local";
pub const LOCAL_RULE_MARK: &str = "0x9d/0xff";
pub const LOCAL_TABLE_ID: &str = "157";
pub const LOCAL_PRIORITY: &str = "11570";
pub const LOCAL_DNS_DIR: &str = "/tmp/tamizdat-local-dns";
pub const LOCAL_CHINA_DNS_PATH: &str = "/usr/bin/chinadns-ng";

/// Returns `true` when an unmatched flow's effective fallback sends traffic into
/// the TUN (`!= ""`, `!= "direct"`, `!= "block"`).
pub fn fallback_uses_tunnel(tag: &str) -> bool {
    let t = tag.trim();
    !t.is_empty() && t != "direct" && t != "block"
}

/// Command error carrying exact command line and truncated stderr/stdout output.
#[derive(Debug, Clone)]
pub struct CommandError {
    pub command: String,
    pub output: String,
    pub not_found_exe: bool,
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.command, self.output)
    }
}

impl std::error::Error for CommandError {}

/// Returns `true` when a kernel/userspace `ip` or `nft` error reports that the
/// target object is already absent (never ignores missing executables).
pub fn is_command_not_found(err: &CommandError) -> bool {
    if err.not_found_exe {
        return false;
    }
    let text = err.output.to_ascii_lowercase();
    text.contains("no such file or directory")
        || text.contains("does not exist")
        || text.contains("can't find device")
        || text.contains("no such process")
}

/// System command runner abstraction (production uses `tokio::process::Command`;
/// unit tests inject deterministic mocks to verify atomic nft batches & rollbacks).
#[async_trait]
pub trait CommandRunner: Send + Sync {
    async fn run(
        &self,
        stdin: Option<&[u8]>,
        program: &str,
        args: &[&str],
    ) -> Result<String, CommandError>;
}

/// Production OS command runner executing `ip`, `nft`, `uci`, etc. with a 3s timeout.
#[derive(Debug, Default)]
pub struct SystemCommandRunner;

#[async_trait]
impl CommandRunner for SystemCommandRunner {
    async fn run(
        &self,
        stdin: Option<&[u8]>,
        program: &str,
        args: &[&str],
    ) -> Result<String, CommandError> {
        let cmd_str = if args.is_empty() {
            program.to_string()
        } else {
            format!("{program} {}", args.join(" "))
        };
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().map_err(|e| CommandError {
            command: cmd_str.clone(),
            output: e.to_string(),
            not_found_exe: e.kind() == io::ErrorKind::NotFound,
        })?;
        if let Some(input) = stdin {
            if let Some(mut child_stdin) = child.stdin.take() {
                let _ = child_stdin.write_all(input).await;
            }
        }
        let cmd_timeout = if program.starts_with("/etc/init.d/") {
            Duration::from_secs(45)
        } else if program == "nft" {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(5)
        };
        let output = timeout(cmd_timeout, child.wait_with_output())
            .await
            .map_err(|_| CommandError {
                command: cmd_str.clone(),
                output: format!("command timed out after {}s", cmd_timeout.as_secs()),
                not_found_exe: false,
            })?
            .map_err(|e| CommandError {
                command: cmd_str.clone(),
                output: e.to_string(),
                not_found_exe: false,
            })?;

        let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
        if !output.stderr.is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&String::from_utf8_lossy(&output.stderr));
        }
        let trimmed = combined.trim().to_string();
        if output.status.success() {
            return Ok(trimmed);
        }
        let msg = if trimmed.is_empty() {
            format!("exit status {}", output.status)
        } else if trimmed.chars().count() > 300 {
            trimmed.chars().take(300).collect()
        } else {
            trimmed
        };
        Err(CommandError {
            command: cmd_str,
            output: msg,
            not_found_exe: false,
        })
    }
}

/// Generates the simple non-selective `nft` table (`route_linux.go` parity).
pub fn simple_nft_config(iface: &str, bypass_private: bool) -> String {
    let mut bypass = vec![
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ];
    if bypass_private {
        bypass.extend([
            "10.0.0.0/8",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ]);
    }
    format!(
        "table inet {LOCAL_NFT_TABLE} {{\n  set bypass_v4 {{\n    type ipv4_addr\n    flags interval\n    elements = {{ {} }}\n  }}\n  chain prerouting {{\n    type filter hook prerouting priority mangle; policy accept;\n    iifname {iface:?} fib daddr type local return\n    iifname {iface:?} ip daddr @bypass_v4 return\n    iifname {iface:?} meta l4proto {{ tcp, udp }} meta mark set (meta mark & 0xffffff00) | 0x9d\n  }}\n}}\n",
        bypass.join(", ")
    )
}

/// Generates the staged selective `nft` configuration matching Go
/// `selectiveRouteController.nftConfig` verbatim.
pub fn render_selective_nft_config(
    cfg: &LocalTunConfig,
    policy: &IngressPolicy,
    ifaces: &[String],
) -> String {
    let mut b = String::new();
    let _ = writeln!(b, "table inet {LOCAL_NFT_TABLE} {{");

    let mut bypass4 = vec![
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ];
    if !cfg.fake_ip {
        bypass4.push("198.18.0.0/15");
    }
    if cfg.bypass_private {
        bypass4.extend([
            "10.0.0.0/8",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ]);
    }
    let _ = writeln!(
        b,
        "  set bypass_v4 {{ type ipv4_addr; flags interval; elements = {{ {} }}; }}",
        bypass4.join(", ")
    );
    b.push_str(
        "  set bypass_v6 { type ipv6_addr; flags interval; elements = { ::/128, ::1/128, fe80::/10, fc00::/7, ff00::/8 }; }\n",
    );
    if cfg.fake_ip {
        if let Some(range) = cfg.fake_ip_range {
            let _ = writeln!(
                b,
                "  set fakeip_v4 {{ type ipv4_addr; flags interval; elements = {{ {range} }}; }}"
            );
        }
    }

    for rule in &policy.rules {
        if !rule.domains.is_empty() {
            if cfg.fake_ip {
                continue;
            }
            let _ = writeln!(
                b,
                "  set r{}4 {{ type ipv4_addr; timeout 1d; }}",
                rule.index
            );
            let _ = writeln!(
                b,
                "  set r{}6 {{ type ipv6_addr; timeout 1d; }}",
                rule.index
            );
            continue;
        }
        if !rule.ipv4.is_empty() {
            let _ = writeln!(
                b,
                "  set r{}4 {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {} }}; }}",
                rule.index,
                join_ipv4_prefixes(&rule.ipv4)
            );
        }
        if !rule.ipv6.is_empty() {
            let _ = writeln!(
                b,
                "  set r{}6 {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {} }}; }}",
                rule.index,
                join_ipv6_prefixes(&rule.ipv6)
            );
        }
    }

    b.push_str("  chain classify {\n");
    let iif = nft_interface_expr(ifaces);
    let _ = writeln!(b, "    {iif} fib daddr type local return");
    let _ = writeln!(b, "    {iif} meta l4proto {{ tcp, udp }} th dport 853 drop");
    let _ = writeln!(b, "    {iif} ip daddr @bypass_v4 return");
    let _ = writeln!(b, "    {iif} ip6 daddr @bypass_v6 return");
    if cfg.fake_ip {
        let _ = writeln!(
            b,
            "    {iif} ip daddr @fakeip_v4 meta mark set (meta mark & 0xffffff00) | 0x9d return"
        );
    }
    for rule in &policy.rules {
        if cfg.fake_ip && !rule.domains.is_empty() {
            continue;
        }
        for line in nft_rule_lines(rule, &iif) {
            let _ = writeln!(b, "    {line}");
        }
    }

    let eff_fallback = cfg.effective_fallback_tag();
    match eff_fallback {
        "" | "direct" => {}
        "block" => {
            let fb = IngressRule {
                index: 0,
                action: IngressAction::Block,
                ipv4: Vec::new(),
                ipv6: Vec::new(),
                domains: Vec::new(),
                source4: Vec::new(),
                source6: Vec::new(),
                network: String::new(),
                ports: Vec::new(),
            };
            for line in nft_rule_lines(&fb, &iif) {
                let _ = writeln!(b, "    {line}");
            }
        }
        _ => {
            let fb = IngressRule {
                index: 0,
                action: IngressAction::Tunnel,
                ipv4: Vec::new(),
                ipv6: Vec::new(),
                domains: Vec::new(),
                source4: Vec::new(),
                source6: Vec::new(),
                network: String::new(),
                ports: Vec::new(),
            };
            for line in nft_rule_lines(&fb, &iif) {
                let _ = writeln!(b, "    {line}");
            }
        }
    }
    b.push_str("  }\n");

    if cfg.fake_ip && cfg.fake_dns_hijack {
        b.push_str("  chain dnshijack {\n");
        b.push_str("    type nat hook prerouting priority -155; policy accept;\n");
        let _ = writeln!(b, "    {iif} fib daddr type local return");
        let _ = writeln!(
            b,
            "    {iif} meta l4proto {{ tcp, udp }} th dport 53 redirect"
        );
        let _ = writeln!(b, "    {iif} meta l4proto {{ tcp, udp }} th dport 53 drop");
        b.push_str("  }\n");
    }

    b.push_str("  chain killswitch {\n");
    let _ = writeln!(b, "    {iif} fib daddr type local return");
    let _ = writeln!(b, "    {iif} meta l4proto {{ tcp, udp }} th dport 853 drop");
    let _ = writeln!(b, "    {iif} ip daddr @bypass_v4 return");
    let _ = writeln!(b, "    {iif} ip6 daddr @bypass_v6 return");
    let _ = writeln!(b, "    {iif} meta l4proto {{ tcp, udp }} drop");
    b.push_str("  }\n");

    if cfg.fail_closed {
        b.push_str(
            "  chain prerouting { type filter hook prerouting priority mangle; policy accept; jump killswitch; }\n",
        );
        write_dns_hook(&mut b, &iif, "  ");
    }

    b.push_str("}\n");
    b
}

/// Expand a primary LAN interface (e.g. `br-lan`) with its Linux bridge member
/// ports from `/sys/class/net/<primary>/brif` (matching Go `localSourceInterfaces`).
pub fn local_source_interfaces(primary: &str) -> Vec<String> {
    let mut out = vec![primary.to_string()];
    let brif = std::path::Path::new("/sys/class/net")
        .join(primary)
        .join("brif");
    if let Ok(entries) = std::fs::read_dir(brif) {
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string() {
                let trimmed = name.trim();
                if is_safe_interface_name(trimmed) {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Generates an atomic hot-apply batch (`flush table` + base table without staged
/// killswitch hooks + active `prerouting` and `dns_prerouting` hooks) matching Go
/// `selectiveRouteController.nftConfigActive`.
pub fn render_selective_nft_config_active(
    cfg: &LocalTunConfig,
    policy: &IngressPolicy,
    ifaces: &[String],
) -> String {
    let mut b = String::new();
    let _ = writeln!(b, "flush table inet {LOCAL_NFT_TABLE}");
    b.push_str(&render_selective_nft_config_fresh_active(cfg, policy, ifaces));
    b
}

/// Generates a fresh active `nft` table (base table + active `prerouting` and
/// `dns_prerouting` hooks, WITHOUT a leading `flush table`) for initial `setup()`
/// after `nft delete table`.
pub fn render_selective_nft_config_fresh_active(
    cfg: &LocalTunConfig,
    policy: &IngressPolicy,
    ifaces: &[String],
) -> String {
    let mut b = String::new();
    let mut base_cfg = cfg.clone();
    base_cfg.fail_closed = false;
    b.push_str(&render_selective_nft_config(&base_cfg, policy, ifaces));
    let iif = nft_interface_expr(ifaces);
    let _ = writeln!(
        b,
        "add chain inet {LOCAL_NFT_TABLE} prerouting {{ type filter hook prerouting priority mangle; policy accept; }}"
    );
    let _ = writeln!(
        b,
        "add rule inet {LOCAL_NFT_TABLE} prerouting jump classify"
    );
    let _ = writeln!(
        b,
        "add chain inet {LOCAL_NFT_TABLE} dns_prerouting {{ type nat hook prerouting priority -105; policy accept; }}"
    );
    let _ = writeln!(
        b,
        "add rule inet {LOCAL_NFT_TABLE} dns_prerouting {iif} udp dport 53 redirect to :53"
    );
    let _ = writeln!(
        b,
        "add rule inet {LOCAL_NFT_TABLE} dns_prerouting {iif} tcp dport 53 redirect to :53"
    );
    b
}

fn write_dns_hook(b: &mut String, iif: &str, indent: &str) {
    let _ = writeln!(b, "{indent}chain dns_prerouting {{");
    let _ = writeln!(
        b,
        "{indent}  type nat hook prerouting priority -105; policy accept;"
    );
    let _ = writeln!(b, "{indent}  {iif} udp dport 53 redirect to :53");
    let _ = writeln!(b, "{indent}  {iif} tcp dport 53 redirect to :53");
    let _ = writeln!(b, "{indent}}}");
}

pub fn nft_rule_lines(rule: &IngressRule, iif: &str) -> Vec<String> {
    let mut base = vec![iif.to_string(), nft_network_expr(&rule.network).to_string()];
    if !rule.ports.is_empty() {
        base.push(format!("th dport {{ {} }}", join_ports(&rule.ports)));
    }
    let (action4, action6) = match rule.action {
        IngressAction::Tunnel => (
            "meta mark set (meta mark & 0xffffff00) | 0x9d return",
            "reject with icmpv6 addr-unreachable",
        ),
        IngressAction::Block => ("drop", "drop"),
        IngressAction::Direct => ("return", "return"),
    };

    let has_destination =
        !rule.domains.is_empty() || !rule.ipv4.is_empty() || !rule.ipv6.is_empty();
    if !has_destination {
        if rule.source4.is_empty() && rule.source6.is_empty() {
            if action4 == action6 {
                let mut parts = base;
                parts.push(action4.to_string());
                return vec![parts.join(" ")];
            }
            let mut p4 = base.clone();
            p4.push("meta nfproto ipv4".to_string());
            p4.push(action4.to_string());
            let mut p6 = base;
            p6.push("meta nfproto ipv6".to_string());
            p6.push(action6.to_string());
            return vec![p4.join(" "), p6.join(" ")];
        }
        let mut lines = Vec::new();
        if !rule.source4.is_empty() {
            let mut p = base.clone();
            p.push(format!(
                "ip saddr {{ {} }}",
                join_ipv4_prefixes(&rule.source4)
            ));
            p.push(action4.to_string());
            lines.push(p.join(" "));
        }
        if !rule.source6.is_empty() {
            let mut p = base;
            p.push(format!(
                "ip6 saddr {{ {} }}",
                join_ipv6_prefixes(&rule.source6)
            ));
            p.push(action6.to_string());
            lines.push(p.join(" "));
        }
        return lines;
    }

    let mut lines = Vec::new();
    if (!rule.domains.is_empty() || !rule.ipv4.is_empty()) && rule.source6.is_empty() {
        let mut parts = base.clone();
        if !rule.source4.is_empty() {
            parts.push(format!(
                "ip saddr {{ {} }}",
                join_ipv4_prefixes(&rule.source4)
            ));
        }
        parts.push(format!("ip daddr @r{}4", rule.index));
        parts.push(action4.to_string());
        lines.push(parts.join(" "));
    }
    if (!rule.domains.is_empty() || !rule.ipv6.is_empty()) && rule.source4.is_empty() {
        let mut parts = base;
        if !rule.source6.is_empty() {
            parts.push(format!(
                "ip6 saddr {{ {} }}",
                join_ipv6_prefixes(&rule.source6)
            ));
        }
        parts.push(format!("ip6 daddr @r{}6", rule.index));
        parts.push(action6.to_string());
        lines.push(parts.join(" "));
    }
    lines
}

pub fn nft_network_expr(network: &str) -> &'static str {
    match network {
        "tcp" => "meta l4proto tcp",
        "udp" => "meta l4proto udp",
        _ => "meta l4proto { tcp, udp }",
    }
}

pub fn nft_interface_expr(ifaces: &[String]) -> String {
    let quoted: Vec<String> = ifaces.iter().map(|s| format!("{s:?}")).collect();
    if quoted.len() == 1 {
        format!("iifname {}", quoted[0])
    } else {
        format!("iifname {{ {} }}", quoted.join(", "))
    }
}

pub fn join_ipv4_prefixes(prefixes: &[Ipv4Net]) -> String {
    prefixes
        .iter()
        .map(|p| p.trunc().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn join_ipv6_prefixes(prefixes: &[Ipv6Net]) -> String {
    prefixes
        .iter()
        .map(|p| p.trunc().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn join_ports(ports: &[IngressPortRange]) -> String {
    ports
        .iter()
        .map(|p| {
            if p.lo == p.hi {
                p.lo.to_string()
            } else {
                format!("{}-{}", p.lo, p.hi)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Hot-swappable fake-IP DNS server combining `tamizdat_fakeip::Table`,
/// `PolicyDomainMatcher`, and upstream forwarding via `DnsForwarder`.
pub struct SwappableFakeDnsServer {
    port: u16,
    matcher: Arc<RwLock<PolicyDomainMatcher>>,
    shutdown: Arc<Notify>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl SwappableFakeDnsServer {
    pub async fn start(
        table: Arc<FakeIpTable>,
        initial_matcher: PolicyDomainMatcher,
        upstream_addr: SocketAddr,
    ) -> io::Result<Self> {
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let port = udp.local_addr()?.port();
        let tcp = TcpListener::bind(("127.0.0.1", port)).await?;
        let matcher = Arc::new(RwLock::new(initial_matcher));
        let shutdown = Arc::new(Notify::new());
        let udp = Arc::new(udp);
        let upstream = upstream_addr.to_string();

        let udp_task = {
            let udp = Arc::clone(&udp);
            let table = Arc::clone(&table);
            let matcher = Arc::clone(&matcher);
            let shutdown = Arc::clone(&shutdown);
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = shutdown.notified() => break,
                        res = udp.recv_from(&mut buf) => match res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        }
                    };
                    let query = buf[..n].to_vec();
                    let udp = Arc::clone(&udp);
                    let table = Arc::clone(&table);
                    let matcher = Arc::clone(&matcher);
                    let upstream = upstream.clone();
                    tokio::spawn(async move {
                        let resp = answer_or_forward(&table, &matcher, &upstream, &query).await;
                        if !resp.is_empty() {
                            let _ = udp.send_to(&resp, peer).await;
                        }
                    });
                }
            })
        };

        let tcp_task = {
            let table = Arc::clone(&table);
            let matcher = Arc::clone(&matcher);
            let shutdown = Arc::clone(&shutdown);
            tokio::spawn(async move {
                loop {
                    let (stream, _) = tokio::select! {
                        _ = shutdown.notified() => break,
                        res = tcp.accept() => match res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        }
                    };
                    let table = Arc::clone(&table);
                    let matcher = Arc::clone(&matcher);
                    let upstream = upstream.clone();
                    tokio::spawn(async move {
                        serve_fake_dns_tcp(stream, table, matcher, upstream).await;
                    });
                }
            })
        };

        Ok(Self {
            port,
            matcher,
            shutdown,
            udp_task,
            tcp_task,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn swap_matcher(&self, next: PolicyDomainMatcher) {
        *self.matcher.write() = next;
    }

    pub async fn close(self) {
        self.shutdown.notify_waiters();
        self.udp_task.abort();
        self.tcp_task.abort();
    }
}

async fn serve_fake_dns_tcp(
    mut stream: TcpStream,
    table: Arc<FakeIpTable>,
    matcher: Arc<RwLock<PolicyDomainMatcher>>,
    upstream: String,
) {
    loop {
        let Ok(Ok(query)) = timeout(Duration::from_secs(5), read_tcp_message(&mut stream)).await
        else {
            return;
        };
        let resp = answer_or_forward(&table, &matcher, &upstream, &query).await;
        if resp.is_empty() {
            return;
        }
        if timeout(
            Duration::from_secs(5),
            write_tcp_message(&mut stream, &resp),
        )
        .await
        .map(|r| r.is_err())
        .unwrap_or(true)
        {
            return;
        }
    }
}

async fn forward_to_upstream(upstream: &str, query: &[u8]) -> Vec<u8> {
    let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
        return Vec::new();
    };
    if sock.send_to(query, upstream).await.is_err() {
        return Vec::new();
    }
    let mut buf = vec![0u8; 4096];
    match timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => buf[..n].to_vec(),
        _ => Vec::new(),
    }
}

async fn answer_or_forward(
    table: &FakeIpTable,
    matcher: &RwLock<PolicyDomainMatcher>,
    upstream: &str,
    query: &[u8],
) -> Vec<u8> {
    let synthetic = {
        let m = matcher.read();
        answer_query(table, query, |d| m.matches(d))
    };
    if let Some(resp) = synthetic {
        return resp;
    }
    forward_to_upstream(upstream, query).await
}

const REAL_DNS_NFT_DEDUP_CAP: usize = 16_384;
const REAL_DNS_NFT_REFRESH_MARGIN: Duration = Duration::from_secs(60);
const REAL_DNS_NFT_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const REAL_DNS_MAX_INFLIGHT: usize = 64;

#[derive(Default)]
struct NftBatchPending {
    entries: BTreeMap<(usize, IpAddr), u32>,
    waiters: Vec<oneshot::Sender<()>>,
}

/// Serialized, coalescing nftables set-element writer with an in-memory TTL
/// dedup cache. Guarantees at most ONE `nft -f -` child process executes at any
/// time across the entire server (preventing OOM on low-RAM routers whose nft
/// tables contain >10k GeoIP prefixes) while skipping already-fresh entries.
pub struct NftElementBatcher {
    dedup: Arc<Mutex<HashMap<(usize, IpAddr), Instant>>>,
    pending: Arc<Mutex<NftBatchPending>>,
    notify: Arc<Notify>,
    shutdown: Arc<Notify>,
    worker: JoinHandle<()>,
}

impl NftElementBatcher {
    pub fn start(runner: Arc<dyn CommandRunner>) -> Self {
        let dedup = Arc::new(Mutex::new(HashMap::new()));
        let pending = Arc::new(Mutex::new(NftBatchPending::default()));
        let notify = Arc::new(Notify::new());
        let shutdown = Arc::new(Notify::new());

        let worker = {
            let dedup = Arc::clone(&dedup);
            let pending = Arc::clone(&pending);
            let notify = Arc::clone(&notify);
            let shutdown = Arc::clone(&shutdown);
            tokio::spawn(async move {
                loop {
                    let (entries, waiters) = {
                        let mut p = pending.lock();
                        if p.entries.is_empty() && p.waiters.is_empty() {
                            (BTreeMap::new(), Vec::new())
                        } else {
                            (
                                std::mem::take(&mut p.entries),
                                std::mem::take(&mut p.waiters),
                            )
                        }
                    };
                    if entries.is_empty() {
                        for w in waiters {
                            let _ = w.send(());
                        }
                        tokio::select! {
                            _ = shutdown.notified() => break,
                            _ = notify.notified() => continue,
                        }
                    }

                    let batch = format_nft_element_batch(&entries);
                    let mut ok = true;
                    if !batch.is_empty() {
                        if let Err(err) =
                            runner.run(Some(batch.as_bytes()), "nft", &["-f", "-"]).await
                        {
                            ok = false;
                            tracing::debug!("real-ip dns nft batch populate failed: {err}");
                        }
                    }
                    if ok {
                        let now = Instant::now();
                        let mut cache = dedup.lock();
                        if cache.len().saturating_add(entries.len()) > REAL_DNS_NFT_DEDUP_CAP {
                            cache.retain(|_, exp| *exp > now);
                            if cache.len().saturating_add(entries.len()) > REAL_DNS_NFT_DEDUP_CAP {
                                cache.clear();
                            }
                        }
                        for ((idx, ip), ttl) in entries {
                            let exp = now + Duration::from_secs(u64::from(ttl));
                            cache
                                .entry((idx, ip))
                                .and_modify(|cur| {
                                    if exp > *cur {
                                        *cur = exp;
                                    }
                                })
                                .or_insert(exp);
                        }
                    }
                    for w in waiters {
                        let _ = w.send(());
                    }
                }
            })
        };

        Self {
            dedup,
            pending,
            notify,
            shutdown,
            worker,
        }
    }

    /// Pre-seed the dedup cache with elements already inserted into nftables
    /// (e.g., from `real-dns-evidence.json` warm-up).
    pub fn seed_known(&self, entries: impl IntoIterator<Item = (usize, IpAddr, u32)>) {
        let now = Instant::now();
        let mut cache = self.dedup.lock();
        for (idx, ip, ttl) in entries {
            if cache.len() >= REAL_DNS_NFT_DEDUP_CAP {
                break;
            }
            let exp = now + Duration::from_secs(u64::from(ttl));
            cache
                .entry((idx, ip))
                .and_modify(|cur| {
                    if exp > *cur {
                        *cur = exp;
                    }
                })
                .or_insert(exp);
        }
    }

    /// Clear cached element expirations after an nftables table flush/reload.
    pub fn clear_cache(&self) {
        self.dedup.lock().clear();
    }

    /// Enqueue `(rule_idx, ip, ttl)` updates for any elements not already fresh
    /// in nftables and wait (up to `REAL_DNS_NFT_WAIT_TIMEOUT`) for the
    /// serialized worker batch to commit.
    pub async fn populate(&self, rule_indices: &[usize], ips: &[(IpAddr, u32)]) {
        if rule_indices.is_empty() || ips.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut needed: Vec<((usize, IpAddr), u32)> = Vec::new();
        {
            let cache = self.dedup.lock();
            for &idx in rule_indices {
                for &(ip, ttl) in ips {
                    let fresh = cache
                        .get(&(idx, ip))
                        .map(|exp| exp.saturating_duration_since(now) > REAL_DNS_NFT_REFRESH_MARGIN)
                        .unwrap_or(false);
                    if !fresh {
                        needed.push(((idx, ip), ttl));
                    }
                }
            }
        }
        if needed.is_empty() {
            return;
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut p = self.pending.lock();
            for (key, ttl) in needed {
                p.entries
                    .entry(key)
                    .and_modify(|cur| {
                        if ttl > *cur {
                            *cur = ttl;
                        }
                    })
                    .or_insert(ttl);
            }
            p.waiters.push(tx);
        }
        self.notify.notify_one();
        let _ = timeout(REAL_DNS_NFT_WAIT_TIMEOUT, rx).await;
    }

    pub fn close(&self) {
        self.shutdown.notify_waiters();
        self.worker.abort();
    }
}

fn format_nft_element_batch(entries: &BTreeMap<(usize, IpAddr), u32>) -> String {
    let mut by_v4: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut by_v6: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for (&(idx, ip), &ttl) in entries {
        match ip {
            IpAddr::V4(a) => by_v4
                .entry(idx)
                .or_default()
                .push(format!("{a} timeout {ttl}s")),
            IpAddr::V6(a) => by_v6
                .entry(idx)
                .or_default()
                .push(format!("{a} timeout {ttl}s")),
        }
    }
    let mut batch = String::new();
    for (idx, elems) in by_v4 {
        let _ = writeln!(
            batch,
            "add element inet {LOCAL_NFT_TABLE} r{idx}4 {{ {} }}",
            elems.join(", ")
        );
    }
    for (idx, elems) in by_v6 {
        let _ = writeln!(
            batch,
            "add element inet {LOCAL_NFT_TABLE} r{idx}6 {{ {} }}",
            elems.join(", ")
        );
    }
    batch
}

/// Real-IP DNS server proxying to `DnsForwarder` and populating per-rule
/// nftables sets (`r<N>4` / `r<N>6` with TTL timeout) via a single serialized
/// [`NftElementBatcher`] BEFORE returning the DNS reply to `dnsmasq`.
pub struct SwappableRealDnsServer {
    port: u16,
    classifier: Arc<RwLock<RealIpDomainClassifier>>,
    batcher: Arc<NftElementBatcher>,
    shutdown: Arc<Notify>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl SwappableRealDnsServer {
    pub async fn start(
        initial_classifier: RealIpDomainClassifier,
        upstream_addr: SocketAddr,
        runner: Arc<dyn CommandRunner>,
        initial_warmed: Vec<(usize, IpAddr, u32)>,
    ) -> io::Result<Self> {
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let port = udp.local_addr()?.port();
        let tcp = TcpListener::bind(("127.0.0.1", port)).await?;
        let classifier = Arc::new(RwLock::new(initial_classifier));
        let batcher = Arc::new(NftElementBatcher::start(runner));
        if !initial_warmed.is_empty() {
            batcher.seed_known(initial_warmed);
        }
        let inflight = Arc::new(Semaphore::new(REAL_DNS_MAX_INFLIGHT));
        let shutdown = Arc::new(Notify::new());
        let udp = Arc::new(udp);
        let upstream = upstream_addr.to_string();

        let udp_task = {
            let udp = Arc::clone(&udp);
            let classifier = Arc::clone(&classifier);
            let batcher = Arc::clone(&batcher);
            let inflight = Arc::clone(&inflight);
            let shutdown = Arc::clone(&shutdown);
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = shutdown.notified() => break,
                        res = udp.recv_from(&mut buf) => match res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        }
                    };
                    let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() else {
                        continue;
                    };
                    let query = buf[..n].to_vec();
                    let udp = Arc::clone(&udp);
                    let classifier = Arc::clone(&classifier);
                    let batcher = Arc::clone(&batcher);
                    let upstream = upstream.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let resp =
                            forward_and_populate_nft(&classifier, &upstream, &batcher, &query)
                                .await;
                        if !resp.is_empty() {
                            let _ = udp.send_to(&resp, peer).await;
                        }
                    });
                }
            })
        };

        let tcp_task = {
            let classifier = Arc::clone(&classifier);
            let batcher = Arc::clone(&batcher);
            let inflight = Arc::clone(&inflight);
            let shutdown = Arc::clone(&shutdown);
            tokio::spawn(async move {
                loop {
                    let (stream, _) = tokio::select! {
                        _ = shutdown.notified() => break,
                        res = tcp.accept() => match res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        }
                    };
                    let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() else {
                        continue;
                    };
                    let classifier = Arc::clone(&classifier);
                    let batcher = Arc::clone(&batcher);
                    let upstream = upstream.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        serve_real_dns_tcp(stream, classifier, upstream, batcher).await;
                    });
                }
            })
        };

        Ok(Self {
            port,
            classifier,
            batcher,
            shutdown,
            udp_task,
            tcp_task,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn swap_classifier(&self, next: RealIpDomainClassifier) {
        *self.classifier.write() = next;
        self.batcher.clear_cache();
    }

    pub async fn close(self) {
        self.shutdown.notify_waiters();
        self.udp_task.abort();
        self.tcp_task.abort();
        self.batcher.close();
    }
}

async fn serve_real_dns_tcp(
    mut stream: TcpStream,
    classifier: Arc<RwLock<RealIpDomainClassifier>>,
    upstream: String,
    batcher: Arc<NftElementBatcher>,
) {
    loop {
        let Ok(Ok(query)) = timeout(Duration::from_secs(5), read_tcp_message(&mut stream)).await
        else {
            return;
        };
        let resp = forward_and_populate_nft(&classifier, &upstream, &batcher, &query).await;
        if resp.is_empty() || write_tcp_message(&mut stream, &resp).await.is_err() {
            return;
        }
    }
}

fn decode_dns_qname(msg: &[u8]) -> Option<(String, usize)> {
    if msg.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut off = 12usize;
    let mut labels = Vec::new();
    while off < msg.len() {
        let len = msg[off] as usize;
        if len == 0 {
            off += 1;
            break;
        }
        if (len & 0xc0) != 0 || off + 1 + len > msg.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&msg[off + 1..off + 1 + len]).to_ascii_lowercase());
        off += 1 + len;
    }
    if off + 4 > msg.len() {
        return None;
    }
    Some((labels.join("."), off + 4))
}

fn skip_dns_name_wire(buf: &[u8], mut off: usize) -> Option<usize> {
    let mut jumps = 0u8;
    while off < buf.len() {
        let b = buf[off];
        if b == 0 {
            return Some(off + 1);
        }
        if (b & 0xc0) == 0xc0 {
            if off + 1 >= buf.len() {
                return None;
            }
            return Some(off + 2);
        }
        off += 1 + (b as usize);
        jumps = jumps.saturating_add(1);
        if jumps > 128 {
            return None;
        }
    }
    None
}

fn parse_dns_answer_ips(resp: &[u8]) -> (Option<String>, Vec<(std::net::IpAddr, u32)>) {
    let Some((qname, mut off)) = decode_dns_qname(resp) else {
        return (None, Vec::new());
    };
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000f) != 0 {
        return (Some(qname), Vec::new());
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    for _ in 1..qdcount {
        let Some(next) = skip_dns_name_wire(resp, off) else {
            return (Some(qname), Vec::new());
        };
        if next + 4 > resp.len() {
            return (Some(qname), Vec::new());
        }
        off = next + 4;
    }
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut ips = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name_wire(resp, off) else {
            break;
        };
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rclass = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
        let ttl = u32::from_be_bytes([
            resp[next + 4],
            resp[next + 5],
            resp[next + 6],
            resp[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > resp.len() {
            break;
        }
        let clamped_ttl = ttl.clamp(60, 86_400);
        if rclass == 1 && rtype == 1 && rdlen == 4 {
            let ip = std::net::Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            );
            ips.push((std::net::IpAddr::V4(ip), clamped_ttl));
        } else if rclass == 1 && rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&resp[rdata_start..rdata_end]);
            ips.push((
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                clamped_ttl,
            ));
        }
        off = rdata_end;
    }
    (Some(qname), ips)
}

async fn forward_and_populate_nft(
    classifier: &Arc<RwLock<RealIpDomainClassifier>>,
    upstream: &str,
    batcher: &NftElementBatcher,
    query: &[u8],
) -> Vec<u8> {
    let resp = forward_to_upstream(upstream, query).await;
    if resp.is_empty() {
        return resp;
    }
    let (Some(qname), ips) = parse_dns_answer_ips(&resp) else {
        return resp;
    };
    if ips.is_empty() {
        return resp;
    }
    let rule_indices = classifier.read().match_rule_indices(&qname);
    if rule_indices.is_empty() {
        return resp;
    }
    batcher.populate(&rule_indices, &ips).await;
    resp
}

async fn warm_real_dns_evidence_into_nft(
    classifier: &RealIpDomainClassifier,
    runner: &Arc<dyn CommandRunner>,
) -> Vec<(usize, IpAddr, u32)> {
    let Ok(raw) = std::fs::read("/etc/tamizdat/real-dns-evidence.json") else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    let Some(queries) = val.get("queries").and_then(|q| q.as_array()) else {
        return Vec::new();
    };
    let mut entries: BTreeMap<(usize, IpAddr), u32> = BTreeMap::new();
    for q in queries {
        let Some(name) = q.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let indices = classifier.match_rule_indices(name);
        if indices.is_empty() {
            continue;
        }
        let Some(addrs) = q.get("addresses").and_then(|a| a.as_array()) else {
            continue;
        };
        for a in addrs {
            let Some(addr_s) = a.get("address").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(ip) = addr_s.parse::<IpAddr>() else {
                continue;
            };
            for &idx in &indices {
                entries.insert((idx, ip), 300);
            }
        }
    }
    let batch = format_nft_element_batch(&entries);
    if batch.is_empty() {
        return Vec::new();
    }
    let count = entries.len();
    if let Err(e) = runner.run(Some(batch.as_bytes()), "nft", &["-f", "-"]).await {
        tracing::warn!("real-dns evidence warm-up failed: {e}");
        Vec::new()
    } else {
        tracing::info!("local TUN real-IP DNS warmed {count} element(s) from evidence");
        entries
            .into_iter()
            .map(|((idx, ip), ttl)| (idx, ip, ttl))
            .collect()
    }
}

/// Optional callback hook invoked when real-IP ChinaDNS domain groups change
/// during hot `apply_policy` (injectable for atomic rollback testing).
pub type ChinaDnsUpdateHook = Arc<dyn Fn(&IngressPolicy) -> Result<(), String> + Send + Sync>;

/// Selective Linux route & nftables controller with atomic hot-reload and rollback.
pub struct SelectiveRouteController {
    cfg: LocalTunConfig,
    runner: Arc<dyn CommandRunner>,
    manage_dnsmasq: bool,
    state: Mutex<SelectiveState>,
    dns_degraded: AtomicBool,
    china_dns_update_hook: Option<ChinaDnsUpdateHook>,
}

struct SelectiveState {
    policy: IngressPolicy,
    ifaces: Vec<String>,
    forwarder: Option<DnsForwarder>,
    fake_dns: Option<SwappableFakeDnsServer>,
    real_dns: Option<SwappableRealDnsServer>,
}

impl SelectiveRouteController {
    pub fn new(cfg: LocalTunConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self::new_with_host_dns(cfg, runner, false)
    }

    pub fn new_with_host_dns(
        cfg: LocalTunConfig,
        runner: Arc<dyn CommandRunner>,
        manage_dnsmasq: bool,
    ) -> Self {
        let primary = if cfg.interface.is_empty() {
            vec!["br-lan".to_string()]
        } else {
            vec![cfg.interface.clone()]
        };
        Self {
            cfg,
            runner,
            manage_dnsmasq,
            state: Mutex::new(SelectiveState {
                policy: IngressPolicy::default(),
                ifaces: primary,
                forwarder: None,
                fake_dns: None,
                real_dns: None,
            }),
            dns_degraded: AtomicBool::new(false),
            china_dns_update_hook: None,
        }
    }

    pub fn with_china_dns_update_hook(mut self, hook: ChinaDnsUpdateHook) -> Self {
        self.china_dns_update_hook = Some(hook);
        self
    }

    pub fn dns_degraded(&self) -> bool {
        self.dns_degraded.load(Ordering::Relaxed)
    }

    pub fn fake_dns_port(&self) -> Option<u16> {
        self.state.lock().fake_dns.as_ref().map(|s| s.port())
    }

    pub fn policy_snapshot(&self) -> (IngressPolicy, Vec<String>) {
        let st = self.state.lock();
        (st.policy.clone(), st.ifaces.clone())
    }

    async fn run_ignore_not_found(
        &self,
        stdin: Option<&[u8]>,
        program: &str,
        args: &[&str],
    ) -> Result<(), String> {
        match self.runner.run(stdin, program, args).await {
            Ok(_) => Ok(()),
            Err(e) if is_command_not_found(&e) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Bring up TUN IP/MTU, ip-rule/route table 157, staged nft table, fake-IP
    /// DNS plane (if enabled), and activate prerouting hooks.
    pub async fn setup(&self) -> Result<(), String> {
        self.runner
            .run(
                None,
                "ip",
                &[
                    "addr",
                    "replace",
                    &self.cfg.tun_address,
                    "dev",
                    &self.cfg.tun_name,
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
        let mtu_str = self.cfg.mtu.to_string();
        self.runner
            .run(
                None,
                "ip",
                &[
                    "link",
                    "set",
                    "dev",
                    &self.cfg.tun_name,
                    "mtu",
                    &mtu_str,
                    "up",
                ],
            )
            .await
            .map_err(|e| e.to_string())?;

        if !self.cfg.auto_route {
            return Ok(());
        }

        let policy = build_ingress_policy(self.cfg.policy.as_deref(), &self.cfg.user_name)?;
        if !self.cfg.fake_ip {
            enforce_china_dns_group_limit(&policy)?;
        }
        let ifaces = if self.manage_dnsmasq {
            local_source_interfaces(&self.cfg.interface)
        } else {
            vec![self.cfg.interface.clone()]
        };

        self.runner
            .run(
                None,
                "ip",
                &[
                    "route",
                    "replace",
                    "table",
                    LOCAL_TABLE_ID,
                    "default",
                    "dev",
                    &self.cfg.tun_name,
                ],
            )
            .await
            .map_err(|e| e.to_string())?;

        let _ = self
            .runner
            .run(
                None,
                "ip",
                &[
                    "-6",
                    "rule",
                    "del",
                    "priority",
                    LOCAL_PRIORITY,
                    "fwmark",
                    LOCAL_RULE_MARK,
                    "lookup",
                    LOCAL_TABLE_ID,
                ],
            )
            .await;
        let _ = self
            .runner
            .run(
                None,
                "ip",
                &[
                    "rule",
                    "del",
                    "priority",
                    LOCAL_PRIORITY,
                    "fwmark",
                    LOCAL_RULE_MARK,
                    "lookup",
                    LOCAL_TABLE_ID,
                ],
            )
            .await;

        if let Err(e) = self
            .runner
            .run(
                None,
                "ip",
                &[
                    "rule",
                    "add",
                    "priority",
                    LOCAL_PRIORITY,
                    "fwmark",
                    LOCAL_RULE_MARK,
                    "lookup",
                    LOCAL_TABLE_ID,
                ],
            )
            .await
        {
            let _ = self.cleanup().await;
            return Err(e.to_string());
        }

        if self.cfg.fake_ip {
            if let Some(table) = self.cfg.fake_table.clone() {
                let fwd = DnsForwarder::start(self.cfg.dns_fallback_servers.clone())
                    .await
                    .map_err(|e| format!("start local DNS forwarder: {e}"))?;
                let matcher = PolicyDomainMatcher::from_policy_with_bypass(
                    &policy,
                    &self.cfg.fake_ip_bypass_domains,
                );
                let fake_dns = match SwappableFakeDnsServer::start(table, matcher, fwd.addr()).await
                {
                    Ok(s) => s,
                    Err(e) => {
                        fwd.close().await;
                        let _ = self.cleanup().await;
                        return Err(format!("start fake-IP DNS server: {e}"));
                    }
                };
                let fake_port = fake_dns.port();
                let fwd_port = fwd.addr().port();
                {
                    let mut st = self.state.lock();
                    st.forwarder = Some(fwd);
                    st.fake_dns = Some(fake_dns);
                }
                if self.manage_dnsmasq {
                    if let Err(e) = self.install_dnsmasq_frontend(fake_port).await {
                        let _ = self.cleanup().await;
                        return Err(format!("configure dnsmasq frontend: {e}"));
                    }
                }
                tracing::info!(
                    "local TUN fake plane: responder :{fake_port} -> forwarder :{fwd_port}"
                );
            }
        }

        let _ = self
            .runner
            .run(None, "nft", &["delete", "table", "inet", LOCAL_NFT_TABLE])
            .await;

        let active_nft = render_selective_nft_config_fresh_active(&self.cfg, &policy, &ifaces);
        if let Err(e) = self
            .runner
            .run(Some(active_nft.as_bytes()), "nft", &["-f", "-"])
            .await
        {
            let _ = self.cleanup().await;
            return Err(e.to_string());
        }

        if !self.cfg.fake_ip && policy.dynamic_groups > 0 && self.manage_dnsmasq {
            let fwd = DnsForwarder::start(self.cfg.dns_fallback_servers.clone())
                .await
                .map_err(|e| format!("start real-IP DNS forwarder: {e}"))?;
            let classifier = RealIpDomainClassifier::from_policy(&policy);
            let warmed = warm_real_dns_evidence_into_nft(&classifier, &self.runner).await;
            let real_dns = match SwappableRealDnsServer::start(
                classifier,
                fwd.addr(),
                Arc::clone(&self.runner),
                warmed,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    fwd.close().await;
                    let _ = self.cleanup().await;
                    return Err(format!("start real-IP DNS responder: {e}"));
                }
            };
            let real_port = real_dns.port();
            let fwd_port = fwd.addr().port();
            {
                let mut st = self.state.lock();
                st.forwarder = Some(fwd);
                st.real_dns = Some(real_dns);
            }
            if let Err(e) = self.install_dnsmasq_frontend(real_port).await {
                let _ = self.cleanup().await;
                return Err(format!("configure dnsmasq frontend (real-IP): {e}"));
            }
            tracing::info!(
                "local TUN real-IP DNS plane: responder :{real_port} -> forwarder :{fwd_port}"
            );
        }

        let mut st = self.state.lock();
        st.policy = policy;
        st.ifaces = ifaces;
        Ok(())
    }

    async fn install_dnsmasq_frontend(&self, port: u16) -> Result<(), String> {
        let saved = read_dnsmasq_state()?;
        let mut snapshot = if let Some(s) = saved {
            s
        } else {
            let servers_raw = self
                .runner
                .run(None, "uci", &["-q", "get", "dhcp.@dnsmasq[0].server"])
                .await
                .unwrap_or_default();
            let strict_res = self
                .runner
                .run(None, "uci", &["-q", "get", "dhcp.@dnsmasq[0].strictorder"])
                .await;
            DnsmasqSnapshot {
                servers: servers_raw
                    .split_whitespace()
                    .map(str::to_string)
                    .collect(),
                strict_order: strict_res.as_deref().unwrap_or("").trim().to_string(),
                strict_order_set: strict_res.is_ok(),
                managed_servers: Vec::new(),
            }
        };
        snapshot = clean_dnsmasq_snapshot(snapshot);
        let managed = format!("127.0.0.1#{port}");
        snapshot.managed_servers = vec![managed.clone()];
        let state_bytes =
            serde_json::to_vec(&snapshot).map_err(|e| format!("marshal dnsmasq state: {e}"))?;
        std::fs::create_dir_all("/etc/tamizdat")
            .map_err(|e| format!("create /etc/tamizdat: {e}"))?;
        let tmp = format!("{LOCAL_DNS_STATE}.tmp");
        std::fs::write(&tmp, &state_bytes).map_err(|e| format!("write {tmp}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, LOCAL_DNS_STATE)
            .map_err(|e| format!("rename dnsmasq state: {e}"))?;
        let _ = std::fs::remove_file(LEGACY_LOCAL_DNS_STATE);

        let _ = self
            .runner
            .run(None, "uci", &["-q", "delete", "dhcp.@dnsmasq[0].server"])
            .await;
        let server_arg = format!("dhcp.@dnsmasq[0].server={managed}");
        self.runner
            .run(None, "uci", &["add_list", &server_arg])
            .await
            .map_err(|e| e.to_string())?;
        self.runner
            .run(None, "uci", &["set", "dhcp.@dnsmasq[0].strictorder=1"])
            .await
            .map_err(|e| e.to_string())?;
        self.runner
            .run(None, "uci", &["commit", "dhcp"])
            .await
            .map_err(|e| e.to_string())?;
        self.runner
            .run(None, "/etc/init.d/dnsmasq", &["restart"])
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn restore_dnsmasq_frontend(&self) -> Result<(), String> {
        let Some(saved) = read_dnsmasq_state()? else {
            return Ok(());
        };
        let snapshot = clean_dnsmasq_snapshot(saved);
        let _ = self
            .runner
            .run(None, "uci", &["-q", "delete", "dhcp.@dnsmasq[0].server"])
            .await;
        let mut errs = Vec::new();
        for server in unique_strings(&snapshot.servers) {
            let arg = format!("dhcp.@dnsmasq[0].server={server}");
            if let Err(e) = self.runner.run(None, "uci", &["add_list", &arg]).await {
                errs.push(e.to_string());
            }
        }
        if snapshot.strict_order_set {
            let arg = format!("dhcp.@dnsmasq[0].strictorder={}", snapshot.strict_order);
            if let Err(e) = self.runner.run(None, "uci", &["set", &arg]).await {
                errs.push(e.to_string());
            }
        } else {
            let _ = self
                .runner
                .run(None, "uci", &["-q", "delete", "dhcp.@dnsmasq[0].strictorder"])
                .await;
        }
        if let Err(e) = self.runner.run(None, "uci", &["commit", "dhcp"]).await {
            errs.push(e.to_string());
        }
        if let Err(e) = self
            .runner
            .run(None, "/etc/init.d/dnsmasq", &["restart"])
            .await
        {
            errs.push(e.to_string());
        }
        if !errs.is_empty() {
            return Err(errs.join("; "));
        }
        let _ = std::fs::remove_file(LOCAL_DNS_STATE);
        let _ = std::fs::remove_file(LEGACY_LOCAL_DNS_STATE);
        Ok(())
    }

    /// Install the fail-closed killswitch nft table (or clean up if FailClosed=false).
    pub async fn enter_fail_closed(&self) -> Result<(), String> {
        if !self.cfg.fail_closed {
            return self.cleanup().await;
        }
        let (policy, ifaces) = self.policy_snapshot();
        let staged = render_selective_nft_config(&self.cfg, &policy, &ifaces);
        let _ = self
            .runner
            .run(None, "nft", &["delete", "table", "inet", LOCAL_NFT_TABLE])
            .await;
        self.runner
            .run(Some(staged.as_bytes()), "nft", &["-f", "-"])
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Fail-open teardown: delete nft table first, then ip rule and route table 157,
    /// then stop local DNS forwarder & fake-IP responder.
    pub async fn cleanup(&self) -> Result<(), String> {
        let mut errs = Vec::new();
        if let Err(e) = self
            .run_ignore_not_found(None, "nft", &["delete", "table", "inet", LOCAL_NFT_TABLE])
            .await
        {
            errs.push(e);
        }
        if let Err(e) = self
            .run_ignore_not_found(
                None,
                "ip",
                &[
                    "rule",
                    "del",
                    "priority",
                    LOCAL_PRIORITY,
                    "fwmark",
                    LOCAL_RULE_MARK,
                    "lookup",
                    LOCAL_TABLE_ID,
                ],
            )
            .await
        {
            errs.push(e);
        }
        if let Err(e) = self
            .run_ignore_not_found(None, "ip", &["route", "flush", "table", LOCAL_TABLE_ID])
            .await
        {
            errs.push(e);
        }

        if self.manage_dnsmasq {
            if let Err(e) = self.restore_dnsmasq_frontend().await {
                errs.push(e);
            }
        }

        let (fwd, fake_dns, real_dns) = {
            let mut st = self.state.lock();
            (st.forwarder.take(), st.fake_dns.take(), st.real_dns.take())
        };
        if let Some(f) = fake_dns {
            f.close().await;
        }
        if let Some(r) = real_dns {
            r.close().await;
        }
        if let Some(f) = fwd {
            f.close().await;
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    /// Zero-downtime hot policy apply matching Go `selectiveRouteController.ApplyPolicy`:
    /// 1. Validate candidate policy and compute DNS plan diff.
    /// 2. Dry-run `nft -c -f -` via stdin BEFORE mutating kernel state.
    /// 3. Commit atomic `nft -f -` batch (flush + rebuild + active hooks).
    /// 4. Swap fake-IP DNS matcher atomically.
    /// 5. If real-IP DNS plan changed, apply ChinaDNS update; on failure, roll back
    ///    `nft` + matcher atomically (and enter fail-closed if rollback itself fails).
    pub async fn apply_policy(&self, new_policy: IngressPolicy) -> Result<(), String> {
        if new_policy.rules.is_empty() && !fallback_uses_tunnel(self.cfg.effective_fallback_tag()) {
            return Err("new policy has no applicable routing rules".to_string());
        }
        let (old_policy, old_ifaces) = self.policy_snapshot();
        let old_fp = dns_plan_fingerprint(&old_policy);
        let new_fp = dns_plan_fingerprint(&new_policy);
        let dns_plan_changed = old_fp != new_fp;

        if self.cfg.fake_ip && new_policy.dynamic_groups > 0 && self.fake_dns_port().is_none() {
            return Err(
                "hot-reload rejected: fake-ip responder not running; adding domain rules requires full Reconcile"
                    .to_string(),
            );
        }

        let new_ifaces = old_ifaces.clone();
        let new_matcher = PolicyDomainMatcher::from_policy_with_bypass(
            &new_policy,
            &self.cfg.fake_ip_bypass_domains,
        );
        let old_matcher = PolicyDomainMatcher::from_policy_with_bypass(
            &old_policy,
            &self.cfg.fake_ip_bypass_domains,
        );

        let new_config = render_selective_nft_config_active(&self.cfg, &new_policy, &new_ifaces);
        let old_config = render_selective_nft_config_active(&self.cfg, &old_policy, &old_ifaces);

        // Phase 0: dry-run validation via stdin.
        self.runner
            .run(Some(new_config.as_bytes()), "nft", &["-c", "-f", "-"])
            .await
            .map_err(|e| format!("nft dry-run failed (old policy preserved): {e}"))?;

        // Phase 1: atomic nft apply.
        self.runner
            .run(Some(new_config.as_bytes()), "nft", &["-f", "-"])
            .await
            .map_err(|e| format!("nft apply failed (old policy preserved): {e}"))?;

        // Phase 2: swap fake-IP / real-IP DNS matchers atomically.
        {
            let st = self.state.lock();
            if let Some(fake_dns) = st.fake_dns.as_ref() {
                fake_dns.swap_matcher(new_matcher);
            }
            if let Some(real_dns) = st.real_dns.as_ref() {
                real_dns.swap_classifier(RealIpDomainClassifier::from_policy(&new_policy));
            }
        }

        // Phase 3: real-IP ChinaDNS update with atomic rollback on failure.
        if dns_plan_changed && !self.cfg.fake_ip {
            if let Some(hook) = &self.china_dns_update_hook {
                if let Err(dns_err) = hook(&new_policy) {
                    match self.rollback_policy_apply(&old_config, old_matcher).await {
                        Ok(()) => {
                            if dns_err.contains("rollback failed") {
                                return Err(format!(
                                    "ChinaDNS hot update failed and DNS rollback failed (DNS degraded); nft/matcher restored, run full Reconcile: {dns_err}"
                                ));
                            }
                            return Err(format!(
                                "ChinaDNS hot update failed; fully rolled back to previous policy (DNS restored): {dns_err}"
                            ));
                        }
                        Err(rb_err) => {
                            let enter_res = self.enter_fail_closed().await;
                            let rec_desc = if !self.cfg.fail_closed {
                                "fail-closed recovery = Cleanup (FailClosed disabled for this generation; traffic direct)".to_string()
                            } else if enter_res.is_ok() {
                                "fail-closed entered: marked traffic drops until full Reconcile"
                                    .to_string()
                            } else {
                                format!(
                                    "fail-closed entry failed: {}",
                                    enter_res.err().unwrap_or_default()
                                )
                            };
                            return Err(format!(
                                "ChinaDNS hot update failed and rollback failed ({rb_err}); {rec_desc}; run full Reconcile: {dns_err}"
                            ));
                        }
                    }
                }
            }
        }

        let mut st = self.state.lock();
        st.policy = new_policy;
        st.ifaces = new_ifaces;
        Ok(())
    }

    async fn rollback_policy_apply(
        &self,
        old_config: &str,
        old_matcher: PolicyDomainMatcher,
    ) -> Result<(), String> {
        self.runner
            .run(Some(old_config.as_bytes()), "nft", &["-f", "-"])
            .await
            .map_err(|e| format!("nft rollback failed: {e}"))?;
        let st = self.state.lock();
        if let Some(fake_dns) = st.fake_dns.as_ref() {
            fake_dns.swap_matcher(old_matcher);
        }
        Ok(())
    }
}
