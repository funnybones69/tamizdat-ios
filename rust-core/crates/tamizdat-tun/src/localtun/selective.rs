//! Linux selective nftables/ip-rule dataplane controller, atomic hot-reload +
//! rollback, fail-closed killswitch, and fake-IP DNS server integration.
//!
//! 1:1 port of Go `internal/localtun/route_linux.go` and `selective_linux.go`.
//! Kept cross-platform via [`CommandRunner`] so nftables script generation,
//! dry-run/apply/rollback, and fake-IP matcher swap are unit-tested on all OSes.

use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::{Mutex, RwLock};
use tamizdat_fakeip::{answer_query, Table as FakeIpTable};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::dns_forwarder::{read_tcp_message, write_tcp_message, DnsForwarder};
use super::dnsplan::dns_plan_fingerprint;
use super::fakeip_match::PolicyDomainMatcher;
use super::manager::LocalTunConfig;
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
        let output = timeout(Duration::from_secs(3), child.wait_with_output())
            .await
            .map_err(|_| CommandError {
                command: cmd_str.clone(),
                output: "command timed out after 3s".to_string(),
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
                "  set r{}4 {{ type ipv4_addr; flags interval; }}",
                rule.index
            );
            let _ = writeln!(
                b,
                "  set r{}6 {{ type ipv6_addr; flags interval; }}",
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

/// Optional callback hook invoked when real-IP ChinaDNS domain groups change
/// during hot `apply_policy` (injectable for atomic rollback testing).
pub type ChinaDnsUpdateHook = Arc<dyn Fn(&IngressPolicy) -> Result<(), String> + Send + Sync>;

/// Selective Linux route & nftables controller with atomic hot-reload and rollback.
pub struct SelectiveRouteController {
    cfg: LocalTunConfig,
    runner: Arc<dyn CommandRunner>,
    state: Mutex<SelectiveState>,
    dns_degraded: AtomicBool,
    china_dns_update_hook: Option<ChinaDnsUpdateHook>,
}

struct SelectiveState {
    policy: IngressPolicy,
    ifaces: Vec<String>,
    forwarder: Option<DnsForwarder>,
    fake_dns: Option<SwappableFakeDnsServer>,
}

impl SelectiveRouteController {
    pub fn new(cfg: LocalTunConfig, runner: Arc<dyn CommandRunner>) -> Self {
        let primary = if cfg.interface.is_empty() {
            vec!["br-lan".to_string()]
        } else {
            vec![cfg.interface.clone()]
        };
        Self {
            cfg,
            runner,
            state: Mutex::new(SelectiveState {
                policy: IngressPolicy::default(),
                ifaces: primary,
                forwarder: None,
                fake_dns: None,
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
        let ifaces = vec![self.cfg.interface.clone()];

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

        let _ = self
            .runner
            .run(None, "nft", &["delete", "table", "inet", LOCAL_NFT_TABLE])
            .await;

        let active_nft = render_selective_nft_config_active(&self.cfg, &policy, &ifaces);
        if let Err(e) = self
            .runner
            .run(Some(active_nft.as_bytes()), "nft", &["-f", "-"])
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
                let fake_dns = SwappableFakeDnsServer::start(table, matcher, fwd.addr())
                    .await
                    .map_err(|e| format!("start fake-IP DNS server: {e}"))?;
                let mut st = self.state.lock();
                st.forwarder = Some(fwd);
                st.fake_dns = Some(fake_dns);
            }
        }

        let mut st = self.state.lock();
        st.policy = policy;
        st.ifaces = ifaces;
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

        let (fwd, fake_dns) = {
            let mut st = self.state.lock();
            (st.forwarder.take(), st.fake_dns.take())
        };
        if let Some(f) = fake_dns {
            f.close().await;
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

        // Phase 2: swap fake-IP DNS matcher atomically.
        {
            let st = self.state.lock();
            if let Some(fake_dns) = st.fake_dns.as_ref() {
                fake_dns.swap_matcher(new_matcher);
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
