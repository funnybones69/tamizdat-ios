//! OS-level IPv4 route table management (Windows auto-route + RFC1918 local
//! LAN bypass + cross-platform no-op/stub for non-Windows).
//!
//! Direct Rust port of Go `internal/routing/{windows.go,local_bypass.go,other.go}`.

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

/// One IPv4 route prefix installed for local LAN bypass.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ipv4RoutePrefix {
    pub destination: &'static str,
    pub mask: &'static str,
    pub cidr: &'static str,
}

/// Default RFC1918 private networks kept off the TUN interface in default-route mode.
pub const DEFAULT_LOCAL_IPV4_BYPASS_PREFIXES: &[Ipv4RoutePrefix] = &[
    Ipv4RoutePrefix {
        destination: "10.0.0.0",
        mask: "255.0.0.0",
        cidr: "10.0.0.0/8",
    },
    Ipv4RoutePrefix {
        destination: "172.16.0.0",
        mask: "255.240.0.0",
        cidr: "172.16.0.0/12",
    },
    Ipv4RoutePrefix {
        destination: "192.168.0.0",
        mask: "255.255.0.0",
        cidr: "192.168.0.0/16",
    },
];

/// Returns a fresh copy of the RFC1918 local LAN bypass prefixes.
pub fn local_ipv4_bypass_prefixes() -> Vec<Ipv4RoutePrefix> {
    DEFAULT_LOCAL_IPV4_BYPASS_PREFIXES.to_vec()
}

/// Convert CIDR prefix length (`0..=32`) to dotted IPv4 netmask (`24` -> `"255.255.255.0"`).
pub fn prefix_to_mask(prefix: u8) -> String {
    let p = if prefix > 32 { 24 } else { prefix };
    let mask: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
    Ipv4Addr::from(mask).to_string()
}

/// Pick the on-link gateway IP for a TUN interface (`10.255.0.2` -> `10.255.0.1`).
pub fn next_hop_from_tun_ip(tun_ip: &str) -> String {
    let Ok(ip) = tun_ip.trim().parse::<Ipv4Addr>() else {
        return tun_ip.to_string();
    };
    let [a, b, c, _] = ip.octets();
    Ipv4Addr::new(a, b, c, 1).to_string()
}

/// Strip `:port` from `host:port` (preserving bare hostnames and bracketed IPv6).
pub fn strip_port(host_or_addr: &str) -> &str {
    if let Some(rest) = host_or_addr.strip_prefix('[') {
        if let Some((ip6, _)) = rest.split_once("]:") {
            return ip6;
        }
        return host_or_addr;
    }
    if let Some((host, port)) = host_or_addr.rsplit_once(':') {
        if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
            return host;
        }
    }
    host_or_addr
}

/// Parsed default IPv4 route entry from `route print -4` or PowerShell `Get-NetRoute`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRouteSnapshot {
    pub gateway: String,
    pub iface_alias: String,
    pub metric: String,
}

/// Parse `Format-List` output from PowerShell `Get-NetRoute`.
pub fn parse_powershell_default_route(output: &str) -> Option<DefaultRouteSnapshot> {
    let gw = extract_format_list(output, "NextHop");
    let alias = extract_format_list(output, "InterfaceAlias");
    let metric = extract_format_list(output, "RouteMetric");
    if gw.is_empty() || gw == "0.0.0.0" || alias.is_empty() {
        return None;
    }
    Some(DefaultRouteSnapshot {
        gateway: gw,
        iface_alias: alias,
        metric,
    })
}

fn extract_format_list(output: &str, key: &str) -> String {
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line
            .strip_prefix(key)
            .map(str::trim_start)
            .and_then(|s| s.strip_prefix(':'))
        {
            return rest.trim().to_string();
        }
    }
    String::new()
}

/// Parse `route print -4 0.0.0.0` output and return the first concrete gateway.
pub fn parse_route_print_default_gateway(output: &str) -> Option<DefaultRouteSnapshot> {
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        if fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
            let gw = fields[2];
            if gw == "On-link" || gw == "0.0.0.0" {
                continue;
            }
            if fields[4].chars().all(|c| c.is_ascii_digit()) {
                return Some(DefaultRouteSnapshot {
                    gateway: gw.to_string(),
                    iface_alias: String::new(),
                    metric: fields[4].to_string(),
                });
            }
        }
    }
    None
}

/// Check whether `route print -4` output contains `(destination, mask, gateway)`.
pub fn route_print_contains_prefix(
    output: &str,
    destination: &str,
    mask: &str,
    gateway: &str,
) -> bool {
    output.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() >= 5 && fields[0] == destination && fields[1] == mask && fields[2] == gateway
    })
}

/// Extract leftover TUN routes (`0.0.0.0/0` or `/32` via `tun_gateway`) from
/// `route print -4` output for orphan cleanup.
pub fn find_orphan_tun_routes(
    route_print_output: &str,
    tun_gateway: &str,
    tun_ip: &str,
) -> Vec<(String, String, String)> {
    if tun_gateway.is_empty() || tun_ip.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for line in route_print_output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        if !line.contains(tun_gateway) && !line.contains(tun_ip) {
            continue;
        }
        let (dest, mask, gw) = (fields[0], fields[1], fields[2]);
        if gw == "On-link" {
            continue;
        }
        let is_default = dest == "0.0.0.0" && mask == "0.0.0.0" && gw == tun_gateway;
        let is_32 = mask == "255.255.255.255" && gw == tun_gateway;
        if is_default || is_32 {
            found.push((dest.to_string(), mask.to_string(), gw.to_string()));
        }
    }
    found
}

/// Parameters for [`configure_auto_routing`].
#[derive(Debug, Clone)]
pub struct AutoRouteConfig {
    pub server_host: String,
    pub tun_alias: String,
    pub tun_ip: String,
    pub tun_prefix: u8,
    pub selective_hosts: Vec<String>,
    pub bypass_hosts: Vec<String>,
    pub selective_refresh: Duration,
}

// ============================================================================
// Windows implementation (`internal/routing/windows.go`)
// ============================================================================

#[cfg(windows)]
mod platform {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, ToSocketAddrs};
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Instant;

    use parking_lot::Mutex;
    use tracing::{info, warn};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    struct RoutingState {
        server_ip: String,
        orig_gateway: String,
        orig_metric: String,
        tun_alias: String,
        tun_ip: String,
        tun_gateway: String,
        tun_iface_idx: u32,
        added_host_route: bool,
        assigned_tun_ip: bool,
        added_default_route: bool,
        selective_hosts: Vec<String>,
        selective_routes: HashSet<String>,
        bypass_hosts: Vec<String>,
        bypass_routes: HashSet<String>,
        server_ips: HashSet<String>,
        local_bypass_routes: Vec<Ipv4RoutePrefix>,
        cleaned: bool,
    }

    /// RAII handle that undoes installed Windows routes when dropped or when
    /// [`cleanup`](Self::cleanup) is called explicitly.
    pub struct RouteGuard {
        state: Arc<Mutex<RoutingState>>,
        stop: Arc<AtomicBool>,
        refresh_thread: Mutex<Option<thread::JoinHandle<()>>>,
    }

    impl RouteGuard {
        pub fn cleanup(&self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.refresh_thread.lock().take() {
                let _ = handle.join();
            }
            cleanup_state(&self.state);
        }
    }

    impl Drop for RouteGuard {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    pub fn configure_auto_routing(cfg: &AutoRouteConfig) -> io::Result<RouteGuard> {
        let tun_gateway = next_hop_from_tun_ip(&cfg.tun_ip);
        cleanup_orphan_tun_routes(&tun_gateway, &cfg.tun_ip);

        let server_ip = resolve_ipv4(&cfg.server_host)?;
        let mut server_ips = HashSet::new();
        server_ips.insert(server_ip.clone());
        let host_only = strip_port(&cfg.server_host);
        if host_only.parse::<IpAddr>().is_err() {
            if let Ok(all) = resolve_all_ipv4(host_only) {
                for ip in all {
                    server_ips.insert(ip);
                }
            }
        }

        let snap = snapshot_default_route()?;
        if snap.gateway.is_empty() || snap.gateway == "0.0.0.0" {
            return Err(io::Error::other(format!(
                "no usable default gateway found (got {:?})",
                snap.gateway
            )));
        }

        info!(
            "auto-route: snapshot default gateway {} on interface {:?} metric={}",
            snap.gateway, snap.iface_alias, snap.metric
        );

        let state = Arc::new(Mutex::new(RoutingState {
            server_ip: server_ip.clone(),
            orig_gateway: snap.gateway.clone(),
            orig_metric: snap.metric,
            tun_alias: cfg.tun_alias.clone(),
            tun_ip: cfg.tun_ip.clone(),
            tun_gateway: tun_gateway.clone(),
            tun_iface_idx: 0,
            added_host_route: false,
            assigned_tun_ip: false,
            added_default_route: false,
            selective_hosts: cfg.selective_hosts.clone(),
            selective_routes: HashSet::new(),
            bypass_hosts: cfg.bypass_hosts.clone(),
            bypass_routes: HashSet::new(),
            server_ips,
            local_bypass_routes: Vec::new(),
            cleaned: false,
        }));

        // Pin /32 host route for server IP through physical gateway.
        if !host_route_exists(&server_ip, &snap.gateway) {
            let (out, status) = run_cmd(
                "route.exe",
                &[
                    "ADD",
                    &server_ip,
                    "MASK",
                    "255.255.255.255",
                    &snap.gateway,
                    "METRIC",
                    "1",
                ],
            )?;
            if !status {
                return Err(io::Error::other(format!(
                    "add host-route {server_ip} via {}: {out}",
                    snap.gateway
                )));
            }
            state.lock().added_host_route = true;
        }

        if let Err(err) = wait_for_interface(&cfg.tun_alias, Duration::from_secs(5)) {
            cleanup_state(&state);
            return Err(err);
        }

        let mask = prefix_to_mask(cfg.tun_prefix);
        let name_arg = format!("name={}", cfg.tun_alias);
        let (out, ok) = run_cmd(
            "netsh.exe",
            &[
                "interface",
                "ipv4",
                "set",
                "address",
                &name_arg,
                "static",
                &cfg.tun_ip,
                &mask,
            ],
        )?;
        if !ok && !out.to_ascii_lowercase().contains("already exists") {
            cleanup_state(&state);
            return Err(io::Error::other(format!("assign tun IP: {out}")));
        }
        state.lock().assigned_tun_ip = true;
        info!(
            "auto-route: assigned {}/{} to {:?}",
            cfg.tun_ip, cfg.tun_prefix, cfg.tun_alias
        );

        let if_idx = match interface_index(&cfg.tun_alias) {
            Ok(i) => i,
            Err(e) => {
                cleanup_state(&state);
                return Err(e);
            }
        };
        state.lock().tun_iface_idx = if_idx;

        let stop = Arc::new(AtomicBool::new(false));
        let mut refresh_thread = None;

        if cfg.selective_hosts.is_empty() {
            // Default-route mode: install RFC1918 LAN bypasses + bypass_hosts BEFORE 0.0.0.0/0.
            if let Err(e) = install_local_bypass_routes(&state) {
                cleanup_state(&state);
                return Err(e);
            }
            if !cfg.bypass_hosts.is_empty() {
                let _ = refresh_bypass_routes(&state);
            }
            let idx_str = if_idx.to_string();
            let (out, ok) = run_cmd(
                "route.exe",
                &[
                    "ADD",
                    "0.0.0.0",
                    "MASK",
                    "0.0.0.0",
                    &tun_gateway,
                    "METRIC",
                    "1",
                    "IF",
                    &idx_str,
                ],
            )?;
            if !ok {
                cleanup_state(&state);
                return Err(io::Error::other(format!(
                    "add default route via TUN: {out}"
                )));
            }
            state.lock().added_default_route = true;
            info!(
                "auto-route: default 0.0.0.0/0 via TUN ifIndex={if_idx} gw={tun_gateway}"
            );

            if !cfg.bypass_hosts.is_empty() && !cfg.selective_refresh.is_zero() {
                let st = Arc::clone(&state);
                let stop_flag = Arc::clone(&stop);
                let interval = cfg.selective_refresh;
                refresh_thread = Some(thread::spawn(move || {
                    while !stop_flag.load(Ordering::Acquire) {
                        sleep_interruptible(interval, &stop_flag);
                        if stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = refresh_bypass_routes(&st);
                    }
                }));
            }
        } else {
            info!(
                "auto-route: selective mode — default route untouched, {} hostnames in scope",
                cfg.selective_hosts.len()
            );
            let _ = refresh_selective_routes(&state);
            if !cfg.selective_refresh.is_zero() {
                let st = Arc::clone(&state);
                let stop_flag = Arc::clone(&stop);
                let interval = cfg.selective_refresh;
                refresh_thread = Some(thread::spawn(move || {
                    while !stop_flag.load(Ordering::Acquire) {
                        sleep_interruptible(interval, &stop_flag);
                        if stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = refresh_selective_routes(&st);
                    }
                }));
            }
        }

        Ok(RouteGuard {
            state,
            stop,
            refresh_thread: Mutex::new(refresh_thread),
        })
    }

    pub fn cleanup_orphan_tun_routes(tun_gateway: &str, tun_ip: &str) {
        let Ok((out, true)) = run_cmd("route.exe", &["PRINT", "-4"]) else {
            return;
        };
        for (dest, mask, gw) in find_orphan_tun_routes(&out, tun_gateway, tun_ip) {
            info!("orphan-sweep: removing {dest} mask {mask} via {gw}");
            let _ = run_cmd("route.exe", &["DELETE", &dest, "MASK", &mask, &gw]);
        }
    }

    fn sleep_interruptible(total: Duration, stop: &AtomicBool) {
        let deadline = Instant::now() + total;
        while Instant::now() < deadline && !stop.load(Ordering::Acquire) {
            thread::sleep(
                Duration::from_millis(200).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }

    fn install_local_bypass_routes(state: &Arc<Mutex<RoutingState>>) -> io::Result<usize> {
        let orig_gw = state.lock().orig_gateway.clone();
        if orig_gw.is_empty() {
            return Ok(0);
        }
        let mut added = 0;
        for prefix in local_ipv4_bypass_prefixes() {
            if prefix_route_exists(prefix.destination, prefix.mask, &orig_gw) {
                continue;
            }
            let (out, ok) = run_cmd(
                "route.exe",
                &[
                    "ADD",
                    prefix.destination,
                    "MASK",
                    prefix.mask,
                    &orig_gw,
                    "METRIC",
                    "1",
                ],
            )?;
            if !ok {
                return Err(io::Error::other(format!(
                    "add local bypass route {} via {orig_gw}: {out}",
                    prefix.cidr
                )));
            }
            state.lock().local_bypass_routes.push(prefix);
            added += 1;
        }
        Ok(added)
    }

    fn refresh_selective_routes(state: &Arc<Mutex<RoutingState>>) -> (usize, usize) {
        let (hosts, server_ips, tun_gw, if_idx) = {
            let s = state.lock();
            (
                s.selective_hosts.clone(),
                s.server_ips.clone(),
                s.tun_gateway.clone(),
                s.tun_iface_idx,
            )
        };
        let desired = collect_desired_ipv4(&hosts, &server_ips);
        let idx_str = if_idx.to_string();
        let mut s = state.lock();
        let mut added = 0;
        let mut removed = 0;
        for ip in desired.keys() {
            if !s.selective_routes.contains(ip) {
                if let Ok((_, true)) = run_cmd(
                    "route.exe",
                    &[
                        "ADD",
                        ip,
                        "MASK",
                        "255.255.255.255",
                        &tun_gw,
                        "METRIC",
                        "1",
                        "IF",
                        &idx_str,
                    ],
                ) {
                    s.selective_routes.insert(ip.clone());
                    added += 1;
                }
            }
        }
        let to_remove: Vec<String> = s
            .selective_routes
            .iter()
            .filter(|ip| !desired.contains_key(*ip))
            .cloned()
            .collect();
        for ip in to_remove {
            if let Ok((_, true)) = run_cmd("route.exe", &["DELETE", &ip]) {
                s.selective_routes.remove(&ip);
                removed += 1;
            }
        }
        (added, removed)
    }

    fn refresh_bypass_routes(state: &Arc<Mutex<RoutingState>>) -> (usize, usize) {
        let (hosts, server_ips, orig_gw) = {
            let s = state.lock();
            (
                s.bypass_hosts.clone(),
                s.server_ips.clone(),
                s.orig_gateway.clone(),
            )
        };
        if hosts.is_empty() || orig_gw.is_empty() {
            return (0, 0);
        }
        let desired = collect_desired_ipv4(&hosts, &server_ips);
        let mut s = state.lock();
        let mut added = 0;
        let mut removed = 0;
        for ip in desired.keys() {
            if !s.bypass_routes.contains(ip) {
                if let Ok((_, true)) = run_cmd(
                    "route.exe",
                    &[
                        "ADD",
                        ip,
                        "MASK",
                        "255.255.255.255",
                        &orig_gw,
                        "METRIC",
                        "1",
                    ],
                ) {
                    s.bypass_routes.insert(ip.clone());
                    added += 1;
                }
            }
        }
        let to_remove: Vec<String> = s
            .bypass_routes
            .iter()
            .filter(|ip| !desired.contains_key(*ip))
            .cloned()
            .collect();
        for ip in to_remove {
            if let Ok((_, true)) = run_cmd("route.exe", &["DELETE", &ip]) {
                s.bypass_routes.remove(&ip);
                removed += 1;
            }
        }
        (added, removed)
    }

    fn collect_desired_ipv4(
        hosts: &[String],
        server_ips: &HashSet<String>,
    ) -> HashMap<String, String> {
        let mut desired = HashMap::new();
        for h in hosts {
            let h = h.trim();
            if h.is_empty() {
                continue;
            }
            if let Ok(ip) = h.parse::<Ipv4Addr>() {
                desired.insert(ip.to_string(), h.to_string());
                continue;
            }
            if let Ok(ips) = resolve_all_ipv4(h) {
                for ip in ips {
                    if !server_ips.contains(&ip) {
                        desired.entry(ip).or_insert_with(|| h.to_string());
                    }
                }
            }
        }
        desired
    }

    fn cleanup_state(state: &Arc<Mutex<RoutingState>>) {
        let mut s = state.lock();
        if s.cleaned {
            return;
        }
        s.cleaned = true;

        for ip in s.selective_routes.drain() {
            let _ = run_cmd("route.exe", &["DELETE", &ip]);
        }
        for ip in s.bypass_routes.drain() {
            let _ = run_cmd("route.exe", &["DELETE", &ip]);
        }
        if s.added_default_route {
            if !s.tun_gateway.is_empty() {
                let _ = run_cmd(
                    "route.exe",
                    &["DELETE", "0.0.0.0", "MASK", "0.0.0.0", &s.tun_gateway],
                );
            }
            if !s.orig_gateway.is_empty() && !default_route_exists(&s.orig_gateway) {
                let metric = if s.orig_metric.is_empty() {
                    "25"
                } else {
                    s.orig_metric.as_str()
                };
                let _ = run_cmd(
                    "route.exe",
                    &[
                        "ADD",
                        "0.0.0.0",
                        "MASK",
                        "0.0.0.0",
                        &s.orig_gateway,
                        "METRIC",
                        metric,
                    ],
                );
            }
            s.added_default_route = false;
        }
        let orig_gw = s.orig_gateway.clone();
        for prefix in std::mem::take(&mut s.local_bypass_routes) {
            let _ = run_cmd(
                "route.exe",
                &["DELETE", prefix.destination, "MASK", prefix.mask, &orig_gw],
            );
        }
        if s.added_host_route && !s.server_ip.is_empty() {
            let _ = run_cmd("route.exe", &["DELETE", &s.server_ip]);
            s.added_host_route = false;
        }
        if s.assigned_tun_ip && !s.tun_alias.is_empty() && !s.tun_ip.is_empty() {
            let name_arg = format!("name={}", s.tun_alias);
            if let Err(e) = run_cmd(
                "netsh.exe",
                &[
                    "interface",
                    "ipv4",
                    "delete",
                    "address",
                    &name_arg,
                    &s.tun_ip,
                ],
            ) {
                warn!("auto-route cleanup: del TUN address ignored: {e}");
            }
            s.assigned_tun_ip = false;
        }
    }

    fn resolve_ipv4(host_or_addr: &str) -> io::Result<String> {
        let host = strip_port(host_or_addr);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return match ip {
                IpAddr::V4(v4) => Ok(v4.to_string()),
                IpAddr::V6(_) => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("server is IPv6 literal {host:?}; auto-route is IPv4-only"),
                )),
            };
        }
        let all = resolve_all_ipv4(host)?;
        all.into_iter()
            .next()
            .ok_or_else(|| io::Error::other(format!("no IPv4 address for {host}")))
    }

    fn resolve_all_ipv4(host: &str) -> io::Result<Vec<String>> {
        let host = strip_port(host);
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Ok(vec![ip.to_string()]);
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for sa in (host, 0u16).to_socket_addrs()? {
            if let IpAddr::V4(v4) = sa.ip() {
                let s = v4.to_string();
                if seen.insert(s.clone()) {
                    out.push(s);
                }
            }
        }
        if out.is_empty() {
            return Err(io::Error::other(format!("no IPv4 address for {host}")));
        }
        Ok(out)
    }

    fn snapshot_default_route() -> io::Result<DefaultRouteSnapshot> {
        let ps_cmd = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; \
            Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' \
            | Where-Object { $_.NextHop -ne '0.0.0.0' } \
            | Sort-Object RouteMetric \
            | Select-Object -First 1 -Property NextHop,InterfaceAlias,RouteMetric \
            | Format-List";
        if let Ok((out, true)) = run_cmd("powershell.exe", &["-NoProfile", "-Command", ps_cmd]) {
            if let Some(snap) = parse_powershell_default_route(&out) {
                return Ok(snap);
            }
        }
        let (out, ok) = run_cmd("route.exe", &["print", "-4", "0.0.0.0"])?;
        if !ok {
            return Err(io::Error::other(format!("route print failed: {out}")));
        }
        parse_route_print_default_gateway(&out).ok_or_else(|| {
            io::Error::other("no default route with concrete gateway in route print output")
        })
    }

    fn interface_index(alias: &str) -> io::Result<u32> {
        let safe_alias = alias.replace('\'', "''");
        let ps_cmd = format!("(Get-NetAdapter -Name '{safe_alias}').ifIndex");
        let (out, ok) = run_cmd("powershell.exe", &["-NoProfile", "-Command", &ps_cmd])?;
        if !ok {
            return Err(io::Error::other(format!("query ifIndex: {out}")));
        }
        out.trim()
            .parse::<u32>()
            .map_err(|e| io::Error::other(format!("parse ifIndex {:?}: {e}", out.trim())))
    }

    fn wait_for_interface(alias: &str, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if interface_index(alias).is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("interface {alias:?} did not appear within {timeout:?}"),
                ));
            }
            thread::sleep(Duration::from_millis(250));
        }
    }

    fn default_route_exists(gateway: &str) -> bool {
        let Ok((out, true)) = run_cmd("route.exe", &["print", "-4", "0.0.0.0"]) else {
            return false;
        };
        route_print_contains_prefix(&out, "0.0.0.0", "0.0.0.0", gateway)
    }

    fn host_route_exists(ip: &str, gateway: &str) -> bool {
        prefix_route_exists(ip, "255.255.255.255", gateway)
    }

    fn prefix_route_exists(destination: &str, mask: &str, gateway: &str) -> bool {
        let Ok((out, true)) = run_cmd("route.exe", &["print", "-4", destination]) else {
            return false;
        };
        route_print_contains_prefix(&out, destination, mask, gateway)
    }

    fn run_cmd(program: &str, args: &[&str]) -> io::Result<(String, bool)> {
        let output = Command::new(program)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
        if !output.stderr.is_empty() {
            combined.push_str(&String::from_utf8_lossy(&output.stderr));
        }
        Ok((combined, output.status.success()))
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    /// Cross-platform stub route guard (no-op on non-Windows).
    pub struct RouteGuard;

    impl RouteGuard {
        pub fn cleanup(&self) {}
    }

    pub fn configure_auto_routing(_cfg: &AutoRouteConfig) -> io::Result<RouteGuard> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "auto-routing is implemented only on Windows",
        ))
    }

    pub fn cleanup_orphan_tun_routes(_tun_gateway: &str, _tun_ip: &str) {}
}

pub use platform::{cleanup_orphan_tun_routes, configure_auto_routing, RouteGuard};
