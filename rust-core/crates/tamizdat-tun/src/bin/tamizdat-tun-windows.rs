//! `tamizdat-tun-windows` — Windows WinTun + `smoltcp` TUN client binary.
//!
//! 1:1 port of Go `cmd/tamizdat-tun-windows/{main.go,tun_windows.go}`.
//! Compiles cleanly on non-Windows targets for cross-platform workspace checks.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tamizdat_core::cli_args::normalize_os_args;
use tamizdat_core::configurl;
use tamizdat_core::rtt_probe::RttProbe;
use tamizdat_tun::desktop::{parse_go_duration, spawn_expvar_server, ExpvarExtras};
use tamizdat_tun::tunengine::Options as TunOptions;

#[derive(Debug, Parser)]
#[command(name = "tamizdat-tun-windows", about = "Tamizdat Windows TUN client")]
struct Args {
    #[arg(long = "config", default_value = "")]
    config: String,
    #[arg(long = "transport", default_value = "h2")]
    transport: String,
    #[arg(long = "fragpoc-workers", default_value_t = 64)]
    fragpoc_workers: usize,
    #[arg(long = "fragpoc-down-window", default_value_t = 0)]
    fragpoc_down_window: usize,
    #[arg(long = "fragpoc-secure", default_value_t = false)]
    fragpoc_secure: bool,
    #[arg(long = "fragpoc-udp-policy", default_value = "")]
    fragpoc_udp_policy: String,
    #[arg(long = "tun-name", default_value = "Samizdat")]
    tun_name: String,
    #[arg(long = "mtu", default_value_t = 1500)]
    mtu: usize,
    #[arg(long = "debug", default_value_t = false)]
    debug: bool,
    #[arg(long = "tcpfrag", default_value_t = true, num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
    tcpfrag: bool,
    #[arg(long = "debug-listen", default_value = "")]
    debug_listen: String,
    #[arg(long = "tcp-moderate-receive-buffer", default_value_t = true, num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
    tcp_moderate_receive_buffer: bool,
    #[arg(long = "tcp-send-buffer-size", default_value_t = 0)]
    tcp_send_buffer_size: usize,
    #[arg(long = "tcp-receive-buffer-size", default_value_t = 0)]
    tcp_receive_buffer_size: usize,
    #[arg(long = "dial-attempt-timeout", default_value = "0")]
    dial_attempt_timeout: String,
    #[arg(long = "dial-concurrency", default_value_t = 0)]
    dial_concurrency: usize,
    #[arg(long = "dial-active-concurrency", default_value_t = 0)]
    dial_active_concurrency: usize,
    #[arg(long = "dial-open-interval", default_value = "0")]
    dial_open_interval: String,
    #[arg(long = "dial-target-cooldown", default_value = "0")]
    dial_target_cooldown: String,
    #[arg(long = "dial-target-cooldown-max", default_value = "0")]
    dial_target_cooldown_max: String,
    #[arg(long = "dial-min-attempt-budget", default_value = "0")]
    dial_min_attempt_budget: String,
    #[arg(long = "dial-recovery-threshold", default_value_t = 0)]
    dial_recovery_threshold: usize,
    #[arg(long = "dial-recovery-backoff", default_value = "0")]
    dial_recovery_backoff: String,
    #[arg(long = "tun-ip", default_value = "10.255.0.2")]
    tun_ip: String,
    #[arg(long = "tun-prefix", default_value_t = 24)]
    tun_prefix: u8,
    #[arg(long = "auto-route", default_value_t = true, num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
    auto_route: bool,
    #[arg(long = "selective-routes", default_value = "")]
    selective_routes: String,
    #[arg(long = "bypass-routes", default_value = "")]
    bypass_routes: String,
    #[arg(long = "selective-refresh", default_value = "5m")]
    selective_refresh: String,
    #[arg(long = "routing-config", default_value = "")]
    routing_config: String,
    #[arg(long = "route-help", default_value_t = false)]
    route_help: bool,
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn print_route_help(tun_name: &str, raw_config: &str) {
    let server = configurl::parse(raw_config)
        .map(|c| c.server_addr)
        .unwrap_or_else(|_| "<server-ip>:443".to_string());
    println!(
        "Manual Windows routing commands for TUN adapter {tun_name:?}:\n\
         1. Find physical gateway & interface index: route print 0.0.0.0\n\
         2. Add host route to server ({server}) via physical gateway:\n\
            route add <server-ip> mask 255.255.255.255 <phys-gw> metric 5\n\
         3. Assign IP to {tun_name:?}:\n\
            netsh interface ipv4 set address name=\"{tun_name}\" static 10.255.0.2 255.255.255.0\n\
         4. Route default traffic into TUN:\n\
            route add 0.0.0.0 mask 0.0.0.0 10.255.0.1 metric 5 if <tun-if-idx>"
    );
}

async fn protected_server_endpoints(server_addr: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(iter) = tokio::net::lookup_host(server_addr).await {
        for addr in iter {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse_from(normalize_os_args(std::env::args_os()));

    if args.route_help {
        print_route_help(&args.tun_name, &args.config);
        return ExitCode::SUCCESS;
    }

    if args.config.trim().is_empty() {
        eprintln!("Usage: tamizdat-tun-windows --config 'tamizdat://host:port/?sni=...&pubkey=...&shortid=...&fp=chrome'");
        return ExitCode::from(2);
    }

    let selective_hosts = split_csv(&args.selective_routes);
    let bypass_hosts = split_csv(&args.bypass_routes);
    if !selective_hosts.is_empty() && !args.auto_route {
        eprintln!("--selective-routes requires --auto-route=true");
        return ExitCode::from(2);
    }
    if !bypass_hosts.is_empty() && !args.auto_route {
        eprintln!("--bypass-routes requires --auto-route=true");
        return ExitCode::from(2);
    }
    if !bypass_hosts.is_empty() && !selective_hosts.is_empty() {
        eprintln!("--bypass-routes and --selective-routes are mutually exclusive");
        return ExitCode::from(2);
    }

    let parsed = match configurl::parse(args.config.trim()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config URL: {e}");
            return ExitCode::from(2);
        }
    };

    let mode = args.transport.trim().to_ascii_lowercase();
    if mode != "h2" && mode != "fragpoc" {
        eprintln!("--transport must be h2 or fragpoc");
        return ExitCode::from(2);
    }

    let udp_policy = match args.fragpoc_udp_policy.trim().to_ascii_lowercase().as_str() {
        "" if mode == "fragpoc" => "dns-only".to_string(),
        "" => "all".to_string(),
        v @ ("dns-only" | "all" | "off") => v.to_string(),
        _ => {
            eprintln!("--fragpoc-udp-policy must be dns-only, all, or off");
            return ExitCode::from(2);
        }
    };

    let selective_refresh = parse_go_duration(&args.selective_refresh)
        .ok()
        .filter(|d| !d.is_zero())
        .unwrap_or_else(|| Duration::from_secs(300));

    let rtt_probe = Arc::new(RttProbe::new("1.1.1.1:80"));
    let _expvar_task = if !args.debug_listen.trim().is_empty() {
        match spawn_expvar_server(
            args.debug_listen.trim(),
            ExpvarExtras {
                rtt_probe: Some(Arc::clone(&rtt_probe)),
                transport: Some(mode.clone()),
            },
        )
        .await
        {
            Ok((addr, handle)) => {
                tracing::info!("expvar /debug/vars listening on {addr}");
                Some(handle)
            }
            Err(e) => {
                eprintln!("debug-listen: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };

    let blocked_endpoints = protected_server_endpoints(&parsed.server_addr).await;

    let is_fragpoc = mode == "fragpoc";
    let mut tun_opts = TunOptions {
        name: args.tun_name.clone(),
        mtu: args.mtu,
        debug: args.debug,
        tcp_moderate_receive_buffer: args.tcp_moderate_receive_buffer,
        tcp_send_buffer_size: args.tcp_send_buffer_size,
        tcp_receive_buffer_size: args.tcp_receive_buffer_size,
        tun_ip: args.tun_ip.clone(),
        tun_prefix: args.tun_prefix,
        auto_route: args.auto_route,
        dial_attempt_timeout: if is_fragpoc {
            Duration::from_millis(4500)
        } else {
            Duration::from_secs(3)
        },
        dial_concurrency: if args.dial_concurrency > 0 {
            args.dial_concurrency
        } else if is_fragpoc {
            6
        } else {
            0
        },
        dial_active_concurrency: if args.dial_active_concurrency > 0 {
            args.dial_active_concurrency
        } else if is_fragpoc {
            48
        } else {
            0
        },
        dial_open_interval: if is_fragpoc {
            Duration::from_millis(750)
        } else {
            Duration::ZERO
        },
        dial_target_cooldown: is_fragpoc.then(|| Duration::from_secs(3)),
        dial_target_cooldown_max: is_fragpoc.then(|| Duration::from_secs(30)),
        dial_min_attempt_budget: if is_fragpoc {
            Duration::from_millis(1500)
        } else {
            Duration::ZERO
        },
        dial_recovery_threshold: if args.dial_recovery_threshold > 0 {
            args.dial_recovery_threshold
        } else if is_fragpoc {
            12
        } else {
            0
        },
        dial_recovery_backoff: if is_fragpoc {
            Duration::from_secs(15)
        } else {
            Duration::ZERO
        },
        drop_private_destinations: is_fragpoc,
        drop_all_udp: is_fragpoc && udp_policy == "off",
        drop_non_dns_udp: is_fragpoc && udp_policy == "dns-only",
        blocked_endpoints,
        ..TunOptions::default()
    };

    if let Ok(d) = parse_go_duration(&args.dial_attempt_timeout) {
        if !d.is_zero() {
            tun_opts.dial_attempt_timeout = d;
        }
    }
    if let Ok(d) = parse_go_duration(&args.dial_open_interval) {
        if !d.is_zero() {
            tun_opts.dial_open_interval = d;
        }
    }
    if let Ok(d) = parse_go_duration(&args.dial_target_cooldown) {
        if !d.is_zero() {
            tun_opts.dial_target_cooldown = Some(d);
        }
    }
    if let Ok(d) = parse_go_duration(&args.dial_target_cooldown_max) {
        if !d.is_zero() {
            tun_opts.dial_target_cooldown_max = Some(d);
        }
    }
    if let Ok(d) = parse_go_duration(&args.dial_min_attempt_budget) {
        if !d.is_zero() {
            tun_opts.dial_min_attempt_budget = d;
        }
    }
    if let Ok(d) = parse_go_duration(&args.dial_recovery_backoff) {
        if !d.is_zero() {
            tun_opts.dial_recovery_backoff = d;
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (
            parsed,
            tun_opts,
            rtt_probe,
            selective_hosts,
            bypass_hosts,
            selective_refresh,
            Duration::from_secs(1),
        );
        eprintln!(
            "tamizdat-tun-windows: Windows-only TUN runtime (unsupported on {})",
            std::env::consts::OS
        );
        ExitCode::from(1)
    }

    #[cfg(windows)]
    {
        let params = WindowsRunParams {
            mode,
            parsed,
            tun_opts,
            rtt_probe,
            selective_hosts,
            bypass_hosts,
            selective_refresh,
        };
        match run_windows(&args, params).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("tamizdat-tun-windows: {e}");
                ExitCode::from(1)
            }
        }
    }
}

#[cfg(windows)]
struct WindowsRunParams {
    mode: String,
    parsed: configurl::Config,
    tun_opts: TunOptions,
    rtt_probe: Arc<RttProbe>,
    selective_hosts: Vec<String>,
    bypass_hosts: Vec<String>,
    selective_refresh: Duration,
}

#[cfg(windows)]
async fn run_windows(args: &Args, params: WindowsRunParams) -> std::io::Result<()> {
    use tamizdat_client::{
        build_transport_dialer, ClientConfig, FragpocTransportConfig, TransportConfig,
        TransportMode,
    };
    use tamizdat_routing::os_route::{
        cleanup_orphan_tun_routes, configure_auto_routing, next_hop_from_tun_ip, AutoRouteConfig,
    };
    use tamizdat_tun::desktop::NodeRoutingProxyClient;
    use tamizdat_tun::svcipc::find_wintun_dll;
    use tamizdat_tun::tunengine::device_windows::probe_wintun_dll;
    use tamizdat_tun::tunengine::Engine;

    let dll = find_wintun_dll(&[]);
    probe_wintun_dll(dll.as_deref()).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("wintun.dll required next to executable or in System32: {e}"),
        )
    })?;

    let mut h2_cfg = ClientConfig::from_url(args.config.trim())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    h2_cfg.tcp_fragmentation = args.tcpfrag;

    let transport_mode = TransportMode::parse(&params.mode)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let tcfg = TransportConfig {
        mode: transport_mode,
        fragpoc: FragpocTransportConfig {
            server_addr: params.parsed.server_addr.clone(),
            short_id: params.parsed.master_short_id,
            secure: args.fragpoc_secure,
            workers: args.fragpoc_workers,
            down_window: args.fragpoc_down_window,
            ..FragpocTransportConfig::default()
        },
        h2: h2_cfg,
        ..TransportConfig::default()
    };
    let dialer = build_transport_dialer(tcfg).map_err(|e| std::io::Error::other(e.to_string()))?;

    let routing_proxy = if !args.routing_config.trim().is_empty() {
        Some(NodeRoutingProxyClient::from_file(
            args.routing_config.trim(),
        )?)
    } else {
        None
    };

    if params.tun_opts.auto_route {
        cleanup_orphan_tun_routes(
            &next_hop_from_tun_ip(&params.tun_opts.tun_ip),
            &params.tun_opts.tun_ip,
        );
    }

    let probe_task = params.rtt_probe.spawn(dialer.clone());
    let mut engine = Engine::new(&params.tun_opts)?;
    if let Some(p) = dll {
        engine = engine.with_wintun_dll(p);
    }
    let session = match if let Some(rp) = routing_proxy {
        engine.start(&params.tun_opts, rp)
    } else {
        engine.start_with_dialer(&params.tun_opts, dialer.clone())
    } {
        Ok(s) => s,
        Err(e) => {
            probe_task.abort();
            engine.close();
            dialer.close();
            return Err(e);
        }
    };

    let route_guard = if params.tun_opts.auto_route {
        let route_cfg = AutoRouteConfig {
            server_host: params.parsed.server_addr.clone(),
            tun_alias: params.tun_opts.name.clone(),
            tun_ip: params.tun_opts.tun_ip.clone(),
            tun_prefix: params.tun_opts.tun_prefix,
            selective_hosts: params.selective_hosts,
            bypass_hosts: params.bypass_hosts,
            selective_refresh: params.selective_refresh,
        };
        match configure_auto_routing(&route_cfg) {
            Ok(g) => Some(g),
            Err(e) => {
                probe_task.abort();
                let _ = session.stop().await;
                engine.close();
                dialer.close();
                return Err(e);
            }
        }
    } else {
        None
    };

    tracing::info!(
        "TUN active on {} ({}/{}, transport={}); press Ctrl+C to stop",
        params.tun_opts.name,
        params.tun_opts.tun_ip,
        params.tun_opts.tun_prefix,
        transport_mode.as_str()
    );

    let _ = tokio::signal::ctrl_c().await;
    probe_task.abort();
    if let Some(rg) = route_guard {
        rg.cleanup();
    }
    session.stop().await?;
    engine.close();
    dialer.close();
    Ok(())
}
