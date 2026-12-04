//! `tamizdat-tun-linux` — Linux / OpenWrt / Keenetic TUN client binary.
//!
//! 1:1 port of Go `cmd/tamizdat-tun-linux/{main.go,somark_linux.go,wgturn_proxy.go}`.
//! Compiles cleanly on non-Linux targets for cross-platform workspace checks.

#[cfg(target_os = "linux")]
use std::io;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use tamizdat_core::cli_args::normalize_os_args;
use tamizdat_core::configurl;
use tamizdat_tun::desktop::{parse_go_duration, parse_so_mark, ExpvarExtras, PidFileGuard};
use tamizdat_tun::tunengine::Options as TunOptions;

#[derive(Debug, Parser)]
#[command(name = "tamizdat-tun-linux", about = "Tamizdat Linux TUN client")]
struct Args {
    #[arg(long = "tun-name", default_value = "tun0")]
    tun_name: String,
    #[arg(long = "tun-addr", default_value = "172.19.0.1/30")]
    tun_addr: String,
    #[arg(long = "tun-mtu", default_value_t = 1480)]
    tun_mtu: usize,

    #[arg(long = "uri", default_value = "")]
    uri: String,
    #[arg(long = "server", default_value = "")]
    server: String,
    #[arg(long = "servername", default_value = "")]
    servername: String,
    #[arg(long = "pubkey", default_value = "")]
    pubkey: String,
    #[arg(long = "shortid", default_value = "")]
    shortid: String,
    #[arg(long = "fp", default_value = "mix")]
    fp: String,

    #[arg(long = "transport", default_value = "h2")]
    transport: String,
    #[arg(long = "tcpfrag", default_value_t = true, num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
    tcpfrag: bool,
    #[arg(long = "pool-variant", default_value = "v1")]
    pool_variant: String,
    #[arg(long = "strict-single-h2", default_value_t = false)]
    strict_single_h2: bool,
    #[arg(long = "ignore-sigterm", default_value_t = false)]
    ignore_sigterm: bool,

    // VKS / VKS-native flags (multi-transport parity)
    #[arg(long = "vks", default_value = "")]
    vks_spec: String,
    #[arg(long = "vks-token", default_value = "")]
    vks_token: String,
    #[arg(long = "vks-key", default_value = "")]
    vks_key: String,
    #[arg(long = "vks-device-id", default_value = "")]
    vks_device_id: String,
    #[arg(long = "vks-channel", default_value = "")]
    vks_channel: String,
    #[arg(long = "vks-wake-dns", default_value = "")]
    vks_wake_dns: String,
    #[arg(long = "vks-wake-zone", default_value = "")]
    vks_wake_zone: String,
    #[arg(long = "vks-transport", default_value = "")]
    vks_transport: String,
    #[arg(long = "vks-dns", default_value = "")]
    vks_dns: String,

    // Process / observability
    #[arg(long = "so-mark", default_value = "0")]
    so_mark: String,
    #[arg(long = "pidfile", default_value = "")]
    pidfile: String,
    #[arg(long = "debug", default_value_t = false)]
    debug: bool,
    #[arg(long = "debug-listen", default_value = "")]
    debug_listen: String,

    // Netstack & dialer tuning
    #[arg(long = "tcp-moderate-receive-buffer", default_value_t = true, num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
    tcp_moderate_receive_buffer: bool,
    #[arg(long = "tcp-send-buffer-size", default_value_t = 0)]
    tcp_send_buffer_size: usize,
    #[arg(long = "tcp-receive-buffer-size", default_value_t = 0)]
    tcp_receive_buffer_size: usize,
    #[arg(long = "dial-attempt-timeout", default_value = "3s")]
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
}

#[derive(Debug)]
struct ResolvedConfig {
    server_addr: String,
    server_name: String,
    server_names: Vec<String>,
    public_key: [u8; 32],
    master_short_id: [u8; 8],
    fingerprint: String,
    min_transports: usize,
    max_transports: usize,
}

fn resolve_config(args: &Args, mode: &str) -> Result<ResolvedConfig, String> {
    let has_manual = !args.server.trim().is_empty()
        || !args.pubkey.trim().is_empty()
        || !args.shortid.trim().is_empty();
    if !args.uri.trim().is_empty() {
        if has_manual {
            return Err("do not combine -uri with -server/-pubkey/-shortid".to_string());
        }
        let parsed = configurl::parse(args.uri.trim()).map_err(|e| e.to_string())?;
        let public_key: [u8; 32] = parsed
            .public_key
            .try_into()
            .map_err(|_| "pubkey must be 32 bytes".to_string())?;
        return Ok(ResolvedConfig {
            server_addr: parsed.server_addr,
            server_name: parsed.server_name,
            server_names: parsed.server_names,
            public_key,
            master_short_id: parsed.master_short_id,
            fingerprint: parsed.fingerprint,
            min_transports: parsed.min_transports as usize,
            max_transports: parsed.max_transports as usize,
        });
    }
    let needs_pubkey = matches!(mode, "h2" | "vksnative");
    let needs_server = mode != "vks";
    if (needs_server && args.server.trim().is_empty())
        || (needs_pubkey && args.pubkey.trim().is_empty())
        || args.shortid.trim().is_empty()
    {
        return Err(if needs_pubkey {
            "provide -uri or all of -server, -pubkey, -shortid".to_string()
        } else {
            "provide -uri or -server and -shortid".to_string()
        });
    }
    let public_key: [u8; 32] = if args.pubkey.trim().is_empty() {
        [0u8; 32]
    } else {
        let pk_bytes = hex::decode(args.pubkey.trim()).map_err(|e| format!("pubkey: {e}"))?;
        pk_bytes
            .try_into()
            .map_err(|_| "pubkey must decode to 32 bytes".to_string())?
    };
    let sid_bytes = hex::decode(args.shortid.trim()).map_err(|e| format!("shortid: {e}"))?;
    let master_short_id: [u8; 8] = sid_bytes
        .try_into()
        .map_err(|_| "shortid must decode to 8 bytes".to_string())?;
    let server_names: Vec<String> = args
        .servername
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let server_name = server_names
        .first()
        .cloned()
        .unwrap_or_else(|| args.server.trim().to_string());
    Ok(ResolvedConfig {
        server_addr: args.server.trim().to_string(),
        server_name,
        server_names,
        public_key,
        master_short_id,
        fingerprint: args.fp.trim().to_string(),
        min_transports: 0,
        max_transports: 0,
    })
}

fn build_tun_options(args: &Args) -> Result<TunOptions, String> {
    let dial_attempt_timeout = parse_go_duration(&args.dial_attempt_timeout)?;
    let dial_open_interval = parse_go_duration(&args.dial_open_interval)?;
    let dial_target_cooldown = {
        let d = parse_go_duration(&args.dial_target_cooldown)?;
        (!d.is_zero()).then_some(d)
    };
    let dial_target_cooldown_max = {
        let d = parse_go_duration(&args.dial_target_cooldown_max)?;
        (!d.is_zero()).then_some(d)
    };
    let dial_min_attempt_budget = parse_go_duration(&args.dial_min_attempt_budget)?;
    let dial_recovery_backoff = parse_go_duration(&args.dial_recovery_backoff)?;

    Ok(TunOptions {
        name: args.tun_name.clone(),
        mtu: args.tun_mtu,
        debug: args.debug,
        tcp_moderate_receive_buffer: args.tcp_moderate_receive_buffer,
        tcp_send_buffer_size: args.tcp_send_buffer_size,
        tcp_receive_buffer_size: args.tcp_receive_buffer_size,
        dial_attempt_timeout: if dial_attempt_timeout.is_zero() {
            Duration::from_secs(3)
        } else {
            dial_attempt_timeout
        },
        dial_concurrency: args.dial_concurrency,
        dial_active_concurrency: args.dial_active_concurrency,
        dial_open_interval,
        dial_target_cooldown,
        dial_target_cooldown_max,
        dial_min_attempt_budget,
        dial_recovery_threshold: args.dial_recovery_threshold,
        dial_recovery_backoff,
        ..TunOptions::default()
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let norm = normalize_os_args(std::env::args_os());
    let args = Args::parse_from(norm);

    let mode = args.transport.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "h2" | "vks" | "vksnative") {
        eprintln!("error: -transport must be h2, vks, or vksnative");
        return ExitCode::from(2);
    }

    let so_mark = match parse_so_mark(&args.so_mark) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error: -so-mark: {e}");
            return ExitCode::from(2);
        }
    };

    let resolved = match resolve_config(&args, &mode) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config: {e}");
            return ExitCode::from(2);
        }
    };

    let tun_opts = match build_tun_options(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("options: {e}");
            return ExitCode::from(2);
        }
    };

    let _pid_guard = if !args.pidfile.trim().is_empty() {
        match PidFileGuard::create(args.pidfile.trim()) {
            Ok(g) => Some(g),
            Err(e) => {
                eprintln!("error: pidfile: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };

    #[cfg(not(target_os = "linux"))]
    {
        tracing::debug!(
            transport = %mode,
            server = %resolved.server_addr,
            sni = %resolved.server_name,
            sni_count = resolved.server_names.len(),
            pk_len = resolved.public_key.len(),
            sid_len = resolved.master_short_id.len(),
            fp = %resolved.fingerprint,
            min_tr = resolved.min_transports,
            max_tr = resolved.max_transports,
            so_mark,
            mtu = tun_opts.mtu,
            vks_spec = %args.vks_spec,
            vks_token_set = !args.vks_token.is_empty(),
            vks_key_set = !args.vks_key.is_empty(),
            vks_dev = %args.vks_device_id,
            vks_chan = %args.vks_channel,
            vks_wake_dns = %args.vks_wake_dns,
            vks_wake_zone = %args.vks_wake_zone,
            vks_tr = %args.vks_transport,
            vks_dns = %args.vks_dns,
            "validated Linux TUN config"
        );
        let _ = ExpvarExtras::default();
        eprintln!(
            "tamizdat-tun-linux: Linux-only TUN runtime (unsupported on {})",
            std::env::consts::OS
        );
        ExitCode::from(1)
    }

    #[cfg(target_os = "linux")]
    {
        match run_linux(&args, &mode, so_mark, resolved, tun_opts).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("tamizdat-tun-linux: {e}");
                ExitCode::from(1)
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_linux(
    args: &Args,
    mode: &str,
    so_mark: u32,
    resolved: ResolvedConfig,
    mut tun_opts: TunOptions,
) -> io::Result<()> {
    use std::sync::Arc;

    use tamizdat_client::{
        build_transport_dialer, ClientConfig, RawDialHook, TransportConfig, TransportMode,
        VksTransportConfig,
    };
    use tamizdat_core::{AsyncDialer, AsyncStream};
    use tamizdat_tun::desktop::{apply_so_mark_fd, spawn_expvar_server};
    use tamizdat_tun::tunengine::Engine;

    let _expvar_task = if !args.debug_listen.trim().is_empty() {
        let (addr, handle) = spawn_expvar_server(
            args.debug_listen.trim(),
            ExpvarExtras {
                rtt_probe: None,
                transport: Some(mode.to_string()),
            },
        )
        .await?;
        tracing::info!("expvar /debug/vars listening on {addr}");
        Some(handle)
    } else {
        None
    };

    let raw_dialer: Option<RawDialHook> = if so_mark != 0 {
        tracing::info!("outbound SO_MARK enabled: 0x{so_mark:x}");
        Some(Arc::new(move |addr: String| {
            Box::pin(async move {
                use std::os::unix::io::AsRawFd;
                let sock_addr: std::net::SocketAddr = tokio::net::lookup_host(&addr)
                    .await?
                    .next()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "resolve failed"))?;
                let domain = if sock_addr.is_ipv4() {
                    socket2::Domain::IPV4
                } else {
                    socket2::Domain::IPV6
                };
                let sock = socket2::Socket::new(
                    domain,
                    socket2::Type::STREAM,
                    Some(socket2::Protocol::TCP),
                )?;
                apply_so_mark_fd(sock.as_raw_fd(), so_mark)?;
                sock.set_nonblocking(true)?;
                let sock_addr_s2 = socket2::SockAddr::from(sock_addr);
                if let Err(err) = sock.connect(&sock_addr_s2) {
                    let in_progress = err.kind() == io::ErrorKind::WouldBlock
                        || err.raw_os_error() == Some(libc::EINPROGRESS);
                    if !in_progress {
                        return Err(err);
                    }
                }
                let std_stream: std::net::TcpStream = sock.into();
                let stream = tokio::net::TcpStream::from_std(std_stream)?;
                stream.writable().await?;
                if let Some(err) = stream.take_error()? {
                    return Err(err);
                }
                Ok(Box::new(stream) as Box<dyn AsyncStream>)
            })
        }))
    } else {
        None
    };

    let pool_variant = if args.strict_single_h2 {
        "v1".to_string()
    } else {
        args.pool_variant.clone()
    };
    let transport_mode = TransportMode::parse(mode)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let h2_cfg = ClientConfig {
        server_addr: resolved.server_addr.clone(),
        server_name: resolved.server_name.clone(),
        primary_sni: resolved.server_name.clone(),
        server_names: resolved.server_names,
        public_key: resolved.public_key,
        master_short_id: resolved.master_short_id,
        fingerprint: resolved.fingerprint,
        min_transports: resolved.min_transports,
        max_transports: resolved.max_transports,
        tcp_fragmentation: args.tcpfrag,
        pool_variant,
        raw_dialer,
        ..ClientConfig::default()
    };
    let tcfg = TransportConfig {
        mode: transport_mode,
        h2: h2_cfg,
        vks: VksTransportConfig {
            spec: args.vks_spec.clone(),
            short_id_hex: hex::encode(resolved.master_short_id),
            provider_token: args.vks_token.clone(),
            key_hex: args.vks_key.clone(),
            device_id_path: args.vks_device_id.clone(),
            channel_id: args.vks_channel.clone(),
            wake_dns_server: args.vks_wake_dns.clone(),
            wake_zone: args.vks_wake_zone.clone(),
            transport_override: args.vks_transport.clone(),
            dns_server: args.vks_dns.clone(),
            listen_addr: String::new(),
        },
    };
    let transport_dialer =
        build_transport_dialer(tcfg).map_err(|e| io::Error::other(e.to_string()))?;
    let dialer: Arc<dyn AsyncDialer> = Arc::clone(&transport_dialer) as Arc<dyn AsyncDialer>;

    let tun_name = args.tun_name.clone();
    let tun_addr = args.tun_addr.trim().to_string();
    let tun_mtu = args.tun_mtu;
    tun_opts.post_tun_up = Some(Arc::new(move || {
        if !tun_addr.is_empty() {
            let st = std::process::Command::new("ip")
                .args(["addr", "replace", &tun_addr, "dev", &tun_name])
                .status()?;
            if !st.success() {
                return Err(io::Error::other("ip addr replace failed"));
            }
            let st = std::process::Command::new("ip")
                .args([
                    "link",
                    "set",
                    "dev",
                    &tun_name,
                    "mtu",
                    &tun_mtu.to_string(),
                    "up",
                ])
                .status()?;
            if !st.success() {
                return Err(io::Error::other("ip link set up failed"));
            }
        }
        Ok(())
    }));

    let engine = Engine::new(&tun_opts)?;
    let session = engine.start_with_dialer(&tun_opts, dialer)?;

    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    if args.ignore_sigterm {
        // Match Go `signal.Ignore(SIGTERM, SIGHUP)` for Keenetic/OpenWrt SSH & init scripts.
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        loop {
            tokio::select! {
                _ = sigint.recv() => break,
                _ = sigterm.recv() => {
                    tracing::debug!("ignoring SIGTERM (-ignore-sigterm)");
                }
                _ = sighup.recv() => {
                    tracing::debug!("ignoring SIGHUP (-ignore-sigterm)");
                }
            }
        }
    } else {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = sigint.recv() => {}
            _ = sigterm.recv() => {}
        }
    }

    session.stop().await?;
    engine.close();
    transport_dialer.close();
    Ok(())
}
