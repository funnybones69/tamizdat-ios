//! `tamizdat-tun-linux` — Linux / OpenWrt / Keenetic TUN client binary.
//!
//! 1:1 port of Go `cmd/tamizdat-tun-linux/{main.go,somark_linux.go,wgturn_proxy.go}`.
//! Compiles cleanly on non-Linux targets for cross-platform workspace checks.

#[cfg(target_os = "linux")]
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use tamizdat_core::cli_args::normalize_os_args;
use tamizdat_core::configurl;
use tamizdat_tun::desktop::{
    parse_go_duration, parse_so_mark, ExpvarExtras, PidFileGuard, DEFAULT_WGTURN_STATE_PATH,
};
#[cfg(target_os = "linux")]
use tamizdat_tun::desktop::{WgTurnProxyClient, WgTurnProxyConfig};
use tamizdat_tun::tunengine::Options as TunOptions;

const DEFAULT_VK_APP_ID: &str = "6287487";
const DEFAULT_VK_APP_SECRET: &str = "QbYic1K3lEV5kTGiqlq2";
const DEFAULT_VK_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";
const DEFAULT_VK_DEVICE_ID: &str = "tamizdat-router-v1";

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

    // VK TURN / WGTURN hook flags
    #[arg(long = "vk-hash", default_value = "")]
    vk_hash: String,
    #[arg(long = "vk-hash-file", default_value = "")]
    vk_hash_file: String,
    #[arg(long = "vk-workers", default_value_t = 12)]
    vk_workers: usize,
    #[arg(long = "vk-turn-udp", default_value_t = false)]
    vk_turn_udp: bool,
    #[arg(long = "vk-turn-host", default_value = "")]
    vk_turn_host: String,
    #[arg(long = "vk-turn-port", default_value = "")]
    vk_turn_port: String,
    #[arg(long = "vk-frame", default_value_t = 1150)]
    vk_frame: usize,
    #[arg(long = "vk-turn-user", default_value = "")]
    vk_turn_user: String,
    #[arg(long = "vk-turn-pass", default_value = "")]
    vk_turn_pass: String,
    #[arg(long = "vk-turn-urls", default_value = "")]
    vk_turn_urls: String,
    #[arg(long = "vk-creds-cache", default_value = "")]
    vk_creds_cache: String,
    #[arg(long = "vk-direct", default_value_t = false)]
    vk_direct: bool,
    #[arg(long = "vk-app-id", default_value = DEFAULT_VK_APP_ID)]
    vk_app_id: String,
    #[arg(long = "vk-app-secret", default_value = DEFAULT_VK_APP_SECRET)]
    vk_app_secret: String,
    #[arg(long = "vk-user-agent", default_value = DEFAULT_VK_USER_AGENT)]
    vk_user_agent: String,
    #[arg(long = "vk-device-id", default_value = DEFAULT_VK_DEVICE_ID)]
    vk_device_id: String,
    #[arg(long = "vk-captcha-mode", default_value = "rjs")]
    vk_captcha_mode: String,
    #[arg(long = "vk-credential-mode", default_value = "auto")]
    vk_credential_mode: String,
    #[arg(long = "vk-captcha-dir", default_value = "")]
    vk_captcha_dir: String,
    #[arg(long = "vk-captcha-wait", default_value = "15m")]
    vk_captcha_wait: String,

    // FragPoC flags (multi-transport parity)
    #[arg(long = "fragpoc-workers", default_value_t = 16)]
    fragpoc_workers: usize,
    #[arg(long = "fragpoc-down-window", default_value_t = 0)]
    fragpoc_down_window: usize,
    #[arg(long = "fragpoc-max-payload", default_value_t = 0)]
    fragpoc_max_payload: usize,
    #[arg(long = "fragpoc-port-pool", default_value = "")]
    fragpoc_port_pool: String,
    #[arg(long = "fragpoc-secure", default_value_t = false)]
    fragpoc_secure: bool,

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
    if !matches!(
        mode.as_str(),
        "h2" | "fragpoc" | "vkturn" | "vks" | "vksnative"
    ) {
        eprintln!("error: -transport must be h2, fragpoc, vkturn, vks, or vksnative");
        return ExitCode::from(2);
    }

    let vk_hash = if !args.vk_hash_file.trim().is_empty() {
        match std::fs::read_to_string(args.vk_hash_file.trim()) {
            Ok(s) => s.trim().to_string(),
            Err(e) => {
                eprintln!("error: -vk-hash-file: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        args.vk_hash.trim().to_string()
    };

    if mode == "vkturn"
        && !args.vk_direct
        && vk_hash.is_empty()
        && args.vk_turn_user.trim().is_empty()
        && args.vk_creds_cache.trim().is_empty()
    {
        eprintln!(
            "error: -transport vkturn requires -vk-hash, -vk-creds-cache, or pre-shared TURN creds"
        );
        return ExitCode::from(2);
    }
    let has_any_turn = !args.vk_turn_user.trim().is_empty()
        || !args.vk_turn_pass.trim().is_empty()
        || !args.vk_turn_urls.trim().is_empty();
    if has_any_turn
        && (args.vk_turn_user.trim().is_empty()
            || args.vk_turn_pass.trim().is_empty()
            || args.vk_turn_urls.trim().is_empty())
    {
        eprintln!("error: pre-shared VK TURN creds require all of -vk-turn-user/-vk-turn-pass/-vk-turn-urls");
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
            vk_hash_set = !vk_hash.is_empty(),
            vk_workers = args.vk_workers,
            vk_udp = args.vk_turn_udp,
            vk_direct = args.vk_direct,
            vk_app = %args.vk_app_id,
            vk_secret_set = !args.vk_app_secret.is_empty(),
            vk_ua = %args.vk_user_agent,
            vk_dev = %args.vk_device_id,
            vk_captcha = %args.vk_captcha_mode,
            vk_cred_mode = %args.vk_credential_mode,
            vk_captcha_dir = %args.vk_captcha_dir,
            vk_captcha_wait = %args.vk_captcha_wait,
            vk_turn_host = %args.vk_turn_host,
            vk_turn_port = %args.vk_turn_port,
            vk_frame = args.vk_frame,
            fragpoc_workers = args.fragpoc_workers,
            fragpoc_down_window = args.fragpoc_down_window,
            fragpoc_max_payload = args.fragpoc_max_payload,
            fragpoc_port_pool = %args.fragpoc_port_pool,
            fragpoc_secure = args.fragpoc_secure,
            vks_spec = %args.vks_spec,
            vks_token_set = !args.vks_token.is_empty(),
            vks_key_set = !args.vks_key.is_empty(),
            vks_dev = %args.vks_device_id,
            vks_chan = %args.vks_channel,
            vks_wake_dns = %args.vks_wake_dns,
            vks_wake_zone = %args.vks_wake_zone,
            vks_tr = %args.vks_transport,
            vks_dns = %args.vks_dns,
            state_path = DEFAULT_WGTURN_STATE_PATH,
            "validated Linux TUN config"
        );
        let _ = (ExpvarExtras::default(), PathBuf::new());
        eprintln!(
            "tamizdat-tun-linux: Linux-only TUN runtime (unsupported on {})",
            std::env::consts::OS
        );
        ExitCode::from(1)
    }

    #[cfg(target_os = "linux")]
    {
        match run_linux(&args, &mode, &vk_hash, so_mark, resolved, tun_opts).await {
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
    vk_hash: &str,
    so_mark: u32,
    resolved: ResolvedConfig,
    mut tun_opts: TunOptions,
) -> io::Result<()> {
    use std::sync::Arc;

    use tamizdat_client::{
        build_transport_dialer, ClientConfig, FragpocTransportConfig, RawDialHook, TransportConfig,
        TransportDialer, TransportMode, VkTurnTransportConfig, VksTransportConfig,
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

    enum LinuxUpstream {
        WgTurn(WgTurnProxyClient),
        Transport(Arc<TransportDialer>),
    }

    let upstream = if mode == "vkturn" && !args.vk_direct {
        let vk_hashes: Vec<String> = vk_hash
            .split([',', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let turn_urls: Vec<String> = args
            .vk_turn_urls
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let captcha_wait = parse_go_duration(&args.vk_captcha_wait)
            .unwrap_or_else(|_| Duration::from_secs(15 * 60));
        let wg_cfg = WgTurnProxyConfig {
            peer_addr: resolved.server_addr.clone(),
            workers: args.vk_workers,
            use_udp: args.vk_turn_udp,
            vk_hashes,
            device_id: args.vk_device_id.clone(),
            conn_password: hex::encode(resolved.master_short_id),
            vk_app_id: args.vk_app_id.clone(),
            vk_app_secret: args.vk_app_secret.clone(),
            user_agent: args.vk_user_agent.clone(),
            captcha_mode: args.vk_captcha_mode.clone(),
            captcha_dir: (!args.vk_captcha_dir.trim().is_empty())
                .then(|| PathBuf::from(args.vk_captcha_dir.trim())),
            captcha_wait,
            credential_mode: args.vk_credential_mode.clone(),
            turn_host: args.vk_turn_host.clone(),
            turn_port: args.vk_turn_port.clone(),
            sni: resolved.server_name.clone(),
            cred_cache: (!args.vk_creds_cache.trim().is_empty())
                .then(|| PathBuf::from(args.vk_creds_cache.trim())),
            state_path: PathBuf::from(DEFAULT_WGTURN_STATE_PATH),
            turn_user: args.vk_turn_user.clone(),
            turn_pass: args.vk_turn_pass.clone(),
            turn_urls,
            ..WgTurnProxyConfig::default()
        };
        let proxy = WgTurnProxyClient::start(wg_cfg).await?;
        LinuxUpstream::WgTurn(proxy)
    } else {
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
            fragpoc: FragpocTransportConfig {
                server_addr: resolved.server_addr.clone(),
                short_id: resolved.master_short_id,
                secure: args.fragpoc_secure,
                max_payload: args.fragpoc_max_payload,
                workers: args.fragpoc_workers,
                down_window: args.fragpoc_down_window,
                port_pool: args.fragpoc_port_pool.clone(),
                ..FragpocTransportConfig::default()
            },
            vkturn: VkTurnTransportConfig {
                server_addr: resolved.server_addr,
                short_id: resolved.master_short_id,
                vk_hashes: vk_hash.to_string(),
                sni: resolved.server_name,
                workers: args.vk_workers,
                use_udp: args.vk_turn_udp,
                turn_host: args.vk_turn_host.clone(),
                turn_port: args.vk_turn_port.clone(),
                direct: args.vk_direct,
                max_frame_payload: args.vk_frame,
                turn_user: args.vk_turn_user.clone(),
                turn_pass: args.vk_turn_pass.clone(),
                turn_urls: args.vk_turn_urls.clone(),
                cred_cache_path: (!args.vk_creds_cache.trim().is_empty())
                    .then(|| PathBuf::from(args.vk_creds_cache.trim())),
                captcha_dir: (!args.vk_captcha_dir.trim().is_empty())
                    .then(|| PathBuf::from(args.vk_captcha_dir.trim())),
                ..VkTurnTransportConfig::default()
            },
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
        let dialer = build_transport_dialer(tcfg).map_err(|e| io::Error::other(e.to_string()))?;
        LinuxUpstream::Transport(dialer)
    };

    let dialer: Arc<dyn AsyncDialer> = match &upstream {
        LinuxUpstream::WgTurn(p) => p.dialer(),
        LinuxUpstream::Transport(d) => Arc::clone(d) as Arc<dyn AsyncDialer>,
    };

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
    match upstream {
        LinuxUpstream::WgTurn(p) => p.stop().await,
        LinuxUpstream::Transport(d) => d.close(),
    }
    Ok(())
}
