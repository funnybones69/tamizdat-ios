//! `tamizdat-client`: local SOCKS5 + optional HTTP proxy tunneling through a
//! Tamizdat server — 100% CLI & multi-transport parity with Go
//! `cmd/tamizdat-client/main.go`.
//!
//! Supports `-transport h2`, `fragpoc`, `vkturn`, `vks`, and `vksnative`, and
//! accepts both Go single-dash flags (`-server`, `-servername`, `-pubkey`,
//! `-shortid`, `-listen`, `-transport`, ...) and GNU double-dash flags via
//! `tamizdat_core::cli_args::normalize_os_args`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use tamizdat_client::{
    build_transport_dialer, run_vks_ladder, serve_http_proxy, serve_socks5, ClientConfig,
    FragpocTransportConfig, HttpProxyConfig, Socks5Config, TransportConfig, TransportMode,
    VkTurnTransportConfig, VksTransportConfig,
};
use tamizdat_core::cli_args::normalize_os_args;
use tamizdat_core::AsyncDialer;
use tamizdat_transports::fragpoc::DEFAULT_WORKERS as FRAGPOC_DEFAULT_WORKERS;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    name = "tamizdat-client",
    about = "Tamizdat local SOCKS5/HTTP tunnel client"
)]
struct Cli {
    /// Complete tamizdat:// or samizdat:// configuration URL (alternative to individual flags).
    #[arg(long = "url", alias = "config-url", default_value = "")]
    url: String,

    /// Tamizdat server addr host:port.
    #[arg(long = "server", default_value = "")]
    server: String,

    /// TLS ServerName (SNI) — comma-separated cover domains.
    #[arg(long = "servername", default_value = "")]
    servername: String,

    /// Server X25519 public key (64 hex chars).
    #[arg(long = "pubkey", default_value = "")]
    pubkey: String,

    /// Master short ID (16 hex chars).
    #[arg(long = "shortid", default_value = "")]
    shortid: String,

    /// Local SOCKS5 listen address.
    #[arg(long = "listen", default_value = "127.0.0.1:1080")]
    listen: String,

    /// Optional local HTTP proxy listen address (CONNECT + forward).
    #[arg(long = "http-listen", default_value = "")]
    http_listen: String,

    /// Transport mode: h2, fragpoc, vkturn, vks, or vksnative.
    #[arg(long = "transport", default_value = "h2")]
    transport: String,

    /// TLS fingerprint family (mix/chrome/firefox/safari/edge/ios).
    #[arg(long = "fp", default_value = "mix")]
    fp: String,

    /// Enable TCP fragmentation on ClientHello.
    #[arg(
        long = "tcpfrag",
        default_value_t = true,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    tcpfrag: bool,

    /// Debug: V1 byte-cap rotation overlap allowance (-1 uses variant default).
    #[arg(long = "rotation-overlap", default_value_t = -1)]
    rotation_overlap: i32,

    /// Wire authentication version (1 or 2).
    #[arg(long = "wire-version", default_value_t = 2)]
    wire_version: u8,

    /// Optional directory for atomic on-disk cover-config bundle cache.
    #[arg(long = "bundle-cache-dir")]
    bundle_cache_dir: Option<PathBuf>,

    /// Disable server-pushed cover-config bundle fetching.
    #[arg(
        long = "no-bundle",
        default_value_t = false,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    no_bundle: bool,

    /// SOCKS5/HTTP username (requires --auth-pass).
    #[arg(long = "auth-user", default_value = "")]
    auth_user: String,

    /// SOCKS5/HTTP password (requires --auth-user).
    #[arg(long = "auth-pass", default_value = "")]
    auth_pass: String,

    /// Enable debug logging.
    #[arg(
        long = "debug",
        default_value_t = false,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    debug: bool,

    // --- FragPoC transport flags ---
    #[arg(long = "fragpoc-workers", default_value_t = FRAGPOC_DEFAULT_WORKERS)]
    fragpoc_workers: usize,
    #[arg(long = "fragpoc-down-window", default_value_t = 0)]
    fragpoc_down_window: usize,
    #[arg(long = "fragpoc-max-payload", default_value_t = 0)]
    fragpoc_max_payload: usize,
    #[arg(long = "fragpoc-port-pool", default_value = "")]
    fragpoc_port_pool: String,
    #[arg(
        long = "fragpoc-secure",
        default_value_t = false,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    fragpoc_secure: bool,

    // --- VK-TURN transport flags ---
    #[arg(long = "vk-hash", default_value = "")]
    vk_hash: String,
    #[arg(
        long = "vk-direct",
        default_value_t = false,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    vk_direct: bool,
    #[arg(long = "vk-workers", default_value_t = 12)]
    vk_workers: usize,
    #[arg(
        long = "vk-turn-udp",
        default_value_t = false,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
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
    #[arg(long = "vk-captcha-dir", default_value = "")]
    vk_captcha_dir: String,

    // --- VKS / VKS-native transport flags ---
    #[arg(long = "vks", default_value = "")]
    vks: String,
    #[arg(long = "vks-token", default_value = "")]
    vks_token: String,
    #[arg(long = "vks-key", default_value = "")]
    vks_key: String,
    #[arg(long = "vks-device-id", default_value = "")]
    vks_device_id: String,
    #[arg(long = "vks-channel-id", default_value = "")]
    vks_channel_id: String,
    #[arg(long = "vks-wake-dns", default_value = "")]
    vks_wake_dns: String,
    #[arg(long = "vks-wake-zone", default_value = "")]
    vks_wake_zone: String,
    #[arg(long = "vks-transport", default_value = "")]
    vks_transport: String,
    #[arg(long = "vks-dns", default_value = "")]
    vks_dns: String,
}

fn parse_sni_pool(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn first_sni(raw: &str) -> String {
    parse_sni_pool(raw).into_iter().next().unwrap_or_default()
}

fn parse_short_id(raw: &str) -> Result<[u8; 8]> {
    let bytes = hex::decode(raw.trim()).context("--shortid must be hex")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("--shortid must be exactly 16 hex characters (8 bytes)"))
}

fn parse_pubkey(raw: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(raw.trim()).context("--pubkey must be hex")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("--pubkey must be 64 hex chars (32 bytes)"))
}

fn non_empty_path(raw: &str) -> Option<PathBuf> {
    let t = raw.trim();
    if t.is_empty() {
        None
    } else {
        Some(PathBuf::from(t))
    }
}

fn build_h2_config(cli: &Cli) -> Result<ClientConfig> {
    let mut cfg = if !cli.url.trim().is_empty() {
        ClientConfig::from_url(&cli.url).context("parse --url")?
    } else {
        if cli.server.is_empty() || cli.shortid.is_empty() {
            bail!("--server and --shortid (or --url) are required");
        }
        if cli.servername.is_empty() || cli.pubkey.is_empty() {
            bail!("--servername and --pubkey (or --url) are required for --transport h2");
        }
        let public_key = parse_pubkey(&cli.pubkey)?;
        let master_short_id = parse_short_id(&cli.shortid)?;
        let pool = parse_sni_pool(&cli.servername);
        let first = pool.first().cloned().unwrap_or_default();
        ClientConfig {
            server_addr: cli.server.clone(),
            server_name: first.clone(),
            primary_sni: first,
            server_names: pool,
            public_key,
            master_short_id,
            fingerprint: cli.fp.clone(),
            ..ClientConfig::default()
        }
    };

    cfg.tcp_fragmentation = cli.tcpfrag;
    cfg.wire_version = cli.wire_version;
    cfg.bundle_enabled = !cli.no_bundle;
    if cli.bundle_cache_dir.is_some() {
        cfg.bundle_cache_dir = cli.bundle_cache_dir.clone();
    }
    if cli.rotation_overlap >= 0 {
        cfg.rotation_overlap_allowance = cli.rotation_overlap;
    }
    Ok(cfg)
}

fn build_vks_transport_config(cli: &Cli) -> VksTransportConfig {
    VksTransportConfig {
        spec: cli.vks.clone(),
        short_id_hex: cli.shortid.trim().to_owned(),
        provider_token: cli.vks_token.clone(),
        key_hex: cli.vks_key.clone(),
        device_id_path: cli.vks_device_id.clone(),
        channel_id: cli.vks_channel_id.clone(),
        wake_dns_server: cli.vks_wake_dns.clone(),
        wake_zone: cli.vks_wake_zone.clone(),
        transport_override: cli.vks_transport.clone(),
        dns_server: cli.vks_dns.clone(),
        listen_addr: cli.listen.clone(),
    }
}

fn build_transport_config(cli: &Cli) -> Result<TransportConfig> {
    let mode = TransportMode::parse(&cli.transport).map_err(|e| anyhow::anyhow!("{e}"))?;
    match mode {
        TransportMode::H2 => Ok(TransportConfig {
            mode,
            h2: build_h2_config(cli)?,
            ..TransportConfig::default()
        }),
        TransportMode::FragPoc => {
            if cli.server.is_empty() || cli.shortid.is_empty() {
                bail!("--server and --shortid required for --transport fragpoc");
            }
            let short_id = parse_short_id(&cli.shortid)?;
            Ok(TransportConfig {
                mode,
                fragpoc: FragpocTransportConfig {
                    server_addr: cli.server.clone(),
                    short_id,
                    secure: cli.fragpoc_secure,
                    max_payload: cli.fragpoc_max_payload,
                    workers: cli.fragpoc_workers,
                    down_window: cli.fragpoc_down_window,
                    port_pool: cli.fragpoc_port_pool.clone(),
                    ..FragpocTransportConfig::default()
                },
                ..TransportConfig::default()
            })
        }
        TransportMode::VkTurn => {
            if cli.server.is_empty() || cli.shortid.is_empty() {
                bail!("--server and --shortid required for --transport vkturn");
            }
            if !cli.vk_direct && cli.vk_hash.trim().is_empty() && cli.vk_turn_user.is_empty() {
                bail!("--vk-hash or --vk-turn-user/--vk-turn-pass required for --transport vkturn unless --vk-direct is set");
            }
            let short_id = parse_short_id(&cli.shortid)?;
            Ok(TransportConfig {
                mode,
                vkturn: VkTurnTransportConfig {
                    server_addr: cli.server.clone(),
                    short_id,
                    vk_hashes: cli.vk_hash.clone(),
                    sni: first_sni(&cli.servername),
                    workers: cli.vk_workers,
                    use_udp: cli.vk_turn_udp,
                    turn_host: cli.vk_turn_host.clone(),
                    turn_port: cli.vk_turn_port.clone(),
                    direct: cli.vk_direct,
                    max_frame_payload: cli.vk_frame,
                    connect_timeout: Duration::from_secs(30),
                    turn_user: cli.vk_turn_user.clone(),
                    turn_pass: cli.vk_turn_pass.clone(),
                    turn_urls: cli.vk_turn_urls.clone(),
                    cred_cache_path: non_empty_path(&cli.vk_creds_cache),
                    captcha_dir: non_empty_path(&cli.vk_captcha_dir),
                    ..VkTurnTransportConfig::default()
                },
                ..TransportConfig::default()
            })
        }
        TransportMode::VksNative => {
            if cli.shortid.is_empty() {
                bail!("--shortid required for --transport vksnative");
            }
            if cli.vks.trim().is_empty() {
                bail!("--vks provider:roomURL required for --transport vksnative");
            }
            if cli.pubkey.is_empty() {
                bail!("--pubkey required for --transport vksnative (server static key)");
            }
            let master_short_id = parse_short_id(&cli.shortid)?;
            let public_key = parse_pubkey(&cli.pubkey)?;
            let pool = parse_sni_pool(&cli.servername);
            let first = pool.first().cloned().unwrap_or_default();
            let mut h2_cfg = ClientConfig {
                server_addr: "vks-dc:443".into(),
                server_name: first.clone(),
                primary_sni: first,
                server_names: pool,
                public_key,
                master_short_id,
                fingerprint: cli.fp.clone(),
                tcp_fragmentation: cli.tcpfrag,
                wire_version: cli.wire_version,
                bundle_enabled: !cli.no_bundle,
                bundle_cache_dir: cli.bundle_cache_dir.clone(),
                min_transports: 1,
                max_transports: 1,
                ..ClientConfig::default()
            };
            if cli.rotation_overlap >= 0 {
                h2_cfg.rotation_overlap_allowance = cli.rotation_overlap;
            }
            Ok(TransportConfig {
                mode,
                h2: h2_cfg,
                vks: build_vks_transport_config(cli),
                ..TransportConfig::default()
            })
        }
        TransportMode::Vks => {
            if cli.shortid.is_empty() {
                bail!("--shortid required for --transport vks");
            }
            if cli.vks.trim().is_empty() {
                bail!("--vks provider:roomURL required for --transport vks");
            }
            // Validate shortid hex eagerly matching Go main.go:130.
            let _ = parse_short_id(&cli.shortid)?;
            Ok(TransportConfig {
                mode,
                vks: build_vks_transport_config(cli),
                ..TransportConfig::default()
            })
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse_from(normalize_os_args(std::env::args_os()));

    let filter = if cli.debug { "debug" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .init();

    if cli.auth_user.is_empty() != cli.auth_pass.is_empty() {
        bail!("--auth-user and --auth-pass must be set together");
    }

    let transport_cfg = build_transport_config(&cli)?;

    // Standalone legacy olcRTC VKS ladder owns the SOCKS5 listener directly,
    // matching Go cmd/tamizdat-client/main.go `case "vks"`.
    if transport_cfg.mode == TransportMode::Vks {
        let (stop_tx, stop_rx) = watch::channel(false);
        let sig_task = tokio::spawn(async move {
            shutdown_signal().await;
            info!("shutdown signal received");
            let _ = stop_tx.send(true);
        });
        info!(
            listen = %transport_cfg.vks.listen_addr,
            vks = %transport_cfg.vks.spec,
            "tamizdat-client vks ladder starting"
        );
        let res = run_vks_ladder(&transport_cfg.vks, Duration::from_secs(2), 0, stop_rx).await;
        sig_task.abort();
        res.context("vks client")?;
        return Ok(());
    }

    let mode = transport_cfg.mode;
    let dialer_handle = build_transport_dialer(transport_cfg).context("client transport init")?;
    let dialer: Arc<dyn AsyncDialer> = dialer_handle.clone();

    let socks_listener = TcpListener::bind(&cli.listen)
        .await
        .with_context(|| format!("bind SOCKS5 listener on {}", cli.listen))?;
    info!(
        listen = %cli.listen,
        server = %dialer_handle.server_summary(),
        transport = mode.as_str(),
        sni = %dialer_handle.sni_summary(),
        "tamizdat-client SOCKS5 listening"
    );

    let socks_cfg = Socks5Config {
        auth_user: cli.auth_user.clone(),
        auth_pass: cli.auth_pass.clone(),
        debug: cli.debug,
    };
    let socks_task = tokio::spawn(serve_socks5(socks_listener, Arc::clone(&dialer), socks_cfg));

    let http_task = if !cli.http_listen.trim().is_empty() {
        let http_listener = TcpListener::bind(&cli.http_listen)
            .await
            .with_context(|| format!("bind HTTP proxy listener on {}", cli.http_listen))?;
        info!(listen = %cli.http_listen, "tamizdat-client HTTP proxy listening");
        let http_cfg = HttpProxyConfig {
            auth_user: cli.auth_user.clone(),
            auth_pass: cli.auth_pass.clone(),
            debug: cli.debug,
        };
        Some(tokio::spawn(serve_http_proxy(
            http_listener,
            Arc::clone(&dialer),
            http_cfg,
        )))
    } else {
        None
    };

    shutdown_signal().await;
    info!("shutdown signal received");
    socks_task.abort();
    if let Some(t) = http_task {
        t.abort();
    }
    dialer_handle.close();
    if mode == TransportMode::VksNative {
        tamizdat_vks::nativeconn::shutdown_native_sessions();
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBHEX: &str = "1ecb6d89948bda812bcbd56eff43bd63f94d2a2a32c3d52ebfee0010e4634363";
    const SIDHEX: &str = "d1b122782219759f";

    #[test]
    fn parses_go_single_dash_cli_flags_and_url() {
        let args = normalize_os_args([
            "tamizdat-client".into(),
            "-server".into(),
            "127.0.0.1:8443".into(),
            "-servername".into(),
            "ok.ru,vk.com".into(),
            "-pubkey".into(),
            PUBHEX.into(),
            "-shortid".into(),
            SIDHEX.into(),
            "-listen".into(),
            "127.0.0.1:1080".into(),
            "-debug".into(),
        ]);
        let cli = Cli::parse_from(args);
        let cfg = build_h2_config(&cli).unwrap();
        assert_eq!(cfg.server_addr, "127.0.0.1:8443");
        assert_eq!(cfg.server_names, vec!["ok.ru", "vk.com"]);
        assert!(cli.debug);
        assert!(cli.tcpfrag);

        // Bare -tcpfrag, -tcpfrag=false, and -tcpfrag=true must all match Go flag.Bool.
        let bare = Cli::parse_from(normalize_os_args([
            "tamizdat-client".into(),
            "-tcpfrag".into(),
        ]));
        assert!(bare.tcpfrag);
        let off = Cli::parse_from(normalize_os_args([
            "tamizdat-client".into(),
            "-tcpfrag=false".into(),
        ]));
        assert!(!off.tcpfrag);
        let on = Cli::parse_from(normalize_os_args([
            "tamizdat-client".into(),
            "-tcpfrag=true".into(),
        ]));
        assert!(on.tcpfrag);
    }

    #[test]
    fn parses_go_single_dash_flags_for_all_transports() {
        // FragPoC
        let fp_cli = Cli::parse_from(normalize_os_args([
            "tamizdat-client".into(),
            "-transport".into(),
            "fragpoc".into(),
            "-server".into(),
            "10.0.0.1:31500".into(),
            "-shortid".into(),
            SIDHEX.into(),
            "-fragpoc-workers".into(),
            "32".into(),
            "-fragpoc-down-window".into(),
            "4".into(),
            "-fragpoc-max-payload".into(),
            "220".into(),
            "-fragpoc-port-pool".into(),
            "31510-31515,31520".into(),
            "-fragpoc-secure".into(),
        ]));
        let fp_cfg = build_transport_config(&fp_cli).expect("fragpoc config");
        assert_eq!(fp_cfg.mode, TransportMode::FragPoc);
        assert!(fp_cfg.fragpoc.secure);
        assert_eq!(fp_cfg.fragpoc.workers, 32);
        assert_eq!(fp_cfg.fragpoc.max_payload, 220);
        assert_eq!(fp_cfg.fragpoc.port_pool, "31510-31515,31520");

        // VK-TURN
        let vk_cli = Cli::parse_from(normalize_os_args([
            "tamizdat-client".into(),
            "-transport".into(),
            "vkturn".into(),
            "-server".into(),
            "10.0.0.1:3478".into(),
            "-shortid".into(),
            SIDHEX.into(),
            "-vk-hash".into(),
            "hash1,hash2".into(),
            "-vk-workers".into(),
            "8".into(),
            "-vk-turn-udp".into(),
            "-vk-frame".into(),
            "1100".into(),
            "-vk-creds-cache".into(),
            "/tmp/vk.json".into(),
        ]));
        let vk_cfg = build_transport_config(&vk_cli).expect("vkturn config");
        assert_eq!(vk_cfg.mode, TransportMode::VkTurn);
        assert!(vk_cfg.vkturn.use_udp);
        assert_eq!(vk_cfg.vkturn.workers, 8);
        assert_eq!(vk_cfg.vkturn.max_frame_payload, 1100);
        assert_eq!(
            vk_cfg.vkturn.cred_cache_path,
            Some(PathBuf::from("/tmp/vk.json"))
        );

        // VKS Native (no -servername required, matching Go)
        let vn_cli = Cli::parse_from(normalize_os_args([
            "tamizdat-client".into(),
            "-transport".into(),
            "vksnative".into(),
            "-shortid".into(),
            SIDHEX.into(),
            "-pubkey".into(),
            PUBHEX.into(),
            "-vks".into(),
            "telemost:https://telemost.yandex.ru/j/123,mts:https://my.mts-link.ru/j/456".into(),
            "-vks-wake-dns".into(),
            "77.88.8.8:53".into(),
            "-vks-wake-zone".into(),
            "w.example.com".into(),
            "-vks-channel-id".into(),
            "chan-1".into(),
        ]));
        let vn_cfg = build_transport_config(&vn_cli).expect("vksnative config");
        assert_eq!(vn_cfg.mode, TransportMode::VksNative);
        assert_eq!(vn_cfg.vks.wake_dns_server, "77.88.8.8:53");
        assert_eq!(vn_cfg.vks.wake_zone, "w.example.com");
        assert_eq!(vn_cfg.vks.channel_id, "chan-1");

        // VKS legacy ladder
        let vks_cli = Cli::parse_from(normalize_os_args([
            "tamizdat-client".into(),
            "-transport".into(),
            "vks".into(),
            "-shortid".into(),
            SIDHEX.into(),
            "-vks".into(),
            "builtin:room-a".into(),
            "-vks-key".into(),
            PUBHEX.into(),
            "-vks-token".into(),
            "tok123".into(),
        ]));
        let vks_cfg = build_transport_config(&vks_cli).expect("vks config");
        assert_eq!(vks_cfg.mode, TransportMode::Vks);
        assert_eq!(vks_cfg.vks.key_hex, PUBHEX);
        assert_eq!(vks_cfg.vks.provider_token, "tok123");
    }
}
