//! `wgturnclient` CLI binary — 1:1 port of Go `cmd/wgturnclient/main.go`.
//! Accepts Go-style single-dash flags via `tamizdat_core::cli_args::normalize_os_args`.

use std::fs;
use std::io::{self, BufRead};
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use serde::Deserialize;
use tamizdat_core::cli_args::normalize_os_args;
use tamizdat_transports::wgturnclient::{parse_hashes, Config, Credentials, Runner};
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "wgturnclient",
    about = "Multi-room VK TURN WireGuard bonding client"
)]
struct Args {
    /// Override TURN server IP/host
    #[arg(long = "turn", default_value = "")]
    turn_host: String,

    /// Override TURN server port
    #[arg(long = "port", default_value = "")]
    turn_port: String,

    /// Local WireGuard UDP listen address
    #[arg(long = "listen", default_value = "127.0.0.1:9000")]
    listen: String,

    /// Comma-separated VK call hashes or join links
    #[arg(long = "vk", default_value = "")]
    vk_hash: String,

    /// Secondary fallback VK call hash
    #[arg(long = "vk2", default_value = "")]
    secondary_hash: String,

    /// Server VPS DTLS endpoint (host:port)
    #[arg(long = "peer", default_value = "")]
    peer_addr: String,

    /// Worker count (multiple of 12)
    #[arg(short = 'n', long = "n", default_value_t = 24)]
    workers: usize,

    /// Use TURN over TCP
    #[arg(long = "tcp", default_value_t = false)]
    use_tcp: bool,

    /// Use TURN over UDP
    #[arg(long = "udp", default_value_t = false)]
    use_udp: bool,

    /// Enable split tunneling (exclude VK/OK & RFC1918 CIDRs)
    #[arg(long = "split", default_value_t = false)]
    split_tunnel: bool,

    /// SNI for DTLS
    #[arg(long = "sni", default_value = "")]
    sni: String,

    /// Disable Yandex DNS
    #[arg(long = "nodns", default_value_t = false)]
    no_dns: bool,

    /// VK App ID
    #[arg(long = "vk-app-id", default_value = "6287487")]
    vk_app_id: String,

    /// VK App Secret
    #[arg(long = "vk-app-secret", default_value = "QbYic1K3lEV5kTGiqlq2")]
    vk_app_secret: String,

    /// Unique device identifier
    #[arg(long = "device-id", default_value = "unknown")]
    device_id: String,

    /// HTTP User-Agent string
    #[arg(long = "user-agent", default_value = "")]
    user_agent: String,

    /// Connection password or Tamizdat shortID
    #[arg(long = "password", default_value = "")]
    conn_password: String,

    /// Captcha mode: rjs, wv, or manual
    #[arg(long = "captcha-mode", default_value = "rjs")]
    captcha_mode: String,

    /// Optional JSON file containing preloaded TURN credentials
    #[arg(long = "creds-file")]
    creds_file: Option<PathBuf>,
}

#[derive(Deserialize)]
struct PreloadedCredsWire {
    username: String,
    password: String,
    turn_servers: Vec<String>,
    #[serde(default)]
    lifetime_sec: i64,
}

fn load_preloaded_creds(path: &PathBuf) -> Result<(Credentials, usize, i64), String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    let wire: PreloadedCredsWire =
        serde_json::from_slice(&raw).map_err(|e| format!("parse creds file: {e}"))?;
    if wire.username.is_empty() || wire.password.is_empty() || wire.turn_servers.is_empty() {
        return Err("empty username/password/turn_servers".into());
    }
    let lifetime = if wire.lifetime_sec > 0 {
        wire.lifetime_sec
    } else {
        3600
    };
    let count = wire.turn_servers.len();
    Ok((
        Credentials {
            user: wire.username,
            pass: wire.password,
            source: "preloaded".into(),
            turn_urls: wire.turn_servers,
            turn_servers: Vec::new(),
            lifetime,
        },
        count,
        lifetime,
    ))
}

fn print_and_save_config(final_conf: String) {
    println!();
    println!("╔══════════════ WireGuard Config ══════════════╗");
    for line in final_conf.lines() {
        println!("║ {:<44} ║", line);
    }
    println!("╚══════════════════════════════════════════════╝");
    let body = format!("{final_conf}\n");
    if let Err(err) = fs::write("wg-turn.conf", body) {
        tracing::error!(%err, "failed to save wg-turn.conf");
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions("wg-turn.conf", fs::Permissions::from_mode(0o600));
        }
        tracing::info!("saved WireGuard config to wg-turn.conf");
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let norm_args = normalize_os_args(std::env::args_os());
    let args = Args::parse_from(norm_args);

    let mut raw_vk_hash = args.vk_hash.clone();
    let mut preloaded_creds = None;
    if let Some(ref path) = args.creds_file {
        match load_preloaded_creds(path) {
            Ok((creds, count, lifetime)) => {
                tracing::info!(
                    path = %path.display(),
                    turn_servers = count,
                    lifetime,
                    "loaded preloaded TURN credentials"
                );
                preloaded_creds = Some(creds);
                if raw_vk_hash.is_empty() {
                    raw_vk_hash = "preloaded".into();
                }
            }
            Err(err) => {
                eprintln!("[wgturnclient] -creds-file: {err}");
                std::process::exit(1);
            }
        }
    }

    if args.peer_addr.is_empty() || raw_vk_hash.is_empty() {
        eprintln!("[wgturnclient] both -peer and -vk are required");
        std::process::exit(1);
    }

    let hashes = parse_hashes(&raw_vk_hash);
    if hashes.is_empty() {
        eprintln!("[wgturnclient] no valid VK hashes provided");
        std::process::exit(1);
    }

    let runner = match Runner::new(Config {
        listen: args.listen,
        peer_addr: args.peer_addr,
        workers: args.workers,
        use_udp: args.use_udp,
        use_tcp: args.use_tcp,
        vk_hashes: hashes,
        secondary_hash: args.secondary_hash,
        device_id: args.device_id,
        conn_password: args.conn_password,
        vk_app_id: args.vk_app_id,
        vk_app_secret: args.vk_app_secret,
        user_agent: args.user_agent,
        captcha_mode: args.captcha_mode,
        no_dns: args.no_dns,
        preloaded_creds,
        on_config: Some(Arc::new(print_and_save_config)),
        turn_host: args.turn_host,
        turn_port: args.turn_port,
        sni: args.sni,
        split_tunnel: args.split_tunnel,
        ..Default::default()
    }) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("[wgturnclient] {err}");
            std::process::exit(1);
        }
    };

    let (stop_tx, stop_rx) = watch::channel(false);

    // Ctrl-C / SIGTERM shutdown handler.
    let sig_tx = stop_tx.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("received interrupt signal, shutting down");
        let _ = sig_tx.send(true);
    });

    // Stdin control loop (PAUSE / RESUME / STOP / CAPTCHA_RESULT|<val>).
    let stdin_runner = Arc::clone(&runner);
    let stdin_tx = stop_tx.clone();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines().map_while(Result::ok) {
            let trimmed = line.trim();
            match trimmed {
                "PAUSE" => stdin_runner.set_paused(true),
                "RESUME" => stdin_runner.set_paused(false),
                "STOP" => {
                    let _ = stdin_tx.send(true);
                    break;
                }
                _ => {
                    if let Some(res) = trimmed.strip_prefix("CAPTCHA_RESULT|") {
                        stdin_runner.submit_captcha_result(res.to_owned());
                    }
                }
            }
        }
    });

    if let Err(err) = runner.start(stop_rx).await {
        eprintln!("[wgturnclient] {err}");
        std::process::exit(1);
    }
    runner.shutdown();
}
