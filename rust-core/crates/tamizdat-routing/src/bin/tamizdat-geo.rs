//! `tamizdat-geo` CLI — 100% parity port of Go `cmd/tamizdat-geo/main.go`.
//!
//! Usage:
//! `tamizdat-geo -geoip a.dat[,b] -geosite c.dat <cidrs|domains|ip-names|site-names> [group]`

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use tamizdat_core::cli_args::normalize_os_args;
use tamizdat_routing::geo_dat::{geoip_cidrs_opt, geosite_domain_values_opt, GeoDB};

#[derive(Debug, Parser)]
#[command(
    name = "tamizdat-geo",
    about = "Inspect Xray/V2Ray geoip.dat and geosite.dat files",
    override_usage = "tamizdat-geo -geoip a.dat[,b] -geosite c.dat <cidrs|domains|ip-names|site-names> [group]"
)]
struct Cli {
    /// Comma-separated geoip.dat paths
    #[arg(long = "geoip", default_value = "")]
    geoip: String,

    /// Comma-separated geosite.dat paths
    #[arg(long = "geosite", default_value = "")]
    geosite: String,

    /// Mode and optional group (`cidrs <group>`, `domains <group>`, `ip-names`, `site-names`)
    #[arg(trailing_var_arg = true)]
    args: Vec<String>,
}

fn split_list(raw: &str) -> Vec<PathBuf> {
    raw.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn print_usage() {
    eprintln!(
        "usage: tamizdat-geo -geoip a.dat[,b] -geosite c.dat <cidrs|domains|ip-names|site-names> [group]"
    );
}

fn main() -> ExitCode {
    let normalized = normalize_os_args(std::env::args_os());
    let cli = match Cli::try_parse_from(normalized) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(2);
        }
    };

    let mode = cli.args.first().map(String::as_str).unwrap_or("");
    let group = cli.args.get(1).map(String::as_str).unwrap_or("");
    let needs_group = matches!(mode, "cidrs" | "domains");

    if cli.args.is_empty()
        || cli.args.len() > 2
        || (needs_group && group.is_empty())
        || (!needs_group && cli.args.len() != 1)
    {
        print_usage();
        return ExitCode::from(2);
    }

    let db = match GeoDB::load_multi(&split_list(&cli.geoip), &split_list(&cli.geosite)) {
        Ok(db) => db,
        Err(err) => {
            eprintln!("tamizdat-geo: {err}");
            return ExitCode::FAILURE;
        }
    };

    match mode {
        "cidrs" => {
            for prefix in geoip_cidrs_opt(db.as_ref(), group) {
                println!("{prefix}");
            }
        }
        "domains" => {
            for domain in geosite_domain_values_opt(db.as_ref(), group) {
                println!("{domain}");
            }
        }
        "ip-names" => {
            if let Some(d) = db.as_ref() {
                for name in d.geoip_names() {
                    println!("{name}");
                }
            }
        }
        "site-names" => {
            if let Some(d) = db.as_ref() {
                for name in d.geosite_names() {
                    println!("{name}");
                }
            }
        }
        _ => {
            print_usage();
            return ExitCode::from(2);
        }
    }

    ExitCode::SUCCESS
}
