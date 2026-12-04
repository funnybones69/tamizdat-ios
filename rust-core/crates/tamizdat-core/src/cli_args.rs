//! Go `flag`-compatible CLI argument normalizer (`PANEL_CONTRACT.md` §3.1).
//!
//! Systemd units and `scripts/install.sh` pass Go-style single-dash long flags
//! (`-server-db /etc/tamizdat/data.db`, `-pidfile=...`, `-debug`). Calling
//! [`normalize_os_args`] before `clap::Parser::parse_from` lets every binary
//! accept both `-flag` and `--flag` seamlessly.

use std::ffi::OsString;

/// Normalize Go-style single-dash long flags (`-foo` -> `--foo`,
/// `-foo=bar` -> `--foo=bar`) while leaving `argv[0]`, `--` sentinel + trailing
/// positional arguments, single-character short flags (`-h`, `-V`), and
/// negative numbers (`-1`, `-50ms`) untouched.
pub fn normalize_go_args<I, S>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut out = Vec::new();
    let mut after_double_dash = false;
    for (idx, raw) in args.into_iter().enumerate() {
        let arg = raw.into();
        if idx == 0 || after_double_dash {
            out.push(arg);
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            out.push(arg);
            continue;
        }
        out.push(normalize_single_arg(arg));
    }
    out
}

/// Convenience wrapper over `std::env::args_os()`, converting lossy only when
/// needed for flag prefix inspection while preserving raw OS strings for paths.
pub fn normalize_os_args<I>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = OsString>,
{
    let mut out = Vec::new();
    let mut after_double_dash = false;
    for (idx, arg) in args.into_iter().enumerate() {
        if idx == 0 || after_double_dash {
            out.push(arg);
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            out.push(arg);
            continue;
        }
        match arg.to_str() {
            Some(s) if needs_double_dash(s) => out.push(OsString::from(format!("-{s}"))),
            _ => out.push(arg),
        }
    }
    out
}

fn normalize_single_arg(arg: String) -> String {
    if needs_double_dash(&arg) {
        format!("-{arg}")
    } else {
        arg
    }
}

fn needs_double_dash(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    let name = rest.split_once('=').map_or(rest, |(k, _)| k);
    name.len() > 1
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_go_style_long_flags_and_preserves_short_and_positionals() {
        let argv = [
            "tamizdat-server",
            "-server-db",
            "/etc/tamizdat/data.db",
            "-pidfile=/run/tamizdat-server-app.pid",
            "--genkeys",
            "-debug",
            "-h",
            "-1",
            "--",
            "-not-a-flag",
        ];
        assert_eq!(
            normalize_go_args(argv),
            vec![
                "tamizdat-server",
                "--server-db",
                "/etc/tamizdat/data.db",
                "--pidfile=/run/tamizdat-server-app.pid",
                "--genkeys",
                "--debug",
                "-h",
                "-1",
                "--",
                "-not-a-flag",
            ]
        );
    }

    #[test]
    fn os_args_normalization_matches() {
        let argv = [
            OsString::from("tamizdat-geo"),
            OsString::from("-geoip=/etc/tamizdat/geoip.dat"),
            OsString::from("cidrs"),
            OsString::from("ru"),
        ];
        assert_eq!(
            normalize_os_args(argv),
            vec![
                OsString::from("tamizdat-geo"),
                OsString::from("--geoip=/etc/tamizdat/geoip.dat"),
                OsString::from("cidrs"),
                OsString::from("ru"),
            ]
        );
    }
}
