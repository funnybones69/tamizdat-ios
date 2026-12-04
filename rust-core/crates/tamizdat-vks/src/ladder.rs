//! Multi-provider failover ladder & spec list parser (`internal/vks/ladder.go`).

use std::sync::Arc;
use std::time::Duration;

use rand::seq::SliceRandom;
use tokio::sync::watch;

use crate::beacon_dns::{login_required_providers, send_wake, send_wake_provider};
use crate::client::{run_client, ClientConfig};
use crate::watch::room_wake_key;
use crate::{parse_spec, VksConfig};

const PROVIDER_PREFIXES: &[&str] = &[
    "telemost:",
    "wbstream:",
    "jitsi:",
    "jazz:",
    "mts:",
    "builtin:",
];

/// Splits an assigned room spec `"provider:roomURL"` into `(provider, roomURL)`.
pub fn split_provider_room(spec: &str) -> Option<(String, String)> {
    let idx = spec.find(':')?;
    if idx == 0 || idx + 1 >= spec.len() {
        return None;
    }
    Some((spec[..idx].to_owned(), spec[idx + 1..].to_owned()))
}

fn has_provider_prefix(s: &str) -> bool {
    let trimmed = s.trim_start();
    PROVIDER_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

/// Splits a comma-separated list of `provider:room` specs (tolerating commas that aren't
/// followed by a known provider prefix).
pub fn parse_specs(list: &str) -> anyhow::Result<Vec<VksConfig>> {
    let mut raw_specs = Vec::new();
    let mut start = 0usize;
    for (i, ch) in list.char_indices() {
        if ch == ',' && has_provider_prefix(&list[i + 1..]) {
            raw_specs.push(&list[start..i]);
            start = i + 1;
        }
    }
    raw_specs.push(&list[start..]);

    let mut out = Vec::with_capacity(raw_specs.len());
    for s in raw_specs {
        out.push(parse_spec(s)?);
    }
    Ok(out)
}

/// Runs the VKS client over a shuffled list of room specs, failing over on link death.
pub async fn run_ladder(
    specs: Vec<ClientConfig>,
    mut retry_delay: Duration,
    max_cycles: usize,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    if specs.is_empty() {
        return Ok(());
    }
    if retry_delay.is_zero() {
        retry_delay = Duration::from_secs(2);
    }

    for cycle in 1usize.. {
        let mut order = specs.clone();
        order.shuffle(&mut rand::thread_rng());

        for (idx, mut cfg) in order.into_iter().enumerate() {
            if *shutdown.borrow() {
                return Ok(());
            }

            if !cfg.wake_dns_server.is_empty() && !cfg.wake_zone.is_empty() {
                match send_wake_provider(
                    &cfg.wake_dns_server,
                    &cfg.wake_zone,
                    &cfg.config.provider,
                    &cfg.short_id_hex,
                )
                .await
                {
                    Ok((spec, _flags)) => {
                        if spec.trim().is_empty() {
                            tracing::warn!(
                                "vks ladder: provider beacon for {} answered empty spec (login required: {:?}) — skipping",
                                cfg.config.provider,
                                login_required_providers()
                            );
                            continue;
                        }
                        if let Some((p, r)) = split_provider_room(&spec) {
                            cfg.config.provider = p;
                            cfg.config.room_url = r;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            "vks ladder: provider beacon for {} failed: {e}",
                            cfg.config.provider
                        );
                        let rk = room_wake_key(
                            &cfg.short_id_hex,
                            &cfg.config.provider,
                            &cfg.config.room_url,
                        );
                        let _ =
                            send_wake(&cfg.wake_dns_server, &cfg.wake_zone, &cfg.short_id_hex, &rk)
                                .await;
                    }
                }
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            return Ok(());
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                }
            }

            tracing::info!(
                "vks ladder: cycle={cycle} profile={} provider={} room={}",
                idx + 1,
                cfg.config.provider,
                cfg.config.room_url
            );
            let prov_log = cfg.config.provider.clone();
            let socks_log = cfg.listen_addr.clone();
            let err = run_client(
                cfg,
                Some(Arc::new(move || {
                    tracing::info!("vks ladder: profile {prov_log} up (socks {socks_log})");
                })),
                shutdown.clone(),
            )
            .await;
            if *shutdown.borrow() {
                return Ok(());
            }
            if let Err(e) = err {
                tracing::warn!("vks ladder: profile ended: {e} — failing over");
            }
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(retry_delay) => {}
            }
        }

        if max_cycles > 0 && cycle >= max_cycles {
            return Ok(());
        }
    }
    Ok(())
}
