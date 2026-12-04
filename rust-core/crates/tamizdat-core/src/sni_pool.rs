//! Curated cover-SNI pool and masquerade origin matching — port of Go `sni_pool.go`.

use std::collections::HashMap;

use rand::Rng;

use crate::bundle::SniEntry;

/// Curated Russian cover-SNI pool with approximate Zipf weights.
pub const DEFAULT_RUSSIAN_COVER_SNIS: &[(&str, i64)] = &[
    ("yandex.ru", 100),
    ("vk.com", 90),
    ("mail.ru", 75),
    ("ok.ru", 65),
    ("rambler.ru", 35),
    ("avito.ru", 50),
    ("ozon.ru", 45),
    ("wildberries.ru", 40),
    ("sberbank.ru", 38),
    ("gosuslugi.ru", 35),
    ("rutube.ru", 30),
    ("dzen.ru", 28),
    ("market.yandex.ru", 25),
    ("mts.ru", 22),
    ("megafon.ru", 20),
    ("beeline.ru", 18),
    ("tele2.ru", 16),
    ("rt.ru", 15),
    ("pochta.ru", 14),
    ("nalog.gov.ru", 12),
    ("kinopoisk.ru", 22),
    ("hh.ru", 20),
    ("lenta.ru", 18),
    ("ria.ru", 17),
    ("tass.ru", 15),
    ("rg.ru", 13),
    ("kommersant.ru", 12),
    ("vedomosti.ru", 11),
    ("rbc.ru", 14),
    ("mvideo.ru", 10),
    ("eldorado.ru", 9),
    ("dns-shop.ru", 9),
    ("kassir.ru", 7),
    ("afisha.ru", 7),
    ("pikabu.ru", 13),
    ("habr.com", 11),
    ("livejournal.com", 8),
    ("vc.ru", 7),
];

/// Return the curated cover-SNI pool with Zipf weights.
pub fn default_russian_cover_snis() -> Vec<SniEntry> {
    DEFAULT_RUSSIAN_COVER_SNIS
        .iter()
        .map(|&(sni, weight)| SniEntry {
            sni: sni.to_string(),
            weight,
        })
        .collect()
}

/// Return just the SNI hostnames from the curated cover pool.
pub fn default_russian_cover_sni_names() -> Vec<String> {
    DEFAULT_RUSSIAN_COVER_SNIS
        .iter()
        .map(|&(sni, _)| sni.to_string())
        .collect()
}

/// Return the default `sni -> origin` masquerade map (origin == sni).
pub fn default_russian_cover_masquerade_pool() -> HashMap<String, String> {
    DEFAULT_RUSSIAN_COVER_SNIS
        .iter()
        .map(|&(sni, _)| (sni.to_string(), sni.to_string()))
        .collect()
}

/// Resolve a probe SNI against a masquerade pool:
/// 1. Exact case-folded match.
/// 2. Leading `www.` stripped match.
/// 3. Suffix wildcard (`*.domain`) matching on a dot boundary.
pub fn lookup_masquerade_origin<'a>(
    pool: &'a HashMap<String, String>,
    sni: &str,
) -> Option<&'a str> {
    if pool.is_empty() || sni.is_empty() {
        return None;
    }
    let lowered = sni.to_ascii_lowercase();
    if let Some(origin) = pool.get(&lowered).filter(|o| !o.is_empty()) {
        return Some(origin.as_str());
    }
    if let Some(stripped) = lowered.strip_prefix("www.") {
        if let Some(origin) = pool.get(stripped).filter(|o| !o.is_empty()) {
            return Some(origin.as_str());
        }
    }
    for (key, origin) in pool {
        if origin.is_empty() {
            continue;
        }
        if let Some(rest) = key.strip_prefix('*') {
            if rest.starts_with('.') && lowered.ends_with(rest) && lowered.len() > rest.len() {
                return Some(origin.as_str());
            }
        }
    }
    None
}

/// Pick a weighted-random SNI from `entries` using OS entropy.
pub fn pick_weighted_sni(entries: &[SniEntry]) -> Option<&str> {
    if entries.is_empty() {
        return None;
    }
    let total: u64 = entries
        .iter()
        .filter(|e| e.weight > 0)
        .map(|e| e.weight as u64)
        .sum();
    if total == 0 {
        return Some(entries[0].sni.as_str());
    }
    let target = rand::rngs::OsRng.gen_range(0..total);
    let mut cumulative = 0u64;
    for entry in entries {
        if entry.weight <= 0 {
            continue;
        }
        cumulative += entry.weight as u64;
        if target < cumulative {
            return Some(entry.sni.as_str());
        }
    }
    entries.last().map(|e| e.sni.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masquerade_lookup_handles_case_www_and_wildcard() {
        let mut pool = HashMap::new();
        pool.insert("yandex.ru".into(), "yandex.ru".into());
        pool.insert("*.cdn.example.com".into(), "origin.example.com".into());

        assert_eq!(
            lookup_masquerade_origin(&pool, "YANDEX.RU"),
            Some("yandex.ru")
        );
        assert_eq!(
            lookup_masquerade_origin(&pool, "www.Yandex.Ru"),
            Some("yandex.ru")
        );
        assert_eq!(
            lookup_masquerade_origin(&pool, "static.cdn.example.com"),
            Some("origin.example.com")
        );
        assert_eq!(lookup_masquerade_origin(&pool, "evilcdn.example.com"), None);
    }

    #[test]
    fn weighted_pick_returns_valid_member() {
        let pool = default_russian_cover_snis();
        let picked = pick_weighted_sni(&pool).unwrap();
        assert!(pool.iter().any(|e| e.sni == picked));
    }
}
