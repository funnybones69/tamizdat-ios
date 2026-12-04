//! Certificate-chain padding — port of Go `cert_padding.go`.
//!
//! Appends dummy self-signed CA certificates using curated defunct root-CA
//! distinguished names and historical validity periods so the encrypted
//! TLS 1.3 Certificate flight matches a real CDN chain size (~4 KB DER).

use rand::{Rng, RngCore};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SerialNumber,
};
use thiserror::Error;

/// Default byte floor (Go `padCertChain`).
pub const DEFAULT_TARGET_EXTRA_BYTES: usize = 3500;
/// Default certificate-count floor.
pub const DEFAULT_DUMMY_COUNT: usize = 2;
/// Production call-site byte floor (Go `server.go`).
pub const PROD_TARGET_EXTRA_BYTES: usize = 4200;
/// Production call-site certificate-count floor.
pub const PROD_DUMMY_COUNT: usize = 3;
/// Skip padding when the natural leaf chain already exceeds `target + margin`.
pub const NATURAL_CHAIN_SKIP_MARGIN: usize = 256;
/// Hard cap preventing runaway generation.
const SAFETY_CAP: usize = 16;

#[derive(Debug, Error)]
pub enum CertPaddingError {
    #[error("keygen failed: {0}")]
    Keygen(String),
    #[error("invalid validity timestamp: {0}")]
    Timestamp(String),
    #[error("certificate signing failed: {0}")]
    Sign(String),
    #[error("generating padding cert #{index}: {source}")]
    Generate {
        index: usize,
        #[source]
        source: Box<CertPaddingError>,
    },
}

struct DefunctCaEntry {
    country: &'static str,
    org: &'static str,
    org_unit: Option<&'static str>,
    common_name: &'static str,
    not_before: i64,
    not_after: i64,
}

const DEFUNCT_POOL: [DefunctCaEntry; 5] = [
    DefunctCaEntry {
        country: "US",
        org: "VeriSign, Inc.",
        org_unit: Some("VeriSign Trust Network"),
        common_name: "VeriSign Class 3 Public Primary Certification Authority - G5",
        not_before: 1_162_944_000, // 2006-11-08 00:00:00 UTC
        not_after: 2_099_865_599,  // 2036-07-16 23:59:59 UTC
    },
    DefunctCaEntry {
        country: "US",
        org: "VeriSign, Inc.",
        org_unit: Some("VeriSign Trust Network"),
        common_name: "VeriSign Class 3 Public Primary Certification Authority - G3",
        not_before: 938_736_000,  // 1999-10-01 00:00:00 UTC
        not_after: 2_099_865_599, // 2036-07-16 23:59:59 UTC
    },
    DefunctCaEntry {
        country: "US",
        org: "GeoTrust Inc.",
        org_unit: None,
        common_name: "GeoTrust Global CA",
        not_before: 1_021_953_600, // 2002-05-21 04:00:00 UTC
        not_after: 1_653_105_600,  // 2022-05-21 04:00:00 UTC
    },
    DefunctCaEntry {
        country: "IL",
        org: "StartCom Ltd.",
        org_unit: Some("Secure Digital Certificate Signing"),
        common_name: "StartCom Certification Authority",
        not_before: 1_158_522_396, // 2006-09-17 19:46:36 UTC
        not_after: 2_105_293_596,  // 2036-09-17 19:46:36 UTC
    },
    DefunctCaEntry {
        country: "SE",
        org: "AddTrust AB",
        org_unit: Some("AddTrust External TTP Network"),
        common_name: "AddTrust External CA Root",
        not_before: 959_683_718,  // 2000-05-30 10:48:38 UTC
        not_after: 1_590_835_718, // 2020-05-30 10:48:38 UTC
    },
];

fn pick_defunct_entry() -> &'static DefunctCaEntry {
    let idx = rand::rngs::OsRng.gen_range(0..DEFUNCT_POOL.len());
    &DEFUNCT_POOL[idx]
}

/// Generate one self-signed CA-style DER certificate from the curated
/// defunct-CA pool with a randomized 16-hex CN suffix and 128-bit serial.
pub fn generate_dummy_ca_cert() -> Result<Vec<u8>, CertPaddingError> {
    let key = KeyPair::generate().map_err(|e| CertPaddingError::Keygen(e.to_string()))?;

    let mut rb = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rb);
    let suffix = hex::encode(rb);

    let mut serial = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut serial);
    serial[0] &= 0x7F;

    let entry = pick_defunct_entry();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CountryName, entry.country);
    dn.push(DnType::OrganizationName, entry.org);
    if let Some(ou) = entry.org_unit {
        dn.push(DnType::OrganizationalUnitName, ou);
    }
    dn.push(
        DnType::CommonName,
        format!("{} {suffix}", entry.common_name),
    );

    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    params.not_before = time::OffsetDateTime::from_unix_timestamp(entry.not_before)
        .map_err(|e| CertPaddingError::Timestamp(e.to_string()))?;
    params.not_after = time::OffsetDateTime::from_unix_timestamp(entry.not_after)
        .map_err(|e| CertPaddingError::Timestamp(e.to_string()))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.use_authority_key_identifier_extension = true;

    let cert = params
        .self_signed(&key)
        .map_err(|e| CertPaddingError::Sign(e.to_string()))?;
    Ok(cert.der().as_ref().to_vec())
}

/// Append padding certificates until both `dummy_count` and
/// `target_extra_bytes` floors are met (capped at [`SAFETY_CAP`]).
pub fn pad_cert_chain(
    leaf_chain: &[Vec<u8>],
    target_extra_bytes: usize,
    dummy_count: usize,
) -> Result<Vec<Vec<u8>>, CertPaddingError> {
    let dummy_count = if dummy_count == 0 {
        DEFAULT_DUMMY_COUNT
    } else {
        dummy_count
    };
    let target = if target_extra_bytes == 0 {
        DEFAULT_TARGET_EXTRA_BYTES
    } else {
        target_extra_bytes
    };

    let mut out = Vec::with_capacity(leaf_chain.len() + dummy_count + 2);
    out.extend_from_slice(leaf_chain);

    let mut added = 0usize;
    let mut i = 0usize;
    while (i < dummy_count || added < target) && i < SAFETY_CAP {
        let der = generate_dummy_ca_cert().map_err(|e| CertPaddingError::Generate {
            index: i,
            source: Box::new(e),
        })?;
        added += der.len();
        out.push(der);
        i += 1;
    }
    Ok(out)
}

/// Server-side padding decision returning `(final_chain, status_label)`.
pub fn apply_server_padding(
    leaf_chain: &[Vec<u8>],
    disable_padding: bool,
) -> (Vec<Vec<u8>>, &'static str) {
    let natural: usize = leaf_chain.iter().map(Vec::len).sum();
    if disable_padding {
        (leaf_chain.to_vec(), "disabled")
    } else if natural >= PROD_TARGET_EXTRA_BYTES + NATURAL_CHAIN_SKIP_MARGIN {
        (leaf_chain.to_vec(), "natural")
    } else {
        match pad_cert_chain(leaf_chain, PROD_TARGET_EXTRA_BYTES, PROD_DUMMY_COUNT) {
            Ok(padded) => (padded, "applied"),
            Err(_) => (leaf_chain.to_vec(), "error"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::{parse_x509_der, X509Certificate};

    fn parse(der: &[u8]) -> X509Certificate<'_> {
        parse_x509_der(der).expect("valid X.509").1
    }

    #[test]
    fn generates_valid_curated_ca_with_historical_validity() {
        let der = generate_dummy_ca_cert().unwrap();
        let cert = parse(&der);
        assert!(cert.tbs_certificate.is_ca());

        let subj = cert.tbs_certificate.subject.to_string();
        let iss = cert.tbs_certificate.issuer.to_string();
        assert_eq!(subj, iss);

        let matched = DEFUNCT_POOL
            .iter()
            .find(|e| subj.contains(e.common_name))
            .expect("subject must come from curated pool");
        let nb = cert.tbs_certificate.validity.not_before.to_timespec().sec;
        let na = cert.tbs_certificate.validity.not_after.to_timespec().sec;
        assert!((nb - matched.not_before).abs() <= 86_400);
        assert!((na - matched.not_after).abs() <= 86_400);
    }

    #[test]
    fn pad_cert_chain_meets_both_floors_and_randomizes() {
        let leaf = vec![vec![0u8; 1024]];
        let a = pad_cert_chain(&leaf, PROD_TARGET_EXTRA_BYTES, PROD_DUMMY_COUNT).unwrap();
        let b = pad_cert_chain(&leaf, PROD_TARGET_EXTRA_BYTES, PROD_DUMMY_COUNT).unwrap();

        let added_a: usize = a[1..].iter().map(Vec::len).sum();
        assert!(added_a >= PROD_TARGET_EXTRA_BYTES);
        assert!(a.len() > PROD_DUMMY_COUNT);
        assert_ne!(a[1], b[1]);
    }

    #[test]
    fn apply_server_padding_branches() {
        let small = vec![vec![0u8; 900]];
        let (out, tag) = apply_server_padding(&small, true);
        assert_eq!(tag, "disabled");
        assert_eq!(out.len(), 1);

        let large = vec![vec![
            0u8;
            PROD_TARGET_EXTRA_BYTES + NATURAL_CHAIN_SKIP_MARGIN
        ]];
        let (out, tag) = apply_server_padding(&large, false);
        assert_eq!(tag, "natural");
        assert_eq!(out.len(), 1);

        let (out, tag) = apply_server_padding(&small, false);
        assert_eq!(tag, "applied");
        assert!(out.len() > 1);
    }
}
