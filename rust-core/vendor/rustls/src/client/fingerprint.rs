//! TAMIZDAT PATCH: Browser TLS 1.3 ClientHello JA3/JA4 mimicry.
//!
//! Shapes the outgoing ClientHello (`cipher_suites`, RFC 8701 GREASE slots,
//! `supported_groups`, `supported_versions`, `signature_algorithms`,
//! `key_share`, extension set/order, and RFC 7685 `padding`) to closely mimic
//! modern Chrome, Safari, iOS, Firefox, and Edge while keeping rustls's TLS 1.3
//! handshake state machine and Tamizdat's `session_id_hook` 100% intact.

use alloc::vec;
use alloc::vec::Vec;

use crate::client::ClientConfig;
use crate::crypto::SecureRandom;
use crate::enums::SignatureScheme;
use crate::error::Error;
use crate::msgs::base::{Payload, PayloadU8};
use crate::msgs::codec::Codec;
use crate::msgs::enums::{ExtensionType, NamedGroup};
use crate::msgs::handshake::{
    CertificateStatusRequest, ClientHelloPayload, ClientSessionTicket, KeyShareEntry,
    PskKeyExchangeModes, SupportedEcPointFormats,
};
use crate::CipherSuite;

/// RFC 8701 §2 valid GREASE values (`0x?a?a`).
const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// Target ClientHello handshake message length (excluding 5-byte TLS record header).
/// `512 + 5 = 517` wire bytes, matching BoringSSL / Chrome / Safari / Firefox
/// F5 BIG-IP 256..511 byte middlebox-bug avoidance (RFC 7685).
const TARGET_HANDSHAKE_LEN: usize = 512;

/// TAMIZDAT PATCH: Browser TLS 1.3 ClientHello fingerprint mimicry profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BrowserFingerprint {
    /// Modern Chrome (120–133): RFC 8701 GREASE in all slots, Chromium cipher
    /// list, per-handshake shuffled TLS extension order, 517-byte record padding.
    Chrome,
    /// macOS Safari (16+): RFC 8701 GREASE in all slots, Apple AES-256-first
    /// legacy cipher ordering, canonical Safari extension order (no session_ticket),
    /// 517-byte record padding.
    Safari,
    /// iOS Safari / CFNetwork (iOS 14+): RFC 8701 GREASE in all slots, iOS
    /// cipher list (including CBC-SHA256/384 legacy suites), canonical iOS
    /// extension order, 517-byte record padding.
    Ios,
    /// Modern Firefox (120+): authentic Firefox NSS profile with NO GREASE,
    /// ChaCha20 before AES-256 in TLS 1.3 suites, FFDHE groups in supported_groups,
    /// canonical Firefox extension order (no SCT), 517-byte record padding.
    Firefox,
    /// Microsoft Edge (Chromium): RFC 8701 GREASE in all slots, Chromium cipher
    /// list, per-handshake shuffled TLS extension order, Windows/Edge signature
    /// algorithm list, 517-byte record padding.
    Edge,
}

/// Per-handshake randomized GREASE and shuffle state (preserved across HRR).
#[derive(Clone, Debug)]
pub(super) struct BrowserHelloState {
    pub(super) grease_cipher: Option<u16>,
    pub(super) grease_ext_front: Option<u16>,
    pub(super) grease_ext_back: Option<u16>,
    pub(super) grease_group: Option<u16>,
    pub(super) grease_version: Option<u16>,
    /// Random bytes used to shuffle Chromium/Edge middle extensions consistently
    /// across initial ClientHello and any HelloRetryRequest re-emission.
    pub(super) shuffle_entropy: [u8; 32],
}

impl BrowserHelloState {
    pub(super) fn generate(
        profile: BrowserFingerprint,
        rng: &dyn SecureRandom,
    ) -> Result<Self, Error> {
        let mut shuffle_entropy = [0u8; 32];
        rng.fill(&mut shuffle_entropy)?;

        if !profile.uses_grease() {
            return Ok(Self {
                grease_cipher: None,
                grease_ext_front: None,
                grease_ext_back: None,
                grease_group: None,
                grease_version: None,
                shuffle_entropy,
            });
        }

        // Draw 5 pairwise-distinct RFC 8701 GREASE values using Fisher-Yates.
        let mut pool = GREASE_VALUES;
        let mut rand_bytes = [0u8; 16];
        rng.fill(&mut rand_bytes)?;
        for i in 0..5 {
            let remaining = pool.len() - i;
            let j = i + (rand_bytes[i] as usize % remaining);
            pool.swap(i, j);
        }

        Ok(Self {
            grease_cipher: Some(pool[0]),
            grease_ext_front: Some(pool[1]),
            grease_ext_back: Some(pool[2]),
            grease_group: Some(pool[3]),
            grease_version: Some(pool[4]),
            shuffle_entropy,
        })
    }
}

impl BrowserFingerprint {
    const fn uses_grease(self) -> bool {
        !matches!(self, Self::Firefox)
    }

    const fn shuffles_extensions(self) -> bool {
        matches!(self, Self::Chrome | Self::Edge)
    }

    const fn offers_session_ticket(self) -> bool {
        !matches!(self, Self::Safari)
    }

    const fn offers_sct(self) -> bool {
        !matches!(self, Self::Firefox)
    }

    /// Offered cipher suites (excluding leading GREASE slot).
    /// TLS 1.3 suites come first in authentic browser order, followed by the
    /// browser's realistic TLS 1.2 legacy suites.
    fn cipher_suites(self) -> &'static [CipherSuite] {
        match self {
            Self::Chrome | Self::Edge => &[
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
                CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
                CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
            ],
            Self::Safari => &[
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
                CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
                CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            ],
            Self::Ios => &[
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
                CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA256,
                CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA256,
                CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
                CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            ],
            Self::Firefox => &[
                // Firefox NSS places ChaCha20 before AES-256 in TLS 1.3.
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
                CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
                CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
            ],
        }
    }

    fn named_groups(self) -> &'static [NamedGroup] {
        match self {
            Self::Chrome | Self::Edge => &[
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ],
            Self::Safari | Self::Ios => &[
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
                NamedGroup::secp521r1,
            ],
            Self::Firefox => &[
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
                NamedGroup::secp521r1,
                NamedGroup::FFDHE2048,
                NamedGroup::FFDHE3072,
            ],
        }
    }

    fn signature_schemes(self) -> &'static [SignatureScheme] {
        match self {
            Self::Chrome => &[
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA512,
            ],
            Self::Edge => &[
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::RSA_PKCS1_SHA1,
            ],
            Self::Safari => &[
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::RSA_PKCS1_SHA1,
            ],
            Self::Ios => &[
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::ECDSA_NISTP521_SHA512,
            ],
            Self::Firefox => &[
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
            ],
        }
    }

    /// Canonical middle extension order (excluding front/back GREASE and trailing Padding).
    fn base_extension_order(self) -> &'static [ExtensionType] {
        match self {
            Self::Chrome | Self::Edge => &[
                ExtensionType::ServerName,
                ExtensionType::ExtendedMasterSecret,
                ExtensionType::RenegotiationInfo,
                ExtensionType::EllipticCurves,
                ExtensionType::ECPointFormats,
                ExtensionType::SessionTicket,
                ExtensionType::ALProtocolNegotiation,
                ExtensionType::StatusRequest,
                ExtensionType::SignatureAlgorithms,
                ExtensionType::SCT,
                ExtensionType::KeyShare,
                ExtensionType::PSKKeyExchangeModes,
                ExtensionType::SupportedVersions,
            ],
            Self::Safari => &[
                ExtensionType::ServerName,
                ExtensionType::ExtendedMasterSecret,
                ExtensionType::RenegotiationInfo,
                ExtensionType::EllipticCurves,
                ExtensionType::ECPointFormats,
                ExtensionType::ALProtocolNegotiation,
                ExtensionType::StatusRequest,
                ExtensionType::SignatureAlgorithms,
                ExtensionType::SCT,
                ExtensionType::KeyShare,
                ExtensionType::PSKKeyExchangeModes,
                ExtensionType::SupportedVersions,
            ],
            Self::Ios => &[
                ExtensionType::RenegotiationInfo,
                ExtensionType::ServerName,
                ExtensionType::ExtendedMasterSecret,
                ExtensionType::SessionTicket,
                ExtensionType::SignatureAlgorithms,
                ExtensionType::StatusRequest,
                ExtensionType::SCT,
                ExtensionType::ALProtocolNegotiation,
                ExtensionType::EllipticCurves,
                ExtensionType::ECPointFormats,
                ExtensionType::PSKKeyExchangeModes,
                ExtensionType::SupportedVersions,
                ExtensionType::KeyShare,
            ],
            Self::Firefox => &[
                ExtensionType::ServerName,
                ExtensionType::ExtendedMasterSecret,
                ExtensionType::RenegotiationInfo,
                ExtensionType::EllipticCurves,
                ExtensionType::ECPointFormats,
                ExtensionType::SessionTicket,
                ExtensionType::ALProtocolNegotiation,
                ExtensionType::StatusRequest,
                ExtensionType::KeyShare,
                ExtensionType::SupportedVersions,
                ExtensionType::SignatureAlgorithms,
                ExtensionType::PSKKeyExchangeModes,
            ],
        }
    }
}

/// Apply the configured [`BrowserFingerprint`] to `chp_payload` in place.
///
/// Must run AFTER `session_id_hook` (which reads the real X25519 `ActiveKeyExchange`)
/// and BEFORE `collect_used()` / `offered_cipher_suites` / transcript hashing.
pub(super) fn apply_browser_fingerprint(
    profile: BrowserFingerprint,
    state: &BrowserHelloState,
    config: &ClientConfig,
    is_hrr: bool,
    chp: &mut ClientHelloPayload,
) {
    // 1. Cipher suites: optional GREASE + browser-ordered TLS 1.3 + realistic TLS 1.2 suites.
    let mut suites = Vec::with_capacity(profile.cipher_suites().len() + 1);
    if let Some(g) = state.grease_cipher {
        suites.push(CipherSuite::from(g));
    }
    for &cs in profile.cipher_suites() {
        let raw = u16::from(cs);
        let is_tls13_codepoint = (0x1301..=0x1305).contains(&raw);
        if is_tls13_codepoint {
            // Only advertise TLS 1.3 suites backed by the active crypto provider.
            if config
                .provider
                .cipher_suites
                .iter()
                .any(|s| s.suite() == cs)
            {
                suites.push(cs);
            }
        } else {
            // Legacy TLS 1.2 suites for browser JA3/JA4 parity (rustls ClientConfig
            // pinned to TLS 1.3 still rejects any TLS 1.2 ServerHello).
            suites.push(cs);
        }
    }
    chp.cipher_suites = suites;

    // 2. Supported groups: optional GREASE + browser curve list.
    let mut groups = Vec::with_capacity(profile.named_groups().len() + 1);
    if let Some(g) = state.grease_group {
        groups.push(NamedGroup::from(g));
    }
    groups.extend_from_slice(profile.named_groups());
    chp.extensions.named_groups = Some(groups);

    // 3. Key share: prepend 1-byte GREASE key_share matching supported_groups GREASE
    //    (RFC 8701 §3.1) on initial ClientHello. Real X25519 share remains intact.
    if !is_hrr {
        if let (Some(g), Some(shares)) = (state.grease_group, chp.extensions.key_shares.as_mut()) {
            let grease_group = NamedGroup::from(g);
            if !shares.iter().any(|s| s.group == grease_group) {
                shares.insert(0, KeyShareEntry::new(grease_group, vec![0x00]));
            }
        }
    }

    // 4. Supported versions: optional GREASE + TLS 1.3 + legacy TLS 1.2 wire offer.
    if let Some(sv) = chp.extensions.supported_versions.as_mut() {
        sv.grease = state.grease_version;
        sv.advertise_tls12 = true;
    }

    // 5. Signature algorithms in authentic browser order.
    //    Only include TLS 1.3-usable schemes that the verifier supports (or legacy
    //    TLS 1.2 / PKCS1 / SHA1 schemes that cannot be picked in TLS 1.3).
    let supported_by_verifier = config.verifier.supported_verify_schemes();
    let mut sigs = Vec::with_capacity(profile.signature_schemes().len());
    for &scheme in profile.signature_schemes() {
        if !scheme.supported_in_tls13() || supported_by_verifier.contains(&scheme) {
            sigs.push(scheme);
        }
    }
    if !sigs.is_empty() {
        chp.extensions.signature_schemes = Some(sigs);
    }

    // 6. Safe browser extensions present in TLS 1.3 ClientHellos.
    chp.extensions.extended_master_secret_request = Some(());
    chp.extensions.renegotiation_info = Some(PayloadU8::new(Vec::new()));
    chp.extensions.ec_point_formats = Some(SupportedEcPointFormats::default());
    chp.extensions.certificate_status_request = Some(CertificateStatusRequest::build_ocsp());
    chp.extensions.preshared_key_modes = Some(PskKeyExchangeModes {
        psk: false,
        psk_dhe: true,
    });
    if profile.offers_session_ticket() {
        if chp.extensions.session_ticket.is_none() {
            chp.extensions.session_ticket = Some(ClientSessionTicket::Request);
        }
    } else {
        chp.extensions.session_ticket = None;
    }
    if profile.offers_sct() {
        chp.extensions.signed_certificate_timestamp = Some(());
    } else {
        chp.extensions.signed_certificate_timestamp = None;
    }

    // Never advertise compress_certificate unless rustls actually has decompressors.
    if config.cert_decompressors.is_empty() {
        chp.extensions.certificate_compression_algorithms = None;
    }

    // 7. Build middle extension order (shuffled for Chrome/Edge, canonical for Safari/iOS/Firefox).
    let used = chp.extensions.collect_used();
    let mut middle: Vec<ExtensionType> = profile
        .base_extension_order()
        .iter()
        .copied()
        .filter(|ext| used.contains(ext))
        .collect();

    // Preserve any extra extensions present on the payload (e.g. Cookie on HRR,
    // EncryptedClientHello if enabled) except PreSharedKey which RFC 8446 pins last.
    for ext in &used {
        if *ext != ExtensionType::PreSharedKey
            && *ext != ExtensionType::Padding
            && !middle.contains(ext)
        {
            middle.push(*ext);
        }
    }

    if profile.shuffles_extensions() && middle.len() > 1 {
        // Deterministic-for-this-handshake Fisher-Yates using `state.shuffle_entropy`
        // (fresh CSPRNG entropy per handshake, stable across HRR).
        let mut ent_idx = 0usize;
        for i in (1..middle.len()).rev() {
            let b = state.shuffle_entropy[ent_idx % state.shuffle_entropy.len()] as usize;
            ent_idx += 1;
            let j = b % (i + 1);
            middle.swap(i, j);
        }
    }

    // 8. Assemble full extension order: [grease_front], middle..., [grease_back], [Padding].
    let mut full_order = Vec::with_capacity(middle.len() + 3);
    chp.extensions.grease_ext_front = state.grease_ext_front;
    chp.extensions.grease_ext_back = state.grease_ext_back;

    if let Some(gf) = state.grease_ext_front {
        full_order.push(ExtensionType::from(gf));
    }
    full_order.extend(middle);
    if let Some(gb) = state.grease_ext_back {
        full_order.push(ExtensionType::from(gb));
    }

    // Temporarily encode without Padding to compute exact RFC 7685 padding length.
    chp.extensions.padding = None;
    chp.extensions.explicit_extension_order = Some(full_order.clone());

    let mut unpadded = Vec::with_capacity(TARGET_HANDSHAKE_LEN);
    chp.encode(&mut unpadded);
    // Handshake message length = 4-byte handshake header + ClientHelloPayload body.
    let unpadded_hs_len = 4 + unpadded.len();

    if unpadded_hs_len < TARGET_HANDSHAKE_LEN {
        let needed = TARGET_HANDSHAKE_LEN - unpadded_hs_len;
        // Padding extension header is 4 bytes (type u16 + len u16).
        // If needed >= 4, total handshake len lands at exactly 512 bytes (517-byte TLS record).
        // If needed is 1..=3, a 0-byte Padding extension pushes handshake len to 513..=515,
        // still safely above the 256..=511 F5 middlebox gap.
        let pad_body_len = needed.saturating_sub(4);
        chp.extensions.padding = Some(Payload::Owned(vec![0u8; pad_body_len]));
        full_order.push(ExtensionType::Padding);
        chp.extensions.explicit_extension_order = Some(full_order);
    }
}

/// Helper for tests: check whether a `u16` is a valid RFC 8701 GREASE value.
#[allow(dead_code)]
pub(crate) const fn is_grease_value(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}
