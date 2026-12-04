//! TLS 1.3 record / ClientHello parsing for server pre-TLS authentication
//! and certificate-chain padding.
//!
//! 1:1 port of Go `server.go` (`readClientHelloRecord`), `auth.go`
//! (`ExtractSessionID`), `auth_extension.go` (`ExtractX25519FromKeyShare`),
//! `sni_parse.go` (`parseSNIFromClientHello`), and `cert_padding.go`.

use thiserror::Error;

pub mod cert_padding;

pub const TLS_RECORD_HEADER_LEN: usize = 5;
pub const TLS_HANDSHAKE_CONTENT_TYPE: u8 = 22;
pub const MAX_RECORD_LEN: usize = 16_384;
pub const X25519_KEY_LEN: usize = 32;
pub const SESSION_ID_LEN: usize = 32;
pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_KEY_SHARE: u16 = 0x0033;
pub const GROUP_X25519: u16 = 0x001D;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TlsParseError {
    #[error("expected handshake record (type 22), got type {0}")]
    WrongContentType(u8),
    #[error("TLS record too large: {0}")]
    RecordTooLarge(usize),
    #[error("TLS record header too short: need 5 bytes, got {0}")]
    HeaderTooShort(usize),
    #[error("TLS record length exceeds data: need {need}, have {have}")]
    RecordTruncated { need: usize, have: usize },
    #[error("ClientHello empty")]
    Empty,
    #[error("ClientHello too short for handshake header")]
    HandshakeHeaderTooShort,
    #[error("ClientHello handshake length exceeds data")]
    HandshakeTruncated,
    #[error("ClientHello too short for session_id length")]
    SessionIdLenMissing,
    #[error("ClientHello session_id exceeds data")]
    SessionIdTruncated,
    #[error("ClientHello body truncated (header)")]
    BodyHeaderTruncated,
    #[error("ClientHello: missing session_id length")]
    BodySessionLenMissing,
    #[error("ClientHello: session_id truncated")]
    BodySessionTruncated,
    #[error("ClientHello: missing cipher_suites length")]
    CipherSuitesLenMissing,
    #[error("ClientHello: cipher_suites truncated")]
    CipherSuitesTruncated,
    #[error("ClientHello: missing compression length")]
    CompressionLenMissing,
    #[error("ClientHello: compression truncated")]
    CompressionTruncated,
    #[error("ClientHello: missing extensions length")]
    ExtensionsLenMissing,
    #[error("ClientHello: extensions truncated")]
    ExtensionsTruncated,
    #[error("extension truncated")]
    ExtensionTruncated,
    #[error("key_share extension empty")]
    KeyShareEmpty,
    #[error("key_share list truncated")]
    KeyShareListTruncated,
    #[error("key_share entry truncated")]
    KeyShareEntryTruncated,
    #[error("no X25519 key_share entry present")]
    NoX25519Share,
}

/// Validate a 5-byte TLS handshake record header and return `(content_type, payload_len)`.
pub fn parse_record_header(header: &[u8]) -> Result<(u8, usize), TlsParseError> {
    if header.len() < TLS_RECORD_HEADER_LEN {
        return Err(TlsParseError::HeaderTooShort(header.len()));
    }
    let ct = header[0];
    if ct != TLS_HANDSHAKE_CONTENT_TYPE {
        return Err(TlsParseError::WrongContentType(ct));
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_RECORD_LEN {
        return Err(TlsParseError::RecordTooLarge(len));
    }
    Ok((ct, len))
}

/// Split a complete TLS handshake record into `(content_type, payload)`.
pub fn split_record(record: &[u8]) -> Result<(u8, &[u8]), TlsParseError> {
    let (ct, len) = parse_record_header(record)?;
    if record.len() < TLS_RECORD_HEADER_LEN + len {
        return Err(TlsParseError::RecordTruncated {
            need: TLS_RECORD_HEADER_LEN + len,
            have: record.len(),
        });
    }
    Ok((
        ct,
        &record[TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + len],
    ))
}

/// Strip optional TLS record header (0x16) and handshake header (0x01),
/// returning the ClientHello body starting at `legacy_version`.
pub fn client_hello_body(data: &[u8]) -> Result<&[u8], TlsParseError> {
    if data.is_empty() {
        return Err(TlsParseError::Empty);
    }
    let mut rest = data;
    if rest[0] == TLS_HANDSHAKE_CONTENT_TYPE {
        if rest.len() < TLS_RECORD_HEADER_LEN {
            return Err(TlsParseError::HeaderTooShort(rest.len()));
        }
        let record_len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if rest.len() < TLS_RECORD_HEADER_LEN + record_len {
            return Err(TlsParseError::RecordTruncated {
                need: TLS_RECORD_HEADER_LEN + record_len,
                have: rest.len(),
            });
        }
        rest = &rest[TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + record_len];
    }
    if rest.is_empty() {
        return Err(TlsParseError::Empty);
    }
    if rest[0] == 0x01 {
        if rest.len() < 4 {
            return Err(TlsParseError::HandshakeHeaderTooShort);
        }
        let hs_len = ((rest[1] as usize) << 16) | ((rest[2] as usize) << 8) | (rest[3] as usize);
        if rest.len() < 4 + hs_len {
            return Err(TlsParseError::HandshakeTruncated);
        }
        return Ok(&rest[4..4 + hs_len]);
    }
    Ok(rest)
}

/// Extract the `legacy_session_id` bytes from a raw ClientHello (record,
/// handshake message, or body).
pub fn extract_session_id(client_hello: &[u8]) -> Result<Vec<u8>, TlsParseError> {
    let body = client_hello_body(client_hello)?;
    if body.len() < 35 {
        return Err(TlsParseError::SessionIdLenMissing);
    }
    let sid_len = body[34] as usize;
    if 35 + sid_len > body.len() {
        return Err(TlsParseError::SessionIdTruncated);
    }
    Ok(body[35..35 + sid_len].to_vec())
}

/// Advance past fixed ClientHello header fields and return the raw extensions slice.
fn client_hello_extensions(payload: &[u8]) -> Result<&[u8], TlsParseError> {
    let mut body = client_hello_body(payload)?;
    if body.len() < 34 {
        return Err(TlsParseError::BodyHeaderTruncated);
    }
    body = &body[34..];

    if body.is_empty() {
        return Err(TlsParseError::BodySessionLenMissing);
    }
    let sid_len = body[0] as usize;
    if body.len() < 1 + sid_len {
        return Err(TlsParseError::BodySessionTruncated);
    }
    body = &body[1 + sid_len..];

    if body.len() < 2 {
        return Err(TlsParseError::CipherSuitesLenMissing);
    }
    let cs_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if body.len() < 2 + cs_len {
        return Err(TlsParseError::CipherSuitesTruncated);
    }
    body = &body[2 + cs_len..];

    if body.is_empty() {
        return Err(TlsParseError::CompressionLenMissing);
    }
    let cm_len = body[0] as usize;
    if body.len() < 1 + cm_len {
        return Err(TlsParseError::CompressionTruncated);
    }
    body = &body[1 + cm_len..];

    if body.len() < 2 {
        return Err(TlsParseError::ExtensionsLenMissing);
    }
    let ext_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if body.len() < 2 + ext_len {
        return Err(TlsParseError::ExtensionsTruncated);
    }
    Ok(&body[2..2 + ext_len])
}

/// Extract the first DNS `host_name` from the TLS `server_name` extension
/// (trimmed and ASCII-lowercased), returning `None` if absent or malformed.
pub fn extract_sni(payload: &[u8]) -> Option<String> {
    let mut exts = client_hello_extensions(payload).ok()?;
    while exts.len() >= 4 {
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let data_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        if exts.len() < 4 + data_len {
            return None;
        }
        let data = &exts[4..4 + data_len];
        exts = &exts[4 + data_len..];

        if ext_type != EXT_SERVER_NAME {
            continue;
        }
        if data.len() < 2 {
            return None;
        }
        let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
        if 2 + list_len > data.len() {
            return None;
        }
        let mut list = &data[2..2 + list_len];
        while list.len() >= 3 {
            let name_type = list[0];
            let name_len = u16::from_be_bytes([list[1], list[2]]) as usize;
            if list.len() < 3 + name_len {
                return None;
            }
            let raw_name = &list[3..3 + name_len];
            list = &list[3 + name_len..];
            if name_type == 0x00 {
                let name = std::str::from_utf8(raw_name)
                    .ok()?
                    .trim()
                    .to_ascii_lowercase();
                return (!name.is_empty()).then_some(name);
            }
        }
        return None;
    }
    None
}

/// Extract the 32-byte X25519 (group `0x001D`) public key from the TLS 1.3
/// `key_share` (`0x0033`) extension, skipping hybrid entries such as MLKEM
/// (`0x11EC`).
pub fn extract_x25519_from_key_share(
    payload: &[u8],
) -> Result<[u8; X25519_KEY_LEN], TlsParseError> {
    let mut exts = client_hello_extensions(payload)?;
    while exts.len() >= 4 {
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let e_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        if exts.len() < 4 + e_len {
            return Err(TlsParseError::ExtensionTruncated);
        }
        let ext_body = &exts[4..4 + e_len];
        exts = &exts[4 + e_len..];

        if ext_type != EXT_KEY_SHARE {
            continue;
        }
        if ext_body.len() < 2 {
            return Err(TlsParseError::KeyShareEmpty);
        }
        let list_len = u16::from_be_bytes([ext_body[0], ext_body[1]]) as usize;
        if ext_body.len() < 2 + list_len {
            return Err(TlsParseError::KeyShareListTruncated);
        }
        let mut list = &ext_body[2..2 + list_len];
        while list.len() >= 4 {
            let group = u16::from_be_bytes([list[0], list[1]]);
            let ke_len = u16::from_be_bytes([list[2], list[3]]) as usize;
            if list.len() < 4 + ke_len {
                return Err(TlsParseError::KeyShareEntryTruncated);
            }
            let key_exchange = &list[4..4 + ke_len];
            list = &list[4 + ke_len..];
            if group == GROUP_X25519 && key_exchange.len() == X25519_KEY_LEN {
                let mut out = [0u8; X25519_KEY_LEN];
                out.copy_from_slice(key_exchange);
                return Ok(out);
            }
        }
        return Err(TlsParseError::NoX25519Share);
    }
    Err(TlsParseError::NoX25519Share)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synth_body(session: &[u8], sni: Option<&[u8]>, shares: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x03, 0x03]);
        b.extend_from_slice(&[0xAA; 32]);
        b.push(session.len() as u8);
        b.extend_from_slice(session);
        b.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        b.extend_from_slice(&[0x01, 0x00]);

        let mut exts = Vec::new();
        if let Some(name) = sni {
            let mut sni_body = Vec::new();
            sni_body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
            sni_body.push(0);
            sni_body.extend_from_slice(&(name.len() as u16).to_be_bytes());
            sni_body.extend_from_slice(name);
            exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
            exts.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_body);
        }
        if !shares.is_empty() {
            let mut ks = Vec::new();
            for (group, ke) in shares {
                ks.extend_from_slice(&group.to_be_bytes());
                ks.extend_from_slice(&(ke.len() as u16).to_be_bytes());
                ks.extend_from_slice(ke);
            }
            let mut ks_body = Vec::new();
            ks_body.extend_from_slice(&(ks.len() as u16).to_be_bytes());
            ks_body.extend_from_slice(&ks);
            exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
            exts.extend_from_slice(&(ks_body.len() as u16).to_be_bytes());
            exts.extend_from_slice(&ks_body);
        }
        b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        b.extend_from_slice(&exts);
        b
    }

    #[test]
    fn extract_sni_normalizes_and_rejects_malformed() {
        let body = synth_body(&[], Some(b" WWW.Example.COM "), &[]);
        assert_eq!(extract_sni(&body), Some("www.example.com".to_string()));

        let mut bad = synth_body(&[], None, &[]);
        let ext_start = bad.len() - 2;
        bad[ext_start..].copy_from_slice(&[0, 4]);
        bad.extend_from_slice(&[0, 0, 0, 2, 0]);
        assert_eq!(extract_sni(&bad), None);
    }

    #[test]
    fn extract_session_id_and_key_share() {
        let sid = [0x42u8; 32];
        let key = [0x55u8; 32];
        let body = synth_body(
            &sid,
            Some(b"ok.ru"),
            &[(0x11EC, vec![0x99; 64]), (GROUP_X25519, key.to_vec())],
        );

        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![22, 3, 3];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(extract_session_id(&body).unwrap(), sid.to_vec());
        assert_eq!(extract_session_id(&rec).unwrap(), sid.to_vec());
        assert_eq!(extract_x25519_from_key_share(&rec).unwrap(), key);
        assert_eq!(extract_sni(&rec), Some("ok.ru".to_string()));
        let (ct, payload) = split_record(&rec).unwrap();
        assert_eq!(ct, 22);
        assert_eq!(payload, hs.as_slice());
    }

    #[test]
    fn missing_x25519_and_bad_record_headers_error() {
        let body = synth_body(&[], None, &[(0x0017, vec![0x11; 32])]);
        assert_eq!(
            extract_x25519_from_key_share(&body),
            Err(TlsParseError::NoX25519Share)
        );
        assert_eq!(
            parse_record_header(&[20, 3, 3, 0, 5]),
            Err(TlsParseError::WrongContentType(20))
        );
        assert_eq!(
            parse_record_header(&[22, 3, 3, 0x41, 0x00]),
            Err(TlsParseError::RecordTooLarge(0x4100))
        );
    }
}
