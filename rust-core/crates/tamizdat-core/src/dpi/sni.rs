//! SNI-aware ClientHello split point — port of Go `fragmenter.go`
//! `(*Fragmenter).findSNISplitPoint`.

use super::random_int;

struct SniSpan {
    split_start: usize,
    jitter_bound: usize,
}

fn locate_sni_span(data: &[u8]) -> Option<SniSpan> {
    // TLS record header (5) + handshake type (1) + handshake length (3) + version (2) + random (32)
    if data.len() < 5 || data.get(5).copied() != Some(0x01) {
        return None;
    }
    let mut pos = 5 + 4 + 34;
    if pos >= data.len() {
        return None;
    }

    let session_id_len = data[pos] as usize;
    pos = pos.checked_add(1 + session_id_len)?;
    if pos + 2 > data.len() {
        return None;
    }

    let cipher_suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cipher_suites_len)?;
    if pos + 1 > data.len() {
        return None;
    }

    let compression_len = data[pos] as usize;
    pos = pos.checked_add(1 + compression_len)?;
    if pos + 2 > data.len() {
        return None;
    }

    let extensions_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let end_exts = pos.saturating_add(extensions_len).min(data.len());

    while pos + 4 <= end_exts {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;

        if ext_type == 0x0000 {
            if ext_len >= 5 {
                let sni_name_start = pos + 5;
                if sni_name_start < data.len() {
                    return Some(SniSpan {
                        split_start: sni_name_start,
                        jitter_bound: ext_len - 5,
                    });
                }
            }
            return Some(SniSpan {
                split_start: pos,
                jitter_bound: 0,
            });
        }
        pos = pos.saturating_add(ext_len);
    }

    None
}

/// Byte offset of the SNI hostname value inside a TLS ClientHello record
/// (falling back to the SNI extension body start if truncated).
pub fn sni_value_offset(data: &[u8]) -> Option<usize> {
    locate_sni_span(data).map(|s| s.split_start)
}

/// SNI-aware split point with bounded random jitter (up to 10 bytes inside
/// the hostname), matching Go `findSNISplitPoint`.
pub fn find_sni_split_point(data: &[u8]) -> Option<usize> {
    let span = locate_sni_span(data)?;
    let max_offset = span.jitter_bound.min(10);
    if max_offset > 0 {
        Some(span.split_start + random_int(0, max_offset))
    } else {
        Some(span.split_start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello_with_sni(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = 1 + 2 + name.len();
        sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![0x01];
        let len = body.len();
        hs.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        hs.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn finds_sni_value_offset_and_bounds_jitter() {
        let host = "cover.example.com";
        let rec = client_hello_with_sni(host);
        let off = sni_value_offset(&rec).unwrap();
        assert_eq!(&rec[off..off + host.len()], host.as_bytes());

        for _ in 0..100 {
            let sp = find_sni_split_point(&rec).unwrap();
            assert!(sp >= off && sp <= off + 10);
            assert!(sp < rec.len());
        }

        let short_rec = client_hello_with_sni("a");
        let short_off = sni_value_offset(&short_rec).unwrap();
        for _ in 0..20 {
            assert_eq!(find_sni_split_point(&short_rec), Some(short_off));
        }
    }

    #[test]
    fn rejects_non_clienthello() {
        assert_eq!(sni_value_offset(&[]), None);
        assert_eq!(
            sni_value_offset(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x02, 0, 0, 0]),
            None
        );
    }
}
