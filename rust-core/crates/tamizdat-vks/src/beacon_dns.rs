//! Authoritative DNS wake beacon responder & client (`internal/vks/beacon_dns.go`).
//!
//! Exact wire parity with Go:
//!   - Query format: `<selector>.<shortid>.<nonce>.<zone>.`
//!   - Armed-room A query wakes room and answers A `127.0.0.1` TTL 0.
//!   - Provider TXT query assigns/creates a room and answers TXT TTL 0 with:
//!     * String 0: `"v1:" + base64url_nopad(ciphertext || mac16)` encrypted with HMAC-SHA256 CTR
//!       keyed by `HMAC(shortIDKey, "vks-answer\0")` + nonce, authenticated with `"mac\0" || nonce || ct`.
//!     * Strings 1..: plaintext `key=value` flags (e.g. `"login=telemost,mts"`).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use rand::{Rng, RngCore};
use sha2::Sha256;
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::watch::{match_provider_key, provider_wake_key, short_id_key, WatchServer};

const BEACON_CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(8);

type HmacSha256 = Hmac<Sha256>;

static LOGIN_REQUIRED_CLIENT: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

fn login_required_lock() -> &'static Mutex<Vec<String>> {
    LOGIN_REQUIRED_CLIENT.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn login_required_providers() -> Vec<String> {
    let mut out = login_required_lock().lock().clone();
    out.sort();
    out
}

/// Removes `provider` from the client-side login-required cache (e.g. right after
/// a successful in-tunnel credential upload so UI clears its prompt immediately).
pub fn clear_login_required_provider(provider: &str) {
    let target = provider.trim().to_ascii_lowercase();
    if target.is_empty() {
        return;
    }
    login_required_lock().lock().retain(|p| p != &target);
}

fn record_login_flags(flags: &[String]) {
    let mut providers = Vec::new();
    for f in flags {
        if let Some((k, v)) = f.split_once('=') {
            if k == "login" {
                for p in v.split(',') {
                    let p = p.trim().to_ascii_lowercase();
                    if !p.is_empty() {
                        providers.push(p);
                    }
                }
            }
        }
    }
    *login_required_lock().lock() = providers;
}

// ---------------------------------------------------------------------------
// Per-user encrypt-then-MAC TXT answer envelope
// ---------------------------------------------------------------------------

fn answer_key(short_id_hex: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(&short_id_key(short_id_hex)).expect("hmac");
    mac.update(b"vks-answer\0");
    mac.finalize().into_bytes().into()
}

fn answer_keystream(short_id_hex: &str, nonce: &str, len: usize) -> Vec<u8> {
    let key = answer_key(short_id_hex);
    let mut out = Vec::with_capacity(len + 32);
    let mut ctr = 0u32;
    while out.len() < len {
        let mut mac = HmacSha256::new_from_slice(&key).expect("hmac");
        mac.update(nonce.as_bytes());
        mac.update(&ctr.to_be_bytes());
        out.extend_from_slice(&mac.finalize().into_bytes());
        ctr += 1;
    }
    out.truncate(len);
    out
}

/// Encrypts and authenticates a room spec for one user: `"v1:" + base64url(ct || tag16)`.
pub fn encode_answer_spec(short_id_hex: &str, nonce: &str, spec: &str) -> String {
    let capped = if spec.len() > 170 { &spec[..170] } else { spec };
    let plain = capped.as_bytes();
    let ks = answer_keystream(short_id_hex, nonce, plain.len());
    let mut ct: Vec<u8> = plain.iter().zip(&ks).map(|(p, k)| p ^ k).collect();

    let mut mac = HmacSha256::new_from_slice(&answer_key(short_id_hex)).expect("hmac");
    mac.update(b"mac\0");
    mac.update(nonce.as_bytes());
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();
    ct.extend_from_slice(&tag[..16]);
    format!("v1:{}", URL_SAFE_NO_PAD.encode(&ct))
}

/// Reverses [`encode_answer_spec`]. Plaintext strings without `"v1:"` pass through verbatim.
pub fn decode_answer_spec(short_id_hex: &str, nonce: &str, encoded: &str) -> Option<String> {
    let Some(rest) = encoded.strip_prefix("v1:") else {
        return Some(encoded.to_owned());
    };
    let raw = URL_SAFE_NO_PAD.decode(rest).ok()?;
    if raw.len() < 16 {
        return None;
    }
    let (ct, want_tag) = raw.split_at(raw.len() - 16);
    let mut mac = HmacSha256::new_from_slice(&answer_key(short_id_hex)).expect("hmac");
    mac.update(b"mac\0");
    mac.update(nonce.as_bytes());
    mac.update(ct);
    let got_tag = mac.finalize().into_bytes();
    // Constant-time compare
    let mut diff = 0u8;
    for (&a, &b) in got_tag[..16].iter().zip(want_tag.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return None;
    }
    let ks = answer_keystream(short_id_hex, nonce, ct.len());
    let plain: Vec<u8> = ct.iter().zip(&ks).map(|(c, k)| c ^ k).collect();
    String::from_utf8(plain).ok()
}

// ---------------------------------------------------------------------------
// Minimal DNS wire codec (A + TXT queries & authoritative TTL=0 answers)
// ---------------------------------------------------------------------------

pub fn decode_qname(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut off = start;
    let mut end_off: Option<usize> = None;
    let mut jumps = 0usize;

    for _ in 0..128 {
        if off >= msg.len() {
            return None;
        }
        let l = msg[off] as usize;
        if l == 0 {
            let consumed = end_off.unwrap_or(off + 1);
            return Some((labels.join("."), consumed));
        }
        if (l & 0xC0) == 0xC0 {
            if off + 1 >= msg.len() {
                return None;
            }
            let ptr = ((l & 0x3F) << 8) | (msg[off + 1] as usize);
            if ptr >= msg.len() || jumps >= 32 {
                return None;
            }
            if end_off.is_none() {
                end_off = Some(off + 2);
            }
            off = ptr;
            jumps += 1;
            continue;
        }
        if (l & 0xC0) != 0 || off + 1 + l > msg.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&msg[off + 1..off + 1 + l]).into_owned());
        off += 1 + l;
    }
    None
}

fn build_dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let txid: u16 = rand::thread_rng().gen();
    let [id0, id1] = txid.to_be_bytes();
    let mut msg = vec![
        id0, id1, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0x00);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    msg
}

pub fn build_a_query(name: &str) -> Vec<u8> {
    build_dns_query(name, 1)
}

pub fn build_txt_query(name: &str) -> Vec<u8> {
    build_dns_query(name, 16)
}

pub fn build_txt_response(
    query: &[u8],
    qend: usize,
    short_id_hex: &str,
    nonce: &str,
    spec: &str,
    flags: &[String],
) -> Vec<u8> {
    let mut strings_out: Vec<Vec<u8>> = Vec::with_capacity(1 + flags.len().min(5));
    strings_out.push(encode_answer_spec(short_id_hex, nonce, spec).into_bytes());
    for f in flags.iter().take(5) {
        let mut d = f.as_bytes().to_vec();
        if d.len() > 200 {
            d.truncate(200);
        }
        strings_out.push(d);
    }
    let rdlen: usize = strings_out.iter().map(|s| 1 + s.len()).sum();
    let mut resp = Vec::with_capacity(query.len() + 32 + rdlen);
    resp.extend_from_slice(&query[0..2]); // ID
    resp.extend_from_slice(&[0x84, 0x00]); // QR=1, AA=1, RCODE=0
    resp.extend_from_slice(&query[4..6]); // QDCOUNT
    resp.extend_from_slice(&[0x00, 0x01]); // ANCOUNT=1
    resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NSCOUNT, ARCOUNT
    resp.extend_from_slice(&query[12..qend + 4]); // Question
    resp.extend_from_slice(&[
        0xC0, 0x0C, // Name pointer to offset 12
        0x00, 0x10, // TYPE TXT (16)
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x00, 0x00, // TTL 0
    ]);
    resp.extend_from_slice(&(rdlen as u16).to_be_bytes());
    for s in strings_out {
        resp.push(s.len() as u8);
        resp.extend_from_slice(&s);
    }
    resp
}

pub fn build_a_response(query: &[u8], qend: usize, qtype: u16) -> Vec<u8> {
    let ancount: u16 = if qtype == 1 { 1 } else { 0 };
    let mut resp = Vec::with_capacity(query.len() + 16);
    resp.extend_from_slice(&query[0..2]);
    resp.extend_from_slice(&[0x84, 0x00]);
    resp.extend_from_slice(&query[4..6]);
    resp.extend_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    resp.extend_from_slice(&query[12..qend + 4]);
    if ancount == 1 {
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 127, 0, 0, 1,
        ]);
    }
    resp
}

pub fn parse_txt_answer_all(msg: &[u8]) -> anyhow::Result<Vec<String>> {
    if msg.len() < 12 {
        anyhow::bail!("short response");
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        anyhow::bail!("dns error rcode={rcode}");
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if ancount < 1 {
        anyhow::bail!("no answer");
    }
    let mut off = 12usize;
    for _ in 0..qdcount {
        let (_, qend) = decode_qname(msg, off).ok_or_else(|| anyhow::anyhow!("bad question"))?;
        if qend + 4 > msg.len() {
            anyhow::bail!("bad question");
        }
        off = qend + 4;
    }

    let mut last_non_txt: Option<u16> = None;
    for _ in 0..ancount {
        let (_, next) =
            decode_qname(msg, off).ok_or_else(|| anyhow::anyhow!("bad answer name"))?;
        off = next;
        if off + 10 > msg.len() {
            anyhow::bail!("truncated answer");
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            anyhow::bail!("bad RDATA");
        }
        if rtype != 16 {
            last_non_txt = Some(rtype);
            off += rdlen;
            continue;
        }
        if rdlen < 1 {
            anyhow::bail!("bad RDATA");
        }
        let end = off + rdlen;
        let mut out = Vec::new();
        while off < end {
            let slen = msg[off] as usize;
            off += 1;
            if off + slen > end {
                anyhow::bail!("bad TXT string");
            }
            out.push(String::from_utf8_lossy(&msg[off..off + slen]).into_owned());
            off += slen;
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }
    if let Some(rt) = last_non_txt {
        anyhow::bail!("not TXT (type {rt})");
    }
    anyhow::bail!("empty TXT RDATA")
}

// ---------------------------------------------------------------------------
// Authoritative UDP DNS server + client emitters
// ---------------------------------------------------------------------------

/// Normalize Go-style `:port` bind addresses to `0.0.0.0:port` for Rust sockets.
pub fn normalize_bind_addr(listen_addr: &str) -> String {
    let trimmed = listen_addr.trim();
    if trimmed.starts_with(':') {
        format!("0.0.0.0{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

/// Runs the authoritative beacon DNS server on `listen_addr` for `zone` until `shutdown`.
pub async fn run_beacon_dns(
    listen_addr: &str,
    zone: &str,
    watch_srv: Arc<WatchServer>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    if zone.is_empty() {
        anyhow::bail!("beacon dns: empty zone");
    }
    let bind_addr = normalize_bind_addr(listen_addr);
    let sock = Arc::new(UdpSocket::bind(&bind_addr).await?);
    tracing::info!(
        "vks beacon dns: authoritative for {zone:?} on {}",
        sock.local_addr()?
    );

    let mut buf = [0u8; 512];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
            }
            res = sock.recv_from(&mut buf) => {
                let (n, src) = res?;
                let msg = buf[..n].to_vec();
                let sock_c = Arc::clone(&sock);
                let zone_c = zone.clone();
                let watch_c = Arc::clone(&watch_srv);
                tokio::spawn(async move {
                    if let Some(resp) = handle_beacon_query(&msg, &zone_c, &watch_c).await {
                        let _ = sock_c.send_to(&resp, src).await;
                    }
                });
            }
        }
    }
}

/// Processes one DNS query packet and returns the wire response bytes.
pub async fn handle_beacon_query(
    msg: &[u8],
    zone: &str,
    watch_srv: &Arc<WatchServer>,
) -> Option<Vec<u8>> {
    if msg.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]);
    if qd < 1 {
        return None;
    }
    let (name, qend) = decode_qname(msg, 12)?;
    if qend + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[qend], msg[qend + 1]]);
    let lower = name.to_ascii_lowercase();
    let suffix = format!(".{zone}");

    if let Some(left) = lower.strip_suffix(&suffix) {
        if !left.is_empty() {
            let labels: Vec<&str> = left.split('.').collect();
            let selector = labels[0];
            let beacon_short_id = labels.get(1).copied().unwrap_or("");
            let nonce = labels.get(2).copied().unwrap_or("");

            if !selector.is_empty() {
                if !watch_srv.validate_short_id(beacon_short_id) {
                    tracing::debug!(
                        "vks beacon dns: query name={name:?} REJECTED (bad shortid {beacon_short_id:?})"
                    );
                } else if let Some(room_key) = watch_srv.match_room_key(selector, beacon_short_id) {
                    tracing::info!("vks beacon dns: wake query name={name:?} roomKey={selector:?}");
                    watch_srv.wake(&room_key);
                } else if let Some(provider) = match_provider_key(selector, beacon_short_id) {
                    tracing::info!(
                        "vks beacon dns: provider beacon name={name:?} provider={provider:?} shortid={beacon_short_id:?}"
                    );
                    let assign_res = tokio::time::timeout(
                        Duration::from_secs(12),
                        watch_srv.assign_room(provider),
                    )
                    .await;
                    let mut flags = Vec::new();
                    if let Some(creds) = watch_srv.cred_store() {
                        let req = creds.login_required();
                        if !req.is_empty() {
                            flags.push(format!("login={}", req.join(",")));
                        }
                    }
                    match assign_res {
                        Ok(Ok(cfg)) => {
                            let spec = format!("{}:{}", cfg.provider, cfg.room_url);
                            return Some(build_txt_response(
                                msg,
                                qend,
                                beacon_short_id,
                                nonce,
                                &spec,
                                &flags,
                            ));
                        }
                        Ok(Err(e)) => {
                            tracing::warn!("vks beacon dns: assign {provider} failed: {e}");
                            return Some(build_txt_response(
                                msg,
                                qend,
                                beacon_short_id,
                                nonce,
                                "",
                                &flags,
                            ));
                        }
                        Err(_) => {
                            tracing::warn!("vks beacon dns: assign {provider} timeout");
                            return Some(build_txt_response(
                                msg,
                                qend,
                                beacon_short_id,
                                nonce,
                                "",
                                &flags,
                            ));
                        }
                    }
                }
            }
        }
    }

    Some(build_a_response(msg, qend, qtype))
}

/// Emits a wake A query for one specific armed room (`<roomKey>.<shortid>.<nonce>.<zone>.`).
pub async fn send_wake(
    dns_server: &str,
    zone: &str,
    short_id_hex: &str,
    room_key: &str,
) -> anyhow::Result<()> {
    let zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    let sid = {
        let s = short_id_hex.trim().to_ascii_lowercase();
        if s.is_empty() {
            "0".to_owned()
        } else {
            s
        }
    };
    let mut nonce = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut nonce);
    let name = format!(
        "{}.{}.{}.{zone}.",
        room_key.to_ascii_lowercase(),
        sid,
        hex::encode(nonce)
    );
    let query = build_a_query(&name);
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(dns_server).await?;
    sock.send(&query).await?;
    let mut buf = [0u8; 512];
    let _ = tokio::time::timeout(BEACON_CLIENT_READ_TIMEOUT, sock.recv(&mut buf)).await;
    Ok(())
}

/// Emits a provider beacon TXT query and returns `(decrypted_spec, flags)`.
pub async fn send_wake_provider(
    dns_server: &str,
    zone: &str,
    provider: &str,
    short_id_hex: &str,
) -> anyhow::Result<(String, Vec<String>)> {
    let zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    let sid = {
        let s = short_id_hex.trim().to_ascii_lowercase();
        if s.is_empty() {
            "0".to_owned()
        } else {
            s
        }
    };
    let pkey = provider_wake_key(&sid, provider);
    let mut nonce = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut nonce);
    let nonce_hex = hex::encode(nonce);
    let name = format!("{pkey}.{sid}.{nonce_hex}.{zone}.");
    let query = build_txt_query(&name);
    let expected_txid = [query[0], query[1]];

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(dns_server).await?;
    sock.send(&query).await?;
    let deadline = tokio::time::Instant::now() + BEACON_CLIENT_READ_TIMEOUT;
    let mut buf = [0u8; 1500];
    let n = loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            anyhow::bail!("wake read timeout");
        }
        let n = tokio::time::timeout(rem, sock.recv(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("wake read timeout"))??;
        if n < 12 || [buf[0], buf[1]] != expected_txid {
            continue;
        }
        if (buf[2] & 0x80) == 0 {
            continue;
        }
        break n;
    };
    let strs = parse_txt_answer_all(&buf[..n])?;
    let spec = decode_answer_spec(&sid, &nonce_hex, &strs[0]).ok_or_else(|| {
        anyhow::anyhow!("wake answer: spec authentication failed for shortid {sid:?}")
    })?;
    let flags = strs[1..].to_vec();
    record_login_flags(&flags);
    Ok((spec, flags))
}
