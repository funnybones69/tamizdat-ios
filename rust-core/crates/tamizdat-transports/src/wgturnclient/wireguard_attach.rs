//! Userspace WireGuard client attachment (`wg-quick` INI parser + `boringtun`
//! `WgDevice` + `smoltcp` `UserTun` `AsyncDialer`) — 1:1 port of Go
//! `internal/wgturnclient/wireguard_attach.go`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use base64::Engine;
use ipnet::IpNet;
use tokio::sync::mpsc;

use crate::wgturn::server::WG_MTU;
use crate::wgturn::usertun::{UserTun, UserTunConfig};
use crate::wgturn::wireguard::{WgDevice, WgPeerConfig};

use super::runner::Runner;

#[derive(Debug, Clone)]
pub struct WgQuickConfig {
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub private_key_b64: String,
    pub peer_public_key_b64: String,
    pub allowed_ips: Vec<IpNet>,
    pub endpoint: String,
    pub persistent_keepalive_secs: u16,
}

pub struct AttachResult {
    pub net: Arc<UserTun>,
    wg_dev: Arc<WgDevice>,
}

impl AttachResult {
    pub fn stop(&self) {
        self.wg_dev.close();
        self.net.close();
    }
}

impl Runner {
    /// Parse a `wg-quick` style config text, attach a userspace `boringtun` +
    /// `smoltcp` netstack pointing at `127.0.0.1:<relay_port>`, and return an
    /// `AttachResult` whose `.net` implements `tamizdat_core::traits::AsyncDialer`.
    pub async fn attach_wireguard_userspace(&self, wg_config: &str) -> io::Result<AttachResult> {
        let mut cfg = parse_wg_quick(wg_config).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("wgquick parse: {e}"))
        })?;
        if let Some(ep) = local_relay_endpoint(&self.config().listen) {
            cfg.endpoint = ep;
        }
        cfg.validate().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("wgquick config: {e}"))
        })?;

        let endpoint_addr: SocketAddr = tokio::net::lookup_host(&cfg.endpoint)
            .await?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "resolve WG endpoint failed"))?;

        let (wg_to_tun_tx, wg_to_tun_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (tun_to_wg_tx, tun_to_wg_rx) = mpsc::channel::<Vec<u8>>(1024);

        let tnet = UserTun::spawn(
            UserTunConfig {
                local_ips: cfg.addresses.clone(),
                mtu: WG_MTU,
                any_ip: false,
            },
            wg_to_tun_rx,
            tun_to_wg_tx,
        );

        let wg_dev = WgDevice::bind(
            &cfg.private_key_b64,
            "127.0.0.1:0",
            wg_to_tun_tx,
            tun_to_wg_rx,
        )
        .await?;
        wg_dev.add_peer(WgPeerConfig {
            public_key_b64: cfg.peer_public_key_b64,
            allowed_ips: cfg.allowed_ips,
            endpoint: Some(endpoint_addr),
            persistent_keepalive: if cfg.persistent_keepalive_secs > 0 {
                Some(cfg.persistent_keepalive_secs)
            } else {
                None
            },
        })?;
        wg_dev.initiate_handshakes().await;

        Ok(AttachResult { net: tnet, wg_dev })
    }
}

impl WgQuickConfig {
    pub fn validate(&mut self) -> Result<(), String> {
        if self.addresses.is_empty() {
            return Err("missing Interface.Address".into());
        }
        decode_wg_key(&self.private_key_b64)
            .map_err(|e| format!("missing or invalid Interface.PrivateKey: {e}"))?;
        decode_wg_key(&self.peer_public_key_b64)
            .map_err(|e| format!("missing or invalid Peer.PublicKey: {e}"))?;
        if self.allowed_ips.is_empty() {
            return Err("missing Peer.AllowedIPs".into());
        }
        if self.endpoint.is_empty() {
            return Err("missing Peer.Endpoint/local relay endpoint".into());
        }
        if self.dns.is_empty() {
            self.dns.push(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        }
        Ok(())
    }
}

pub fn parse_wg_quick(text: &str) -> Result<WgQuickConfig, String> {
    let mut cfg = WgQuickConfig {
        addresses: Vec::new(),
        dns: Vec::new(),
        private_key_b64: String::new(),
        peer_public_key_b64: String::new(),
        allowed_ips: Vec::new(),
        endpoint: String::new(),
        persistent_keepalive_secs: 0,
    };
    let mut section = String::new();
    let mut peer_seen = false;

    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = strip_wg_comment(raw);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            match section.as_str() {
                "interface" => {}
                "peer" => {
                    if peer_seen {
                        return Err(format!(
                            "line {line_no}: multiple [Peer] sections unsupported"
                        ));
                    }
                    peer_seen = true;
                }
                other => return Err(format!("line {line_no}: unsupported section {other:?}")),
            }
            continue;
        }

        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("line {line_no}: expected key=value"))?;
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if section.is_empty() {
            return Err(format!("line {line_no}: key outside a section"));
        }

        match section.as_str() {
            "interface" => match key.as_str() {
                "address" => {
                    for p in parse_prefix_list(val)
                        .map_err(|e| format!("line {line_no}: Address: {e}"))?
                    {
                        cfg.addresses.push(p.addr());
                    }
                }
                "dns" => {
                    for part in split_csv(val) {
                        let ip: IpAddr = part
                            .parse()
                            .map_err(|_| format!("line {line_no}: DNS {part:?} invalid"))?;
                        cfg.dns.push(ip);
                    }
                }
                "privatekey" => {
                    decode_wg_key(val).map_err(|e| format!("line {line_no}: PrivateKey: {e}"))?;
                    cfg.private_key_b64 = val.to_owned();
                }
                "mtu" | "table" | "preup" | "postup" | "predown" | "postdown" | "saveconfig" => {}
                other => {
                    return Err(format!(
                        "line {line_no}: unsupported [Interface] key {other:?}"
                    ))
                }
            },
            "peer" => match key.as_str() {
                "publickey" => {
                    decode_wg_key(val).map_err(|e| format!("line {line_no}: PublicKey: {e}"))?;
                    cfg.peer_public_key_b64 = val.to_owned();
                }
                "allowedips" => {
                    let prefixes = parse_prefix_list(val)
                        .map_err(|e| format!("line {line_no}: AllowedIPs: {e}"))?;
                    cfg.allowed_ips.extend(prefixes);
                }
                "endpoint" => {
                    if !val.contains(':') {
                        return Err(format!("line {line_no}: invalid Endpoint {val:?}"));
                    }
                    cfg.endpoint = val.to_owned();
                }
                "persistentkeepalive" => {
                    let lower = val.to_ascii_lowercase();
                    if lower.is_empty() || lower == "off" {
                        cfg.persistent_keepalive_secs = 0;
                    } else {
                        cfg.persistent_keepalive_secs = lower
                            .parse::<u16>()
                            .map_err(|e| format!("line {line_no}: PersistentKeepalive: {e}"))?;
                    }
                }
                other => return Err(format!("line {line_no}: unsupported [Peer] key {other:?}")),
            },
            _ => {}
        }
    }
    Ok(cfg)
}

fn strip_wg_comment(line: &str) -> &str {
    match line.find('#') {
        Some(idx) => line[..idx].trim(),
        None => line.trim(),
    }
}

fn decode_wg_key(s: &str) -> Result<[u8; 32], String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("decoded key is {} bytes, want 32", v.len()))
}

fn parse_prefix_list(s: &str) -> Result<Vec<IpNet>, String> {
    let mut out = Vec::new();
    for part in split_csv(s) {
        let net = if part.contains('/') {
            part.parse::<IpNet>().map_err(|e| e.to_string())?
        } else {
            let ip: IpAddr = part.parse().map_err(|_| format!("{part:?} is not an IP"))?;
            IpNet::from(ip)
        };
        out.push(net);
    }
    Ok(out)
}

fn split_csv(s: &str) -> Vec<&str> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect()
}

pub fn local_relay_endpoint(listen: &str) -> Option<String> {
    let listen = listen.trim();
    let (host, port) = if let Some(rest) = listen.strip_prefix('[') {
        rest.split_once("]:")?
    } else {
        listen.rsplit_once(':')?
    };
    if port.is_empty() {
        return None;
    }
    let host = if host.is_empty() || host == "0.0.0.0" || host == "::" || host == "[::]" {
        "127.0.0.1"
    } else {
        host
    };
    Some(format!("{host}:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wgturn::keys::generate_keypair;

    #[test]
    fn parse_wg_quick_roundtrip() {
        let (priv_k, _) = generate_keypair();
        let (_, pub_k) = generate_keypair();
        let ini = format!(
            "[Interface]\nPrivateKey = {priv_k}\nAddress = 10.66.66.2/32\nDNS = 1.1.1.1\nMTU = 1280\n\n[Peer]\nPublicKey = {pub_k}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:9000\nPersistentKeepalive = 25\n"
        );
        let mut parsed = parse_wg_quick(&ini).unwrap();
        parsed.validate().unwrap();
        assert_eq!(
            parsed.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(10, 66, 66, 2))]
        );
        assert_eq!(parsed.persistent_keepalive_secs, 25);
        assert_eq!(
            local_relay_endpoint("0.0.0.0:9000").as_deref(),
            Some("127.0.0.1:9000")
        );
    }
}
