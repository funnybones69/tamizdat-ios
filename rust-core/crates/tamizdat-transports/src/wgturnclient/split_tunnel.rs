//! Split-tunnel `AllowedIPs` CIDR subtraction — 1:1 port of Go
//! `internal/wgturnclient/split_tunnel.go`.

use std::net::{IpAddr, Ipv4Addr};

const EXCLUDED_CIDRS: &[&str] = &[
    "95.163.0.0/16",
    "87.240.0.0/16",
    "93.186.224.0/20",
    "185.32.248.0/22",
    "185.29.130.0/24",
    "217.20.144.0/20",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

pub fn modify_config_for_split_tunnel(conf: &str, peer_ip: IpAddr) -> String {
    let mut excludes: Vec<(u32, u32)> = Vec::new();
    if let IpAddr::V4(v4) = peer_ip {
        excludes.push((u32::from_be_bytes(v4.octets()), 32));
    }
    for cidr in EXCLUDED_CIDRS {
        if let Some(parsed) = parse_cidr_v4(cidr) {
            excludes.push(parsed);
        }
    }
    let allowed = calc_allowed_ips(&excludes);
    conf.lines()
        .map(|line| {
            if line.trim_start().starts_with("AllowedIPs") {
                format!("AllowedIPs = {allowed}")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_cidr_v4(s: &str) -> Option<(u32, u32)> {
    let (ip_str, bits_str) = s.split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let bits: u32 = bits_str.parse().ok()?;
    if bits > 32 {
        return None;
    }
    let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
    Some((u32::from_be_bytes(ip.octets()) & mask, bits))
}

fn contains(container: (u32, u32), target: (u32, u32)) -> bool {
    if container.1 > target.1 {
        return false;
    }
    let mask = if container.1 == 0 {
        0
    } else {
        !0u32 << (32 - container.1)
    };
    (container.0 & mask) == (target.0 & mask)
}

fn overlaps(a: (u32, u32), b: (u32, u32)) -> bool {
    let min_bits = a.1.min(b.1);
    let mask = if min_bits == 0 {
        0
    } else {
        !0u32 << (32 - min_bits)
    };
    (a.0 & mask) == (b.0 & mask)
}

fn calc_allowed_ips(excludes: &[(u32, u32)]) -> String {
    fn split_rec(block: (u32, u32), excludes: &[(u32, u32)], out: &mut Vec<(u32, u32)>) {
        if excludes.iter().any(|&ex| contains(ex, block)) {
            return;
        }
        if !excludes.iter().any(|&ex| overlaps(block, ex)) {
            out.push(block);
            return;
        }
        if block.1 >= 32 {
            return;
        }
        let next = block.1 + 1;
        let bit = 1u32 << (32 - next);
        split_rec((block.0, next), excludes, out);
        split_rec((block.0 | bit, next), excludes, out);
    }

    let mut result = Vec::new();
    split_rec((0, 0), excludes, &mut result);
    result
        .into_iter()
        .map(|(ip, bits)| format!("{}/{bits}", Ipv4Addr::from(ip)))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_tunnel_excludes_rfc1918_and_peer_ip() {
        let base = "[Interface]\nPrivateKey = A\n[Peer]\nAllowedIPs = 0.0.0.0/0\n";
        let out = modify_config_for_split_tunnel(base, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
        assert!(out.contains("AllowedIPs = "));
        assert!(!out.contains("0.0.0.0/0"));
        assert!(!out.contains("10.0.0.0/8"));
    }
}
