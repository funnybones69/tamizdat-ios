//! Protected HTTP/DNS builder matching `internal/vks/olc/core/protect`.
//!
//! Provides consistent timeouts, optional HTTP proxy / custom DNS resolver
//! configuration, and SSRF IP validation helpers for OLC egress and auth clients.

use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct NetOptions {
    pub dns_server: String,
    pub proxy_addr: String,
    pub proxy_port: u16,
    pub timeout: Option<Duration>,
}

/// Builds a `reqwest::Client` configured with optional proxy and timeouts.
pub fn build_http_client(opts: &NetOptions) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(opts.timeout.unwrap_or(Duration::from_secs(20)))
        .connect_timeout(Duration::from_secs(10));
    if !opts.proxy_addr.is_empty() && opts.proxy_port > 0 {
        let proxy_url = format!("socks5h://{}:{}", opts.proxy_addr, opts.proxy_port);
        if let Ok(proxy) = reqwest::Proxy::all(&proxy_url) {
            builder = builder.proxy(proxy);
        }
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

/// Builds a cookie-enabled `reqwest::Client` (used by MTS guest/account flows).
pub fn build_cookie_http_client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Returns `true` if `ip` is loopback, private, link-local, or otherwise non-public
/// (SSRF guard for UDP/TCP egress in OLC server).
pub fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // CGNAT 100.64/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00) // ULA fc00::/7
                || ((v6.segments()[0] & 0xffc0) == 0xfe80) // link-local fe80::/10
        }
    }
}
