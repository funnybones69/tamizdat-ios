//! Linux `SO_BINDTODEVICE` and interface source-IP binding helpers.
//!
//! Direct Rust port of Go `internal/outbounds/bind_linux.go` and `bind_other.go`.

use std::io;
use std::net::{IpAddr, SocketAddr};

use socket2::Socket;

/// Bind `socket` to network interface `iface` via `SO_BINDTODEVICE` (Linux) and
/// optionally bind its source address to a matching interface IP matching the
/// address family of `target_ip` (`None` = bind device only, no `bind()` call).
///
/// Returns `Ok(true)` if `socket.bind(...)` was performed on an interface IP,
/// or `Ok(false)` if the socket was left unbound (caller may call `bind()`).
#[cfg(target_os = "linux")]
pub fn bind_socket_to_device(
    socket: &Socket,
    iface: &str,
    target_ip: Option<IpAddr>,
) -> io::Result<bool> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let iface = iface.trim();
    if iface.is_empty() {
        return Ok(false);
    }
    let c_iface = CString::new(iface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    let bytes = c_iface.as_bytes_with_nul();
    // SAFETY: valid raw socket fd and NUL-terminated interface name buffer.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr().cast::<libc::c_void>(),
            bytes.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    if let Some(dst_ip) = target_ip {
        if let Some(src_ip) = find_interface_ip(iface, dst_ip.is_ipv6()) {
            let local_addr = SocketAddr::new(src_ip, 0);
            if socket.bind(&local_addr.into()).is_ok() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
fn find_interface_ip(iface: &str, want_v6: bool) -> Option<IpAddr> {
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};

    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: standard POSIX getifaddrs / freeifaddrs pair.
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
        return None;
    }
    let mut found = None;
    let mut cur = addrs;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid non-null node from `getifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
            if name == iface {
                let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                if !want_v6 && family == libc::AF_INET {
                    let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        found = Some(IpAddr::V4(ip));
                        break;
                    }
                } else if want_v6 && family == libc::AF_INET {
                    // keep scanning for IPv6
                } else if want_v6 && family == libc::AF_INET6 {
                    let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_unicast_link_local() {
                        found = Some(IpAddr::V6(ip));
                        break;
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: matches successful `getifaddrs` call above.
    unsafe { libc::freeifaddrs(addrs) };
    found
}

/// Non-Linux stub matching Go `internal/outbounds/bind_other.go`.
#[cfg(not(target_os = "linux"))]
pub fn bind_socket_to_device(
    _socket: &Socket,
    iface: &str,
    _target_ip: Option<IpAddr>,
) -> io::Result<bool> {
    let iface = iface.trim();
    if iface.is_empty() {
        return Ok(false);
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("SO_BINDTODEVICE ({iface:?}) is only supported on Linux"),
    ))
}

/// Bind a socket explicitly to a local IP address (works on all platforms).
pub fn bind_socket_to_ip(socket: &Socket, ip: IpAddr) -> io::Result<()> {
    let local = SocketAddr::new(ip, 0);
    socket.bind(&local.into())
}
