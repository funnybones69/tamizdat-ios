//! Linux `TCP_QUICKACK` toggle with no-op fallback on other OSes —
//! port of Go `quickack_linux.go` / `quickack_other.go`.

use std::io;

use tokio::net::TcpStream;

/// Enable delayed ACK (`TCP_QUICKACK=0`) on server-side accepted TCP
/// connections (NDSS 2025 dMAP mitigation).
pub fn set_accepted_conn_delayed_ack(stream: &TcpStream) -> io::Result<()> {
    set_tcp_quickack(stream, false)
}

/// Set `TCP_QUICKACK` on Linux TCP connections; no-op on non-Linux OSes.
#[cfg(target_os = "linux")]
pub fn set_tcp_quickack(stream: &TcpStream, quick: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let val: libc::c_int = i32::from(quick);
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_QUICKACK,
            (&val as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// No-op on non-Linux platforms (matching Go `quickack_other.go`).
#[cfg(not(target_os = "linux"))]
pub fn set_tcp_quickack(_stream: &TcpStream, _quick: bool) -> io::Result<()> {
    Ok(())
}
