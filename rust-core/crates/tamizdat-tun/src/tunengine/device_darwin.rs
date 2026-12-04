//! Darwin (`iOS` / `macOS`) `utun` L3 adapter and cross-platform callback TUN bridge.
//!
//! - [`DarwinUtunDevice`] (`#[cfg(any(target_os = "ios", target_os = "macos"))]`) wraps
//!   a kernel `utun` socket file descriptor (typically retrieved from Apple's
//!   `NEPacketTunnelProvider` via KVO `socket.fileDescriptor` or `AF_SYSTEM` fd scan)
//!   with `tokio::io::unix::AsyncFd`. It strips/prepends the 4-byte big-endian BSD
//!   address-family header (`AF_INET` = 2, `AF_INET6` = 30) using scatter/gather
//!   `readv`/`writev` without extra copies and supports [`FdOwnership::Dup`] /
//!   [`FdOwnership::Borrowed`] so Swift / `NEPacketTunnelProvider` safely retains fd
//!   ownership.
//! - [`CallbackTunDevice`] (all platforms) bridges raw L3 IP packets between a
//!   non-blocking `try_inject` producer and an `on_packet_out` callback, powering both
//!   the public `NEPacketTunnelFlow.readPackets`/`writePackets` iOS fallback and
//!   cross-platform host-side E2E tests on Windows/Linux.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};

use super::options::TunDevice;

/// BSD/Darwin `AF_INET` protocol family constant (network byte order in 4-byte utun PI header).
pub const DARWIN_AF_INET: u32 = 2;
/// BSD/Darwin `AF_INET6` protocol family constant (30 on Darwin, distinct from Linux's 10).
pub const DARWIN_AF_INET6: u32 = 30;
/// Size of the BSD/Darwin `utun` 4-byte protocol-family prefix header.
pub const DARWIN_UTUN_HEADER_LEN: usize = 4;

/// Lock-free cumulative packet and byte counters for a TUN device.
///
/// Semantics match iOS `hev_socks5_tunnel_stats`:
/// - `tx_bytes` / `tx_packets`: packets read from the OS TUN (app -> remote).
/// - `rx_bytes` / `rx_packets`: packets written back to the OS TUN (remote -> app).
#[derive(Debug, Default)]
pub struct TunPacketCounters {
    pub tx_bytes: AtomicU64,
    pub tx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub rx_packets: AtomicU64,
}

/// Snapshot of [`TunPacketCounters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunPacketStatsSnapshot {
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub rx_packets: u64,
}

impl TunPacketCounters {
    pub fn record_tx(&self, bytes: usize) {
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rx(&self, bytes: usize) {
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TunPacketStatsSnapshot {
        TunPacketStatsSnapshot {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
        }
    }
}

/// Returns the IP version (`4` or `6`) from a raw L3 IP packet's first nibble.
#[inline]
pub fn packet_ip_version(pkt: &[u8]) -> Option<u8> {
    let first = *pkt.first()?;
    match first >> 4 {
        4 => Some(4),
        6 => Some(6),
        _ => None,
    }
}

/// Maps a raw L3 IP packet to its Darwin `utun` 4-byte address-family value
/// (`DARWIN_AF_INET` or `DARWIN_AF_INET6`).
#[inline]
pub fn darwin_utun_family_for_packet(pkt: &[u8]) -> Option<u32> {
    match packet_ip_version(pkt)? {
        4 => Some(DARWIN_AF_INET),
        6 => Some(DARWIN_AF_INET6),
        _ => None,
    }
}

/// Encodes a 4-byte network-order BSD `utun` header for `pkt`.
#[inline]
pub fn encode_darwin_utun_header(pkt: &[u8]) -> Option<[u8; DARWIN_UTUN_HEADER_LEN]> {
    Some(darwin_utun_family_for_packet(pkt)?.to_be_bytes())
}

/// Decodes a 4-byte network-order BSD `utun` header into its IP version (`4` or `6`).
#[inline]
pub fn decode_darwin_utun_header(hdr: [u8; DARWIN_UTUN_HEADER_LEN]) -> Option<u8> {
    match u32::from_be_bytes(hdr) {
        DARWIN_AF_INET => Some(4),
        DARWIN_AF_INET6 => Some(6),
        _ => None,
    }
}

/// Strips a 4-byte Darwin `utun` header from `frame`, returning `(ip_version, raw_ip_packet)`.
pub fn strip_darwin_utun_header(frame: &[u8]) -> Option<(u8, &[u8])> {
    if frame.len() < DARWIN_UTUN_HEADER_LEN {
        return None;
    }
    let hdr: [u8; 4] = frame[..4].try_into().ok()?;
    let ver = decode_darwin_utun_header(hdr)?;
    Some((ver, &frame[4..]))
}

/// Prepends the 4-byte Darwin `utun` family header to a raw IP packet.
pub fn prepend_darwin_utun_header(pkt: &[u8]) -> Option<Vec<u8>> {
    let hdr = encode_darwin_utun_header(pkt)?;
    let mut out = Vec::with_capacity(DARWIN_UTUN_HEADER_LEN + pkt.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(pkt);
    Some(out)
}

async fn wait_tun_close(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// CallbackTunDevice (cross-platform: iOS NEPacketTunnelFlow fallback + tests)
// ---------------------------------------------------------------------------

/// Outgoing packet callback invoked with `(raw_ip_packet, ip_version)` where
/// `ip_version` is `4` (IPv4) or `6` (IPv6).
pub type PacketOutCallback = Arc<dyn Fn(&[u8], u8) + Send + Sync>;

/// Default bounded channel depth for packets injected from `NEPacketTunnelFlow`.
pub const DEFAULT_CALLBACK_QUEUE_CAP: usize = 512;

/// Cross-platform L3 [`TunDevice`] backed by an inbound injection queue and an
/// outbound packet callback.
///
/// On iOS this provides a public-API fallback (`NEPacketTunnelFlow.readPackets` ->
/// [`CallbackTunDevice::try_inject`], [`PacketOutCallback`] ->
/// `NEPacketTunnelFlow.writePackets`) whenever private KVO `utun` fd lookup is
/// unavailable. On Windows/Linux it enables full host-side E2E testing of the
/// entire iOS FFI + `smoltcp` + H2 stack.
pub struct CallbackTunDevice {
    name: String,
    mtu: usize,
    inject_tx: mpsc::Sender<Vec<u8>>,
    rx_in: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    on_packet_out: PacketOutCallback,
    counters: Arc<TunPacketCounters>,
    closed: AtomicBool,
    close_tx: watch::Sender<bool>,
}

impl CallbackTunDevice {
    /// Creates a new callback-backed TUN device.
    pub fn new(
        name: impl Into<String>,
        mtu: usize,
        on_packet_out: PacketOutCallback,
    ) -> io::Result<Arc<Self>> {
        Self::with_capacity(name, mtu, DEFAULT_CALLBACK_QUEUE_CAP, on_packet_out)
    }

    /// Creates a new callback-backed TUN device with an explicit inbound queue capacity.
    pub fn with_capacity(
        name: impl Into<String>,
        mtu: usize,
        queue_cap: usize,
        on_packet_out: PacketOutCallback,
    ) -> io::Result<Arc<Self>> {
        if mtu == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MTU must be > 0",
            ));
        }
        let (inject_tx, rx_in) = mpsc::channel(queue_cap.max(16));
        let (close_tx, _close_rx) = watch::channel(false);
        Ok(Arc::new(Self {
            name: name.into(),
            mtu,
            inject_tx,
            rx_in: tokio::sync::Mutex::new(rx_in),
            on_packet_out,
            counters: Arc::new(TunPacketCounters::default()),
            closed: AtomicBool::new(false),
            close_tx,
        }))
    }

    /// Shared lock-free packet/byte counters for telemetry reporting.
    pub fn counters(&self) -> Arc<TunPacketCounters> {
        Arc::clone(&self.counters)
    }

    /// Non-blocking injection of one raw L3 IPv4/IPv6 packet from the host OS
    /// (e.g. `NEPacketTunnelFlow.readPackets` or test harness).
    pub fn try_inject(&self, pkt: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "callback TUN closed",
            ));
        }
        if packet_ip_version(pkt).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet is empty or not IPv4/IPv6",
            ));
        }
        self.inject_tx
            .try_send(pkt.to_vec())
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => {
                    io::Error::new(io::ErrorKind::WouldBlock, "callback TUN inbound queue full")
                }
                mpsc::error::TrySendError::Closed(_) => {
                    io::Error::new(io::ErrorKind::BrokenPipe, "callback TUN closed")
                }
            })
    }

    /// Async injection variant for tests and Rust callers.
    pub async fn inject(&self, pkt: Vec<u8>) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "callback TUN closed",
            ));
        }
        if packet_ip_version(&pkt).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet is empty or not IPv4/IPv6",
            ));
        }
        self.inject_tx
            .send(pkt)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "callback TUN closed"))
    }
}

#[async_trait]
impl TunDevice for CallbackTunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "callback"
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "callback TUN closed",
            ));
        }
        let mut close_rx = self.close_tx.subscribe();
        let mut rx = self.rx_in.lock().await;
        let pkt = tokio::select! {
            biased;
            _ = wait_tun_close(&mut close_rx) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "callback TUN closed",
                ));
            }
            maybe_pkt = rx.recv() => match maybe_pkt {
                Some(pkt) => pkt,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "callback TUN channel closed",
                    ));
                }
            }
        };
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        self.counters.record_tx(n);
        Ok(n)
    }

    async fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "callback TUN closed",
            ));
        }
        let Some(ver) = packet_ip_version(pkt) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "outgoing packet is not IPv4/IPv6",
            ));
        };
        (self.on_packet_out)(pkt, ver);
        self.counters.record_rx(pkt.len());
        Ok(pkt.len())
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.close_tx.send(true);
    }
}

// ---------------------------------------------------------------------------
// DarwinUtunDevice (iOS / macOS kernel utun fd over AsyncFd)
// ---------------------------------------------------------------------------

/// Controls how [`DarwinUtunDevice`] manages the underlying kernel `utun` file descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdOwnership {
    /// Duplicates the caller's fd via `libc::dup` (+ `FD_CLOEXEC`) and closes only the
    /// duplicate on drop. Recommended for `NEPacketTunnelProvider` so Swift retains full
    /// ownership of its original fd without double-close risk.
    Dup,
    /// Wraps the raw fd directly and NEVER calls `close()` on drop.
    Borrowed,
    /// Takes exclusive ownership of the raw fd and closes it on drop.
    Owned,
}

#[cfg(any(target_os = "ios", target_os = "macos", test))]
#[derive(Debug, Default)]
pub(crate) struct EnobufsDropTracker {
    drops: AtomicU64,
    last_warn_unix_ms: AtomicU64,
}

#[cfg(any(target_os = "ios", target_os = "macos", test))]
impl EnobufsDropTracker {
    const WARN_INTERVAL_MS: u64 = 5_000;

    pub(crate) fn record_drop(&self, dev_name: &str) -> u64 {
        let total = self.drops.fetch_add(1, Ordering::Relaxed) + 1;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let prev_ms = self.last_warn_unix_ms.load(Ordering::Relaxed);
        if (prev_ms == 0 || now_ms.saturating_sub(prev_ms) >= Self::WARN_INTERVAL_MS)
            && self
                .last_warn_unix_ms
                .compare_exchange(prev_ms, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                "darwin utun {} dropped packet after ENOBUFS retries (total_drops={})",
                dev_name,
                total
            );
        }
        total
    }

    pub(crate) fn count(&self) -> u64 {
        self.drops.load(Ordering::Relaxed)
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
mod darwin_impl {
    use std::io;
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use async_trait::async_trait;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::watch;

    use super::{
        decode_darwin_utun_header, encode_darwin_utun_header, wait_tun_close, EnobufsDropTracker,
        FdOwnership, TunPacketCounters, DARWIN_UTUN_HEADER_LEN,
    };
    use crate::tunengine::options::TunDevice;

    struct UtunFdInner {
        fd: RawFd,
        close_on_drop: bool,
    }

    impl AsRawFd for UtunFdInner {
        fn as_raw_fd(&self) -> RawFd {
            self.fd
        }
    }

    impl Drop for UtunFdInner {
        fn drop(&mut self) {
            if self.close_on_drop && self.fd >= 0 {
                // SAFETY: `self.fd` is an exclusively owned (or dup'd) descriptor.
                unsafe {
                    libc::close(self.fd);
                }
            }
        }
    }

    /// Native Apple (`iOS` / `macOS`) `utun` L3 device backed by `tokio::io::unix::AsyncFd`.
    ///
    /// Automatically strips the 4-byte network-order `AF_INET`/`AF_INET6` BSD utun header
    /// on reads and prepends it on writes using scatter/gather `readv`/`writev`.
    pub struct DarwinUtunDevice {
        fd: AsyncFd<UtunFdInner>,
        name: String,
        mtu: usize,
        counters: Arc<TunPacketCounters>,
        enobufs_drops: EnobufsDropTracker,
        closed: AtomicBool,
        close_tx: watch::Sender<bool>,
    }

    impl DarwinUtunDevice {
        /// Wraps an existing Darwin `utun` file descriptor using the specified [`FdOwnership`].
        ///
        /// Must be called inside a Tokio runtime context (required by `AsyncFd::new`).
        pub fn from_raw_fd(
            raw_fd: RawFd,
            name: impl Into<String>,
            mtu: usize,
            ownership: FdOwnership,
        ) -> io::Result<Self> {
            if raw_fd < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid utun fd: {raw_fd}"),
                ));
            }
            if mtu == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MTU must be > 0",
                ));
            }

            let (active_fd, close_on_drop) = match ownership {
                FdOwnership::Dup => {
                    // SAFETY: duplicating a caller-supplied open descriptor.
                    let dup_fd = unsafe { libc::dup(raw_fd) };
                    if dup_fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    // Best-effort FD_CLOEXEC on our duplicate.
                    // SAFETY: valid fd returned by `dup`.
                    let fd_flags = unsafe { libc::fcntl(dup_fd, libc::F_GETFD) };
                    if fd_flags >= 0 {
                        unsafe {
                            libc::fcntl(dup_fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
                        }
                    }
                    (dup_fd, true)
                }
                FdOwnership::Borrowed => (raw_fd, false),
                FdOwnership::Owned => (raw_fd, true),
            };

            let inner = UtunFdInner {
                fd: active_fd,
                close_on_drop,
            };

            // Ensure O_NONBLOCK so AsyncFd never stalls a tokio worker thread.
            // SAFETY: valid open descriptor in `inner`.
            let flags = unsafe { libc::fcntl(inner.fd, libc::F_GETFL) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if (flags & libc::O_NONBLOCK) == 0
                && unsafe { libc::fcntl(inner.fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                return Err(io::Error::last_os_error());
            }

            #[allow(deprecated)]
            let fd = AsyncFd::new(inner)?;
            let (close_tx, _close_rx) = watch::channel(false);
            Ok(Self {
                fd,
                name: name.into(),
                mtu,
                counters: Arc::new(TunPacketCounters::default()),
                enobufs_drops: EnobufsDropTracker::default(),
                closed: AtomicBool::new(false),
                close_tx,
            })
        }

        /// Convenience wrapper for `NEPacketTunnelProvider`: duplicates `raw_fd` so
        /// Swift keeps sole close-ownership of the original fd.
        pub fn from_ne_utun_fd(raw_fd: RawFd, mtu: usize) -> io::Result<Self> {
            Self::from_raw_fd(raw_fd, format!("utun-fd{raw_fd}"), mtu, FdOwnership::Dup)
        }

        /// Shared lock-free packet/byte counters for telemetry reporting.
        pub fn counters(&self) -> Arc<TunPacketCounters> {
            Arc::clone(&self.counters)
        }

        /// Cumulative count of outbound packets dropped after exhausting `ENOBUFS` retries.
        pub fn enobufs_drops(&self) -> u64 {
            self.enobufs_drops.count()
        }
    }

    fn read_utun_frame(raw_fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        let mut hdr = [0u8; DARWIN_UTUN_HEADER_LEN];
        let iov = [
            libc::iovec {
                iov_base: hdr.as_mut_ptr().cast(),
                iov_len: hdr.len(),
            },
            libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: `iov` points to valid mutable buffers (`hdr` and `buf`) for the
        // duration of the synchronous non-blocking `readv` syscall.
        let n = unsafe { libc::readv(raw_fd, iov.as_ptr(), 2) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "utun fd EOF"));
        }
        if n < DARWIN_UTUN_HEADER_LEN {
            return Ok(0);
        }
        if decode_darwin_utun_header(hdr).is_none() {
            // Ignore non-IP control frames rather than tearing down the tunnel.
            return Ok(0);
        }
        Ok(n - DARWIN_UTUN_HEADER_LEN)
    }

    fn write_utun_frame(raw_fd: RawFd, pkt: &[u8]) -> io::Result<usize> {
        let Some(hdr) = encode_darwin_utun_header(pkt) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot determine AF_INET/AF_INET6 for utun packet",
            ));
        };
        let iov = [
            libc::iovec {
                iov_base: hdr.as_ptr() as *mut libc::c_void,
                iov_len: hdr.len(),
            },
            libc::iovec {
                iov_base: pkt.as_ptr() as *mut libc::c_void,
                iov_len: pkt.len(),
            },
        ];
        // SAFETY: `iov` points to valid immutable slices (`hdr` and `pkt`) for the
        // duration of the synchronous non-blocking `writev` syscall.
        let n = unsafe { libc::writev(raw_fd, iov.as_ptr(), 2) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((n as usize).saturating_sub(DARWIN_UTUN_HEADER_LEN))
    }

    #[async_trait]
    impl TunDevice for DarwinUtunDevice {
        fn name(&self) -> &str {
            &self.name
        }

        fn kind(&self) -> &'static str {
            "utun"
        }

        fn mtu(&self) -> usize {
            self.mtu
        }

        async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
            let mut close_rx = self.close_tx.subscribe();
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "utun closed"));
                }
                let mut guard = tokio::select! {
                    biased;
                    _ = wait_tun_close(&mut close_rx) => {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "utun closed"));
                    }
                    res = self.fd.readable() => res?,
                };
                match guard.try_io(|inner| read_utun_frame(inner.get_ref().as_raw_fd(), buf)) {
                    Ok(Ok(n)) => {
                        if n > 0 {
                            self.counters.record_tx(n);
                        }
                        return Ok(n);
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => continue,
                }
            }
        }

        async fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
            let mut close_rx = self.close_tx.subscribe();
            let mut enobufs_retries = 0u8;
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "utun closed"));
                }
                let mut guard = tokio::select! {
                    biased;
                    _ = wait_tun_close(&mut close_rx) => {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "utun closed"));
                    }
                    res = self.fd.writable() => res?,
                };
                match guard.try_io(|inner| write_utun_frame(inner.get_ref().as_raw_fd(), pkt)) {
                    Ok(Ok(n)) => {
                        if n > 0 {
                            self.counters.record_rx(n);
                        }
                        return Ok(n);
                    }
                    Ok(Err(e)) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                        // Darwin utun returns ENOBUFS under burst backpressure;
                        // yield briefly and retry instead of dropping the packet queue.
                        if enobufs_retries >= 8 {
                            self.enobufs_drops.record_drop(&self.name);
                            return Ok(0);
                        }
                        enobufs_retries += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                        continue;
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => continue,
                }
            }
        }

        async fn write_packets(&self, pkts: &[Vec<u8>]) -> io::Result<usize> {
            if pkts.is_empty() {
                return Ok(0);
            }
            let mut close_rx = self.close_tx.subscribe();
            let mut idx = 0usize;
            let mut total = 0usize;
            let mut enobufs_retries = 0u8;
            while idx < pkts.len() {
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "utun closed"));
                }
                let mut guard = tokio::select! {
                    biased;
                    _ = wait_tun_close(&mut close_rx) => {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "utun closed"));
                    }
                    res = self.fd.writable() => res?,
                };
                while idx < pkts.len() {
                    let pkt = &pkts[idx];
                    match guard.try_io(|inner| write_utun_frame(inner.get_ref().as_raw_fd(), pkt)) {
                        Ok(Ok(n)) => {
                            if n > 0 {
                                self.counters.record_rx(n);
                                total += n;
                            }
                            idx += 1;
                            enobufs_retries = 0;
                        }
                        Ok(Err(e)) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                            if enobufs_retries >= 8 {
                                self.enobufs_drops.record_drop(&self.name);
                                idx += 1;
                                enobufs_retries = 0;
                                continue;
                            }
                            enobufs_retries += 1;
                            drop(guard);
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                            break;
                        }
                        Ok(Err(e)) => return Err(e),
                        Err(_would_block) => break,
                    }
                }
            }
            Ok(total)
        }

        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
            let _ = self.close_tx.send(true);
        }
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
pub use darwin_impl::DarwinUtunDevice;

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    #[test]
    fn darwin_utun_header_roundtrip_ipv4_and_ipv6() {
        let ipv4 = [0x45u8, 0x00, 0x00, 0x14, 1, 2, 3, 4];
        let framed4 = prepend_darwin_utun_header(&ipv4).expect("ipv4 header");
        assert_eq!(&framed4[..4], &[0, 0, 0, 2]);
        let (ver4, stripped4) = strip_darwin_utun_header(&framed4).expect("strip ipv4");
        assert_eq!(ver4, 4);
        assert_eq!(stripped4, &ipv4);

        let ipv6 = [0x60u8, 0x00, 0x00, 0x00, 9, 8, 7, 6];
        let framed6 = prepend_darwin_utun_header(&ipv6).expect("ipv6 header");
        assert_eq!(&framed6[..4], &[0, 0, 0, 30]);
        let (ver6, stripped6) = strip_darwin_utun_header(&framed6).expect("strip ipv6");
        assert_eq!(ver6, 6);
        assert_eq!(stripped6, &ipv6);

        assert!(prepend_darwin_utun_header(&[]).is_none());
        assert!(prepend_darwin_utun_header(&[0x30, 0x00]).is_none());
        assert!(strip_darwin_utun_header(&[0, 0, 0]).is_none());
        assert!(strip_darwin_utun_header(&[0, 0, 0, 99, 0x45]).is_none());
    }

    type EmittedPackets = Arc<Mutex<Vec<(Vec<u8>, u8)>>>;

    #[tokio::test]
    async fn callback_tun_device_inject_read_write_and_close() {
        let emitted: EmittedPackets = Arc::new(Mutex::new(Vec::new()));
        let emitted_cb = Arc::clone(&emitted);
        let dev = CallbackTunDevice::new(
            "ios-cb0",
            1280,
            Arc::new(move |pkt, ver| {
                emitted_cb.lock().push((pkt.to_vec(), ver));
            }),
        )
        .expect("callback tun");

        assert_eq!(dev.name(), "ios-cb0");
        assert_eq!(dev.kind(), "callback");
        assert_eq!(dev.mtu(), 1280);

        let sample_v4 = vec![0x45, 0x00, 0x00, 0x1c, 0xaa, 0xbb];
        dev.try_inject(&sample_v4).expect("inject v4");
        let mut buf = vec![0u8; 64];
        let n = dev.read_packet(&mut buf).await.expect("read_packet");
        assert_eq!(&buf[..n], sample_v4.as_slice());

        let reply_v6 = vec![0x60, 0x00, 0x00, 0x00, 0x11, 0x22];
        let w = dev.write_packet(&reply_v6).await.expect("write_packet");
        assert_eq!(w, reply_v6.len());

        let snap = dev.counters().snapshot();
        assert_eq!(snap.tx_packets, 1);
        assert_eq!(snap.tx_bytes, sample_v4.len() as u64);
        assert_eq!(snap.rx_packets, 1);
        assert_eq!(snap.rx_bytes, reply_v6.len() as u64);

        {
            let out = emitted.lock();
            assert_eq!(out.len(), 1);
            assert_eq!(out[0], (reply_v6, 6));
        }

        dev.close();
        assert!(dev.try_inject(&sample_v4).is_err());
        assert!(dev.read_packet(&mut buf).await.is_err());
    }

    #[test]
    fn enobufs_drop_tracker_counts_drops() {
        let tracker = EnobufsDropTracker::default();
        assert_eq!(tracker.count(), 0);
        assert_eq!(tracker.record_drop("utun9"), 1);
        assert_eq!(tracker.record_drop("utun9"), 2);
        assert_eq!(tracker.count(), 2);
    }
}
