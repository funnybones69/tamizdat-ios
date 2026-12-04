//! TUN engine orchestrating OS/virtual TUN adapters, `smoltcp` userspace
//! TCP/IP netstack, and `dialer_native`.
//!
//! 1:1 port of Go `internal/tunengine`.

pub mod device_darwin;
pub mod dialer_native;
pub mod netstack;
pub mod options;

#[cfg(target_os = "linux")]
pub mod device_linux;
#[cfg(windows)]
pub mod device_windows;

use std::io;
use std::path::Path;
use std::sync::Arc;

use parking_lot::Mutex;
use tamizdat_core::traits::AsyncDialer;
use tracing::info;

#[cfg(any(target_os = "ios", target_os = "macos"))]
pub use device_darwin::DarwinUtunDevice;
pub use device_darwin::{
    CallbackTunDevice, FdOwnership, PacketOutCallback, TunPacketCounters, TunPacketStatsSnapshot,
};
pub use dialer_native::{
    current_dialer_expvar_json, is_junk_destination, is_private_destination,
    is_retryable_dial_error, NativeDialer,
};
pub use netstack::{
    build_ipv4_udp_packet, last_dns_rtt_ms, last_tcp_dial_ms, ClientTestStack, NetstackHandle,
    VirtualTun, VirtualTunPeer,
};
pub use options::{
    AsyncDialerAdapter, FlowMetadata, FlowRequest, NetworkKind, Options, PostTunUpFn,
    RequestProxyClient, TunDevice,
};

/// Long-lived TUN adapter owner capable of starting/stopping netstack sessions
/// across reconnects without recreating the OS interface (matching Go `Engine`).
pub struct Engine {
    name: String,
    mtu: usize,
    wintun_dll: Option<std::path::PathBuf>,
    dev: Mutex<Option<Arc<dyn TunDevice>>>,
}

impl Engine {
    pub fn new(opts: &Options) -> io::Result<Self> {
        if opts.mtu == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("MTU must be > 0, got {}", opts.mtu),
            ));
        }
        Ok(Self {
            name: opts.name.clone(),
            mtu: opts.mtu,
            wintun_dll: None,
            dev: Mutex::new(None),
        })
    }

    /// Construct an engine pre-bound to an explicit [`TunDevice`] (e.g. [`VirtualTun`]).
    pub fn with_device(dev: Arc<dyn TunDevice>) -> Self {
        let name = dev.name().to_string();
        let mtu = dev.mtu();
        Self {
            name,
            mtu,
            wintun_dll: None,
            dev: Mutex::new(Some(dev)),
        }
    }

    pub fn with_wintun_dll(mut self, path: impl AsRef<Path>) -> Self {
        self.wintun_dll = Some(path.as_ref().to_path_buf());
        self
    }

    fn ensure_device(&self, name: &str, mtu: usize) -> io::Result<Arc<dyn TunDevice>> {
        let mut guard = self.dev.lock();
        if let Some(dev) = guard.as_ref() {
            return Ok(Arc::clone(dev));
        }
        let dev = open_os_tun(name, mtu, self.wintun_dll.as_deref())?;
        *guard = Some(Arc::clone(&dev));
        Ok(dev)
    }

    /// Start a TUN netstack session using a plain [`AsyncDialer`].
    pub fn start_with_dialer(
        &self,
        opts: &Options,
        dialer: Arc<dyn AsyncDialer>,
    ) -> io::Result<Session> {
        self.start(opts, Arc::new(AsyncDialerAdapter::new(dialer)))
    }

    /// Start a TUN netstack session using a [`RequestProxyClient`].
    pub fn start(
        &self,
        opts: &Options,
        client: Arc<dyn RequestProxyClient>,
    ) -> io::Result<Session> {
        if opts.mtu == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("MTU must be > 0, got {}", opts.mtu),
            ));
        }
        let dev_name = if opts.name.is_empty() {
            &self.name
        } else {
            &opts.name
        };
        let dev_mtu = if opts.mtu == 0 { self.mtu } else { opts.mtu };
        let dev = self.ensure_device(dev_name, dev_mtu)?;

        let native_dialer = NativeDialer::new(client, opts);
        let netstack = NetstackHandle::spawn(Arc::clone(&dev), Arc::clone(&native_dialer), opts);

        info!(
            "TUN up: name={} type={} mtu={}",
            dev.name(),
            dev.kind(),
            dev_mtu
        );

        if let Some(post_up) = &opts.post_tun_up {
            if let Err(err) = post_up() {
                native_dialer.stop();
                dev.close();
                return Err(io::Error::new(
                    err.kind(),
                    format!("post-tun-up callback: {err}"),
                ));
            }
        }

        Ok(Session {
            dialer: native_dialer,
            netstack: Some(netstack),
        })
    }

    pub fn close(&self) {
        if let Some(dev) = self.dev.lock().take() {
            dev.close();
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.close();
    }
}

/// Active userspace netstack session spawned by [`Engine::start`].
pub struct Session {
    dialer: Arc<NativeDialer>,
    netstack: Option<NetstackHandle>,
}

impl Session {
    pub fn dialer(&self) -> &Arc<NativeDialer> {
        &self.dialer
    }

    pub fn is_finished(&self) -> bool {
        self.netstack
            .as_ref()
            .map(NetstackHandle::is_finished)
            .unwrap_or(true)
    }

    pub async fn stop(mut self) -> io::Result<()> {
        self.dialer.stop();
        if let Some(ns) = self.netstack.take() {
            ns.stop().await?;
        }
        Ok(())
    }
}

/// Open the native OS TUN device for the current platform.
pub fn open_os_tun(
    name: &str,
    mtu: usize,
    wintun_dll: Option<&Path>,
) -> io::Result<Arc<dyn TunDevice>> {
    #[cfg(target_os = "linux")]
    {
        let _ = wintun_dll;
        let dev = device_linux::LinuxTunDevice::open(name, mtu)?;
        Ok(Arc::new(dev))
    }
    #[cfg(windows)]
    {
        let dev = device_windows::WindowsTunDevice::open(name, mtu, wintun_dll)?;
        Ok(Arc::new(dev))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (name, mtu, wintun_dll);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tunengine OS TUN adapter is supported only on Linux and Windows",
        ))
    }
}
