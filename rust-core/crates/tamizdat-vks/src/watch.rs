//! On-demand VKS room lifecycle watcher (`internal/vks/watch.go`).
//!
//! Arms static rendezvous rooms and dynamic provider rooms without sitting in rooms 24/7.
//! ShortID-keyed HMAC selectors authenticate wake beacons, enforce `-vks-max-rooms`, reuse
//! `TelemostPool` rooms, and invoke `CleanupHook` (e.g. MTS meeting deletion) on idle release.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use sha2::Sha256;
use tamizdat_core::traits::ShortIdAuthenticator;
use tokio::sync::watch;

use crate::credstore::CredStore;
use crate::roomfactory::{RoomCreateError, RoomCreator};
use crate::server::{run_server, ServerHooks};
use crate::telemost_rooms::TelemostPool;
use crate::VksConfig;

type HmacSha256 = Hmac<Sha256>;

pub const PROVIDER_NAMES: &[&str] = &["telemost"];

pub type NativeServeFn = Arc<
    dyn Fn(
            VksConfig,
            watch::Receiver<bool>,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>
        + Send
        + Sync,
>;
pub type ShortIdValidatorFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Turns a user's 16-hex shortid into HMAC key material (verbatim bytes if malformed).
pub fn short_id_key(short_id_hex: &str) -> Vec<u8> {
    let sid = short_id_hex.trim().to_ascii_lowercase();
    if let Ok(b) = hex::decode(&sid) {
        if !b.is_empty() {
            return b;
        }
    }
    sid.into_bytes()
}

/// Derives the legacy olcRTC 64-hex wire key from a user's shortid.
pub fn derive_wire_key(short_id_hex: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(&short_id_key(short_id_hex)).expect("hmac key");
    mac.update(b"vks-wire\0");
    hex::encode(mac.finalize().into_bytes())
}

/// Computes the 24-hex beacon selector for one specific armed room.
pub fn room_wake_key(short_id_hex: &str, provider: &str, room_url: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(&short_id_key(short_id_hex)).expect("hmac key");
    mac.update(b"vks-wake\0");
    mac.update(provider.trim().to_ascii_lowercase().as_bytes());
    mac.update(b"\0");
    mac.update(room_url.as_bytes());
    let full = hex::encode(mac.finalize().into_bytes());
    full[..24].to_owned()
}

/// Computes the 24-hex beacon selector requesting a room assignment on `provider`.
pub fn provider_wake_key(short_id_hex: &str, provider: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(&short_id_key(short_id_hex)).expect("hmac key");
    mac.update(b"vks-provider\0");
    mac.update(provider.trim().to_ascii_lowercase().as_bytes());
    let full = hex::encode(mac.finalize().into_bytes());
    full[..24].to_owned()
}

/// Maps a beacon selector + shortid to a provider name when they match.
pub fn match_provider_key(selector: &str, short_id_hex: &str) -> Option<&'static str> {
    if selector.is_empty() || short_id_hex.is_empty() {
        return None;
    }
    PROVIDER_NAMES
        .iter()
        .copied()
        .find(|&p| provider_wake_key(short_id_hex, p) == selector)
}

struct WatchState {
    creator: Option<RoomCreator>,
    telemost_pool: Option<Arc<TelemostPool>>,
    max_rooms: usize,
    creds: Option<Arc<CredStore>>,
    native_serve: Option<NativeServeFn>,
    validate_short_id: Option<ShortIdValidatorFn>,
    rooms: HashMap<String, VksConfig>,
    active: HashMap<String, watch::Sender<bool>>,
    dynamic: HashMap<String, bool>,
}

/// On-demand room supervisor wired to [`crate::beacon_dns::run_beacon_dns`].
pub struct WatchServer {
    hooks: ServerHooks,
    idle: Duration,
    state: Arc<Mutex<WatchState>>,
}

impl WatchServer {
    pub fn new(rooms: Vec<VksConfig>, hooks: ServerHooks, idle: Duration) -> Arc<Self> {
        let idle = if idle.is_zero() {
            Duration::from_secs(120)
        } else {
            idle
        };
        let mut room_map = HashMap::new();
        for mut cfg in rooms {
            cfg.idle_timeout = idle;
            let k = Self::internal_room_key(&cfg);
            room_map.insert(k, cfg);
        }
        Arc::new(Self {
            hooks,
            idle,
            state: Arc::new(Mutex::new(WatchState {
                creator: None,
                telemost_pool: None,
                max_rooms: 0,
                creds: None,
                native_serve: None,
                validate_short_id: None,
                rooms: room_map,
                active: HashMap::new(),
                dynamic: HashMap::new(),
            })),
        })
    }

    pub fn internal_room_key(cfg: &VksConfig) -> String {
        format!("{}\0{}", cfg.provider, cfg.room_url)
    }

    pub fn set_creator(&self, creator: RoomCreator) {
        self.state.lock().creator = Some(creator);
    }

    pub fn set_native_serve(&self, f: NativeServeFn) {
        self.state.lock().native_serve = Some(f);
    }

    pub fn set_short_id_validator(&self, f: ShortIdValidatorFn) {
        self.state.lock().validate_short_id = Some(f);
    }

    /// Convenience hook wiring `tamizdat_core::traits::ShortIdAuthenticator` as the beacon gate.
    pub fn set_short_id_authenticator(&self, auth: Arc<dyn ShortIdAuthenticator>) {
        self.set_short_id_validator(Arc::new(move |sid| {
            if let Some((uid, _, session_id)) = auth.authenticate_shortid(sid, "vks-beacon") {
                auth.end_session(&uid, &session_id);
                true
            } else {
                false
            }
        }));
    }

    pub fn set_telemost_pool(&self, pool: Arc<TelemostPool>) {
        self.state.lock().telemost_pool = Some(pool);
    }

    pub fn set_max_rooms(&self, max_rooms: usize) {
        self.state.lock().max_rooms = max_rooms;
    }

    pub fn set_cred_store(&self, creds: Arc<CredStore>) {
        self.state.lock().creds = Some(creds);
    }

    pub fn cred_store(&self) -> Option<Arc<CredStore>> {
        self.state.lock().creds.clone()
    }

    pub fn validate_short_id(&self, short_id_hex: &str) -> bool {
        let v = self.state.lock().validate_short_id.clone();
        match v {
            Some(f) => f(short_id_hex),
            None => true,
        }
    }

    pub fn match_room_key(&self, selector: &str, short_id_hex: &str) -> Option<String> {
        if selector.is_empty() || short_id_hex.is_empty() {
            return None;
        }
        let g = self.state.lock();
        for (k, cfg) in &g.rooms {
            if room_wake_key(short_id_hex, &cfg.provider, &cfg.room_url) == selector {
                return Some(k.clone());
            }
        }
        None
    }

    pub fn active_rooms(&self) -> usize {
        self.state.lock().active.len()
    }

    pub fn shutdown_all(&self) {
        let senders: Vec<watch::Sender<bool>> =
            self.state.lock().active.values().cloned().collect();
        for tx in senders {
            let _ = tx.send(true);
        }
    }

    /// Registers a dynamically minted room and immediately wakes it.
    pub fn serve(self: &Arc<Self>, mut cfg: VksConfig) -> String {
        cfg.idle_timeout = self.idle;
        let key = Self::internal_room_key(&cfg);
        {
            let mut g = self.state.lock();
            if !g.rooms.contains_key(&key) {
                g.rooms.insert(key.clone(), cfg);
                g.dynamic.insert(key.clone(), true);
            }
        }
        self.wake(&key);
        key
    }

    /// Joins `room_key` on demand if armed and not already active. Duplicate wakes are no-ops.
    pub fn wake(self: &Arc<Self>, room_key: &str) {
        let key = room_key.trim().to_owned();
        let (cfg, dynamic, native_serve, stop_rx) = {
            let mut g = self.state.lock();
            let Some(cfg) = g.rooms.get(&key).cloned() else {
                return;
            };
            if g.active.contains_key(&key) {
                return;
            }
            let dynamic = g.dynamic.get(&key).copied().unwrap_or(false);
            let native_serve = g.native_serve.clone();
            let (tx, rx) = watch::channel(false);
            g.active.insert(key.clone(), tx);
            (cfg, dynamic, native_serve, rx)
        };

        tracing::info!(
            "vks watch: waking room {} ({}) on demand",
            cfg.room_url,
            cfg.provider
        );
        let state = Arc::clone(&self.state);
        let hooks = self.hooks.clone();
        tokio::spawn(async move {
            let cleanup = cfg.cleanup_hook.clone();
            let room_url = cfg.room_url.clone();
            if let Some(native) = native_serve {
                if let Err(e) = native(cfg, stop_rx).await {
                    tracing::warn!("vks watch: native room {room_url} error: {e}");
                }
            } else if let Err(e) = run_server(cfg, hooks, stop_rx).await {
                tracing::warn!("vks watch: room {room_url} error: {e}");
            }

            {
                let mut g = state.lock();
                g.active.remove(&key);
                if dynamic {
                    g.rooms.remove(&key);
                    g.dynamic.remove(&key);
                }
            }
            tracing::info!("vks watch: room {room_url} released (idle)");
            if let Some(cb) = cleanup {
                cb();
            }
        });
    }

    /// Assigns a room for `provider` (reusing idle `TelemostPool` rooms first, enforcing
    /// `max_rooms`, minting dynamically via `RoomCreator`, or falling back to armed pool).
    pub async fn assign_room(
        self: &Arc<Self>,
        provider: &str,
    ) -> Result<VksConfig, RoomCreateError> {
        let (creator, max_rooms) = {
            let g = self.state.lock();
            (g.creator.clone(), g.max_rooms)
        };

        if provider == "telemost" {
            if let Some(cfg) = self.assign_telemost_from_pool(max_rooms) {
                return Ok(cfg);
            }
        }

        if let Some(creator) = creator {
            if max_rooms > 0 && self.active_rooms() >= max_rooms {
                if provider == "telemost" {
                    if let Some(cfg) = self.share_busy_telemost() {
                        return Ok(cfg);
                    }
                }
                return Err(RoomCreateError::Failed(format!(
                    "vks watch: room cap {max_rooms} reached for {provider}"
                )));
            }
            match creator(provider.to_owned()).await {
                Ok(mut cfg) => {
                    cfg.idle_timeout = self.idle;
                    if provider == "telemost" {
                        if let Some(pool) = self.state.lock().telemost_pool.clone() {
                            pool.add(&cfg.room_url);
                        }
                    }
                    self.serve(cfg.clone());
                    return Ok(cfg);
                }
                Err(RoomCreateError::LoginRequired(e)) => {
                    if provider == "telemost" {
                        if let Some(cfg) = self.share_busy_telemost() {
                            tracing::warn!(
                                "vks watch: telemost create needs login ({e}); sharing active pooled room {}",
                                cfg.room_url
                            );
                            return Ok(cfg);
                        }
                    } else {
                        return Err(RoomCreateError::LoginRequired(e));
                    }
                }
                Err(RoomCreateError::NoDynamicRoom) => {
                    // Fall through to armed static pool.
                }
                Err(other) => return Err(other),
            }
        }

        // Static armed pool fallback
        let pick: Result<(String, VksConfig, bool), RoomCreateError> = {
            let g = self.state.lock();
            if max_rooms > 0 && g.active.len() >= max_rooms {
                if provider == "telemost" {
                    if let Some((k, cfg)) = g
                        .rooms
                        .iter()
                        .find(|(k, c)| c.provider == provider && g.active.contains_key(*k))
                    {
                        Ok((k.clone(), cfg.clone(), false))
                    } else {
                        Err(RoomCreateError::Failed(format!(
                            "vks watch: room cap {max_rooms} reached for {provider}"
                        )))
                    }
                } else {
                    Err(RoomCreateError::Failed(format!(
                        "vks watch: room cap {max_rooms} reached for {provider}"
                    )))
                }
            } else {
                let mut idle_choice = None;
                let mut busy_choice = None;
                for (k, cfg) in &g.rooms {
                    if cfg.provider != provider {
                        continue;
                    }
                    if !g.active.contains_key(k) {
                        if idle_choice.is_none() {
                            idle_choice = Some((k.clone(), cfg.clone()));
                        }
                    } else if busy_choice.is_none() {
                        busy_choice = Some((k.clone(), cfg.clone()));
                    }
                }
                if let Some((k, cfg)) = idle_choice {
                    Ok((k, cfg, true))
                } else if let Some((k, cfg)) = busy_choice {
                    Ok((k, cfg, true))
                } else {
                    Err(RoomCreateError::Failed(format!(
                        "vks watch: provider {provider:?} has no armed rooms and no creator"
                    )))
                }
            }
        };

        let (k, cfg, do_wake) = pick?;
        if do_wake {
            self.wake(&k);
        }
        Ok(cfg)
    }

    fn assign_telemost_from_pool(self: &Arc<Self>, max_rooms: usize) -> Option<VksConfig> {
        {
            let mut g = self.state.lock();
            if let Some(pool) = g.telemost_pool.clone() {
                for room_url in pool.rooms() {
                    let cfg = VksConfig {
                        provider: "telemost".to_owned(),
                        room_url,
                        idle_timeout: self.idle,
                        ..Default::default()
                    };
                    let key = Self::internal_room_key(&cfg);
                    if !g.rooms.contains_key(&key) {
                        g.rooms.insert(key.clone(), cfg);
                        g.dynamic.insert(key, false);
                    }
                }
            }
        }
        let chosen = {
            let g = self.state.lock();
            if max_rooms > 0 && g.active.len() >= max_rooms {
                return None;
            }
            g.rooms
                .iter()
                .find(|(k, c)| c.provider == "telemost" && !g.active.contains_key(*k))
                .map(|(k, c)| (k.clone(), c.clone()))
        };
        if let Some((k, cfg)) = chosen {
            self.wake(&k);
            Some(cfg)
        } else {
            None
        }
    }

    fn share_busy_telemost(&self) -> Option<VksConfig> {
        let g = self.state.lock();
        g.rooms
            .iter()
            .find(|(k, c)| c.provider == "telemost" && g.active.contains_key(*k))
            .map(|(_, c)| c.clone())
    }
}
