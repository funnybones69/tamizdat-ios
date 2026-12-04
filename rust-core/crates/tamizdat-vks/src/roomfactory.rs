//! Server-side dynamic Telemost room creation for the beacon-assignment flow
//! (`internal/vks/roomfactory.go`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use thiserror::Error;

use crate::credstore::CredStore;
use crate::telemost_rooms::{create_telemost_room, ProviderCredError, TelemostPool};
use crate::VksConfig;

#[derive(Debug, Error)]
pub enum RoomCreateError {
    #[error("vks: provider login required: {0}")]
    LoginRequired(String),
    #[error("vks: no dynamic room creation for provider")]
    NoDynamicRoom,
    #[error("{0}")]
    Failed(String),
}

pub type RoomCreator = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<VksConfig, RoomCreateError>> + Send>>
        + Send
        + Sync,
>;

/// Builds a dynamic `RoomCreator` backed by live Telemost APIs and the mutable `CredStore`.
pub fn new_room_creator(
    creds: Option<Arc<CredStore>>,
    pool: Option<Arc<TelemostPool>>,
) -> RoomCreator {
    new_room_creator_with_urls(creds, pool, None)
}

/// Same as [`new_room_creator`] with an optional Telemost API URL override (for offline tests).
pub fn new_room_creator_with_urls(
    creds: Option<Arc<CredStore>>,
    pool: Option<Arc<TelemostPool>>,
    telemost_url_override: Option<String>,
) -> RoomCreator {
    Arc::new(move |provider: String| {
        let creds = creds.clone();
        let pool = pool.clone();
        let tm_url = telemost_url_override.clone();
        Box::pin(async move {
            let mut cfg = VksConfig {
                provider: provider.clone(),
                ..Default::default()
            };
            match provider.as_str() {
                "telemost" => {
                    let Some(creds) = creds else {
                        return Err(RoomCreateError::NoDynamicRoom);
                    };
                    let cookie_header = creds.cookie_header("telemost");
                    if cookie_header.is_empty() {
                        return Err(RoomCreateError::NoDynamicRoom);
                    }
                    match create_telemost_room(&cookie_header, tm_url.as_deref()).await {
                        Ok(room_url) => {
                            if let Some(p) = &pool {
                                p.add(&room_url);
                            }
                            cfg.room_url = room_url;
                            Ok(cfg)
                        }
                        Err(ProviderCredError::LoginRequired(msg)) => {
                            creds.set_login_required("telemost", true);
                            Err(RoomCreateError::LoginRequired(msg))
                        }
                        Err(ProviderCredError::Other(msg)) => Err(RoomCreateError::Failed(
                            format!("roomfactory telemost: {msg}"),
                        )),
                    }
                }
                _ => Err(RoomCreateError::NoDynamicRoom),
            }
        })
    })
}
