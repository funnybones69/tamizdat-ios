//! Server-side dynamic VKS room creation for the beacon-assignment flow
//! (`internal/vks/roomfactory.go`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::Rng;
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::credstore::CredStore;
use crate::telemost_rooms::{
    create_telemost_room, mts_login_headers, ProviderCredError, TelemostPool,
};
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

pub fn is_mts_auth_failure(msg: &str) -> bool {
    msg.contains("create event: 401") || msg.contains("create event: 403")
}

/// Builds a dynamic `RoomCreator` backed by live provider APIs and the mutable `CredStore`.
pub fn new_room_creator(
    owner_token: String,
    creds: Option<Arc<CredStore>>,
    pool: Option<Arc<TelemostPool>>,
) -> RoomCreator {
    new_room_creator_with_urls(owner_token, creds, pool, None)
}

/// Same as [`new_room_creator`] with an optional Telemost API URL override (for offline tests).
pub fn new_room_creator_with_urls(
    owner_token: String,
    creds: Option<Arc<CredStore>>,
    pool: Option<Arc<TelemostPool>>,
    telemost_url_override: Option<String>,
) -> RoomCreator {
    Arc::new(move |provider: String| {
        let owner_token = owner_token.clone();
        let creds = creds.clone();
        let pool = pool.clone();
        let tm_url = telemost_url_override.clone();
        Box::pin(async move {
            let mut cfg = VksConfig {
                provider: provider.clone(),
                ..Default::default()
            };
            match provider.as_str() {
                "wbstream" => {
                    if owner_token.is_empty() {
                        return Err(RoomCreateError::Failed(
                            "roomfactory: wbstream needs -vks-token (owner Bearer)".to_owned(),
                        ));
                    }
                    let room_id = create_wb_room(&owner_token).await.map_err(|e| {
                        RoomCreateError::Failed(format!("roomfactory wbstream: {e}"))
                    })?;
                    cfg.room_url = room_id;
                    cfg.provider_token = owner_token;
                    Ok(cfg)
                }
                "jazz" => {
                    let (room_id, password) = create_jazz_room()
                        .await
                        .map_err(|e| RoomCreateError::Failed(format!("roomfactory jazz: {e}")))?;
                    cfg.room_url = format!("{room_id}:{password}");
                    Ok(cfg)
                }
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
                "mts" => {
                    let Some(creds) = creds else {
                        return Err(RoomCreateError::NoDynamicRoom);
                    };
                    let cookie_header = creds.cookie_header("mts");
                    if cookie_header.is_empty() {
                        return Err(RoomCreateError::NoDynamicRoom);
                    }
                    match create_and_start_mts(&cookie_header).await {
                        Ok((event_id, esid)) => {
                            cfg.room_url = format!("https://my.mts-link.ru/j/180602801/{event_id}");
                            let creds_clean = Arc::clone(&creds);
                            let ev_clean = event_id;
                            let esid_clean = esid;
                            cfg.cleanup_hook = Some(Arc::new(move || {
                                let creds_c = Arc::clone(&creds_clean);
                                let ev = ev_clean.clone();
                                let es = esid_clean.clone();
                                if tokio::runtime::Handle::try_current().is_ok() {
                                    tokio::spawn(async move {
                                        let ch = creds_c.cookie_header("mts");
                                        if let Err(e) = delete_mts_event(&ch, &ev, &es).await {
                                            tracing::warn!("roomfactory mts: cleanup {ev}: {e}");
                                        }
                                    });
                                }
                            }));
                            Ok(cfg)
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            if is_mts_auth_failure(&msg) {
                                creds.set_login_required("mts", true);
                                Err(RoomCreateError::LoginRequired(msg))
                            } else {
                                tracing::warn!("roomfactory mts: {msg} (falling back to pool)");
                                Err(RoomCreateError::NoDynamicRoom)
                            }
                        }
                    }
                }
                _ => Err(RoomCreateError::NoDynamicRoom),
            }
        })
    })
}

pub async fn create_wb_room(owner_token: &str) -> anyhow::Result<String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() % 100_000)
        .unwrap_or(0);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let resp = client
        .post("https://stream.wb.ru/api-room/api/v2/room")
        .header("Authorization", format!("Bearer {owner_token}"))
        .header("User-Agent", "Mozilla/5.0 (Linux x86_64)")
        .json(&serde_json::json!({
            "title": format!("tam-{ts}"),
            "roomType": "ROOM_TYPE_ALL_ON_SCREEN",
            "roomPrivacy": "ROOM_PRIVACY_FREE",
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("status {}", resp.status().as_u16());
    }
    #[derive(Deserialize)]
    struct Out {
        #[serde(rename = "roomId", default)]
        room_id: String,
    }
    let out: Out = resp.json().await?;
    if out.room_id.is_empty() {
        anyhow::bail!("empty roomId");
    }
    Ok(out.room_id)
}

pub async fn create_jazz_room() -> anyhow::Result<(String, String)> {
    let n: u32 = rand::thread_rng().gen_range(0..100_000);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let resp = client
        .post("https://bk.salutejazz.ru/room/create-meeting")
        .header("X-Jazz-ClientId", Uuid::new_v4().to_string())
        .header("X-Jazz-AuthType", "ANONYMOUS")
        .header("X-Client-AuthType", "ANONYMOUS")
        .header("User-Agent", "Mozilla/5.0 (Linux x86_64)")
        .json(&serde_json::json!({
            "title": format!("tam-{n}"),
            "guestEnabled": true,
            "lobbyEnabled": false,
            "serverVideoRecordAutoStartEnabled": false,
            "sipEnabled": false,
            "moderatorEmails": [],
            "summarizationEnabled": false,
            "room3dEnabled": false,
            "room3dScene": "XRLobby",
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("status {}", resp.status().as_u16());
    }
    #[derive(Deserialize)]
    struct Out {
        #[serde(rename = "roomId", default)]
        room_id: String,
        #[serde(default)]
        password: String,
    }
    let out: Out = resp.json().await?;
    if out.room_id.is_empty() {
        anyhow::bail!("empty roomId");
    }
    Ok((out.room_id, out.password))
}

fn json_id(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

pub async fn create_and_start_mts(cookie_header: &str) -> anyhow::Result<(String, String)> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let hdrs = mts_login_headers(cookie_header);

    // 1. Create event
    let mut r1 = client
        .post("https://gw.mts-link.ru/api/event")
        .header("Accept", "application/json")
        .header(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .body("type=meeting");
    for (k, v) in &hdrs {
        r1 = r1.header(*k, v.as_str());
    }
    let resp1 = r1.send().await?;
    let code1 = resp1.status().as_u16();
    let body1 = resp1.text().await.unwrap_or_default();
    if code1 != 200 && code1 != 201 {
        anyhow::bail!("create event: {code1} {}", &body1[..body1.len().min(80)]);
    }
    let ev: Value = serde_json::from_str(&body1).unwrap_or(Value::Null);
    let event_id = ev
        .get("id")
        .map(json_id)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            ev.pointer("/data/id")
                .map(json_id)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| anyhow::anyhow!("create event: no id in response"))?;

    // 2. Create session
    let mut r2 = client
        .post(format!(
            "https://gw.mts-link.ru/api/event/{event_id}/session"
        ))
        .header("Accept", "application/json")
        .header(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .body(format!(
            "eventId={event_id}&createMethod=personal_account_fast_meeting_web_chats"
        ));
    for (k, v) in &hdrs {
        r2 = r2.header(*k, v.as_str());
    }
    let resp2 = r2.send().await?;
    let code2 = resp2.status().as_u16();
    if code2 != 200 && code2 != 201 {
        anyhow::bail!("create session: {code2}");
    }

    // 3. Get event to locate esid
    let mut r3 = client
        .get(format!("https://gw.mts-link.ru/api/event/{event_id}"))
        .header("Accept", "application/json");
    for (k, v) in &hdrs {
        r3 = r3.header(*k, v.as_str());
    }
    let resp3 = r3.send().await?;
    let code3 = resp3.status().as_u16();
    if code3 != 200 {
        anyhow::bail!("get event: {code3}");
    }
    let evd: Value = resp3.json().await?;
    let esid = evd
        .pointer("/eventSessions/0/id")
        .map(json_id)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("mts: no sessions in event"))?;

    // 4. Start session
    let mut r4 = client
        .put(format!(
            "https://gw.mts-link.ru/api/eventsession/{esid}/start"
        ))
        .header("Accept", "application/json")
        .header(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .body("");
    for (k, v) in &hdrs {
        r4 = r4.header(*k, v.as_str());
    }
    let resp4 = r4.send().await?;
    let code4 = resp4.status().as_u16();
    if code4 != 200 {
        let b = resp4.text().await.unwrap_or_default();
        anyhow::bail!("start session: {code4} {}", &b[..b.len().min(80)]);
    }
    Ok((event_id, esid))
}

pub async fn delete_mts_event(
    cookie_header: &str,
    event_id: &str,
    _esid: &str,
) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let hdrs = mts_login_headers(cookie_header);
    let mut req = client
        .delete(format!("https://gw.mts-link.ru/api/event/{event_id}"))
        .header("Accept", "application/json")
        .header(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=utf-8",
        );
    for (k, v) in &hdrs {
        req = req.header(*k, v.as_str());
    }
    let resp = req.send().await?;
    let code = resp.status().as_u16();
    if code != 200 && code != 204 {
        anyhow::bail!("delete: status {code}");
    }
    Ok(())
}
