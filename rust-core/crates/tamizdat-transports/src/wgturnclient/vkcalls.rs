//! Anonymous VKCalls 5-step TURN credential fetcher (`api.vk.me` + `calls.okcdn.ru`)
//! — 1:1 port of Go `internal/wgturnclient/vkcalls.go`.

use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::Value;
use url::Url;
use uuid::Uuid;

use super::creds::{Credentials, TurnServer};

const VK_CALLS_CLIENT_ID: &str = "8093730";
const VK_CALLS_API_VERSION: &str = "5.276";
const VK_CALLS_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";
const VK_CALLS_OK_APP_KEY: &str = "CGMMEJLGDIHBABABA";

#[derive(Debug, Clone)]
pub struct VkCallsEndpoints {
    pub api: String,
    pub ok: String,
}

impl Default for VkCallsEndpoints {
    fn default() -> Self {
        Self {
            api: "https://api.vk.me".into(),
            ok: "https://calls.okcdn.ru".into(),
        }
    }
}

pub async fn get_vk_calls_creds(
    client: &reqwest::Client,
    endpoints: &VkCallsEndpoints,
    hash: &str,
) -> Result<Credentials, String> {
    let hash = normalize_vk_call_hash(hash);
    if hash.is_empty() {
        return Err("empty VK call hash".into());
    }
    let device_id = Uuid::new_v4().to_string();
    let guest_name = vk_calls_guest_name(&device_id);
    let join_url = format!("https://vk.com/call/join/{hash}");

    let post = |step: &'static str, base_url: String, query: Vec<(&'static str, String)>| async move {
        let mut u = Url::parse(&base_url).map_err(|e| format!("{step} URL: {e}"))?;
        {
            let mut pairs = u.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, &v);
            }
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::USER_AGENT,
            HeaderValue::from_static(VK_CALLS_USER_AGENT),
        );
        headers.insert(reqwest::header::ACCEPT, HeaderValue::from_static("*/*"));
        headers.insert(
            reqwest::header::ACCEPT_LANGUAGE,
            HeaderValue::from_static("en-GB,en;q=0.9"),
        );

        let resp = client
            .post(u)
            .headers(headers)
            .send()
            .await
            .map_err(|e| format!("{step} HTTP: {e}"))?;
        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("{step} read: {e}"))?;
        if !status.is_success() {
            return Err(format!("{step} HTTP status {}", status.as_u16()));
        }
        let val: Value = serde_json::from_slice(&body).map_err(|e| format!("{step} JSON: {e}"))?;
        vk_calls_response_error(&val).map_err(|e| format!("{step}: {e}"))?;
        Ok::<Value, String>(val)
    };

    let step1 = post(
        "auth.getAnonymToken",
        format!("{}/method/auth.getAnonymToken", endpoints.api),
        vec![
            ("v", VK_CALLS_API_VERSION.into()),
            ("client_id", VK_CALLS_CLIENT_ID.into()),
            ("link", join_url.clone()),
            ("device_id", device_id.clone()),
            ("anonymName", guest_name.to_owned()),
            ("lang", "en".into()),
        ],
    )
    .await?;
    let anon_token = vk_calls_string(&step1, &["response", "token"])?;

    let step2 = post(
        "messages.getCallPreview",
        format!("{}/method/messages.getCallPreview", endpoints.api),
        vec![
            ("v", VK_CALLS_API_VERSION.into()),
            ("anonymous_token", anon_token.clone()),
            ("device_id", device_id.clone()),
            ("extended", "1".into()),
            ("fields", "first_name,last_name,photo_200".into()),
            ("lang", "en".into()),
            ("link", join_url.clone()),
        ],
    )
    .await?;
    let user_id = vk_calls_number_string(&step2, &["response", "user_id"])?;
    let secret = vk_calls_string(&step2, &["response", "secret"])?;

    let step3 = post(
        "messages.getAnonymCallToken",
        format!("{}/method/messages.getAnonymCallToken", endpoints.api),
        vec![
            ("v", VK_CALLS_API_VERSION.into()),
            ("anonymous_token", anon_token),
            ("device_id", device_id),
            ("link", join_url),
            ("name", guest_name.to_owned()),
            ("user_id", user_id),
            ("secret", secret),
            ("lang", "en".into()),
        ],
    )
    .await?;
    let call_token = vk_calls_string(&step3, &["response", "token"])?;

    let ok_device_id = Uuid::new_v4().to_string();
    let session_data = serde_json::json!({
        "version": 2,
        "device_id": ok_device_id,
        "client_version": "1.0.1",
    })
    .to_string();
    let step4 = post(
        "auth.anonymLogin",
        format!("{}/fb.do", endpoints.ok),
        vec![
            ("session_data", session_data),
            ("method", "auth.anonymLogin".into()),
            ("format", "JSON".into()),
            ("application_key", VK_CALLS_OK_APP_KEY.into()),
        ],
    )
    .await?;
    let session_key = vk_calls_string(&step4, &["session_key"])?;

    let is_video = match std::env::var("VK_IS_VIDEO")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "1" | "true" | "yes" => "true",
        _ => "false",
    };
    let step5 = post(
        "vchat.joinConversationByLink",
        format!("{}/fb.do", endpoints.ok),
        vec![
            ("joinLink", hash),
            ("isVideo", is_video.into()),
            ("protocolVersion", "5".into()),
            ("anonymToken", call_token),
            ("method", "vchat.joinConversationByLink".into()),
            ("format", "JSON".into()),
            ("application_key", VK_CALLS_OK_APP_KEY.into()),
            ("session_key", session_key),
        ],
    )
    .await?;

    let user = vk_calls_string(&step5, &["turn_server", "username"])?;
    let pass = vk_calls_string(&step5, &["turn_server", "credential"])?;
    let (turn_urls, turn_servers) = vk_calls_turn_urls(&step5)?;
    let lifetime = vk_calls_lifetime(&step5);

    tracing::info!(
        urls = turn_urls.len(),
        lifetime,
        "[VKCALLS] anonymous credentials acquired"
    );
    Ok(Credentials {
        user,
        pass,
        source: "anonymous-vkcalls".into(),
        turn_urls,
        turn_servers,
        lifetime,
    })
}

pub fn normalize_vk_call_hash(raw: &str) -> String {
    let mut s = raw.trim().to_owned();
    if s.is_empty() {
        return String::new();
    }
    if let Ok(u) = Url::parse(&s) {
        if u.host_str().is_some() {
            s = u.path().trim_matches('/').to_owned();
        }
    }
    if let Some(idx) = s.rfind('/') {
        s = s[idx + 1..].to_owned();
    }
    if let Some(idx) = s.find(['?', '#']) {
        s.truncate(idx);
    }
    s.trim().to_owned()
}

fn vk_calls_guest_name(seed: &str) -> &'static str {
    const NAMES: [&str; 8] = [
        "Alex", "Anna", "Ivan", "Maria", "Maxim", "Olga", "Pavel", "Sergey",
    ];
    let sum: usize = seed.chars().map(|c| c as usize).sum();
    NAMES[sum % NAMES.len()]
}

fn vk_calls_response_error(resp: &Value) -> Result<(), String> {
    if let Some(err_obj) = resp.get("error").and_then(Value::as_object) {
        let code = vk_calls_int(err_obj.get("error_code"));
        let msg = err_obj
            .get("error_msg")
            .and_then(Value::as_str)
            .unwrap_or("");
        return Err(format!("VK API error_code={code} message={msg:?}"));
    }
    let code = vk_calls_int(resp.get("error_code"));
    if code != 0 {
        let msg = resp.get("error_msg").and_then(Value::as_str).unwrap_or("");
        return Err(format!("OK API error_code={code} message={msg:?}"));
    }
    Ok(())
}

fn vk_calls_string(resp: &Value, path: &[&str]) -> Result<String, String> {
    let mut cur = resp;
    for k in path {
        cur = cur
            .get(*k)
            .ok_or_else(|| format!("path {} is missing", path.join(".")))?;
    }
    let s = cur
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| format!("path {} is not a non-empty string", path.join(".")))?;
    Ok(s.to_owned())
}

fn vk_calls_number_string(resp: &Value, path: &[&str]) -> Result<String, String> {
    let mut cur = resp;
    for k in path {
        cur = cur
            .get(*k)
            .ok_or_else(|| format!("path {} is missing", path.join(".")))?;
    }
    match cur {
        Value::Number(n) => n
            .as_i64()
            .map(|i| i.to_string())
            .or_else(|| n.as_f64().map(|f| (f as i64).to_string()))
            .ok_or_else(|| format!("path {} is not numeric", path.join("."))),
        Value::String(s) if !s.trim().is_empty() => Ok(s.clone()),
        _ => Err(format!("path {} is not numeric", path.join("."))),
    }
}

pub fn vk_calls_turn_urls(resp: &Value) -> Result<(Vec<String>, Vec<TurnServer>), String> {
    let raw_urls = resp
        .pointer("/turn_server/urls")
        .and_then(Value::as_array)
        .ok_or_else(|| "turn_server.urls is missing".to_owned())?;
    let mut urls = Vec::with_capacity(raw_urls.len());
    let mut servers = Vec::with_capacity(raw_urls.len());
    for raw in raw_urls {
        let Some(mut s) = raw.as_str().map(str::trim) else {
            continue;
        };
        let scheme = if let Some(rest) = s.strip_prefix("turns:") {
            s = rest;
            "turns"
        } else {
            s = s.strip_prefix("turn:").unwrap_or(s);
            "turn"
        };
        let (addr, raw_query) = s.split_once('?').unwrap_or((s, ""));
        let addr = addr.trim();
        if addr.is_empty() {
            continue;
        }
        urls.push(addr.to_owned());
        if let Some((host, port_s)) = split_host_port_str(addr) {
            if let Ok(port) = port_s.parse::<u16>() {
                if port > 0 {
                    let mut transport = url::form_urlencoded::parse(raw_query.as_bytes())
                        .find(|(k, _)| k == "transport")
                        .map(|(_, v)| v.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    if transport != "udp" && transport != "tcp" && scheme == "turns" {
                        transport = "tcp".into();
                    }
                    servers.push(TurnServer {
                        host: host.to_owned(),
                        port,
                        scheme: scheme.to_owned(),
                        transport,
                    });
                }
            }
        }
    }
    if urls.is_empty() {
        return Err("turn_server.urls is empty".into());
    }
    Ok((urls, servers))
}

fn split_host_port_str(addr: &str) -> Option<(&str, &str)> {
    if let Some(rest) = addr.strip_prefix('[') {
        return rest.split_once("]:");
    }
    addr.rsplit_once(':')
}

fn vk_calls_lifetime(resp: &Value) -> i64 {
    for key in ["lifetime", "ttl"] {
        let v = vk_calls_int(resp.pointer(&format!("/turn_server/{key}")));
        if v > 0 {
            return v;
        }
    }
    600
}

fn vk_calls_int(val: Option<&Value>) -> i64 {
    match val {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_hash_strips_url_and_query() {
        assert_eq!(
            normalize_vk_call_hash("https://vk.com/call/join/abc123?foo=1#bar"),
            "abc123"
        );
        assert_eq!(normalize_vk_call_hash("  xyz789 "), "xyz789");
    }

    #[test]
    fn parse_turn_server_urls_and_transports() {
        let resp = serde_json::json!({
            "turn_server": {
                "urls": [
                    "turn:193.203.43.11:19302?transport=udp",
                    "turns:193.203.43.12:443?transport=tcp"
                ]
            }
        });
        let (urls, servers) = vk_calls_turn_urls(&resp).unwrap();
        assert_eq!(urls, vec!["193.203.43.11:19302", "193.203.43.12:443"]);
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].transport, "udp");
        assert_eq!(servers[1].scheme, "turns");
        assert_eq!(servers[1].transport, "tcp");
    }
}
