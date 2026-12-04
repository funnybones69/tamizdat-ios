//! VK anonymous call join & TURN credential 5-step flow — 1:1 port of Go
//! `internal/vkcreds/creds.go` and `internal/vkcreds/utlsclient.go`.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::Rng;
use reqwest::header::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::Semaphore;
use url::Url;
use uuid::Uuid;

use super::botgen::{generate_bot_profile, BotProfile};
use super::captcha::{CaptchaSolver, RjsCaptchaSolver};

const OK_APP_KEY: &str = "CGMMEJLGDIHBABABA";

#[derive(Debug, Error)]
pub enum VkCredsError {
    #[error("hash is dead: {0}")]
    DeadHash(String),
    #[error("step {step}: {msg}")]
    Step { step: &'static str, msg: String },
    #[error("exhausted {attempts} attempts: {last}")]
    Exhausted { attempts: usize, last: String },
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
}

#[derive(Clone)]
pub struct Config {
    pub app_id: String,
    pub app_secret: String,
    pub user_agent: String,
    pub device_id: String,
    pub captcha_solver: Option<Arc<dyn CaptchaSolver>>,
    pub secondary_hash: String,
    pub captcha_browser_fp: String,
    pub captcha_device_json: String,
    pub max_retries: usize,
    pub concurrency: usize,
    pub http_client: Option<reqwest::Client>,
    /// Optional base endpoint overrides for unit testing.
    pub login_base_url: Option<String>,
    pub api_base_url: Option<String>,
    pub ok_base_url: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            app_id: String::new(),
            app_secret: String::new(),
            user_agent: String::new(),
            device_id: String::new(),
            captcha_solver: None,
            secondary_hash: String::new(),
            captcha_browser_fp: String::new(),
            captcha_device_json: String::new(),
            max_retries: 5,
            concurrency: 2,
            http_client: None,
            login_base_url: None,
            api_base_url: None,
            ok_base_url: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    pub user: String,
    pub pass: String,
    pub turn_urls: Vec<String>,
    pub lifetime: i64,
}

#[derive(Debug, Clone)]
pub struct VkCaptchaError {
    pub error_code: i64,
    pub error_msg: String,
    pub captcha_sid: String,
    pub redirect_uri: String,
    pub session_token: String,
    pub captcha_ts: String,
    pub captcha_attempt: String,
}

/// Construct a rustls-backed HTTP/2 client with cookie jar and Chrome-aligned
/// timeouts (15s connect, 90s idle keep-alive).
pub fn new_chrome_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .connect_timeout(Duration::from_secs(15))
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_nodelay(true)
        .use_rustls_tls()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

pub async fn get_credentials(cfg: &Config, hash: &str) -> Result<Credentials, VkCredsError> {
    let sess = Session::new(cfg);
    match sess.get_unique_vk_creds(hash, sess.max_retries).await {
        Ok(creds) => Ok(creds),
        Err(err) => {
            if !cfg.secondary_hash.is_empty() && hash != cfg.secondary_hash {
                tracing::info!("primary hash failed, trying secondary");
                return sess
                    .get_unique_vk_creds(&cfg.secondary_hash, sess.max_retries.min(3))
                    .await;
            }
            Err(err)
        }
    }
}

struct Session<'a> {
    cfg: &'a Config,
    http_client: reqwest::Client,
    semaphore: Semaphore,
    max_retries: usize,
}

impl<'a> Session<'a> {
    fn new(cfg: &'a Config) -> Self {
        let concurrency = if cfg.concurrency == 0 {
            2
        } else {
            cfg.concurrency
        };
        let max_retries = if cfg.max_retries == 0 {
            5
        } else {
            cfg.max_retries
        };
        let http_client = cfg
            .http_client
            .clone()
            .unwrap_or_else(new_chrome_http_client);
        Self {
            cfg,
            http_client,
            semaphore: Semaphore::new(concurrency),
            max_retries,
        }
    }

    async fn get_unique_vk_creds(
        &self,
        hash: &str,
        max_retries: usize,
    ) -> Result<Credentials, VkCredsError> {
        let ua = if self.cfg.user_agent.is_empty() {
            "Mozilla/5.0"
        } else {
            &self.cfg.user_agent
        };
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
            ^ (hash.len() as u64);
        let mut profile = generate_bot_profile(ua, hash, seed);
        if !self.cfg.captcha_browser_fp.is_empty() {
            profile.browser_fp = self.cfg.captcha_browser_fp.clone();
        }
        if !self.cfg.captcha_device_json.is_empty() {
            profile.device_json = self.cfg.captcha_device_json.clone();
        }

        let mut last_err = String::new();
        for attempt in 0..max_retries {
            let permit = self.semaphore.acquire().await.expect("semaphore open");
            let res = self.get_vk_creds_once(hash, &profile).await;
            drop(permit);

            match res {
                Ok(creds) => return Ok(creds),
                Err(err) => {
                    let err_str = err.to_string();
                    if err_str.contains("9000") || err_str.contains("call not found") {
                        return Err(VkCredsError::DeadHash(err_str));
                    }
                    last_err = err_str.clone();
                    if attempt + 1 < max_retries {
                        let backoff = if err_str.contains("flood") || err_str.contains("Flood") {
                            Duration::from_secs(((5 * (attempt + 1)).min(60)) as u64)
                        } else {
                            let base = (1u64 << attempt.min(5)).min(30);
                            let jitter = rand::thread_rng().gen_range(0..1000);
                            Duration::from_secs(base) + Duration::from_millis(jitter)
                        };
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }
        Err(VkCredsError::Exhausted {
            attempts: max_retries,
            last: last_err,
        })
    }

    async fn do_form_req(
        &self,
        url: &str,
        body: String,
        profile: &BotProfile,
    ) -> Result<Value, String> {
        let mut headers = HeaderMap::new();
        let set = |h: &mut HeaderMap, k: &'static str, v: &str| {
            if let (Ok(name), Ok(val)) = (
                reqwest::header::HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                h.insert(name, val);
            }
        };
        set(&mut headers, "user-agent", &profile.user_agent);
        set(
            &mut headers,
            "content-type",
            "application/x-www-form-urlencoded",
        );
        set(&mut headers, "sec-ch-ua-platform", r#""Android""#);
        set(
            &mut headers,
            "sec-ch-ua",
            r#""Not(A:Brand";v="99", "Android WebView";v="133", "Chromium";v="133""#,
        );
        set(&mut headers, "sec-ch-ua-mobile", "?1");
        set(&mut headers, "sec-fetch-site", "cross-site");
        set(&mut headers, "sec-fetch-mode", "cors");
        set(&mut headers, "sec-fetch-dest", "empty");
        set(&mut headers, "accept", "*/*");
        set(
            &mut headers,
            "accept-language",
            "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        );
        if url.contains("api.vk.ru") {
            set(&mut headers, "origin", "https://vk.com");
            set(&mut headers, "referer", "https://vk.com/");
        } else {
            set(&mut headers, "origin", "https://login.vk.ru");
            set(&mut headers, "referer", "https://login.vk.ru/");
        }

        let resp = self
            .http_client
            .post(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let text = resp
            .text()
            .await
            .map_err(|e| format!("read response: {e}"))?;
        serde_json::from_str(&text)
            .map_err(|e| format!("parse JSON: {e} | Body: {}", truncate_str(&text, 200)))
    }

    async fn get_vk_creds_once(
        &self,
        hash: &str,
        profile: &BotProfile,
    ) -> Result<Credentials, VkCredsError> {
        let app_id = &self.cfg.app_id;
        let app_secret = &self.cfg.app_secret;
        let login_base = self
            .cfg
            .login_base_url
            .as_deref()
            .unwrap_or("https://login.vk.ru");
        let api_base = self
            .cfg
            .api_base_url
            .as_deref()
            .unwrap_or("https://api.vk.ru");
        let ok_base = self
            .cfg
            .ok_base_url
            .as_deref()
            .unwrap_or("https://calls.okcdn.ru");

        // Step 1: get_anonym_token (profile scope)
        let r1 = self
            .do_form_req(
                &format!("{login_base}/?act=get_anonym_token"),
                format!(
                    "client_secret={app_secret}&client_id={app_id}&scopes=audio_anonymous%2Cvideo_anonymous%2Cphotos_anonymous%2Cprofile_anonymous&isApiOauthAnonymEnabled=false&version=1&app_id={app_id}"
                ),
                profile,
            )
            .await
            .map_err(|msg| VkCredsError::Step { step: "step 1", msg })?;
        check_api_error(&r1, "step 1")?;
        let t1 = json_str(&r1, &["data", "access_token"]).ok_or_else(|| VkCredsError::Step {
            step: "step 1",
            msg: "data.access_token missing".into(),
        })?;

        // Step 2: get_anonym_token (messages scope)
        let r2 = self
            .do_form_req(
                &format!("{login_base}/?act=get_anonym_token"),
                format!(
                    "client_id={app_id}&token_type=messages&payload={t1}&client_secret={app_secret}&version=1&app_id={app_id}"
                ),
                profile,
            )
            .await
            .map_err(|msg| VkCredsError::Step { step: "step 2", msg })?;
        check_api_error(&r2, "step 2")?;
        let t3 = json_str(&r2, &["data", "access_token"]).ok_or_else(|| VkCredsError::Step {
            step: "step 2",
            msg: "data.access_token missing".into(),
        })?;

        // Step 3: calls.getAnonymousToken
        let enc_name =
            url::form_urlencoded::byte_serialize(profile.name.as_bytes()).collect::<String>();
        let mut r3 = self
            .do_form_req(
                &format!("{api_base}/method/calls.getAnonymousToken?v=5.264"),
                format!("vk_join_link=https://vk.com/call/join/{hash}&name={enc_name}&access_token={t3}"),
                profile,
            )
            .await
            .map_err(|msg| VkCredsError::Step { step: "step 3", msg })?;

        if let Some(err_obj) = r3.get("error").and_then(Value::as_object) {
            let code = err_obj
                .get("error_code")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if code == 14 {
                let captcha = parse_vk_captcha_error(err_obj);
                if captcha.session_token.is_empty() {
                    return Err(VkCredsError::Step {
                        step: "step 3",
                        msg: "captcha without session_token (old type)".into(),
                    });
                }
                let solver: Arc<dyn CaptchaSolver> =
                    self.cfg.captcha_solver.clone().unwrap_or_else(|| {
                        Arc::new(RjsCaptchaSolver::new(
                            self.http_client.clone(),
                            profile.clone(),
                        ))
                    });
                let success_token = solver
                    .solve_captcha(&captcha.redirect_uri, &captcha.session_token)
                    .await
                    .map_err(|msg| VkCredsError::Step {
                        step: "step 3",
                        msg: format!("captcha solve failed: {msg}"),
                    })?;
                let attempt_str =
                    if captcha.captcha_attempt.is_empty() || captcha.captcha_attempt == "0" {
                        "1".to_owned()
                    } else {
                        captcha.captcha_attempt.clone()
                    };
                let enc_tok = url::form_urlencoded::byte_serialize(success_token.as_bytes())
                    .collect::<String>();
                r3 = self
                    .do_form_req(
                        &format!("{api_base}/method/calls.getAnonymousToken?v=5.264"),
                        format!(
                            "vk_join_link=https://vk.com/call/join/{hash}&name={enc_name}&access_token={t3}&captcha_key=&captcha_sid={}&is_sound_captcha=0&success_token={enc_tok}&captcha_ts={}&captcha_attempt={attempt_str}",
                            captcha.captcha_sid, captcha.captcha_ts
                        ),
                        profile,
                    )
                    .await
                    .map_err(|msg| VkCredsError::Step {
                        step: "step 3 (after captcha)",
                        msg,
                    })?;
                if let Some(err_obj2) = r3.get("error").and_then(Value::as_object) {
                    let code2 = err_obj2
                        .get("error_code")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    if code2 == 14 {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        return Err(VkCredsError::Step {
                            step: "step 3",
                            msg: "captcha not accepted after solve (30s pause)".into(),
                        });
                    }
                    return Err(VkCredsError::Step {
                        step: "step 3",
                        msg: format!("VK API error after captcha: {err_obj2:?}"),
                    });
                }
            } else {
                return Err(VkCredsError::Step {
                    step: "step 3",
                    msg: format!("VK API error: {err_obj:?}"),
                });
            }
        }

        let t4 = json_str(&r3, &["response", "token"]).ok_or_else(|| VkCredsError::Step {
            step: "step 3",
            msg: "response.token missing".into(),
        })?;

        // Step 4: OK FB auth.anonymLogin
        let dev_uuid = Uuid::new_v4();
        let r4 = self
            .do_form_req(
                &format!("{ok_base}/fb.do"),
                format!(
                    "session_data=%7B%22version%22%3A2%2C%22device_id%22%3A%22{dev_uuid}%22%2C%22client_version%22%3A1.1%2C%22client_type%22%3A%22SDK_JS%22%7D&method=auth.anonymLogin&format=JSON&application_key={OK_APP_KEY}"
                ),
                profile,
            )
            .await
            .map_err(|msg| VkCredsError::Step { step: "step 4", msg })?;
        check_api_error(&r4, "step 4")?;
        let t5 = json_str(&r4, &["session_key"]).ok_or_else(|| VkCredsError::Step {
            step: "step 4",
            msg: "session_key missing".into(),
        })?;

        // Step 5: vchat.joinConversationByLink -> TURN credentials
        let is_video = match std::env::var("VK_IS_VIDEO")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "1" | "true" | "yes" => "true",
            _ => "false",
        };
        let r5 = self
            .do_form_req(
                &format!("{ok_base}/fb.do"),
                format!(
                    "joinLink={hash}&isVideo={is_video}&protocolVersion=5&anonymToken={t4}&method=vchat.joinConversationByLink&format=JSON&application_key={OK_APP_KEY}&session_key={t5}"
                ),
                profile,
            )
            .await
            .map_err(|msg| VkCredsError::Step { step: "step 5", msg })?;
        check_api_error(&r5, "step 5")?;

        let ts = r5
            .get("turn_server")
            .and_then(Value::as_object)
            .ok_or_else(|| VkCredsError::Step {
                step: "step 5",
                msg: "turn_server not found in response".into(),
            })?;
        let user = ts
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let pass = ts
            .get("credential")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if user.is_empty() || pass.is_empty() {
            return Err(VkCredsError::Step {
                step: "step 5",
                msg: "empty credentials in response".into(),
            });
        }
        let lifetime = ts
            .get("lifetime")
            .and_then(json_as_i64)
            .filter(|&v| v > 0)
            .or_else(|| ts.get("ttl").and_then(json_as_i64).filter(|&v| v > 0))
            .unwrap_or(0);

        let mut turn_urls = Vec::new();
        if let Some(arr) = ts.get("urls").and_then(Value::as_array) {
            for item in arr {
                if let Some(raw) = item.as_str() {
                    let clean = raw.split('?').next().unwrap_or("");
                    let addr = clean
                        .strip_prefix("turn:")
                        .or_else(|| clean.strip_prefix("turns:"))
                        .unwrap_or(clean);
                    if !addr.is_empty() {
                        turn_urls.push(addr.to_owned());
                    }
                }
            }
        }
        if turn_urls.is_empty() {
            return Err(VkCredsError::Step {
                step: "step 5",
                msg: "no TURN urls in response".into(),
            });
        }

        Ok(Credentials {
            user,
            pass,
            turn_urls,
            lifetime,
        })
    }
}

pub fn parse_vk_captcha_error(err_obj: &serde_json::Map<String, Value>) -> VkCaptchaError {
    let error_code = err_obj.get("error_code").and_then(json_as_i64).unwrap_or(0);
    let error_msg = err_obj
        .get("error_msg")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let redirect_uri = err_obj
        .get("redirect_uri")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let captcha_sid = json_scalar_string(err_obj.get("captcha_sid"));
    let captcha_ts = json_scalar_string(err_obj.get("captcha_ts"));
    let captcha_attempt = json_scalar_string(err_obj.get("captcha_attempt"));
    let session_token = Url::parse(&redirect_uri)
        .ok()
        .and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "session_token")
                .map(|(_, v)| v.into_owned())
        })
        .unwrap_or_default();

    VkCaptchaError {
        error_code,
        error_msg,
        captcha_sid,
        redirect_uri,
        session_token,
        captcha_ts,
        captcha_attempt,
    }
}

fn check_api_error(val: &Value, step: &'static str) -> Result<(), VkCredsError> {
    if let Some(err_obj) = val.get("error") {
        return Err(VkCredsError::Step {
            step,
            msg: format!("API error: {err_obj}"),
        });
    }
    Ok(())
}

fn json_str<'a>(val: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = val;
    for key in path {
        cur = cur.get(*key)?;
    }
    cur.as_str()
}

fn json_as_i64(val: &Value) -> Option<i64> {
    val.as_i64().or_else(|| val.as_f64().map(|f| f as i64))
}

fn json_scalar_string(val: Option<&Value>) -> String {
    match val {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(|i| i.to_string())
            .or_else(|| n.as_f64().map(|f| format!("{f}")))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn truncate_str(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_owned()
    } else {
        format!("{}...", &s[..max_len])
    }
}
