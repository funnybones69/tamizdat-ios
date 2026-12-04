//! VK Smart Captcha reverse-JS solver (PoW v1/v2 + checkbox + PixelDiff slider
//! tile solver) — 1:1 port of Go `internal/vkcreds/captcha.go`.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use image::{DynamicImage, GenericImageView, Rgba, RgbaImage};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::botgen::{
    generate_captcha_connection_rtt, generate_captcha_cursor, generate_captcha_downlink,
    generate_captcha_timing, BotProfile, CaptchaSessionTiming,
};

pub const CAPTCHA_DEBUG_INFO: &str =
    "1d3e9babfd3a74f4588bf90cf5c30d3e8e89a0e2a4544da8de8bbf4d78a32f5c";
pub const SLIDER_CAPTCHA_TYPE: &str = "slider";
pub const DEFAULT_SLIDER_ATTEMPTS: usize = 4;

#[async_trait]
pub trait CaptchaSolver: Send + Sync {
    async fn solve_captcha(
        &self,
        redirect_uri: &str,
        session_token: &str,
    ) -> Result<String, String>;
}

#[derive(Debug, Clone, Default)]
pub struct CaptchaSettingsResponse {
    pub show_captcha_type: String,
    pub settings_by_type: HashMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct CaptchaCheckResult {
    pub status: String,
    pub success_token: String,
    pub show_captcha_type: String,
}

#[derive(Debug, Clone)]
pub struct SliderCaptchaContent {
    pub image: DynamicImage,
    pub size: usize,
    pub steps: Vec<usize>,
    pub attempts: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliderCandidate {
    pub index: usize,
    pub active_steps: Vec<usize>,
    pub score: i64,
}

#[derive(Debug, Clone)]
pub struct CaptchaBootstrap {
    pub pow_input: String,
    pub difficulty: usize,
    pub settings: Option<CaptchaSettingsResponse>,
    pub v2: bool,
    pub debug_info: String,
}

pub struct RjsCaptchaSolver {
    http_client: reqwest::Client,
    profile: BotProfile,
}

impl RjsCaptchaSolver {
    pub fn new(http_client: reqwest::Client, profile: BotProfile) -> Self {
        Self {
            http_client,
            profile,
        }
    }

    async fn fetch_pow_input(
        &self,
        redirect_uri: &str,
        profile: &BotProfile,
    ) -> Result<CaptchaBootstrap, String> {
        let mut headers = HeaderMap::new();
        apply_captcha_document_headers(&mut headers, &profile.user_agent);
        let resp = self
            .http_client
            .get(redirect_uri)
            .headers(headers)
            .send()
            .await
            .map_err(|e| format!("fetch captcha page: {e}"))?;
        let html = resp
            .text()
            .await
            .map_err(|e| format!("read captcha page: {e}"))?;

        if let Ok(dump_path) = std::env::var("VK_CAPTCHA_DUMP") {
            if !dump_path.is_empty() {
                let _ = std::fs::write(&dump_path, html.as_bytes());
            }
        }

        let mut bootstrap = parse_captcha_bootstrap_html(&html)?;
        if let Some(di) = self.fetch_debug_info(&html, profile).await {
            bootstrap.debug_info = di;
        }
        Ok(bootstrap)
    }

    async fn fetch_debug_info(&self, html: &str, profile: &BotProfile) -> Option<String> {
        let re_js = Regex::new(r#"src="(https://[^"]+not_robot_captcha[^"]*\.js)""#).ok()?;
        let js_url = re_js.captures(html)?.get(1)?.as_str();
        let mut headers = HeaderMap::new();
        apply_captcha_document_headers(&mut headers, &profile.user_agent);
        let body = self
            .http_client
            .get(js_url)
            .headers(headers)
            .send()
            .await
            .ok()?
            .text()
            .await
            .ok()?;
        let re_di = Regex::new(r#"debug_info:.*?\|\|"([a-f0-9]{64})""#).ok()?;
        Some(re_di.captures(&body)?.get(1)?.as_str().to_owned())
    }

    async fn call_checkbox(
        &self,
        session_token: &str,
        hash: &str,
        profile: &BotProfile,
        rng: &mut StdRng,
    ) -> Result<String, String> {
        let captcha_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";
        let browser_fp = format!("{:016x}{:016x}", rng.gen::<u64>(), rng.gen::<u64>());
        let device_json = r#"{"screenWidth":1920,"screenHeight":1080,"screenAvailWidth":1920,"screenAvailHeight":1032,"innerWidth":1920,"innerHeight":945,"devicePixelRatio":1,"language":"en-US","languages":["en-US"],"webdriver":false,"hardwareConcurrency":16,"deviceMemory":8,"connectionEffectiveType":"4g","notificationsPermission":"denied"}"#;
        let cursor = generate_captcha_cursor(rng);
        let downlink = generate_captcha_downlink(rng);
        let rtt = generate_captcha_connection_rtt(rng);
        let timing = generate_captcha_timing(rng);

        let mut headers = HeaderMap::new();
        apply_captcha_api_headers(&mut headers, captcha_ua);

        let base = |extra: &[(&str, &str)]| -> Vec<(String, String)> {
            let mut params = vec![
                ("session_token".into(), session_token.to_owned()),
                ("domain".into(), "vk.com".into()),
                ("adFp".into(), String::new()),
                ("access_token".into(), String::new()),
            ];
            for &(k, v) in extra {
                params.push((k.to_owned(), v.to_owned()));
            }
            params
        };

        let _ = self
            .post_captcha_api("captchaNotRobot.settings", &headers, &base(&[]))
            .await?;
        tokio::time::sleep(Duration::from_millis(timing.settings_to_component_ms)).await;

        let _ = self
            .post_captcha_api(
                "captchaNotRobot.componentDone",
                &headers,
                &base(&[("browser_fp", &browser_fp), ("device", device_json)]),
            )
            .await?;
        tokio::time::sleep(Duration::from_millis(timing.component_to_check_ms)).await;
        if timing.extra_pause_ms > 0 {
            tokio::time::sleep(Duration::from_millis(timing.extra_pause_ms)).await;
        }

        let answer = base64::engine::general_purpose::STANDARD.encode("{}");
        let debug_info = if profile.debug_info.is_empty() {
            CAPTCHA_DEBUG_INFO
        } else {
            &profile.debug_info
        };
        let check_resp = self
            .post_captcha_api(
                "captchaNotRobot.check",
                &headers,
                &base(&[
                    ("accelerometer", "[]"),
                    ("gyroscope", "[]"),
                    ("motion", "[]"),
                    ("cursor", &cursor),
                    ("taps", "[]"),
                    ("connectionRtt", &rtt),
                    ("connectionDownlink", &downlink),
                    ("browser_fp", &browser_fp),
                    ("hash", hash),
                    ("answer", &answer),
                    ("debug_info", debug_info),
                ]),
            )
            .await?;

        let result = parse_captcha_check_result(&check_resp)?;
        if result.status != "OK" {
            return Err(format!("check status: {}", result.status));
        }
        if result.success_token.is_empty() {
            return Err("success_token not found".into());
        }
        tokio::time::sleep(Duration::from_millis(timing.check_to_end_ms)).await;
        Ok(result.success_token)
    }

    async fn call_slider_poc(
        &self,
        session_token: &str,
        hash: &str,
        profile: &BotProfile,
        initial_settings: Option<&CaptchaSettingsResponse>,
    ) -> Result<String, String> {
        let mut session = CaptchaNotRobotSession::new(
            session_token.to_owned(),
            hash.to_owned(),
            self.http_client.clone(),
            profile.clone(),
        );
        let settings = session.request_settings().await?;
        let merged = merge_captcha_settings(Some(settings), initial_settings);

        tokio::time::sleep(Duration::from_millis(
            session.timing.settings_to_component_ms,
        ))
        .await;
        session.request_component_done().await?;

        tokio::time::sleep(Duration::from_millis(session.timing.component_to_check_ms)).await;
        if session.timing.extra_pause_ms > 0 {
            tokio::time::sleep(Duration::from_millis(session.timing.extra_pause_ms)).await;
        }

        let initial_check = session.request_checkbox_check().await?;
        if initial_check.status == "OK" {
            if initial_check.success_token.is_empty() {
                return Err("success_token not found".into());
            }
            tokio::time::sleep(Duration::from_millis(session.timing.check_to_end_ms)).await;
            session.request_end_session().await;
            tokio::time::sleep(Duration::from_millis(session.timing.end_session_ms)).await;
            return Ok(initial_check.success_token);
        }

        let slider_settings = merged
            .as_ref()
            .and_then(|s| s.settings_by_type.get(SLIDER_CAPTCHA_TYPE))
            .cloned();
        if slider_settings.is_none()
            && merged
                .as_ref()
                .map(|s| s.show_captcha_type.as_str())
                .unwrap_or("")
                != SLIDER_CAPTCHA_TYPE
        {
            return Err(format!(
                "check status: {} (slider settings not found)",
                initial_check.status
            ));
        }

        let content = session
            .request_slider_content(slider_settings.as_deref().unwrap_or(""))
            .await
            .map_err(|e| {
                format!(
                    "check status: {} (slider getContent failed: {e})",
                    initial_check.status
                )
            })?;

        let candidates = rank_slider_candidates(&content.image, content.size, &content.steps)?;
        let limit = content.attempts.min(candidates.len());
        if limit == 0 {
            return Err("slider has no attempts available".into());
        }

        let mut token = None;
        for cand in candidates.iter().take(limit) {
            let res = session
                .request_slider_check(&cand.active_steps, cand.index, candidates.len())
                .await?;
            match res.status.as_str() {
                "OK" => {
                    if res.success_token.is_empty() {
                        return Err("success_token not found".into());
                    }
                    token = Some(res.success_token);
                    break;
                }
                "ERROR_LIMIT" => return Err(format!("slider check status: {}", res.status)),
                _ => continue,
            }
        }
        let success_token = token.ok_or_else(|| "slider guesses exhausted".to_owned())?;

        tokio::time::sleep(Duration::from_millis(session.timing.check_to_end_ms)).await;
        session.request_end_session().await;
        tokio::time::sleep(Duration::from_millis(session.timing.end_session_ms)).await;
        Ok(success_token)
    }

    async fn post_captcha_api(
        &self,
        method: &str,
        headers: &HeaderMap,
        params: &[(String, String)],
    ) -> Result<Value, String> {
        let url = format!("https://api.vk.ru/method/{method}?v=5.131");
        let resp = self
            .http_client
            .post(url)
            .headers(headers.clone())
            .form(params)
            .send()
            .await
            .map_err(|e| format!("{method} failed: {e}"))?;
        let text = resp
            .text()
            .await
            .map_err(|e| format!("{method} read: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("{method} json: {e}"))
    }
}

#[async_trait]
impl CaptchaSolver for RjsCaptchaSolver {
    async fn solve_captcha(
        &self,
        redirect_uri: &str,
        session_token: &str,
    ) -> Result<String, String> {
        let mut captcha_profile = self.profile.clone();
        captcha_profile.user_agent = normalize_captcha_user_agent(&self.profile.user_agent);

        let bootstrap = self.fetch_pow_input(redirect_uri, &captcha_profile).await?;
        if !bootstrap.debug_info.is_empty() {
            captcha_profile.debug_info = bootstrap.debug_info.clone();
        }

        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let mut rng = StdRng::seed_from_u64(seed);
        let timing = generate_captcha_timing(&mut rng);

        tokio::time::sleep(Duration::from_millis(timing.read_captcha_ms)).await;

        let pow_start = Instant::now();
        let (hex_hash, nonce) = solve_pow_full(&bootstrap.pow_input, bootstrap.difficulty);
        let hash = if bootstrap.v2 {
            build_v2_pow_answer(&hex_hash, nonce, pow_start.elapsed().as_millis() as i64)
        } else {
            hex_hash
        };
        tokio::time::sleep(Duration::from_millis(timing.fetch_pow_ms)).await;

        if captcha_settings_prefer_slider(bootstrap.settings.as_ref()) {
            self.call_slider_poc(
                session_token,
                &hash,
                &captcha_profile,
                bootstrap.settings.as_ref(),
            )
            .await
        } else {
            match self
                .call_checkbox(session_token, &hash, &captcha_profile, &mut rng)
                .await
            {
                Ok(tok) if !tok.is_empty() => Ok(tok),
                _ => {
                    self.call_slider_poc(
                        session_token,
                        &hash,
                        &captcha_profile,
                        bootstrap.settings.as_ref(),
                    )
                    .await
                }
            }
        }
    }
}

struct CaptchaNotRobotSession {
    session_token: String,
    hash: String,
    http_client: reqwest::Client,
    profile: BotProfile,
    browser_fp: String,
    rng: StdRng,
    timing: CaptchaSessionTiming,
}

impl CaptchaNotRobotSession {
    fn new(
        session_token: String,
        hash: String,
        http_client: reqwest::Client,
        profile: BotProfile,
    ) -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let mut rng = StdRng::seed_from_u64(seed);
        let timing = generate_captcha_timing(&mut rng);
        let browser_fp = profile.browser_fp.clone();
        Self {
            session_token,
            hash,
            http_client,
            profile,
            browser_fp,
            rng,
            timing,
        }
    }

    fn base_params(&self) -> Vec<(String, String)> {
        vec![
            ("session_token".into(), self.session_token.clone()),
            ("domain".into(), "vk.com".into()),
            ("adFp".into(), String::new()),
            ("access_token".into(), String::new()),
        ]
    }

    async fn request(&self, method: &str, params: &[(String, String)]) -> Result<Value, String> {
        let url = format!("https://api.vk.ru/method/{method}?v=5.131");
        let mut headers = HeaderMap::new();
        apply_captcha_api_headers(&mut headers, &self.profile.user_agent);
        let resp = self
            .http_client
            .post(url)
            .headers(headers)
            .form(params)
            .send()
            .await
            .map_err(|e| format!("{method}: {e}"))?;
        let body = resp
            .text()
            .await
            .map_err(|e| format!("{method} body: {e}"))?;
        serde_json::from_str(&body).map_err(|e| format!("{method} json: {e}"))
    }

    async fn request_settings(&self) -> Result<CaptchaSettingsResponse, String> {
        let resp = self
            .request("captchaNotRobot.settings", &self.base_params())
            .await?;
        parse_captcha_settings_response(&resp)
    }

    async fn request_component_done(&self) -> Result<(), String> {
        let mut params = self.base_params();
        params.push(("browser_fp".into(), self.browser_fp.clone()));
        params.push(("device".into(), build_captcha_device_json(&self.profile)));
        let resp = self
            .request("captchaNotRobot.componentDone", &params)
            .await?;
        if let Some(status) = resp
            .get("response")
            .and_then(|r| r.get("status"))
            .and_then(Value::as_str)
        {
            if !status.is_empty() && status != "OK" {
                return Err(format!("componentDone status: {status}"));
            }
        }
        Ok(())
    }

    async fn request_checkbox_check(&mut self) -> Result<CaptchaCheckResult, String> {
        let cursor = if self.profile.cursor_json.trim().is_empty() {
            generate_captcha_cursor(&mut self.rng)
        } else {
            self.profile.cursor_json.clone()
        };
        let answer = base64::engine::general_purpose::STANDARD.encode("{}");
        self.request_check(&cursor, &answer).await
    }

    async fn request_slider_content(
        &self,
        slider_settings: &str,
    ) -> Result<SliderCaptchaContent, String> {
        let mut params = self.base_params();
        if !slider_settings.is_empty() {
            params.push(("captcha_settings".into(), slider_settings.to_owned()));
        }
        let resp = self.request("captchaNotRobot.getContent", &params).await?;
        parse_slider_captcha_content_response(&resp)
    }

    async fn request_slider_check(
        &mut self,
        active_steps: &[usize],
        candidate_index: usize,
        candidate_count: usize,
    ) -> Result<CaptchaCheckResult, String> {
        let answer = encode_slider_answer(active_steps)?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64
            - 220;
        let cursor = build_slider_cursor(candidate_index, candidate_count, now_ms);
        self.request_check(&cursor, &answer).await
    }

    async fn request_check(
        &mut self,
        cursor: &str,
        answer: &str,
    ) -> Result<CaptchaCheckResult, String> {
        let mut params = self.base_params();
        params.push((
            "accelerometer".into(),
            non_empty(&self.profile.accelerometer, "[]"),
        ));
        params.push(("gyroscope".into(), non_empty(&self.profile.gyroscope, "[]")));
        params.push(("motion".into(), non_empty(&self.profile.motion, "[]")));
        params.push(("cursor".into(), cursor.to_owned()));
        params.push(("taps".into(), non_empty(&self.profile.taps, "[]")));
        params.push((
            "connectionRtt".into(),
            generate_captcha_connection_rtt(&mut self.rng),
        ));
        let dl = if self.profile.downlink.trim().is_empty() {
            generate_captcha_downlink(&mut self.rng)
        } else {
            self.profile.downlink.clone()
        };
        params.push(("connectionDownlink".into(), dl));
        params.push(("browser_fp".into(), self.browser_fp.clone()));
        params.push(("hash".into(), self.hash.clone()));
        params.push(("answer".into(), answer.to_owned()));
        let debug_info = if self.profile.debug_info.is_empty() {
            CAPTCHA_DEBUG_INFO.to_owned()
        } else {
            self.profile.debug_info.clone()
        };
        params.push(("debug_info".into(), debug_info));

        let resp = self.request("captchaNotRobot.check", &params).await?;
        parse_captcha_check_result(&resp)
    }

    async fn request_end_session(&self) {
        let _ = self
            .request("captchaNotRobot.endSession", &self.base_params())
            .await;
    }
}

pub fn solve_pow(pow_input: &str, difficulty: usize) -> String {
    solve_pow_full(pow_input, difficulty).0
}

pub fn solve_pow_full(pow_input: &str, difficulty: usize) -> (String, usize) {
    let target = "0".repeat(difficulty);
    for nonce in 1..=10_000_000usize {
        let mut h = Sha256::new();
        h.update(pow_input.as_bytes());
        h.update(nonce.to_string().as_bytes());
        let hex_hash = hex::encode(h.finalize());
        if hex_hash.starts_with(&target) {
            return (hex_hash, nonce);
        }
    }
    (String::new(), 0)
}

pub fn build_v2_pow_answer(hex_hash: &str, nonce: usize, duration_ms: i64) -> String {
    let payload = format!(
        r#"{{"hash":{},"nonce":{nonce},"error":"","duration_ms":{duration_ms},"telemetry":{{}},"tel_hash":""}}"#,
        serde_json::to_string(hex_hash).unwrap_or_else(|_| format!(r#""{hex_hash}""#))
    );
    format!(
        "v2.{}",
        base64::engine::general_purpose::STANDARD.encode(payload.as_bytes())
    )
}

pub fn parse_captcha_bootstrap_html(html: &str) -> Result<CaptchaBootstrap, String> {
    let pow_re = Regex::new(r#"const\s+powInput\s*=\s*"([^"]+)""#).expect("regex");
    let mut difficulty = 2usize;
    let mut v2 = false;
    let pow_input = if let Some(cap) = pow_re.captures(html) {
        cap.get(1)
            .map(|m| m.as_str().to_owned())
            .unwrap_or_default()
    } else {
        let iife_re = Regex::new(r#"\}\("([^"]+)",(\d+),"[^"]*"\)\s*\)\s*;"#).expect("regex");
        let cap = iife_re
            .captures(html)
            .ok_or_else(|| "powInput not found in captcha HTML".to_owned())?;
        if let Some(d) = cap.get(2).and_then(|m| m.as_str().parse::<usize>().ok()) {
            difficulty = d;
        }
        v2 = true;
        cap.get(1)
            .map(|m| m.as_str().to_owned())
            .unwrap_or_default()
    };

    for pattern in [
        r#"startsWith\('0'\.repeat\((\d+)\)\)"#,
        r#"const\s+difficulty\s*=\s*(\d+)"#,
    ] {
        let re = Regex::new(pattern).expect("regex");
        if let Some(cap) = re.captures(html) {
            if let Some(d) = cap.get(1).and_then(|m| m.as_str().parse::<usize>().ok()) {
                difficulty = d;
                break;
            }
        }
    }

    let settings = parse_captcha_settings_from_html(html)?;
    Ok(CaptchaBootstrap {
        pow_input,
        difficulty,
        settings: Some(settings),
        v2,
        debug_info: String::new(),
    })
}

fn parse_captcha_settings_from_html(html: &str) -> Result<CaptchaSettingsResponse, String> {
    let init_re =
        Regex::new(r"(?s)window\.init\s*=\s*(\{.*?\})\s*;\s*window\.lang").expect("regex");
    let Some(cap) = init_re.captures(html) else {
        return Ok(CaptchaSettingsResponse::default());
    };
    let raw_json = cap.get(1).map(|m| m.as_str()).unwrap_or("{}");
    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("parse window.init: {e}"))?;
    let show_type = parsed
        .pointer("/data/show_captcha_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let wrapped = serde_json::json!({
        "response": {
            "show_captcha_type": show_type,
            "captcha_settings": parsed.pointer("/data/captcha_settings").cloned().unwrap_or(Value::Null),
        }
    });
    parse_captcha_settings_response(&wrapped)
}

pub fn parse_captcha_settings_response(resp: &Value) -> Result<CaptchaSettingsResponse, String> {
    let resp_obj = resp
        .get("response")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("invalid settings response: {resp}"))?;
    let mut out = CaptchaSettingsResponse {
        show_captcha_type: resp_obj
            .get("show_captcha_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        settings_by_type: HashMap::new(),
    };
    if let Some(raw) = resp_obj.get("captcha_settings") {
        for (k, v) in expand_captcha_settings(raw) {
            out.settings_by_type.insert(k, v);
        }
    }
    Ok(out)
}

fn expand_captcha_settings(raw: &Value) -> Vec<(String, String)> {
    match raw {
        Value::Array(items) => items
            .iter()
            .filter_map(|item| {
                let obj = item.as_object()?;
                let typ = obj.get("type")?.as_str()?.to_owned();
                let settings = normalize_setting_value(obj.get("settings"));
                Some((typ, settings))
            })
            .collect(),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| (k.clone(), normalize_setting_value(Some(v))))
            .collect(),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Vec::new();
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                expand_captcha_settings(&parsed)
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

fn normalize_setting_value(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn merge_captcha_settings(
    primary: Option<CaptchaSettingsResponse>,
    fallback: Option<&CaptchaSettingsResponse>,
) -> Option<CaptchaSettingsResponse> {
    match (primary, fallback) {
        (None, None) => None,
        (None, Some(fb)) => Some(fb.clone()),
        (Some(mut p), Some(fb)) => {
            if p.show_captcha_type.is_empty() {
                p.show_captcha_type = fb.show_captcha_type.clone();
            }
            for (k, v) in &fb.settings_by_type {
                p.settings_by_type
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
            }
            Some(p)
        }
        (Some(p), None) => Some(p),
    }
}

fn captcha_settings_prefer_slider(settings: Option<&CaptchaSettingsResponse>) -> bool {
    let Some(s) = settings else {
        return false;
    };
    s.show_captcha_type == SLIDER_CAPTCHA_TYPE
        || s.settings_by_type.contains_key(SLIDER_CAPTCHA_TYPE)
}

pub fn parse_captcha_check_result(resp: &Value) -> Result<CaptchaCheckResult, String> {
    let obj = resp
        .get("response")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("invalid check response: {resp}"))?;
    let status = obj
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if status.is_empty() {
        return Err(format!("check status missing: {resp}"));
    }
    Ok(CaptchaCheckResult {
        status,
        success_token: obj
            .get("success_token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        show_captcha_type: obj
            .get("show_captcha_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
    })
}

pub fn parse_slider_captcha_content_response(resp: &Value) -> Result<SliderCaptchaContent, String> {
    let obj = resp
        .get("response")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("invalid slider content response: {resp}"))?;
    let status = obj.get("status").and_then(Value::as_str).unwrap_or("");
    if status != "OK" {
        return Err(format!("slider getContent status: {status}"));
    }
    let ext = obj
        .get("extension")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext != "jpeg" && ext != "jpg" && ext != "png" {
        return Err(format!("unsupported slider image format: {ext}"));
    }
    let raw_img = obj
        .get("image")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "slider image missing".to_owned())?;
    let raw_steps = obj
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| "slider steps missing".to_owned())?;
    let mut steps = Vec::with_capacity(raw_steps.len());
    for item in raw_steps {
        let n = match item {
            Value::Number(num) => num
                .as_i64()
                .or_else(|| num.as_f64().map(|f| f as i64))
                .ok_or_else(|| format!("invalid step number: {item}"))?,
            Value::String(s) => s
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid step string: {item}"))?,
            _ => return Err(format!("invalid step value: {item}")),
        };
        if n < 0 {
            return Err(format!("negative slider step: {n}"));
        }
        steps.push(n as usize);
    }
    let (size, swaps, attempts) = parse_slider_steps(&steps)?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(raw_img)
        .map_err(|e| format!("decode slider image base64: {e}"))?;
    let img = image::load_from_memory(&decoded).map_err(|e| format!("decode slider image: {e}"))?;
    Ok(SliderCaptchaContent {
        image: img,
        size,
        steps: swaps,
        attempts,
    })
}

pub fn parse_slider_steps(steps: &[usize]) -> Result<(usize, Vec<usize>, usize), String> {
    if steps.len() < 3 {
        return Err("slider steps payload too short".into());
    }
    let size = steps[0];
    if size == 0 {
        return Err("invalid slider size: 0".into());
    }
    let mut remaining = steps[1..].to_vec();
    let mut attempts = DEFAULT_SLIDER_ATTEMPTS;
    if !remaining.len().is_multiple_of(2) {
        attempts = remaining.pop().unwrap_or(DEFAULT_SLIDER_ATTEMPTS);
    }
    if attempts == 0 {
        attempts = DEFAULT_SLIDER_ATTEMPTS;
    }
    if remaining.is_empty() || !remaining.len().is_multiple_of(2) {
        return Err("invalid slider swap payload".into());
    }
    Ok((size, remaining, attempts))
}

pub fn encode_slider_answer(active_steps: &[usize]) -> Result<String, String> {
    #[derive(Serialize)]
    struct Payload<'a> {
        value: &'a [usize],
    }
    let data = serde_json::to_vec(&Payload {
        value: active_steps,
    })
    .map_err(|e| format!("encode slider answer: {e}"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(data))
}

pub fn build_slider_active_steps(swaps: &[usize], candidate_index: usize) -> Vec<usize> {
    if candidate_index == 0 {
        return Vec::new();
    }
    let end = (candidate_index * 2).min(swaps.len());
    swaps[..end].to_vec()
}

pub fn build_slider_tile_mapping(
    grid_size: usize,
    active_steps: &[usize],
) -> Result<Vec<usize>, String> {
    let tile_count = grid_size * grid_size;
    if tile_count == 0 {
        return Err(format!("invalid slider tile count: {tile_count}"));
    }
    if !active_steps.len().is_multiple_of(2) {
        return Err(format!(
            "invalid active steps length: {}",
            active_steps.len()
        ));
    }
    let mut mapping: Vec<usize> = (0..tile_count).collect();
    for &[left, right] in active_steps.as_chunks::<2>().0 {
        if left >= tile_count || right >= tile_count {
            return Err(format!("slider step out of range: {left},{right}"));
        }
        mapping.swap(left, right);
    }
    Ok(mapping)
}

pub fn rank_slider_candidates(
    img: &DynamicImage,
    grid_size: usize,
    swaps: &[usize],
) -> Result<Vec<SliderCandidate>, String> {
    let candidate_count = swaps.len() / 2;
    if candidate_count == 0 {
        return Err("slider has no candidates".into());
    }
    let mut candidates = Vec::with_capacity(candidate_count);
    for idx in 1..=candidate_count {
        let active_steps = build_slider_active_steps(swaps, idx);
        let mapping = build_slider_tile_mapping(grid_size, &active_steps)?;
        let rendered = render_slider_candidate(img, grid_size, &mapping)?;
        let score = score_rendered_slider_image(&rendered, grid_size);
        candidates.push(SliderCandidate {
            index: idx,
            active_steps,
            score,
        });
    }
    candidates.sort_by(|a, b| a.score.cmp(&b.score).then_with(|| a.index.cmp(&b.index)));
    Ok(candidates)
}

fn render_slider_candidate(
    img: &DynamicImage,
    grid_size: usize,
    mapping: &[usize],
) -> Result<RgbaImage, String> {
    if grid_size == 0 {
        return Err("invalid grid size: 0".into());
    }
    if mapping.len() != grid_size * grid_size {
        return Err(format!("unexpected tile mapping length: {}", mapping.len()));
    }
    let (w, h) = img.dimensions();
    let mut rendered = RgbaImage::new(w, h);
    for (dst_idx, &src_idx) in mapping.iter().enumerate() {
        let src_rect = slider_tile_rect(w, h, grid_size, src_idx);
        let dst_rect = slider_tile_rect(w, h, grid_size, dst_idx);
        copy_scaled_tile(&mut rendered, dst_rect, img, src_rect);
    }
    Ok(rendered)
}

fn score_rendered_slider_image(img: &RgbaImage, grid_size: usize) -> i64 {
    let (w, h) = img.dimensions();
    let mut score = 0i64;
    for row in 0..grid_size {
        for col in 0..grid_size.saturating_sub(1) {
            let left = slider_tile_rect(w, h, grid_size, row * grid_size + col);
            let right = slider_tile_rect(w, h, grid_size, row * grid_size + col + 1);
            let height = (left.3 - left.1).min(right.3 - right.1);
            for offset in 0..height {
                score += pixel_diff(
                    *img.get_pixel(left.2 - 1, left.1 + offset),
                    *img.get_pixel(right.0, right.1 + offset),
                );
            }
        }
    }
    for row in 0..grid_size.saturating_sub(1) {
        for col in 0..grid_size {
            let top = slider_tile_rect(w, h, grid_size, row * grid_size + col);
            let bottom = slider_tile_rect(w, h, grid_size, (row + 1) * grid_size + col);
            let width = (top.2 - top.0).min(bottom.2 - bottom.0);
            for offset in 0..width {
                score += pixel_diff(
                    *img.get_pixel(top.0 + offset, top.3 - 1),
                    *img.get_pixel(bottom.0 + offset, bottom.1),
                );
            }
        }
    }
    score
}

fn slider_tile_rect(w: u32, h: u32, grid_size: usize, index: usize) -> (u32, u32, u32, u32) {
    let row = (index / grid_size) as u32;
    let col = (index % grid_size) as u32;
    let g = grid_size as u32;
    let x0 = col * w / g;
    let x1 = (col + 1) * w / g;
    let y0 = row * h / g;
    let y1 = (row + 1) * h / g;
    (x0, y0, x1, y1)
}

fn copy_scaled_tile(
    dst: &mut RgbaImage,
    dst_rect: (u32, u32, u32, u32),
    src: &DynamicImage,
    src_rect: (u32, u32, u32, u32),
) {
    let dw = dst_rect.2.saturating_sub(dst_rect.0);
    let dh = dst_rect.3.saturating_sub(dst_rect.1);
    let sw = src_rect.2.saturating_sub(src_rect.0);
    let sh = src_rect.3.saturating_sub(src_rect.1);
    if dw == 0 || dh == 0 || sw == 0 || sh == 0 {
        return;
    }
    for y in 0..dh {
        let sy = src_rect.1 + y * sh / dh;
        for x in 0..dw {
            let sx = src_rect.0 + x * sw / dw;
            dst.put_pixel(dst_rect.0 + x, dst_rect.1 + y, src.get_pixel(sx, sy));
        }
    }
}

/// Match Go `color.Color.RGBA()` 16-bit premultiplied channel diff + luma penalty.
fn pixel_diff(left: Rgba<u8>, right: Rgba<u8>) -> i64 {
    let scale = |c: u8| -> u32 { (u32::from(c) << 8) | u32::from(c) };
    let (lr, lg, lb) = (scale(left[0]), scale(left[1]), scale(left[2]));
    let (rr, rg, rb) = (scale(right[0]), scale(right[1]), scale(right[2]));
    let diff = lr.abs_diff(rr) as i64 + lg.abs_diff(rg) as i64 + lb.abs_diff(rb) as i64;
    let luma = lr + lg + lb + rr + rg + rb;
    diff + i64::from(luma / 200)
}

pub fn build_slider_cursor(
    candidate_index: usize,
    candidate_count: usize,
    start_time: i64,
) -> String {
    if candidate_count == 0 {
        return "[]".into();
    }
    #[derive(Serialize)]
    struct Point {
        x: i32,
        y: i32,
        t: i64,
    }
    let start_x = 140i32;
    let end_x = start_x + (620 * candidate_index / candidate_count) as i32;
    let start_y = 430i32;
    let mut pts = Vec::with_capacity(12);
    for step in 0..12 {
        let x = start_x + (end_x - start_x) * step / 11;
        let y = start_y + ((step % 3) - 1);
        pts.push(Point {
            x,
            y,
            t: start_time + i64::from(step) * 18,
        });
    }
    serde_json::to_string(&pts).unwrap_or_else(|_| "[]".into())
}

fn non_empty(val: &str, fallback: &str) -> String {
    if val.trim().is_empty() {
        fallback.to_owned()
    } else {
        val.to_owned()
    }
}

fn build_captcha_device_json(profile: &BotProfile) -> String {
    if !profile.device_json.trim().is_empty() {
        return profile.device_json.clone();
    }
    if profile.user_agent.to_ascii_lowercase().contains("android") {
        r#"{"screenWidth":412,"screenHeight":915,"screenAvailWidth":412,"screenAvailHeight":915,"innerWidth":412,"innerHeight":783,"devicePixelRatio":2.625,"language":"ru-RU","languages":["ru-RU","en-US"],"webdriver":false,"hardwareConcurrency":8,"deviceMemory":8,"connectionEffectiveType":"4g","notificationsPermission":"default"}"#.into()
    } else {
        r#"{"screenWidth":1920,"screenHeight":1080,"screenAvailWidth":1920,"screenAvailHeight":1040,"innerWidth":1920,"innerHeight":969,"devicePixelRatio":1,"language":"ru-RU","languages":["ru-RU","en-US"],"webdriver":false,"hardwareConcurrency":8,"deviceMemory":8,"connectionEffectiveType":"4g","notificationsPermission":"default"}"#.into()
    }
}

pub fn normalize_captcha_user_agent(user_agent: &str) -> String {
    let trimmed = user_agent.trim();
    if trimmed.is_empty() {
        return "Mozilla/5.0 (Linux; Android 13; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36".into();
    }
    let re = Regex::new(r"Chrome/\d+(\.\d+)*").expect("regex");
    if re.is_match(trimmed) {
        re.replace_all(trimmed, "Chrome/120.0.0.0").into_owned()
    } else {
        trimmed.to_owned()
    }
}

fn build_captcha_client_hints(user_agent: &str) -> (String, &'static str, &'static str) {
    let ua = normalize_captcha_user_agent(user_agent);
    let major = Regex::new(r"Chrome/(\d+)")
        .ok()
        .and_then(|re| re.captures(&ua))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| "120".into());
    let lower = ua.to_ascii_lowercase();
    let (platform, mobile) = if lower.contains("android") {
        ("Android", "?1")
    } else if lower.contains("iphone") || lower.contains("ipad") {
        ("iOS", "?1")
    } else if lower.contains("linux") {
        ("Linux", "?0")
    } else {
        ("Windows", "?0")
    };
    let brand = if lower.contains("wv)") || lower.contains("android webview") {
        "Android WebView"
    } else {
        "Google Chrome"
    };
    let sec_ch_ua =
        format!(r#""Chromium";v="{major}", "Not-A.Brand";v="24", "{brand}";v="{major}""#);
    (sec_ch_ua, platform, mobile)
}

fn set_hdr(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let (Ok(k), Ok(v)) = (
        reqwest::header::HeaderName::from_bytes(name.as_bytes()),
        HeaderValue::from_str(value),
    ) {
        headers.insert(k, v);
    }
}

fn apply_captcha_api_headers(headers: &mut HeaderMap, user_agent: &str) {
    let (sec_ch_ua, platform, mobile) = build_captcha_client_hints(user_agent);
    set_hdr(headers, "user-agent", user_agent);
    set_hdr(headers, "accept", "*/*");
    set_hdr(
        headers,
        "accept-language",
        "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    );
    set_hdr(headers, "origin", "https://id.vk.ru");
    set_hdr(headers, "referer", "https://id.vk.ru/");
    set_hdr(headers, "sec-ch-ua-platform", &format!(r#""{platform}""#));
    set_hdr(headers, "sec-ch-ua", &sec_ch_ua);
    set_hdr(headers, "sec-ch-ua-mobile", mobile);
    set_hdr(headers, "sec-fetch-site", "same-site");
    set_hdr(headers, "sec-fetch-mode", "cors");
    set_hdr(headers, "sec-fetch-dest", "empty");
    set_hdr(headers, "dnt", "1");
    set_hdr(headers, "priority", "u=1, i");
    set_hdr(headers, "cache-control", "no-cache");
    set_hdr(headers, "pragma", "no-cache");
}

fn apply_captcha_document_headers(headers: &mut HeaderMap, user_agent: &str) {
    let (sec_ch_ua, platform, mobile) = build_captcha_client_hints(user_agent);
    set_hdr(headers, "user-agent", user_agent);
    set_hdr(
        headers,
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    );
    set_hdr(
        headers,
        "accept-language",
        "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    );
    set_hdr(headers, "sec-ch-ua-platform", &format!(r#""{platform}""#));
    set_hdr(headers, "sec-ch-ua", &sec_ch_ua);
    set_hdr(headers, "sec-ch-ua-mobile", mobile);
    set_hdr(headers, "sec-fetch-site", "none");
    set_hdr(headers, "sec-fetch-mode", "navigate");
    set_hdr(headers, "sec-fetch-dest", "document");
    set_hdr(headers, "dnt", "1");
    set_hdr(headers, "cache-control", "no-cache");
    set_hdr(headers, "pragma", "no-cache");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_v1_and_v2_format() {
        let (hex_hash, nonce) = solve_pow_full("tamizdat-test", 2);
        assert!(hex_hash.starts_with("00"));
        assert!(nonce > 0);
        let v2 = build_v2_pow_answer(&hex_hash, nonce, 15);
        assert!(v2.starts_with("v2."));
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&v2[3..])
            .unwrap();
        let val: Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(val["hash"], hex_hash);
        assert_eq!(val["nonce"], nonce);
    }

    #[test]
    fn slider_steps_and_pixel_ranking() {
        // Build a 2x2 smooth horizontal gradient image, then swap tiles 0 and 1.
        let mut src = RgbaImage::new(20, 20);
        for y in 0..20 {
            for x in 0..20 {
                let v = (x * 12) as u8;
                src.put_pixel(x, y, Rgba([v, v, v, 255]));
            }
        }
        // Scramble tile 0 <-> 1 so swapping (0,1) restores smooth seam.
        let mut scrambled = RgbaImage::new(20, 20);
        for y in 0..10 {
            for x in 0..10 {
                scrambled.put_pixel(x, y, *src.get_pixel(x + 10, y));
                scrambled.put_pixel(x + 10, y, *src.get_pixel(x, y));
            }
        }
        for y in 10..20 {
            for x in 0..20 {
                scrambled.put_pixel(x, y, *src.get_pixel(x, y));
            }
        }
        let (size, swaps, attempts) = parse_slider_steps(&[2, 0, 1, 2, 3, 4]).unwrap();
        assert_eq!((size, attempts), (2, 4));
        let ranked =
            rank_slider_candidates(&DynamicImage::ImageRgba8(scrambled), size, &swaps).unwrap();
        assert_eq!(ranked[0].index, 1);
        assert_eq!(ranked[0].active_steps, vec![0, 1]);
    }
}
