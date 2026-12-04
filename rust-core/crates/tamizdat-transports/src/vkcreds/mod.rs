//! VK anonymous call join & TURN credential acquisition — 1:1 port of Go
//! `internal/vkcreds/*.go`.

pub mod botgen;
pub mod captcha;
pub mod creds;
pub mod file_solver;

pub use botgen::{
    gaussian_rand, generate_bot_profile, generate_captcha_connection_rtt, generate_captcha_cursor,
    generate_captcha_downlink, generate_captcha_timing, BotProfile, CaptchaSessionTiming,
};
pub use captcha::{
    build_slider_active_steps, build_slider_cursor, build_slider_tile_mapping, build_v2_pow_answer,
    encode_slider_answer, parse_captcha_bootstrap_html, parse_slider_steps, rank_slider_candidates,
    solve_pow, solve_pow_full, CaptchaBootstrap, CaptchaCheckResult, CaptchaSettingsResponse,
    CaptchaSolver, RjsCaptchaSolver, SliderCandidate, SliderCaptchaContent,
};
pub use creds::{
    get_credentials, new_chrome_http_client, Config, Credentials, VkCaptchaError, VkCredsError,
};
pub use file_solver::{CaptchaChallengeFile, CaptchaResultFile, FileCaptchaSolver};
