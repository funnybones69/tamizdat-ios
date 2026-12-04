//! Deterministic mobile device & behavioral fingerprint generator — 1:1 port
//! of Go `internal/vkcreds/botgen.go`.

use std::f64::consts::PI;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use sha2::{Digest, Sha256};

const FIRST_NAMES: &[&str] = &[
    "Александр",
    "Дмитрий",
    "Максим",
    "Сергей",
    "Андрей",
    "Алексей",
    "Артём",
    "Илья",
    "Кирилл",
    "Михаил",
    "Никита",
    "Матвей",
    "Роман",
    "Егор",
    "Арсений",
    "Иван",
    "Денис",
    "Даниил",
    "Тимофей",
    "Владислав",
    "Павел",
    "Руслан",
    "Марк",
    "Тимур",
    "Олег",
    "Виктор",
    "Юрий",
    "Николай",
    "Антон",
    "Владимир",
    "Григорий",
    "Степан",
    "Фёдор",
    "Игнат",
    "Леонид",
    "Борис",
    "Георгий",
    "Валентин",
    "Артур",
    "Анатолий",
    "Анна",
    "Мария",
    "Елена",
    "Дарья",
    "Анастасия",
    "Екатерина",
    "Виктория",
    "Ольга",
    "Наталья",
    "Юлия",
    "Татьяна",
    "Светлана",
    "Ирина",
    "Ксения",
    "Алина",
    "Елизавета",
    "Полина",
    "Софья",
    "Маргарита",
    "Вероника",
    "Диана",
    "Валерия",
    "Кристина",
];

const LAST_NAMES: &[&str] = &[
    "Иванов",
    "Смирнов",
    "Кузнецов",
    "Попов",
    "Васильев",
    "Петров",
    "Соколов",
    "Михайлов",
    "Новиков",
    "Федоров",
    "Морозов",
    "Волков",
    "Алексеев",
    "Лебедев",
    "Семенов",
    "Егоров",
    "Павлов",
    "Козлов",
    "Степанов",
    "Николаев",
    "Орлов",
    "Андреев",
    "Макаров",
    "Никитин",
    "Захаров",
    "Зайцев",
    "Соловьев",
    "Борисов",
    "Яковлев",
    "Григорьев",
    "Романов",
    "Воробьев",
    "Калинин",
    "Гусев",
    "Титов",
    "Белов",
    "Комаров",
    "Орлов",
    "Киселёв",
    "Макаров",
];

#[derive(Debug, Clone)]
pub struct BotProfile {
    pub user_agent: String,
    pub name: String,
    pub browser_fp: String,
    pub device_json: String,
    pub cursor_json: String,
    pub accelerometer: String,
    pub gyroscope: String,
    pub motion: String,
    pub taps: String,
    pub downlink: String,
    pub debug_info: String,
    pub battery_level: String,
    pub touch_support: String,
    pub canvas_fp: String,
    pub webgl_fp: String,
    pub audio_fp: String,
}

fn generate_debug_info(device_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(device_id.as_bytes());
    h.update(b"_debug_info_static_salt_v2");
    hex::encode(h.finalize())
}

pub fn generate_bot_profile(
    real_user_agent: &str,
    base_device_id: &str,
    action_seed: u64,
) -> BotProfile {
    let mut h = Sha256::new();
    h.update(base_device_id.as_bytes());
    h.update(b"hardware_salt");
    let hw_hash = h.finalize();
    let hw_seed = u64::from_be_bytes(hw_hash[..8].try_into().expect("8 bytes"));
    let mut hw_rng = StdRng::seed_from_u64(hw_seed);
    let mut action_rng = StdRng::seed_from_u64(action_seed);

    let w_choices = [720usize, 1080, 1440];
    let w = w_choices[hw_rng.gen_range(0..w_choices.len())];
    let ratio = 1.77 + hw_rng.gen::<f64>() * 0.56;
    let h = (w as f64 * ratio) as usize;
    let avail_w = w;
    let avail_h = h.saturating_sub(60 + hw_rng.gen_range(0..80));
    let inner_w = w;
    let inner_h = avail_h.saturating_sub(hw_rng.gen_range(0..40));

    let dpr_choices = [2.0f64, 2.5, 2.75, 3.0, 3.5];
    let dpr = dpr_choices[hw_rng.gen_range(0..dpr_choices.len())];

    let hw_threads_choices = [4, 6, 8, 8, 8];
    let hw_threads = hw_threads_choices[hw_rng.gen_range(0..hw_threads_choices.len())];

    let mem_choices = [4, 6, 8, 12];
    let mem = mem_choices[hw_rng.gen_range(0..mem_choices.len())];

    let tz_offsets = [-180, -120, -240, -300, -360, -420, -480, -540, -600, -660];
    let tz_offset = tz_offsets[hw_rng.gen_range(0..tz_offsets.len())];

    let device_json = format!(
        r#"{{"screenWidth":{w},"screenHeight":{h},"screenAvailWidth":{avail_w},"screenAvailHeight":{avail_h},"innerWidth":{inner_w},"innerHeight":{inner_h},"devicePixelRatio":{dpr},"language":"ru-RU","languages":["ru-RU","en-US"],"webdriver":false,"hardwareConcurrency":{hw_threads},"deviceMemory":{mem},"connectionEffectiveType":"4g","notificationsPermission":"default","timezoneOffset":{tz_offset},"platform":"Linux aarch64","productSub":"20030107","vendor":"Google Inc."}}"#
    );

    let browser_fp = format!(
        "{:016x}{:016x}{:016x}{:016x}",
        hw_rng.gen::<u64>(),
        hw_rng.gen::<u64>(),
        hw_rng.gen::<u64>(),
        hw_rng.gen::<u64>()
    );
    let canvas_fp = format!("{:08x}", hw_rng.gen::<u32>());

    let gpu_choices = [
        "Mali-G610",
        "Mali-G710",
        "Adreno (TM) 643",
        "Adreno (TM) 650",
        "Adreno (TM) 730",
        "Xclipse 920",
    ];
    let gpu_name = gpu_choices[hw_rng.gen_range(0..gpu_choices.len())];
    let webgl_fp = format!("{}|{:08x}", gpu_name, hw_rng.gen::<u32>());
    let audio_fp = format!("{:.6}", 124.0 + hw_rng.gen::<f64>() * 12.0);
    let debug_info = generate_debug_info(base_device_id);
    let battery_level = format!("{:.2}", 0.35 + hw_rng.gen::<f64>() * 0.65);
    let touch_support = format!(
        r#"{{"maxTouchPoints":{},"touchEvent":true,"touchStart":true}}"#,
        5 + hw_rng.gen_range(0..6)
    );

    let fn_name = FIRST_NAMES[action_rng.gen_range(0..FIRST_NAMES.len())];
    let ln_base = LAST_NAMES[action_rng.gen_range(0..LAST_NAMES.len())];
    let name = if action_rng.gen::<f32>() < 0.3 {
        fn_name.to_owned()
    } else {
        let feminine = fn_name.ends_with("на")
            || fn_name.ends_with("ия")
            || fn_name.ends_with("да")
            || fn_name.ends_with("ра");
        if feminine {
            format!("{fn_name} {ln_base}а")
        } else {
            format!("{fn_name} {ln_base}")
        }
    };

    let taps = generate_mobile_taps(&mut action_rng, w, h);
    let (accelerometer, gyroscope, motion) = generate_mobile_sensors(&mut hw_rng, &mut action_rng);
    let downlink = generate_downlink(&mut action_rng);

    BotProfile {
        user_agent: real_user_agent.to_owned(),
        name,
        browser_fp,
        device_json,
        cursor_json: "[]".to_owned(),
        accelerometer,
        gyroscope,
        motion,
        taps,
        downlink,
        debug_info,
        battery_level,
        touch_support,
        canvas_fp,
        webgl_fp,
        audio_fp,
    }
}

fn generate_mobile_taps<R: Rng>(rng: &mut R, width: usize, height: usize) -> String {
    let scenario = rng.gen_range(0..10);
    let n = match scenario {
        0..=1 => 0,
        2..=3 => 1,
        4..=6 => 2 + rng.gen_range(0..2),
        _ => 4 + rng.gen_range(0..3),
    };
    if n == 0 {
        return "[]".to_owned();
    }
    let mut taps = Vec::with_capacity(n);
    let mut base_time = 500 + rng.gen_range(0..1500);
    for i in 0..n {
        let tap_x = width as f64 * (0.15 + rng.gen::<f64>() * 0.7);
        let tap_y = height as f64 * (0.3 + rng.gen::<f64>() * 0.6);
        let duration = 50 + rng.gen_range(0..150);
        if i > 0 {
            base_time += 300 + rng.gen_range(0..1700);
        }
        taps.push(format!(
            r#"{{"x":{tap_x:.1},"y":{tap_y:.1},"duration":{duration},"time":{base_time}}}"#
        ));
    }
    format!("[{}]", taps.join(","))
}

fn generate_mobile_sensors<R1: Rng, R2: Rng>(
    hw_rng: &mut R1,
    action_rng: &mut R2,
) -> (String, String, String) {
    let base_y = 4.0 + hw_rng.gen::<f64>() * 3.0;
    let base_z = 8.0 + hw_rng.gen::<f64>() * 1.5;
    let base_x = -1.0 + hw_rng.gen::<f64>() * 2.0;

    let n = 1 + action_rng.gen_range(0..5);
    let mut accel_events = Vec::with_capacity(n);
    let mut gyro_events = Vec::with_capacity(n);
    let mut motion_events = Vec::with_capacity(n);

    let (mut prev_ax, mut prev_ay, mut prev_az) = (base_x, base_y, base_z);
    let (mut prev_gx, mut prev_gy, mut prev_gz) = (0.0f64, 0.0f64, 0.0f64);

    for _ in 0..n {
        let drift = 0.3;
        let ax = prev_ax * drift + base_x * (1.0 - drift) + (action_rng.gen::<f64>() * 0.1 - 0.05);
        let ay = prev_ay * drift + base_y * (1.0 - drift) + (action_rng.gen::<f64>() * 0.1 - 0.05);
        let az = prev_az * drift + base_z * (1.0 - drift) + (action_rng.gen::<f64>() * 0.1 - 0.05);
        prev_ax = ax;
        prev_ay = ay;
        prev_az = az;

        accel_events.push(format!(r#"{{"x":{ax:.3},"y":{ay:.3},"z":{az:.3}}}"#));

        let gx = prev_gx * 0.7 + (action_rng.gen::<f64>() * 0.8 - 0.4) * 0.3;
        let gy = prev_gy * 0.7 + (action_rng.gen::<f64>() * 0.8 - 0.4) * 0.3;
        let gz = prev_gz * 0.7 + (action_rng.gen::<f64>() * 0.8 - 0.4) * 0.3;
        prev_gx = gx;
        prev_gy = gy;
        prev_gz = gz;

        gyro_events.push(format!(
            r#"{{"alpha":{gx:.2},"beta":{gy:.2},"gamma":{gz:.2}}}"#
        ));
        motion_events.push(format!(
            r#"{{"accelerationIncludingGravity":{{"x":{ax:.3},"y":{ay:.3},"z":{az:.3}}}}}"#
        ));
    }

    (
        format!("[{}]", accel_events.join(",")),
        format!("[{}]", gyro_events.join(",")),
        format!("[{}]", motion_events.join(",")),
    )
}

fn generate_downlink<R: Rng>(rng: &mut R) -> String {
    let n = 7 + rng.gen_range(0..10);
    let base_dl = 10.0 + rng.gen::<f64>() * 20.0;
    let stabilize_after = 2 + rng.gen_range(0..3);
    let mut vals = Vec::with_capacity(n);
    for i in 0..n {
        let v = if i < stabilize_after {
            base_dl * (0.85 + rng.gen::<f64>() * 0.3)
        } else {
            base_dl * (0.98 + rng.gen::<f64>() * 0.04)
        };
        vals.push(format!("{v:.1}"));
    }
    format!("[{}]", vals.join(","))
}

pub fn generate_captcha_cursor<R: Rng>(rng: &mut R) -> String {
    let start_x = 200.0 + rng.gen::<f64>() * 1520.0;
    let start_y = 200.0 + rng.gen::<f64>() * 680.0;
    let target_x = 960.0 + (rng.gen::<f64>() - 0.5) * 200.0;
    let target_y = 540.0 + (rng.gen::<f64>() - 0.5) * 100.0 + 30.0;

    let cp1x = start_x + (rng.gen::<f64>() - 0.5) * 500.0;
    let cp1y = start_y + (rng.gen::<f64>() - 0.5) * 300.0;
    let cp2x = target_x + (rng.gen::<f64>() - 0.5) * 150.0;
    let cp2y = target_y + (rng.gen::<f64>() - 0.5) * 80.0;

    let np = 6 + rng.gen_range(0..7);
    let mut points = Vec::with_capacity(np);
    for i in 0..np {
        let t = i as f64 / (np - 1) as f64;
        let mt = 1.0 - t;
        let x = mt * mt * mt * start_x
            + 3.0 * mt * mt * t * cp1x
            + 3.0 * mt * t * t * cp2x
            + t * t * t * target_x
            + (rng.gen::<f64>() * 3.0 - 1.5);
        let y = mt * mt * mt * start_y
            + 3.0 * mt * mt * t * cp1y
            + 3.0 * mt * t * t * cp2y
            + t * t * t * target_y
            + (rng.gen::<f64>() * 3.0 - 1.5);
        points.push(format!(r#"{{"x":{x:.1},"y":{y:.1}}}"#));
    }
    format!("[{}]", points.join(","))
}

#[derive(Debug, Clone, Copy)]
pub struct CaptchaSessionTiming {
    pub fetch_pow_ms: u64,
    pub read_captcha_ms: u64,
    pub settings_to_component_ms: u64,
    pub component_to_check_ms: u64,
    pub check_to_end_ms: u64,
    pub end_session_ms: u64,
    pub extra_pause_ms: u64,
}

pub fn generate_captcha_timing<R: Rng>(rng: &mut R) -> CaptchaSessionTiming {
    let fetch_pow: u64 = 600 + rng.gen_range(0..800);
    let mut read_captcha: u64 = 700 + rng.gen_range(0..1200);
    let mut settings_to_component: u64 = 800 + rng.gen_range(0..1200);
    let mut component_to_check: u64 = 1500 + rng.gen_range(0..2000);
    let mut check_to_end: u64 = 400 + rng.gen_range(0..800);
    let end_session: u64 = 100 + rng.gen_range(0..200);
    let extra_pause: u64 = if rng.gen::<f32>() < 0.10 {
        800 + rng.gen_range(0..1500)
    } else {
        0
    };

    let total = fetch_pow
        + read_captcha
        + settings_to_component
        + component_to_check
        + check_to_end
        + end_session
        + extra_pause;

    if total < 5000 {
        let deficit = 5000 - total + rng.gen_range(0..1000);
        component_to_check += deficit * 40 / 100;
        settings_to_component += deficit * 25 / 100;
        read_captcha += deficit * 20 / 100;
        check_to_end += deficit * 15 / 100;
    } else if total > 10000 {
        let excess = total - 10000;
        component_to_check = component_to_check
            .saturating_sub(excess * 40 / 100)
            .max(1200);
        settings_to_component = settings_to_component
            .saturating_sub(excess * 25 / 100)
            .max(600);
        read_captcha = read_captcha.saturating_sub(excess * 20 / 100).max(500);
        check_to_end = check_to_end.saturating_sub(excess * 15 / 100).max(300);
    }

    CaptchaSessionTiming {
        fetch_pow_ms: fetch_pow,
        read_captcha_ms: read_captcha,
        settings_to_component_ms: settings_to_component,
        component_to_check_ms: component_to_check,
        check_to_end_ms: check_to_end,
        end_session_ms: end_session,
        extra_pause_ms: extra_pause,
    }
}

pub fn generate_captcha_downlink<R: Rng>(rng: &mut R) -> String {
    let n = 8 + rng.gen_range(0..9);
    let base_dl = 50.0 + rng.gen::<f64>() * 150.0;
    let stab = 2 + rng.gen_range(0..2);
    let mut vals = Vec::with_capacity(n);
    for i in 0..n {
        let v = if i < stab {
            base_dl * (0.9 + rng.gen::<f64>() * 0.2)
        } else {
            base_dl * (0.99 + rng.gen::<f64>() * 0.02)
        };
        vals.push(format!("{v:.1}"));
    }
    format!("[{}]", vals.join(","))
}

pub fn generate_captcha_connection_rtt<R: Rng>(rng: &mut R) -> String {
    let n = 7 + rng.gen_range(0..5);
    let base_rtt = 3.0 + rng.gen::<f64>() * 12.0;
    let mut vals = Vec::with_capacity(n);
    for _ in 0..n {
        let v = base_rtt * (0.9 + rng.gen::<f64>() * 0.2);
        vals.push(format!("{v:.1}"));
    }
    format!("[{}]", vals.join(","))
}

pub fn gaussian_rand<R: Rng>(rng: &mut R, mean: f64, stddev: f64) -> f64 {
    let u1 = rng.gen::<f64>().max(f64::MIN_POSITIVE);
    let u2 = rng.gen::<f64>();
    let z = (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos();
    mean + stddev * z
}
