use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/tray/icon-app.ico");
    println!("cargo:rerun-if-changed=assets/tray/icon-green.ico");
    println!("cargo:rerun-if-changed=assets/tray/icon-orange.ico");
    println!("cargo:rerun-if-changed=assets/tray/icon-red.ico");
    println!("cargo:rerun-if-changed=assets/tray/wintun.dll");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }

    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => return,
    };
    let ico = manifest_dir.join("assets").join("tray").join("icon-app.ico");
    if !ico.is_file() {
        return;
    }
    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=rc.exe not found; tamizdat-tray.exe will not embed Explorer icon");
        return;
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join("tamizdat-tray.rc");
    let res_path = out_dir.join("tamizdat-tray.res");
    let ico_escaped = ico.to_string_lossy().replace('\\', "\\\\");
    let rc_body = format!("1 ICON \"{ico_escaped}\"\n");
    if fs::write(&rc_path, rc_body).is_err() {
        return;
    }

    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status();
    if matches!(status, Ok(s) if s.success()) && res_path.is_file() {
        println!(
            "cargo:rustc-link-arg-bin=tamizdat-tray={}",
            res_path.display()
        );
    }
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(status) = Command::new("rc.exe").arg("/?").output() {
        if !status.stdout.is_empty() || !status.stderr.is_empty() {
            return Some(PathBuf::from("rc.exe"));
        }
    }
    let kits = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = fs::read_dir(kits).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();
    for ver in versions {
        let cand = ver.join("x64").join("rc.exe");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}
