//! WinTun 0.14.1 SHA-256 verification and DLL extraction helpers.
//!
//! 1:1 port of Go `internal/svcipc/wintun_embed.go`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Pinned SHA-256 of Wintun 0.14.1 amd64 DLL matching Go `svcipc.WintunSHA256`.
pub const WINTUN_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Verify that `bytes` match the pinned Wintun 0.14.1 SHA-256 checksum.
pub fn verify_wintun_bytes(bytes: &[u8]) -> Result<(), String> {
    let got = sha256_hex(bytes);
    if got != WINTUN_SHA256 {
        return Err(format!(
            "wintun.dll sha256 mismatch: got {got} want {WINTUN_SHA256}"
        ));
    }
    Ok(())
}

/// Extract verified `wintun.dll` bytes into `target_dir/wintun.dll`, skipping
/// write when an identical checksum file already exists on disk.
pub fn extract_wintun_to_dir(target_dir: &Path, dll_bytes: &[u8]) -> io::Result<PathBuf> {
    verify_wintun_bytes(dll_bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let target = target_dir.join("wintun.dll");
    if let Ok(existing) = fs::read(&target) {
        if sha256_hex(&existing) == WINTUN_SHA256 {
            return Ok(target);
        }
    }
    fs::create_dir_all(target_dir)?;
    fs::write(&target, dll_bytes)?;
    Ok(target)
}

/// Locate an existing `wintun.dll` next to the running executable (or in `extra_dirs`).
pub fn find_wintun_dll(extra_dirs: &[&Path]) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join("wintun.dll");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for dir in extra_dirs {
        let p = dir.join("wintun.dll");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}
