//! WireGuard Curve25519 key generation & `<dir>/wg-keys.dat` persistence —
//! 1:1 port of Go `internal/wgturn/keys.go`.

use std::fs;
use std::io;
use std::path::Path;

use base64::Engine;
use rand::RngCore;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgKeys {
    pub server_private: String,
    pub server_public: String,
    pub client_private: String,
    pub client_public: String,
}

/// Decode a base64-encoded 32-byte WireGuard key to 64-char lowercase hex.
pub fn b64_to_hex(s: &str) -> Result<String, String> {
    let b = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| format!("base64 decode key: {e}"))?;
    if b.len() != 32 {
        return Err(format!("key length {} != 32", b.len()));
    }
    Ok(hex::encode(b))
}

/// Decode a base64-encoded 32-byte WireGuard key into raw bytes.
pub fn b64_to_bytes(s: &str) -> Result<[u8; 32], String> {
    let b = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| format!("base64 decode key: {e}"))?;
    b.try_into()
        .map_err(|v: Vec<u8>| format!("key length {} != 32", v.len()))
}

/// Generate a clamped Curve25519 keypair and return `(private_b64, public_b64)`.
pub fn generate_keypair() -> (String, String) {
    let mut priv_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut priv_bytes);
    priv_bytes[0] &= 248;
    priv_bytes[31] = (priv_bytes[31] & 127) | 64;
    let secret = StaticSecret::from(priv_bytes);
    let public = PublicKey::from(&secret);
    let eng = base64::engine::general_purpose::STANDARD;
    (eng.encode(secret.to_bytes()), eng.encode(public.as_bytes()))
}

/// Load `<dir>/wg-keys.dat` or generate and persist new keys (`0600` on Unix).
pub fn load_or_generate_keys(dir: &Path) -> io::Result<WgKeys> {
    let file = dir.join("wg-keys.dat");
    if let Ok(text) = fs::read_to_string(&file) {
        let lines: Vec<&str> = text.trim().lines().map(str::trim).collect();
        if lines.len() >= 4 {
            let keys = WgKeys {
                server_private: lines[0].to_owned(),
                server_public: lines[1].to_owned(),
                client_private: lines[2].to_owned(),
                client_public: lines[3].to_owned(),
            };
            let all_valid = [
                &keys.server_private,
                &keys.server_public,
                &keys.client_private,
                &keys.client_public,
            ]
            .iter()
            .all(|k| b64_to_hex(k).is_ok());
            if all_valid {
                tracing::info!(path = %file.display(), "[wgturn] keys loaded");
                return Ok(keys);
            }
        }
    }

    tracing::info!("[wgturn] generating new WireGuard keys");
    let (s_priv, s_pub) = generate_keypair();
    let (c_priv, c_pub) = generate_keypair();
    let keys = WgKeys {
        server_private: s_priv,
        server_public: s_pub,
        client_private: c_priv,
        client_public: c_pub,
    };

    fs::create_dir_all(dir)?;
    set_dir_0700(dir);
    let body = format!(
        "{}\n{}\n{}\n{}\n",
        keys.server_private, keys.server_public, keys.client_private, keys.client_public
    );
    fs::write(&file, body)?;
    set_file_0600(&file);
    tracing::info!(path = %file.display(), "[wgturn] keys saved");
    Ok(keys)
}

#[cfg(unix)]
fn set_dir_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_dir_0700(_path: &Path) {}

#[cfg(unix)]
fn set_file_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_file_0600(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_and_persistence_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let k1 = load_or_generate_keys(tmp.path()).unwrap();
        assert_eq!(b64_to_hex(&k1.server_private).unwrap().len(), 64);
        assert_eq!(b64_to_hex(&k1.server_public).unwrap().len(), 64);
        let k2 = load_or_generate_keys(tmp.path()).unwrap();
        assert_eq!(k1, k2);
    }
}
