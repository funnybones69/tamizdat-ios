//! Atomic `0600` on-disk credential cache & anti-storm backoff schedule — 1:1
//! port of Go `internal/transport/vkturn/credstore.go`.

use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::Credentials;

pub const DEFAULT_CRED_REUSE: Duration = Duration::from_secs(30 * 60);
pub const CREDENTIAL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistentCreds {
    pub turn_user: String,
    pub turn_pass: String,
    pub turn_urls: Vec<String>,
    pub lifetime: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hash_digest: String,
    pub fetched_at: String,
    pub expires_at: String,
}

impl PersistentCreds {
    pub fn from_credentials(
        creds: &Credentials,
        hash_digest: String,
        expires_at: SystemTime,
    ) -> Self {
        Self {
            turn_user: creds.user.clone(),
            turn_pass: creds.pass.clone(),
            turn_urls: creds.turn_urls.clone(),
            lifetime: creds.lifetime,
            hash_digest,
            fetched_at: fmt_time(creds.fetched),
            expires_at: fmt_time(expires_at),
        }
    }

    pub fn to_credentials(&self) -> Credentials {
        Credentials {
            user: self.turn_user.clone(),
            pass: self.turn_pass.clone(),
            turn_urls: self.turn_urls.clone(),
            lifetime: self.lifetime,
            fetched: parse_time(&self.fetched_at).unwrap_or_else(SystemTime::now),
        }
    }

    pub fn expires_at_system_time(&self) -> Option<SystemTime> {
        parse_time(&self.expires_at)
    }
}

pub fn hash_digest(hash: &str) -> String {
    if hash.is_empty() {
        return String::new();
    }
    let sum = Sha256::digest(hash.as_bytes());
    hex::encode(&sum[..8])
}

pub fn load_persistent_creds(path: &Path) -> io::Result<PersistentCreds> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vkturn: empty cred cache path",
        ));
    }
    let buf = fs::read(path)?;
    let pc: PersistentCreds = serde_json::from_slice(&buf).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("vkturn: parse cred cache: {e}"),
        )
    })?;
    if pc.turn_user.is_empty() || pc.turn_pass.is_empty() || pc.turn_urls.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vkturn: cred cache missing user/pass/urls",
        ));
    }
    Ok(pc)
}

pub fn save_persistent_creds(path: &Path, pc: &PersistentCreds) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vkturn: empty cred cache path",
        ));
    }
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent dir"))?;
    fs::create_dir_all(dir)?;
    set_dir_0700(dir);

    let data =
        serde_json::to_vec_pretty(pc).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let mut rnd = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let tmp_path = dir.join(format!(".vkturn-creds-{}.tmp", hex::encode(rnd)));

    let res = (|| -> io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        set_file_0600(&tmp_path);
        io::Write::write_all(&mut f, &data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

/// Schedule: 30s, 1m, 2m, 4m, 8m, 16m, capped at 30m.
pub fn cred_backoff_duration(fails: usize) -> Duration {
    if fails == 0 {
        return Duration::ZERO;
    }
    let shift = (fails - 1).min(6) as u32;
    let secs = (30u64 << shift).min(30 * 60);
    Duration::from_secs(secs)
}

pub fn cred_expiry(creds: &Credentials, now: SystemTime) -> SystemTime {
    if creds.lifetime > 120 {
        now + Duration::from_secs((creds.lifetime - 120) as u64)
    } else {
        now + DEFAULT_CRED_REUSE
    }
}

fn fmt_time(ts: SystemTime) -> String {
    OffsetDateTime::from(ts)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

fn parse_time(s: &str) -> Option<SystemTime> {
    OffsetDateTime::parse(s, &Rfc3339)
        .ok()
        .map(SystemTime::from)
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
    fn credstore_roundtrip_and_backoff_schedule() {
        assert_eq!(cred_backoff_duration(0), Duration::ZERO);
        assert_eq!(cred_backoff_duration(1), Duration::from_secs(30));
        assert_eq!(cred_backoff_duration(2), Duration::from_secs(60));
        assert_eq!(cred_backoff_duration(6), Duration::from_secs(960));
        assert_eq!(cred_backoff_duration(7), Duration::from_secs(1800));
        assert_eq!(cred_backoff_duration(20), Duration::from_secs(1800));

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("vkturn-creds.json");
        let now = SystemTime::now();
        let creds = Credentials {
            user: "u1".into(),
            pass: "p1".into(),
            turn_urls: vec!["1.2.3.4:19302".into()],
            lifetime: 3600,
            fetched: now,
        };
        let exp = cred_expiry(&creds, now);
        let pc = PersistentCreds::from_credentials(&creds, hash_digest("my-hash"), exp);
        save_persistent_creds(&path, &pc).unwrap();
        let loaded = load_persistent_creds(&path).unwrap();
        assert_eq!(loaded.turn_user, "u1");
        assert_eq!(loaded.turn_pass, "p1");
        assert_eq!(loaded.hash_digest.len(), 16);
    }
}
