//! File-based human-in-the-loop VK captcha solver — 1:1 port of Go
//! `internal/vkcreds/file_solver.go`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::captcha::CaptchaSolver;

const CHALLENGE_FILE_NAME: &str = "challenge.json";
const DEFAULT_CAPTCHA_POLL: Duration = Duration::from_secs(2);
const FALLBACK_SOLVE_WINDOW: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptchaChallengeFile {
    pub id: String,
    pub status: String,
    pub redirect_uri: String,
    pub session_token_set: bool,
    pub created_at: String,
    pub expires_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptchaResultFile {
    pub id: String,
    pub success_token: String,
    #[serde(default)]
    pub submitted_at: String,
}

#[derive(Debug, Clone)]
pub struct FileCaptchaSolver {
    pub dir: PathBuf,
    pub poll_every: Duration,
    pub timeout: Duration,
}

impl FileCaptchaSolver {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            poll_every: DEFAULT_CAPTCHA_POLL,
            timeout: FALLBACK_SOLVE_WINDOW,
        }
    }

    pub fn challenge_path(&self) -> PathBuf {
        self.dir.join(CHALLENGE_FILE_NAME)
    }

    fn write_challenge(&self, ch: &CaptchaChallengeFile) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        set_dir_mode_0700(&self.dir);
        let data = serde_json::to_vec_pretty(ch)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_file_atomic(&self.challenge_path(), &data)
    }

    fn mark_status(&self, ch: &mut CaptchaChallengeFile, status: &str) {
        ch.status = status.to_owned();
        ch.updated_at = format_rfc3339(SystemTime::now());
        if let Ok(data) = serde_json::to_vec_pretty(ch) {
            let _ = write_file_atomic(&self.challenge_path(), &data);
        }
    }
}

#[async_trait]
impl CaptchaSolver for FileCaptchaSolver {
    async fn solve_captcha(
        &self,
        redirect_uri: &str,
        session_token: &str,
    ) -> Result<String, String> {
        if self.dir.as_os_str().is_empty() {
            return Err("vkcreds: FileCaptchaSolver.dir is empty".into());
        }
        let mut id_bytes = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut id_bytes);
        let id = hex::encode(id_bytes);

        let now = SystemTime::now();
        let timeout = if self.timeout.is_zero() {
            FALLBACK_SOLVE_WINDOW
        } else {
            self.timeout
        };
        let deadline = now + timeout;

        let mut ch = CaptchaChallengeFile {
            id: id.clone(),
            status: "pending".into(),
            redirect_uri: redirect_uri.to_owned(),
            session_token_set: !session_token.is_empty(),
            created_at: format_rfc3339(now),
            expires_at: format_rfc3339(deadline),
            updated_at: format_rfc3339(now),
            message: "Open the router panel on the LAN and solve the VK captcha in a browser."
                .into(),
        };
        self.write_challenge(&ch)
            .map_err(|e| format!("vkcreds: write challenge: {e}"))?;

        let result_path = self.dir.join(format!("result-{id}.json"));
        let poll = if self.poll_every.is_zero() {
            DEFAULT_CAPTCHA_POLL
        } else {
            self.poll_every
        };

        let mut ticker = tokio::time::interval(poll);
        let deadline_instant = tokio::time::Instant::now() + timeout;

        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline_instant) => {
                    self.mark_status(&mut ch, "expired");
                    return Err("vkcreds: captcha solve deadline exceeded".into());
                }
                _ = ticker.tick() => {
                    if let Ok(raw) = fs::read(&result_path) {
                        if let Ok(rf) = serde_json::from_slice::<CaptchaResultFile>(&raw) {
                            if rf.id == id && !rf.success_token.is_empty() {
                                self.mark_status(&mut ch, "solved");
                                let _ = fs::remove_file(&result_path);
                                return Ok(rf.success_token);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn format_rfc3339(ts: SystemTime) -> String {
    OffsetDateTime::from(ts)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

pub(crate) fn write_file_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    fs::create_dir_all(dir)?;
    let mut rnd = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let tmp_path = dir.join(format!(".captcha-{}.tmp", hex::encode(rnd)));
    let res = (|| -> io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        set_file_mode_0600(&tmp_path);
        io::Write::write_all(&mut f, data)?;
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

#[cfg(unix)]
fn set_dir_mode_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_dir_mode_0700(_path: &Path) {}

#[cfg(unix)]
pub(crate) fn set_file_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub(crate) fn set_file_mode_0600(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_captcha_solver_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let solver = FileCaptchaSolver {
            dir: tmp.path().to_path_buf(),
            poll_every: Duration::from_millis(20),
            timeout: Duration::from_secs(5),
        };
        let dir = tmp.path().to_path_buf();

        let solve_task = tokio::spawn(async move {
            solver
                .solve_captcha(
                    "https://id.vk.ru/not_robot_captcha?session_token=tok1",
                    "tok1",
                )
                .await
        });

        // Wait for challenge.json to appear.
        let ch_path = dir.join("challenge.json");
        let ch = loop {
            if let Ok(raw) = fs::read(&ch_path) {
                if let Ok(parsed) = serde_json::from_slice::<CaptchaChallengeFile>(&raw) {
                    break parsed;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(ch.status, "pending");
        assert!(ch.session_token_set);

        let res = CaptchaResultFile {
            id: ch.id.clone(),
            success_token: "solved-token-xyz".into(),
            submitted_at: format_rfc3339(SystemTime::now()),
        };
        let res_path = dir.join(format!("result-{}.json", ch.id));
        fs::write(&res_path, serde_json::to_vec(&res).unwrap()).unwrap();

        let token = solve_task.await.unwrap().expect("solved");
        assert_eq!(token, "solved-token-xyz");
        assert!(!res_path.exists(), "single-use result file must be removed");
        let updated: CaptchaChallengeFile =
            serde_json::from_slice(&fs::read(&ch_path).unwrap()).unwrap();
        assert_eq!(updated.status, "solved");
    }
}
