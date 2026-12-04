//! DTLS `GETCONF` WireGuard configuration exchange — 1:1 port of Go
//! `internal/wgturnclient/protocol.go`.

use std::sync::Arc;
use std::time::Duration;

use webrtc_util::Conn as WebrtcConn;

pub async fn request_config(
    conn: &Arc<dyn WebrtcConn + Send + Sync>,
    local_port: &str,
    device_id: &str,
    password: &str,
) -> Result<Option<String>, String> {
    let payload = format!("GETCONF:{local_port}|{device_id}|{password}");
    conn.send(payload.as_bytes())
        .await
        .map_err(|e| format!("send GETCONF: {e}"))?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(15), conn.recv(&mut buf))
        .await
        .map_err(|_| "read GETCONF response: timeout".to_owned())?
        .map_err(|e| format!("read GETCONF response: {e}"))?;

    let resp = String::from_utf8_lossy(&buf[..n]).into_owned();
    if resp == "NOCONF" {
        return Ok(None);
    }
    if let Some(reason) = resp.strip_prefix("DENIED:") {
        let msg = match reason {
            "wrong_password" => "FATAL_AUTH: wrong password".to_owned(),
            "expired" => "FATAL_AUTH: password expired".to_owned(),
            "device_mismatch" => "FATAL_AUTH: password bound to another device".to_owned(),
            other => format!("FATAL_AUTH: access denied ({other})"),
        };
        return Err(msg);
    }
    Ok(Some(resp))
}
