//! Tests for `svcipc`: 4-byte LE JSON-RPC wire framing, multiplexed `IpcClient`
//! <-> `serve_ipc_stream`, `ServiceRuntime` state machine transitions, `LogHub`,
//! WinTun SHA-256 verification, and Windows Named Pipe round-trip.

use std::io::{self, Cursor};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tamizdat_tun::svcipc::{
    encode_frame, read_frame_sync, serve_ipc_stream, verify_wintun_bytes, write_frame_sync,
    ConnectRequest, ConnectResponse, Frame, IpcClient, LogHub, ServiceRuntime, Settings,
    StatsResponse, SubscribeLogsRequest, TunnelEngine, TunnelSession, TunnelStatus,
    EVENT_CONNECTION_STATE_CHANGED, EVENT_LOG_LINES, METHOD_PING, STATE_CONNECTED,
    STATE_DISCONNECTED, STATE_FAILED, TYPE_REQUEST,
};
use tokio::sync::Notify;

struct FakeSession {
    server: String,
    hang_stop: bool,
    stopped: AtomicBool,
}

#[async_trait]
impl TunnelSession for FakeSession {
    async fn stop(&self) -> io::Result<()> {
        if self.hang_stop {
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        self.stopped.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn status(&self) -> TunnelStatus {
        TunnelStatus {
            server_addr: self.server.clone(),
            rtt: 42,
        }
    }
    fn stats(&self) -> StatsResponse {
        StatsResponse {
            bytes_up: 100,
            bytes_down: 200,
            tcp_open_total: 3,
            tcp_close_total: 2,
            udp_open_total: 1,
            udp_close_total: 1,
            rtt_ms: 42,
            last_rtt_ms: 40,
            uptime: 5,
        }
    }
}

struct FakeEngine {
    block_connect: Option<Arc<Notify>>,
    hang_stop: bool,
}

#[async_trait]
impl TunnelEngine for FakeEngine {
    async fn connect(
        &self,
        req: &ConnectRequest,
    ) -> io::Result<(Arc<dyn TunnelSession>, ConnectResponse)> {
        if let Some(gate) = &self.block_connect {
            gate.notified().await;
        }
        let sess: Arc<dyn TunnelSession> = Arc::new(FakeSession {
            server: "1.2.3.4:443".into(),
            hang_stop: self.hang_stop,
            stopped: AtomicBool::new(false),
        });
        let resp = ConnectResponse {
            connection_id: "conn-1".into(),
            server_addr: if req.config_uri.is_empty() {
                "1.2.3.4:443".into()
            } else {
                "9.9.9.9:443".into()
            },
            local_tun_ip: "10.255.0.2".into(),
        };
        Ok((sess, resp))
    }

    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn svcipc_frame_codec_roundtrip_and_bounds() {
    let f = Frame::request(7, METHOD_PING, Some(serde_json::json!({"ok": true})));
    let mut buf = Vec::new();
    write_frame_sync(&mut buf, &f).unwrap();

    // Verify 4-byte little-endian length prefix matches JSON payload size
    let prefix = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
    assert_eq!(prefix, buf.len() - 4);
    assert_eq!(encode_frame(&f).unwrap(), buf);

    let mut cur = Cursor::new(buf);
    let decoded = read_frame_sync(&mut cur).unwrap();
    assert_eq!(decoded.id, 7);
    assert_eq!(decoded.kind, TYPE_REQUEST);
    assert_eq!(decoded.method, METHOD_PING);

    // Reject zero-length frame
    let mut zero = Cursor::new(0u32.to_le_bytes());
    assert!(read_frame_sync(&mut zero).is_err());

    // Reject oversized frame length (>32 MiB)
    let mut huge = Cursor::new(((32u32 << 20) + 1).to_le_bytes());
    assert!(read_frame_sync(&mut huge).is_err());

    // WinTun SHA-256 verification rejects wrong bytes
    assert!(verify_wintun_bytes(b"not-wintun").is_err());
}

#[tokio::test]
async fn svcipc_client_server_rpc_state_machine_and_log_streaming() {
    let engine = Arc::new(FakeEngine {
        block_connect: None,
        hang_stop: false,
    });
    let rt = Arc::new(ServiceRuntime::new(engine));
    let logs = Arc::new(LogHub::new(128));
    logs.add("info", "svc", "boot line 1");

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let srv_task = tokio::spawn(serve_ipc_stream(
        server_io,
        Arc::clone(&rt),
        Arc::clone(&logs),
        "tamizdat-svc-test".into(),
    ));
    let client = IpcClient::from_stream(client_io);

    let ping = client.ping(Duration::from_secs(2)).await.unwrap();
    assert_eq!(ping.version, "tamizdat-svc-test");

    let st0 = client.get_status(Duration::from_secs(2)).await.unwrap();
    assert_eq!(st0.state, STATE_DISCONNECTED);

    client
        .set_settings(
            &Settings {
                bypass_routes: vec!["api.openai.com".into()],
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let got_settings = client.get_settings(Duration::from_secs(2)).await.unwrap();
    assert_eq!(got_settings.bypass_routes, vec!["api.openai.com"]);

    // Subscribe logs -> receives backlog then live line
    client
        .subscribe_logs(
            &SubscribeLogsRequest { tail_from_id: 0 },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let ev_backlog = tokio::time::timeout(Duration::from_secs(2), client.next_event())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev_backlog.method, EVENT_LOG_LINES);

    // Connect -> Connected -> concurrent Connect rejected -> Stats -> Disconnect
    let cresp = client
        .connect(
            &ConnectRequest {
                config_uri: "tamizdat://9.9.9.9:443/?sni=example.com".into(),
                pool_variant: "v1".into(),
                ..Default::default()
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(cresp.connection_id, "conn-1");
    assert_eq!(cresp.server_addr, "9.9.9.9:443");

    let st1 = client.get_status(Duration::from_secs(2)).await.unwrap();
    assert_eq!(st1.state, STATE_CONNECTED);
    assert_eq!(st1.rtt, 42);

    // Concurrent Connect rejected
    let dup = client
        .connect(&ConnectRequest::default(), Duration::from_secs(2))
        .await;
    assert!(dup.is_err());

    let stats = client.get_stats(Duration::from_secs(2)).await.unwrap();
    assert_eq!(stats.bytes_up, 100);
    assert_eq!(stats.bytes_down, 200);
    assert_eq!(stats.rtt_ms, 42);

    client.disconnect(Duration::from_secs(5)).await.unwrap();
    assert_eq!(
        client
            .get_status(Duration::from_secs(2))
            .await
            .unwrap()
            .state,
        STATE_DISCONNECTED
    );

    // State change event was streamed
    let ev = tokio::time::timeout(Duration::from_secs(2), client.next_event())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev.method, EVENT_CONNECTION_STATE_CHANGED);

    client.close();
    let _ = srv_task.await;
}

#[tokio::test]
async fn service_runtime_cancel_during_connect_and_stop_timeout_to_failed() {
    // Cancel in-flight Connect via Disconnect
    let gate = Arc::new(Notify::new());
    let rt1 = Arc::new(ServiceRuntime::new(Arc::new(FakeEngine {
        block_connect: Some(Arc::clone(&gate)),
        hang_stop: false,
    })));
    let rt1_c = Arc::clone(&rt1);
    let conn_task = tokio::spawn(async move { rt1_c.connect(&ConnectRequest::default()).await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    rt1.disconnect(Duration::from_secs(2)).await.unwrap();
    assert!(conn_task.await.unwrap().is_err());
    assert_eq!(rt1.snapshot().state, STATE_DISCONNECTED);

    // Stop timeout transitions state to Failed
    let rt2 = Arc::new(ServiceRuntime::new(Arc::new(FakeEngine {
        block_connect: None,
        hang_stop: true,
    })));
    rt2.connect(&ConnectRequest::default()).await.unwrap();
    assert!(rt2.disconnect(Duration::from_millis(50)).await.is_err());
    assert_eq!(rt2.snapshot().state, STATE_FAILED);
}

#[cfg(windows)]
#[tokio::test]
async fn windows_named_pipe_json_rpc_roundtrip() {
    use tamizdat_tun::svcipc::{dial_pipe, serve_windows_named_pipe};

    let pipe_name = format!(r"\\.\pipe\tamizdat-svc-test-{}", std::process::id());
    let rt = Arc::new(ServiceRuntime::new(Arc::new(FakeEngine {
        block_connect: None,
        hang_stop: false,
    })));
    let logs = Arc::new(LogHub::new(64));
    let shutdown = Arc::new(Notify::new());

    let p_name = pipe_name.clone();
    let s_shut = Arc::clone(&shutdown);
    let srv = tokio::spawn(async move {
        let _ = serve_windows_named_pipe(&p_name, rt, logs, "win-pipe-test".into(), s_shut).await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let client = dial_pipe(&pipe_name, Duration::from_secs(3)).await.unwrap();
    let pong = client.ping(Duration::from_secs(2)).await.unwrap();
    assert_eq!(pong.version, "win-pipe-test");
    client.close();
    shutdown.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
}
