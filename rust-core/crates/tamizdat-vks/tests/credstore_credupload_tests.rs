//! CredStore persistence/rotation, commit `691b321` (Yandex UID + non-rotating MTS session),
//! TelemostPool, and `InTunnelInterceptor` (`vks-creds.tamizdat.invalid:80`) HTTP roundtrip tests.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tamizdat_core::traits::{AsyncStream, InTunnelInterceptor};
use tamizdat_vks::credstore::{refresh_mts_cookies, CredStore};
use tamizdat_vks::credupload::{
    is_creds_upload_target, upload_provider_credentials, CredsUploadHandler, CREDS_UPLOAD_AUTHORITY,
};
use tamizdat_vks::telemost_rooms::{mts_get_login_data, telemost_uid_from_cookie, TelemostPool};
use tokio::net::TcpListener;

async fn spawn_mock_http<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(hyper::Request<hyper::body::Incoming>) -> Response<Full<Bytes>> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { Ok::<_, std::convert::Infallible>(h(req)) }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    (format!("http://{addr}"), task)
}

#[test]
fn telemost_uid_extraction_handles_signed_and_legacy_sessions() {
    // Commit 691b321: current Yandex sessions carry "|<uid>.<signed suffix>"
    assert_eq!(
        telemost_uid_from_cookie("yandexuid=999; Session_id=3:1700000000.5.0.1700000000:abc|912050049.0.2.3:def; sessionid2=x"),
        Some("912050049".to_owned())
    );
    // Legacy form ending right after |<uid>
    assert_eq!(
        telemost_uid_from_cookie("Session_id=abc.123.456|12345; other=x"),
        Some("12345".to_owned())
    );
    // Numeric fields BEFORE the pipe must not be mistaken for a UID
    assert_eq!(
        telemost_uid_from_cookie("Session_id=3:1700000000.5.0"),
        None
    );
    assert_eq!(telemost_uid_from_cookie("other=12345"), None);
}

#[tokio::test]
async fn mts_get_login_data_accepts_non_rotating_and_rotating_sessions() {
    // Commit 691b321: non-rotating valid LoginData JSON
    let (url_ok, t1) = spawn_mock_http(|_req| {
        Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"type":"LoginData","value":{"userId":"account-id"}}"#,
            )))
            .expect("resp")
    })
    .await;
    assert!(mts_get_login_data("access=a; refresh=r", Some(&url_ok))
        .await
        .is_ok());
    t1.abort();

    // Empty JSON without cookie rotation must fail
    let (url_empty, t2) = spawn_mock_http(|_req| {
        Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
            .expect("resp")
    })
    .await;
    assert!(mts_get_login_data("access=a; refresh=r", Some(&url_empty))
        .await
        .is_err());
    t2.abort();

    // Missing userId must fail
    let (url_nouid, t3) = spawn_mock_http(|_req| {
        Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"type":"LoginData","value":{}}"#,
            )))
            .expect("resp")
    })
    .await;
    assert!(mts_get_login_data("access=a; refresh=r", Some(&url_nouid))
        .await
        .is_err());
    t3.abort();
}

#[test]
fn credstore_load_replace_merge_and_persist() {
    let dir = tempfile::tempdir().expect("tempdir");
    let y_file = dir.path().join("yandex.txt");
    let m_file = dir.path().join("mts.json");

    std::fs::write(&y_file, "Session_id=abc.123.456|123; other=x").expect("write y");
    std::fs::write(
        &m_file,
        r#"{"cookie_header":"access=a1; refresh=r1","expires":{"access":1700000000}}"#,
    )
    .expect("write m");

    let store = CredStore::new();
    store.load_file("telemost", &y_file).expect("load telemost");
    store.load_file("mts", &m_file).expect("load mts");
    assert!(store
        .cookie_header("telemost")
        .contains("Session_id=abc.123.456|123"));
    assert_eq!(store.cookie_header("mts"), "access=a1; refresh=r1");
    assert!(store.cookie_expiry("mts", "access").is_some());

    // Replace clears login_required and persists JSON envelope
    store.set_login_required("mts", true);
    store
        .replace("mts", "access=a2; refresh=r2")
        .expect("replace");
    assert!(store.login_required().is_empty());

    let reloaded = CredStore::new();
    reloaded.load_file("mts", &m_file).expect("reload");
    assert_eq!(reloaded.cookie_header("mts"), "access=a2; refresh=r2");

    // MergeCookies updates values and records Expires
    let merged = reloaded
        .merge_cookies(
            "mts",
            &[
                "access=new_acc; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT".to_owned(),
                "refresh=new_ref; Path=/; Max-Age=2678400".to_owned(),
            ],
        )
        .expect("merge");
    assert!(merged.contains("access=new_acc"));
    assert!(merged.contains("refresh=new_ref"));
    assert!(reloaded.cookie_expiry("mts", "access").is_some());
    assert!(reloaded.cookie_expiry("mts", "refresh").is_some());
}

#[tokio::test]
async fn credstore_mts_refresh_rotates_and_marks_login_required_on_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let m_file = dir.path().join("mts.json");
    std::fs::write(&m_file, "session=alive; access=old").expect("write");

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_h = Arc::clone(&calls);
    let (url, task) = spawn_mock_http(move |req| {
        let n = calls_h.fetch_add(1, Ordering::Relaxed) + 1;
        let ck = req
            .headers()
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ck.contains("session=alive") {
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Full::new(Bytes::new()))
                .expect("resp");
        }
        Response::builder()
            .status(StatusCode::OK)
            .header(
                "Set-Cookie",
                format!("access=acc{n}; Path=/; Max-Age=345600"),
            )
            .header(
                "Set-Cookie",
                format!("refresh=ref{n}; Path=/; Max-Age=2678400"),
            )
            .body(Full::new(Bytes::from_static(b"{}")))
            .expect("resp")
    })
    .await;

    let store = CredStore::new();
    store.load_file("mts", &m_file).expect("load");
    refresh_mts_cookies(&store, Some(&url)).await;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(store.cookie_header("mts").contains("access=acc1"));
    assert!(store.login_required().is_empty());

    // Now break session and ensure login_required flips true
    store.replace("mts", "session=dead").expect("replace");
    refresh_mts_cookies(&store, Some(&url)).await;
    assert_eq!(store.login_required(), vec!["mts".to_owned()]);
    task.abort();
}

#[tokio::test]
async fn credupload_in_tunnel_interceptor_roundtrip_telemost_and_mts() {
    assert!(is_creds_upload_target(CREDS_UPLOAD_AUTHORITY));
    assert!(is_creds_upload_target("VKS-CREDS.TAMIZDAT.INVALID.:80"));
    assert!(!is_creds_upload_target("example.com:80"));

    let (tm_url, tm_task) = spawn_mock_http(|req| {
        let ck = req
            .headers()
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if telemost_uid_from_cookie(ck).is_none() || req.headers().get("x-uid").is_none() {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Full::new(Bytes::from_static(
                    br#"{"error":"unauthorized"}"#,
                )))
                .expect("resp");
        }
        Response::builder()
            .status(StatusCode::CREATED)
            .body(Full::new(Bytes::from_static(
                br#"{"uri":"https://telemost.yandex.ru/j/validated-room-1"}"#,
            )))
            .expect("resp")
    })
    .await;

    let (mts_url, mts_task) = spawn_mock_http(|req| {
        let ck = req
            .headers()
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if ck.contains("good-mts") {
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(
                    br#"{"type":"LoginData","value":{"userId":"180602801"}}"#,
                )))
                .expect("resp")
        } else {
            Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Full::new(Bytes::new()))
                .expect("resp")
        }
    })
    .await;

    let dir = tempfile::tempdir().expect("tempdir");
    let tm_file = dir.path().join("yandex.txt");
    let mts_file = dir.path().join("mts.txt");
    let pool_file = dir.path().join("pool.txt");
    std::fs::write(&tm_file, "").expect("w");
    std::fs::write(&mts_file, "").expect("w");

    let creds = Arc::new(CredStore::new());
    creds.load_configured_file("telemost", &tm_file);
    creds.load_configured_file("mts", &mts_file);
    creds.set_login_required("mts", true);

    let pool = Arc::new(TelemostPool::new(Some(&pool_file)));
    let interceptor = Arc::new(
        CredsUploadHandler::new(Arc::clone(&creds), Some(Arc::clone(&pool)))
            .with_validation_urls(Some(tm_url), Some(mts_url)),
    );
    assert!(interceptor.matches_authority(CREDS_UPLOAD_AUTHORITY));

    // Helper running client upload over in-memory duplex directly into `InTunnelInterceptor::serve`
    let run_upload = |provider: &'static str, cookie: &'static str| {
        let ic = Arc::clone(&interceptor);
        async move {
            let (client_end, server_end) = tokio::io::duplex(32 * 1024);
            let srv = tokio::spawn(async move {
                ic.serve(Box::new(server_end) as Box<dyn AsyncStream>).await
            });
            let res = upload_provider_credentials(
                |_authority| {
                    Box::pin(async move { Ok(Box::new(client_end) as Box<dyn AsyncStream>) })
                },
                provider,
                cookie,
            )
            .await;
            let _ = srv.await;
            res
        }
    };

    // 1. Bad Telemost cookie is rejected; stored creds stay untouched
    assert!(run_upload("telemost", "Session_id=bad_no_pipe")
        .await
        .is_err());
    assert!(creds.cookie_header("telemost").is_empty());

    // 2. Valid Telemost cookie succeeds, persists, clears login flag, and adds room to pool
    run_upload("telemost", "Session_id=3:1700.5|912050049.sig")
        .await
        .expect("telemost upload ok");
    assert_eq!(
        creds.cookie_header("telemost"),
        "Session_id=3:1700.5|912050049.sig"
    );
    assert_eq!(
        pool.rooms(),
        vec!["https://telemost.yandex.ru/j/validated-room-1".to_owned()]
    );
    assert!(!creds.login_required().contains(&"telemost".to_owned()));

    // 3. Valid MTS cookie succeeds and clears mts login flag
    run_upload("mts", "access=good-mts; refresh=r")
        .await
        .expect("mts upload ok");
    assert!(creds.login_required().is_empty());

    tm_task.abort();
    mts_task.abort();
}

#[tokio::test]
async fn credupload_rejects_oversized_body_with_413() {
    use tamizdat_vks::credupload::MAX_CREDS_UPLOAD_BYTES;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let creds = Arc::new(CredStore::new());
    let interceptor = Arc::new(CredsUploadHandler::new(creds, None));

    let (mut client_end, server_end) = tokio::io::duplex(64 * 1024);
    let ic = Arc::clone(&interceptor);
    let srv =
        tokio::spawn(async move { ic.serve(Box::new(server_end) as Box<dyn AsyncStream>).await });

    let body = vec![b'x'; MAX_CREDS_UPLOAD_BYTES + 2048];
    let req = format!(
        "POST /creds/telemost HTTP/1.1\r\nHost: {CREDS_UPLOAD_AUTHORITY}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client_end
        .write_all(req.as_bytes())
        .await
        .expect("write req hdr");
    // Server may reject and close early once the streaming limit is tripped.
    let _ = client_end.write_all(&body).await;
    let _ = client_end.flush().await;

    let mut resp = Vec::new();
    let _ = client_end.read_to_end(&mut resp).await;
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.starts_with("HTTP/1.1 413"),
        "expected 413 Payload Too Large, got: {text}"
    );
    assert!(
        text.contains("body too large"),
        "expected JSON error body, got: {text}"
    );
    let _ = srv.await;
}
