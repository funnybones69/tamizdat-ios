//! CredStore persistence/rotation, headless Yandex Passport cookie refresh,
//! TelemostPool auto-replenish, and `InTunnelInterceptor` (`vks-creds.tamizdat.invalid:80`) tests.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tamizdat_core::traits::{AsyncStream, InTunnelInterceptor};
use tamizdat_vks::credstore::{refresh_telemost_cookies, CredStore};
use tamizdat_vks::credupload::{
    is_creds_upload_target, upload_provider_credentials, CredsUploadHandler, CREDS_UPLOAD_AUTHORITY,
};
use tamizdat_vks::telemost_rooms::{
    classify_yandex_refresh_response, probe_telemost_room, telemost_uid_from_cookie,
    ProviderCredError, TelemostPool,
};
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

#[test]
fn classify_yandex_refresh_response_handles_rotation_login_redirect_and_401() {
    // 302 with rotated Session_id + Location to telemost -> Ok(set_cookies)
    let rotated = vec![
        "Session_id=3:1700.5|912050049.new; Domain=.yandex.ru; Expires=Tue, 19 Jan 2038 03:14:07 GMT"
            .to_owned(),
        "sessionid2=rot2; Domain=.yandex.ru".to_owned(),
        "sessar=rot3; Domain=.yandex.ru".to_owned(),
    ];
    let ok = classify_yandex_refresh_response(
        302,
        Some("https://telemost.yandex.ru/"),
        rotated.clone(),
    )
    .expect("302 rotation must succeed");
    assert_eq!(ok.len(), 3);

    // 302 back to passport.yandex.ru/auth without rotation -> LoginRequired
    let login_redir = classify_yandex_refresh_response(
        302,
        Some("https://passport.yandex.ru/auth?retpath=https%3A%2F%2Ftelemost.yandex.ru%2F"),
        Vec::new(),
    );
    assert!(matches!(login_redir, Err(ProviderCredError::LoginRequired(_))));

    // 401 -> LoginRequired
    let unauth = classify_yandex_refresh_response(401, None, Vec::new());
    assert!(matches!(unauth, Err(ProviderCredError::LoginRequired(_))));
}

#[test]
fn credstore_load_replace_merge_and_persist() {
    let dir = tempfile::tempdir().expect("tempdir");
    let y_file = dir.path().join("yandex.json");

    std::fs::write(
        &y_file,
        r#"{"cookie_header":"Session_id=abc.123.456|123; sessionid2=s1","expires":{"Session_id":1700000000}}"#,
    )
    .expect("write y");

    let store = CredStore::new();
    store.load_file("telemost", &y_file).expect("load telemost");
    assert!(store
        .cookie_header("telemost")
        .contains("Session_id=abc.123.456|123"));
    assert!(store.cookie_expiry("telemost", "Session_id").is_some());

    // Replace clears login_required and persists JSON envelope
    store.set_login_required("telemost", true);
    store
        .replace("telemost", "Session_id=3:1700.5|912050049.v2; sessionid2=s2")
        .expect("replace");
    assert!(store.login_required().is_empty());

    let reloaded = CredStore::new();
    reloaded.load_file("telemost", &y_file).expect("reload");
    assert_eq!(
        reloaded.cookie_header("telemost"),
        "Session_id=3:1700.5|912050049.v2; sessionid2=s2"
    );

    // MergeCookies updates values and records Expires
    let merged = reloaded
        .merge_cookies(
            "telemost",
            &[
                "Session_id=3:1700.5|912050049.v3; Path=/; Expires=Tue, 19 Jan 2038 03:14:07 GMT"
                    .to_owned(),
                "sessar=new_sessar; Path=/; Max-Age=2678400".to_owned(),
            ],
        )
        .expect("merge");
    assert!(merged.contains("Session_id=3:1700.5|912050049.v3"));
    assert!(merged.contains("sessar=new_sessar"));
    assert!(reloaded.cookie_expiry("telemost", "Session_id").is_some());
    assert!(reloaded.cookie_expiry("telemost", "sessar").is_some());
}

#[tokio::test]
async fn credstore_telemost_headless_refresh_rotates_and_marks_login_required_on_expiry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let y_file = dir.path().join("yandex.json");
    std::fs::write(&y_file, "Session_id=3:1700.5|912050049.alive; sessionid2=s0")
        .expect("write");

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_h = Arc::clone(&calls);
    let (url, task) = spawn_mock_http(move |req| {
        let n = calls_h.fetch_add(1, Ordering::Relaxed) + 1;
        let ck = req
            .headers()
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if ck.contains(".expired") {
            return Response::builder()
                .status(StatusCode::FOUND)
                .header(
                    "Location",
                    "https://passport.yandex.ru/auth?retpath=https%3A%2F%2Ftelemost.yandex.ru%2F",
                )
                .body(Full::new(Bytes::new()))
                .expect("resp");
        }
        if ck.contains(".unauth") {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Full::new(Bytes::new()))
                .expect("resp");
        }
        Response::builder()
            .status(StatusCode::FOUND)
            .header("Location", "https://telemost.yandex.ru/")
            .header(
                "Set-Cookie",
                format!(
                    "Session_id=3:1700.5|912050049.rot{n}; Domain=.yandex.ru; Expires=Tue, 19 Jan 2038 03:14:07 GMT"
                ),
            )
            .header(
                "Set-Cookie",
                format!("sessionid2=s{n}; Domain=.yandex.ru; Max-Age=2678400"),
            )
            .header(
                "Set-Cookie",
                format!("sessar=ar{n}; Domain=.yandex.ru; Max-Age=2678400"),
            )
            .body(Full::new(Bytes::new()))
            .expect("resp")
    })
    .await;

    let store = CredStore::new();
    store.load_file("telemost", &y_file).expect("load");
    refresh_telemost_cookies(&store, Some(&url)).await;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(store
        .cookie_header("telemost")
        .contains("912050049.rot1"));
    assert!(store.cookie_header("telemost").contains("sessar=ar1"));
    assert!(store.login_required().is_empty());

    // Redirect to passport /auth flips login_required
    store
        .replace("telemost", "Session_id=3:1700.5|912050049.expired")
        .expect("replace");
    refresh_telemost_cookies(&store, Some(&url)).await;
    assert_eq!(store.login_required(), vec!["telemost".to_owned()]);

    // 401 also flips login_required
    store
        .replace("telemost", "Session_id=3:1700.5|912050049.unauth")
        .expect("replace");
    assert!(store.login_required().is_empty());
    refresh_telemost_cookies(&store, Some(&url)).await;
    assert_eq!(store.login_required(), vec!["telemost".to_owned()]);
    task.abort();
}

#[tokio::test]
async fn telemost_anonymous_probe_and_pool_remove() {
    let (api_base, task) = spawn_mock_http(|req| {
        if req.uri().path().contains("alive-room") {
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(br#"{"room_id":"r1"}"#)))
                .expect("resp")
        } else {
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .expect("resp")
        }
    })
    .await;

    assert!(
        probe_telemost_room("https://telemost.yandex.ru/j/alive-room", Some(&api_base))
            .await
            .expect("probe alive")
    );
    assert!(
        !probe_telemost_room("https://telemost.yandex.ru/j/dead-room", Some(&api_base))
            .await
            .expect("probe dead")
    );
    task.abort();

    let dir = tempfile::tempdir().expect("tempdir");
    let pool_file = dir.path().join("pool.txt");
    let pool = TelemostPool::new(Some(&pool_file));
    pool.add("https://telemost.yandex.ru/j/alive-room");
    pool.add("https://telemost.yandex.ru/j/dead-room");
    assert_eq!(pool.size(), 2);
    assert!(pool.remove("https://telemost.yandex.ru/j/dead-room"));
    assert_eq!(
        pool.rooms(),
        vec!["https://telemost.yandex.ru/j/alive-room".to_owned()]
    );
}

#[tokio::test]
async fn credupload_in_tunnel_interceptor_roundtrip_telemost_auto_replenish() {
    assert!(is_creds_upload_target(CREDS_UPLOAD_AUTHORITY));
    assert!(is_creds_upload_target("VKS-CREDS.TAMIZDAT.INVALID.:80"));
    assert!(!is_creds_upload_target("example.com:80"));

    let seq = Arc::new(AtomicUsize::new(0));
    let seq_h = Arc::clone(&seq);
    let (tm_url, tm_task) = spawn_mock_http(move |req| {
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
        let n = seq_h.fetch_add(1, Ordering::Relaxed) + 1;
        let body = format!(r#"{{"uri":"https://telemost.yandex.ru/j/validated-room-{n}"}}"#);
        Response::builder()
            .status(StatusCode::CREATED)
            .body(Full::new(Bytes::from(body)))
            .expect("resp")
    })
    .await;

    let dir = tempfile::tempdir().expect("tempdir");
    let tm_file = dir.path().join("yandex.txt");
    let pool_file = dir.path().join("pool.txt");
    std::fs::write(&tm_file, "").expect("w");

    let creds = Arc::new(CredStore::new());
    creds.load_configured_file("telemost", &tm_file);

    let pool = Arc::new(TelemostPool::new(Some(&pool_file)));
    let interceptor = Arc::new(
        CredsUploadHandler::new(Arc::clone(&creds), Some(Arc::clone(&pool)))
            .with_target_pool_size(3)
            .with_validation_url(Some(tm_url)),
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

    // 2. Removed provider ("mts") is rejected cleanly
    assert!(run_upload("mts", "access=old; refresh=r").await.is_err());

    // 3. Valid Telemost cookie succeeds, persists, clears login flag, and auto-replenishes 3 rooms
    run_upload("telemost", "Session_id=3:1700.5|912050049.sig")
        .await
        .expect("telemost upload ok");
    assert_eq!(
        creds.cookie_header("telemost"),
        "Session_id=3:1700.5|912050049.sig"
    );
    assert_eq!(
        pool.rooms(),
        vec![
            "https://telemost.yandex.ru/j/validated-room-1".to_owned(),
            "https://telemost.yandex.ru/j/validated-room-2".to_owned(),
            "https://telemost.yandex.ru/j/validated-room-3".to_owned(),
        ]
    );
    assert!(!creds.login_required().contains(&"telemost".to_owned()));

    tm_task.abort();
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
