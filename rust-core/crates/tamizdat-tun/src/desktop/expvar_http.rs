//! Lightweight `/debug/vars` expvar HTTP server for TUN client/router binaries.
//!
//! Publishes `tamizdat_local_tun`, `tamizdat_tun_dialer`, optional
//! `tamizdat_rtt_probe` / `tamizdat_transport`, `cmdline`, and all process-wide
//! scalar keys from `tamizdat_core::telemetry::global_telemetry()`.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Map, Value};
use tamizdat_core::rtt_probe::RttProbe;
use tamizdat_core::telemetry::global_telemetry;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::localtun::current_local_tun_expvar_json;
use crate::tunengine::current_dialer_expvar_json;

/// Optional extra expvar providers supplied by a binary (e.g. `tamizdat_rtt_probe`,
/// `tamizdat_transport`).
#[derive(Clone, Default)]
pub struct ExpvarExtras {
    pub rtt_probe: Option<Arc<RttProbe>>,
    pub transport: Option<String>,
}

/// Assemble the complete `/debug/vars` JSON payload.
pub fn build_expvar_snapshot(extras: &ExpvarExtras) -> Value {
    let mut map: Map<String, Value> = global_telemetry().snapshot_json();
    map.insert("tamizdat_local_tun".into(), current_local_tun_expvar_json());
    map.insert("tamizdat_tun_dialer".into(), current_dialer_expvar_json());
    if let Some(probe) = &extras.rtt_probe {
        let stats = probe.snapshot();
        map.insert(
            "tamizdat_rtt_probe".into(),
            serde_json::json!({
                "p50_ms": stats.p50_ms,
                "last_ms": stats.last_ms,
                "samples": stats.count,
                "consec_fails": stats.consec_fails,
            }),
        );
    }
    if let Some(tr) = &extras.transport {
        map.insert("tamizdat_transport".into(), Value::from(tr.clone()));
    }
    let cmdline: Vec<Value> = std::env::args().map(Value::from).collect();
    map.insert("cmdline".into(), Value::Array(cmdline));
    Value::Object(map)
}

/// Spawn a `/debug/vars` HTTP server on `bind_addr`, returning its bound address
/// and background task handle.
pub async fn spawn_expvar_server(
    bind_addr: &str,
    extras: ExpvarExtras,
) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let extras = Arc::new(extras);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let extras = Arc::clone(&extras);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let extras = Arc::clone(&extras);
                    async move {
                        let resp =
                            if req.method() == Method::GET && req.uri().path() == "/debug/vars" {
                                let body = serde_json::to_vec(&build_expvar_snapshot(&extras))
                                    .unwrap_or_else(|_| b"{}".to_vec());
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json; charset=utf-8")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap()
                            } else {
                                Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::from_static(b"not found")))
                                    .unwrap()
                            };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    Ok((local_addr, task))
}
