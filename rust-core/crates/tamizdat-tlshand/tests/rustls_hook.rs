//! End-to-end verification of the vendored `rustls` `session_id_hook` patch:
//! configures a real `rustls::ClientConnection`, extracts the emitted
//! ClientHello record bytes, parses `session_id`, `key_share` (X25519), and
//! `SNI` with `tamizdat-tlshand`, and verifies the HMAC with `tamizdat-auth`.

use std::sync::Arc;

use rustls::client::Resumption;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use rustls_pki_types::ServerName;
use tamizdat_auth::{
    build_session_id_v2, derive_psk, derive_server_psk, generate_keypair, verify_session_id_exact,
    SessionId, VERSION_V2,
};
use tamizdat_tlshand::{
    extract_session_id, extract_sni, extract_x25519_from_key_share, split_record,
};

#[test]
fn vendored_rustls_session_id_hook_roundtrip() {
    let server_kp = generate_keypair();
    let short_id = *b"tamz2026";

    let mut cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
    cfg.resumption = Resumption::disabled();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg.tamizdat_server_static_pub = server_kp.public;
    cfg.session_id_hook = Some(Arc::new(move |shared, kx| {
        let psk = derive_psk(shared.secret_bytes(), &short_id)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let sid = build_session_id_v2(&psk, &short_id, kx.pub_key(), None);
        Ok(sid.0)
    }));

    let server_name = ServerName::try_from("yandex.ru").unwrap();
    let mut conn = ClientConnection::new(Arc::new(cfg), server_name).unwrap();
    let mut wire = Vec::new();
    conn.write_tls(&mut wire).unwrap();

    let (ct, _payload) = split_record(&wire).expect("valid TLS handshake record");
    assert_eq!(ct, 22);
    assert_eq!(extract_sni(&wire).as_deref(), Some("yandex.ru"));

    let eph_pub = extract_x25519_from_key_share(&wire).expect("X25519 key_share");
    let raw_sid = extract_session_id(&wire).expect("session_id");
    let sid = SessionId::from_wire(&raw_sid).expect("32-byte SessionId");

    let server_psk = derive_server_psk(&server_kp.private, &eph_pub, &short_id).unwrap();
    assert!(verify_session_id_exact(
        &sid,
        &server_psk,
        &eph_pub,
        &short_id,
        VERSION_V2
    ));
}
