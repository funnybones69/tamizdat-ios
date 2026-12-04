//! Cross-implementation golden tests verified directly against
//! `golden/golden-govectors.json` produced by `go run ./golden`.

use serde::Deserialize;
use tamizdat_auth::{
    build_session_id, derive_client_psk, derive_psk, derive_server_psk, legacy_replay_key,
    public_key_from_private, replay_key, shared_secret, verify_session_id_exact, SessionId,
    ZeroSharedSecret, VERSION_V1, VERSION_V2,
};

const GOLDEN_JSON: &str = include_str!("../../../golden/golden-govectors.json");

#[derive(Deserialize)]
struct GoldenVectors {
    x25519: X25519Vec,
    psk: PskVec,
    sessionid: SessionIdVec,
    replay: ReplayVec,
    client_server_psk: ClientServerPskVec,
}

#[derive(Deserialize)]
struct X25519Vec {
    #[serde(rename = "privA")]
    priv_a: String,
    #[serde(rename = "privB")]
    priv_b: String,
    #[serde(rename = "pubA")]
    pub_a: String,
    #[serde(rename = "pubB")]
    pub_b: String,
    shared: String,
    #[serde(rename = "sharedBA")]
    shared_ba: String,
}

#[derive(Deserialize)]
struct PskVec {
    shared_secret: String,
    short_id: String,
    psk: String,
}

#[derive(Deserialize)]
struct SessionIdVec {
    psk: String,
    short_id: String,
    nonce: String,
    eph_pub: String,
    sid_v1: String,
    sid_v2: String,
}

#[derive(Deserialize)]
struct ReplayVec {
    sid: String,
    eph_pub: String,
    v2_key: String,
    legacy_v1_key: String,
}

#[derive(Deserialize)]
struct ClientServerPskVec {
    eph_priv: String,
    eph_pub: String,
    server_priv: String,
    server_pub: String,
    client_psk: String,
    server_psk: String,
}

fn load_vectors() -> GoldenVectors {
    serde_json::from_str(GOLDEN_JSON).expect("valid golden-govectors.json")
}

fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s)
        .expect("valid hex")
        .try_into()
        .expect("expected fixed byte length")
}

#[test]
fn x25519_matches_go_golden() {
    let v = load_vectors();
    let priv_a: [u8; 32] = hex_arr(&v.x25519.priv_a);
    let priv_b: [u8; 32] = hex_arr(&v.x25519.priv_b);
    let pub_a: [u8; 32] = hex_arr(&v.x25519.pub_a);
    let pub_b: [u8; 32] = hex_arr(&v.x25519.pub_b);
    let shared: [u8; 32] = hex_arr(&v.x25519.shared);
    let shared_ba: [u8; 32] = hex_arr(&v.x25519.shared_ba);

    assert_eq!(public_key_from_private(&priv_a), pub_a);
    assert_eq!(public_key_from_private(&priv_b), pub_b);
    assert_eq!(shared_secret(&priv_a, &pub_b).unwrap(), shared);
    assert_eq!(shared_secret(&priv_b, &pub_a).unwrap(), shared_ba);
    assert_eq!(shared, shared_ba);
}

#[test]
fn psk_matches_go_golden() {
    let v = load_vectors();
    let shared: [u8; 32] = hex_arr(&v.psk.shared_secret);
    let short_id: [u8; 8] = hex_arr(&v.psk.short_id);
    let expected: [u8; 32] = hex_arr(&v.psk.psk);

    assert_eq!(derive_psk(&shared, &short_id).unwrap(), expected);
}

#[test]
fn sessionid_v1_and_v2_match_go_golden() {
    let v = load_vectors();
    let psk: [u8; 32] = hex_arr(&v.sessionid.psk);
    let short_id: [u8; 8] = hex_arr(&v.sessionid.short_id);
    let nonce: [u8; 8] = hex_arr(&v.sessionid.nonce);
    let eph_pub: [u8; 32] = hex_arr(&v.sessionid.eph_pub);
    let want_v1: [u8; 32] = hex_arr(&v.sessionid.sid_v1);
    let want_v2: [u8; 32] = hex_arr(&v.sessionid.sid_v2);

    let sid1 = build_session_id(&psk, &short_id, &eph_pub, Some(nonce), VERSION_V1);
    let sid2 = build_session_id(&psk, &short_id, &eph_pub, Some(nonce), VERSION_V2);
    assert_eq!(sid1.0, want_v1);
    assert_eq!(sid2.0, want_v2);

    assert!(verify_session_id_exact(
        &SessionId(want_v1),
        &psk,
        &eph_pub,
        &short_id,
        VERSION_V1
    ));
    assert!(!verify_session_id_exact(
        &SessionId(want_v1),
        &psk,
        &eph_pub,
        &short_id,
        VERSION_V2
    ));
    assert!(verify_session_id_exact(
        &SessionId(want_v2),
        &psk,
        &eph_pub,
        &short_id,
        VERSION_V2
    ));
    assert!(!verify_session_id_exact(
        &SessionId(want_v2),
        &psk,
        &eph_pub,
        &short_id,
        VERSION_V1
    ));
}

#[test]
fn replay_keys_match_go_golden() {
    let v = load_vectors();
    let sid: [u8; 32] = hex_arr(&v.replay.sid);
    let eph_pub: [u8; 32] = hex_arr(&v.replay.eph_pub);
    let want_v2: [u8; 16] = hex_arr(&v.replay.v2_key);
    let want_legacy: [u8; 16] = hex_arr(&v.replay.legacy_v1_key);

    assert_eq!(*replay_key(&sid, &eph_pub).as_bytes(), want_v2);
    assert_eq!(*legacy_replay_key(&sid).as_bytes(), want_legacy);
}

#[test]
fn client_server_psk_matches_go_golden() {
    let v = load_vectors();
    let eph_priv: [u8; 32] = hex_arr(&v.client_server_psk.eph_priv);
    let eph_pub: [u8; 32] = hex_arr(&v.client_server_psk.eph_pub);
    let server_priv: [u8; 32] = hex_arr(&v.client_server_psk.server_priv);
    let server_pub: [u8; 32] = hex_arr(&v.client_server_psk.server_pub);
    let want_client: [u8; 32] = hex_arr(&v.client_server_psk.client_psk);
    let want_server: [u8; 32] = hex_arr(&v.client_server_psk.server_psk);
    let short_id: [u8; 8] = hex_arr(&v.psk.short_id);

    assert_eq!(public_key_from_private(&eph_priv), eph_pub);
    assert_eq!(public_key_from_private(&server_priv), server_pub);
    let client = derive_client_psk(&eph_priv, &server_pub, &short_id).unwrap();
    let server = derive_server_psk(&server_priv, &eph_pub, &short_id).unwrap();
    assert_eq!(client, want_client);
    assert_eq!(server, want_server);
    assert_eq!(client, server);
}

#[test]
fn low_order_peer_rejected() {
    let v = load_vectors();
    let priv_a: [u8; 32] = hex_arr(&v.x25519.priv_a);
    assert_eq!(shared_secret(&priv_a, &[0u8; 32]), Err(ZeroSharedSecret));
}
