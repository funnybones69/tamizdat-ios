# TAMIZDAT PATCH — vendored rustls 0.23.44

## Purpose

The Tamizdat protocol authenticates clients via a 32-byte SessionID
carried in the TLS ClientHello `legacy_session_id` field (Go `auth.go`,
`client.go`). The SessionID's HMAC is computed over the ephemeral X25519
public key from the TLS `key_share` extension, so the SessionID MUST be
derived from the SAME ephemeral keypair rustls uses for the TLS 1.3 key
exchange — mirroring the Go client, which injects the SessionID into a
uTLS-built handshake state before marshalling (`client.go`:
`BuildHandshakeState` → `Hello.SessionId` → `MarshalClientHello`).

Stock rustls generates the key share inside ring's opaque
`EphemeralPrivateKey` and picks a random `legacy_session_id`; neither is
reachable through public API. This vendor patch adds a narrow, audited
hook — without changing the wire protocol, the handshake state machine,
or the RNG usage pattern of any stock provider path.

## Changes (all marked `TAMIZDAT PATCH` in source)

1. **`src/crypto/mod.rs`** — `ActiveKeyExchange::tamizdat_ecdh(&self,
   server_static_pub: &[u8; 32]) -> Option<Result<SharedSecret, Error>>`.
   Narrow operation (NOT raw key access): computes an additional X25519
   ECDH between the key-share private key and the server static public
   key. Default impl returns `None` (all stock implementations except
   the patched X25519 below). The returned `SharedSecret` is zeroized
   on drop.

2. **`src/crypto/ring/kx.rs`** — for `NamedGroup::X25519` only, the key
   exchange is backed by `x25519_dalek` (`DalekKeyExchange`):
   - the scalar is drawn from `rand_core::OsRng` (same getrandom entropy
     ring's `SystemRandom` resolves to) and shared with
     `ReusableSecret::random_from_rng` via a one-shot RNG wrapper;
   - the raw scalar lives in a `zeroize::Zeroizing` wrapper, is never
     exposed as bytes, and `Debug` is implemented manually to print only
     the group name (`finish_non_exhaustive`);
   - `complete()` rejects non-32-byte peers and all-zero shared secrets
     via `was_contributory()` (Go `crypto/ecdh` parity);
   - `tamizdat_ecdh()` performs the additional ECDH with the same
     all-zero check and returns a zeroizing `SharedSecret`;
   - `ReusableSecret` (feature `reusable_secrets`) is required because
     the same scalar is used twice by design — once for the TLS key
     exchange, once for the additional ECDH — exactly like the Go
     client reuses `ksk.Ecdhe`. The object lives only for the duration
     of one handshake.
   - P-256/P-384 and every other provider path are unchanged (ring).

3. **`src/client/client_conn.rs`** — `ClientConfig` gains:
   - `session_id_hook: Option<TamizdatSessionIdHook>` — invoked with the
     additional-ECDH `SharedSecret`; returns the 32-byte SessionID. Any
     `Err` aborts the handshake (no unauthenticated fallback).
   - `tamizdat_server_static_pub: [u8; 32]` — server static key for the
     additional ECDH.
   - `Debug` for `ClientConfig` is a manual impl (hook never printed).

4. **`src/client/hs.rs`** — in `emit_client_hello_for_retry`, immediately
   before `chp_payload` construction: when the hook is set, the key
   share MUST exist, MUST be X25519, and MUST support `tamizdat_ecdh`;
   the hook's 32-byte result replaces `input.session_id`. Every failure
   mode (no key share, wrong group, unsupported implementation, ECDH
   error, hook error) aborts the handshake with a clear error — there
   is no silent continuation with a random session_id.

5. **`src/msgs/handshake.rs`** — `SessionId::from([u8; 32])` constructor.

6. **`Cargo.toml`** — `x25519-dalek` (features `reusable_secrets`) and
   `rand_core` (feature `getrandom`), both optional, enabled only by the
   `ring` feature.

7. **Browser TLS 1.3 ClientHello JA3/JA4 Mimicry (`src/client/fingerprint.rs`,
   `src/client/{client_conn,builder,hs}.rs`, `src/msgs/handshake.rs`,
   `src/lib.rs`)**:
   - `rustls::client::BrowserFingerprint` (`Chrome`, `Safari`, `Ios`,
     `Firefox`, `Edge`) configurable via `ClientConfig::browser_fingerprint`
     (default `None` — stock rustls behavior untouched).
   - Generates 5 pairwise-distinct RFC 8701 GREASE (`0x?a?a`) values per
     handshake (preserved across HRR via `ClientHelloInput::browser_hello`)
     for cipher suites, front/back extensions (`0`-byte and `1`-byte `0x00`),
     `supported_groups` + `key_share` (1-byte dummy `0x00` entry prepended
     ahead of the real X25519 share), and `supported_versions`. Firefox omits
     GREASE completely to match authentic Firefox NSS.
   - Emits authentic browser cipher suite lists (TLS 1.3 suites in browser
     preference order + legacy TLS 1.2 suites for JA3/JA4 parity while keeping
     TLS 1.3-only ServerHello validation intact), browser-ordered
     `signature_algorithms`, `supported_groups`, `extended_master_secret`,
     `renegotiation_info`, `ec_point_formats`, `status_request`,
     `psk_key_exchange_modes`, `session_ticket` (absent on Safari), and `SCT`
     (absent on Firefox; `CertificateExtensions` accepts `SCT` if returned by
     a server). Never advertises `compress_certificate` unless decompressors
     are configured.
   - Per-handshake Fisher-Yates extension shuffling on `Chrome`/`Edge` (like
     Chrome 106+ / uTLS `HelloChrome_Auto`), canonical extension order on
     `Safari`/`Ios`/`Firefox`, and exact RFC 7685 `padding` (`0x0015`) targeting
     a 512-byte handshake / 517-byte TLS record (avoiding the 256–511 B F5
     middlebox gap).
   - Runs in `emit_client_hello_for_retry` AFTER `session_id_hook` (so
     Tamizdat's X25519 ECDH SessionID is always derived from the real X25519
     share) and BEFORE `collect_used()` / `offered_cipher_suites` / transcript
     hashing (wire bytes and TLS 1.3 transcript hash are always bit-identical).

## Transcripts / correctness invariants

- The hook runs BEFORE the ClientHello is encoded, so the session_id in
  the wire bytes, the handshake transcript hash, and rustls's stored
  `input.session_id` (used for the HRR echo comparison at hs.rs) are
  always consistent.
- On HelloRetryRequest the CH is re-emitted with a FRESH key share; the
  hook runs again for the new keypair (same code path —
  `emit_client_hello_for_retry` — covers both initial CH and HRR CH).
  Callers must treat each hook invocation as a new SessionID; the
  Tamizdat server accepts both because each CH carries a fresh, valid
  HMAC over its own key share.
- Resumption: resumed CHs have no fresh key share. `ClientConfig::
  session_id_hook` therefore REQUIRES the hook path; callers must keep
  `Resumption::disabled()` (the Tamizdat Rust client does) until
  resumed-handshake compatibility is proven. With the hook set and
  resumption enabled, a resumption attempt would abort the handshake
  (no key share → error) — a safe, explicit failure.

## RNG / crypto-review notes

- Ring is still used for every other group and for all other ring-
  provider primitives; only X25519 key generation moves to dalek.
- `rand_core::OsRng` and ring's `SystemRandom` both resolve to the OS
  CSPRNG (getrandom on Windows/Linux); no deterministic or weakened
  source is introduced.
- Error handling mirrors ring/Go: invalid length, non-contributory
  (all-zero) shared secrets → `PeerMisbehaved::InvalidKeyShare`.
- The one-shot RNG wrapper panics on reuse instead of silently
  producing a mismatched key — a programming-error guard, not a
  reachable path.

## Updating rustls

Re-apply the marked hunks (`grep -rn "TAMIZDAT PATCH" vendor/rustls/src`)
after a version bump; the surface is small and localized to
`crypto/mod.rs`, `crypto/ring/kx.rs`, `client/{client_conn,builder,hs}.rs`,
`msgs/handshake.rs`.
