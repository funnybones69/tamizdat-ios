//! Alternative Tamizdat transports — 100% Go parity port of:
//! * [`fragpoc`] — Short-TCP fragmented UP/DOWN transport + ChaCha20-Poly1305 AEAD + dynamic port pool.
//! * [`vkcreds`] & [`turncreds`] — VK anonymous call join, botgen, slider/file captcha solvers, and TURN credential manager.
//! * [`smux`] — Wire-compatible `xtaci/smux` v1/v2 stream multiplexer for Go ↔ Rust interop.
//! * [`turn_client`] — Pure-Rust RFC 5389/5766 STUN/TURN client (UDP/TCP/TURNS).
//! * [`vkturn`] — TURN + KCP + 7-byte stream mux client/server/credstore/export.
//! * [`wgturn`] — DTLS + userspace WireGuard (`boringtun`) + `smoltcp` netstack + outbound bridge.
//! * [`wgturnclient`] — Multi-room VK TURN WireGuard bonding client + `wgturnclient` CLI binary.

pub mod fragpoc;
pub mod smux;
pub mod turn_client;
pub mod turncreds;
pub mod vkcreds;
pub mod vkturn;
pub mod wgturn;
pub mod wgturnclient;
