//! Tamizdat TUN dataplane, router transparent TUN manager (`localtun`),
//! Windows Named Pipe JSON-RPC IPC (`svcipc`), and desktop/router helpers.
//!
//! 1:1 Rust port of Go `internal/tunengine`, `internal/localtun`,
//! `internal/svcipc`, and the 5 TUN/desktop/service production binaries.

#[cfg(feature = "full")]
pub mod desktop;
#[cfg(feature = "full")]
pub mod localtun;
#[cfg(feature = "full")]
pub mod svcipc;
pub mod tunengine;
