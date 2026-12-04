# Tamizdat Patch for `webrtc-ice 0.14.0`

Vendored from `webrtc-ice 0.14.0` to unlock Yandex Telemost TURN relay over
TCP:443 and TLS:443 (`turn:...:443?transport=tcp` and `turns:...:443?transport=tcp`)
on strict Russian mobile whitelist (БС) networks where outbound UDP is dropped:

1. **`src/stun_tcp_conn.rs`**: Implements RFC 5766 §2.5 / RFC 4571 STUN and
   ChannelData stream framing (including 4-byte ChannelData padding) over
   `tokio::net::TcpStream` and `tokio_rustls::client::TlsStream<TcpStream>`
   (using workspace `rustls` + `webpki-roots`, zero new external crates),
   exposing `webrtc_util::Conn`.
2. **`src/agent/agent_gather.rs`**:
   - Resolves TURN hostnames (e.g. `turn.tel.yandex.net:443`) to a concrete
     IPv4 `SocketAddr` before passing `turn_serv_addr` to `turn::client::Client`
     (upstream `turn 0.11` parses `turn_serv_addr` via `SocketAddr::from_str`).
   - Implements the previously commented-out `ProtoType::Tcp && SchemeType::Turn`
     and `ProtoType::Tcp && SchemeType::Turns` relay gathering arms.
   - Respects `params.network_types` in `gather_candidates_relay` (skipping UDP
     TURN URLs when UDP is disabled / `VKS_FORCE_TCP=1`, and skipping TCP TURN
     URLs when TCP is disabled) and returns early from `gather_candidates_local`
     when no UDP network types are configured.
3. **`src/network_type/mod.rs`**: Enables `NetworkType::Tcp4` in
   `supported_network_types()`.
