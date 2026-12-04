#ifndef TAMIZDAT_CORE_H
#define TAMIZDAT_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Callback table passed to tamizdat_ios_start_tunnel().
 *
 * All callback pointers are optional (may be NULL).
 * All callbacks may be invoked from Rust tokio worker threads — Swift callers
 * MUST dispatch to an appropriate queue before touching UI/main-actor state.
 * Any `const char *` or `const uint8_t *` passed into a callback is borrowed
 * ONLY for the duration of the callback call; copy if needed asynchronously.
 */
typedef struct TamizdatCallbacks {
    /** Opaque user context passed verbatim as the first argument to every callback. */
    void *ctx;
    /**
     * Outgoing L3 IP packet emitted by smoltcp when running in callback mode
     * (`utun_fd < 0`, e.g. NEPacketTunnelFlow.writePackets fallback or host tests).
     * `ip_version` is 4 for IPv4 or 6 for IPv6.
     */
    void (*on_packet_out)(void *ctx, const uint8_t *data, size_t len, uint8_t ip_version);
    /**
     * Server-pushed CoverConfigBundle notification serialized as UTF-8 JSON:
     * {"code":"...","title":"...","body":"...","locale":"...","postedAt":1700000000.0}
     */
    void (*on_notification)(void *ctx, const char *json);
    /**
     * Fired by the background ping prober after consecutive misses on H2 mode
     * (throttled internally to at most once every 15 seconds) so Swift can
     * trigger a clean upstream rewire.
     */
    void (*on_rewire_requested)(void *ctx);
} TamizdatCallbacks;

/* -------------------------------------------------------------------------
 * Memory management
 * ------------------------------------------------------------------------- */

/**
 * Frees a NUL-terminated UTF-8 string returned by any `tamizdat_ios_*`
 * function that returns `char *`. Safe to call with NULL.
 */
void tamizdat_ios_free_string(char *ptr);

/* -------------------------------------------------------------------------
 * Version, config validation & error reporting
 * ------------------------------------------------------------------------- */

/** Returns the Tamizdat Rust core version string (caller must free). */
char *tamizdat_ios_version(void);

/**
 * Validates a `tamizdat://` or `samizdat://` URL (or newline-separated
 * primary/backup blob). Returns an empty string `""` when valid, or a
 * human-readable error message otherwise (caller must free).
 */
char *tamizdat_ios_parse_config_error(const char *url);

/**
 * Returns the most recent runtime error string, or `""` if none
 * (caller must free).
 */
char *tamizdat_ios_last_error(void);

/* -------------------------------------------------------------------------
 * Logging (App Group log file + in-memory ring buffer)
 * ------------------------------------------------------------------------- */

/**
 * Attaches (or detaches when `path` is NULL or `""`) the append-only App Group
 * log file (e.g. `<AppGroup>/extension-log.txt`). Returns 0 on success, -1 on error.
 */
int32_t tamizdat_ios_set_log_file(const char *path);

/** Appends a single log line to the ring buffer and attached log file. */
void tamizdat_ios_add_log(const char *msg);

/** Enables or disables high-volume per-flow diagnostic log lines (default: false). */
void tamizdat_ios_set_verbose_flow_logs(bool enabled);

/* -------------------------------------------------------------------------
 * Tunnel lifecycle (replaces BOTH HevSocks5Tunnel AND SamizdatClient/socksstub)
 * ------------------------------------------------------------------------- */

/**
 * Starts the full in-process Rust tunnel (`smoltcp` L3->L4 netstack + H2/VKS
 * upstream client + background ping prober) on a bounded 2-thread tokio runtime
 * (512 KiB stack/thread for the 50 MiB iOS NetworkExtension jetsam cap).
 *
 * - `utun_fd >= 0` (Apple targets): binds DarwinUtunDevice to the given utun fd
 *   WITHOUT taking ownership (Rust does NOT close `utun_fd` on stop; Swift /
 *   NEPacketTunnelProvider retains ownership).
 * - `utun_fd < 0`: binds CallbackTunDevice (`tamizdat_ios_inject_packet` in,
 *   `callbacks->on_packet_out` out) for NEPacketTunnelFlow fallback & host tests.
 * - `mtu`: tunnel MTU in bytes (0 defaults to 1280).
 * - `config_json`: either a raw `tamizdat://` / `samizdat://` URI OR a JSON object:
 *     {
 *       "config_url": "tamizdat://...",
 *       "upstream_mode": "main" | "vks",
 *       "pool_variant": "v1" | "v2" | "v3",
 *       "ping_url": "http://www.gstatic.com/generate_204",
 *       "tun_ip": "198.18.0.1",
 *       "tun_prefix": 15,
 *       "fingerprint": "ios",
 *       "vks": {
 *         "mode": "native" | "olc",
 *         "specs": "telemost:...,mts:...",
 *         "short_id_hex": "...",
 *         "wake_dns": "77.88.8.8:53",
 *         "wake_zone": "wake.example.com",
 *         "listen_port": 18444
 *       }
 *     }
 * - `callbacks`: optional pointer (may be NULL); copied by value before returning.
 *
 * Non-blocking. Returns 0 on success, -1 on error (inspect `tamizdat_ios_last_error()`).
 */
int32_t tamizdat_ios_start_tunnel(
    int32_t utun_fd,
    uint32_t mtu,
    const char *config_json,
    const TamizdatCallbacks *callbacks
);

/**
 * Stops the active tunnel, shuts down VKS room sessions, cancels background
 * ping probes, and drains all active flows. Idempotent and safe if not running.
 */
void tamizdat_ios_stop_tunnel(void);

/**
 * Injects one raw IPv4/IPv6 L3 packet (NO 4-byte BSD AF header) into smoltcp
 * when running in callback mode (`utun_fd < 0`).
 * Returns 0 on success, -1 if callback mode is inactive, queue full, or invalid input.
 */
int32_t tamizdat_ios_inject_packet(const uint8_t *data, size_t len);

/**
 * Live-rebuilds the upstream client (H2 and/or VKS) and closes stale flows
 * without tearing down the TUN / smoltcp device. Accepts the same `config_json`
 * (or raw `tamizdat://` URI) format as `tamizdat_ios_start_tunnel`.
 * Returns 0 on success, -1 on error.
 */
int32_t tamizdat_ios_rewire(const char *config_json);

/**
 * Force-closes all active TCP/UDP flows (for iOS memory-pressure CRITICAL handler).
 * Returns the number of flows closed (>= 0).
 */
int32_t tamizdat_ios_close_all_flows(void);

/**
 * Switches the active upstream carrier mode (`"main"` for H2, `"vks"` for VKS
 * whitelist rooms). Returns 0 on success, -1 on unknown mode.
 */
int32_t tamizdat_ios_set_upstream_mode(const char *mode);

/* -------------------------------------------------------------------------
 * Ping prober & runtime telemetry (replaces hev_socks5_tunnel_stats + status RPC)
 * ------------------------------------------------------------------------- */

/** Sets the real-internet HTTP HEAD ping probe URL (empty resets to default). */
void tamizdat_ios_set_ping_url(const char *url);

/**
 * Signals that the foreground UI polled status, switching the background ping
 * prober between fast (3 s foreground) and battery-saving (30 s background) cadence.
 */
void tamizdat_ios_note_foreground_poll(void);

/**
 * Runs an immediate end-to-end ping probe through the active upstream and
 * returns the updated JSON snapshot (caller must free):
 * {"lastMs":42,"ok":true,"failed":false,"lastProbedAt":1700000000000000000,"url":"..."}
 */
char *tamizdat_ios_ping_now(void);

/**
 * Lock-free atomic read of the most recent ping prober snapshot as JSON
 * (caller must free). Same JSON schema as `tamizdat_ios_ping_now()`.
 */
char *tamizdat_ios_ping_snapshot_json(void);

/**
 * Lock-free JSON snapshot of tunnel counters, memory RSS, upstream state,
 * ping metrics, and VKS status (caller must free):
 * {
 *   "running": true,
 *   "state": "connected",
 *   "rxBytes": 0,
 *   "txBytes": 0,
 *   "rxPackets": 0,
 *   "txPackets": 0,
 *   "activeTcpFlows": 0,
 *   "activeUdpFlows": 0,
 *   "totalFlows": 0,
 *   "uptimeSec": 0,
 *   "upstreamMode": "main",
 *   "vksRunning": false,
 *   "vksNativeRunning": false,
 *   "vksOlcRunning": false,
 *   "loginRequired": "",
 *   "realShape": "bulk",
 *   "lockedFlows": 0,
 *   "liteAlive": 0,
 *   "rttLiteMs": -1,
 *   "rttBulkMs": -1,
 *   "pingMs": -1,
 *   "pingOK": false,
 *   "pingFailed": false,
 *   "pingURL": "http://www.gstatic.com/generate_204",
 *   "rssBytes": 0
 * }
 */
char *tamizdat_ios_get_stats_json(void);

/* -------------------------------------------------------------------------
 * VKS room-transport controls (Native + OLC fallback + provider cookies)
 * ------------------------------------------------------------------------- */

/**
 * Arms/re-arms the native VKS room transport using the active profile's server
 * pubkey/SNI and the supplied room specs. Returns JSON `{"status":"...","error":"..."}`
 * (caller must free).
 */
char *tamizdat_ios_start_vks_native(
    const char *specs,
    const char *short_id_hex,
    const char *wake_dns,
    const char *wake_zone
);

/**
 * Starts the legacy OLC VKS ladder (with low-memory smux buffers) on loopback
 * `127.0.0.1:<listen_port>` (or in-process dial if `listen_port == 0`).
 * Returns JSON `{"status":"...","addr":"...","error":"..."}` (caller must free).
 */
char *tamizdat_ios_start_vks_olc(
    const char *specs,
    const char *short_id_hex,
    const char *wake_dns,
    const char *wake_zone,
    uint16_t listen_port
);

/**
 * Stops both native and OLC VKS transports and shuts down cached room sessions.
 * Returns JSON `{"status":"stopped"}` (caller must free).
 */
char *tamizdat_ios_stop_vks(void);

/**
 * Uploads a WebView-captured provider Cookie header (`"telemost"` or `"mts"`)
 * to the server through the active carrier. Returns `""` on success or an error
 * message string (caller must free).
 */
char *tamizdat_ios_upload_vks_creds(const char *provider, const char *cookie_header);

/**
 * Returns comma-separated VKS providers needing fresh login (e.g. `"telemost,mts"`
 * or `""` when none; caller must free).
 */
char *tamizdat_ios_vks_login_required(void);

/** Explicitly tears down cached VKS SFU/WebRTC room sessions. */
void tamizdat_ios_shutdown_vks_sessions(void);

/* -------------------------------------------------------------------------
 * Direct / Whitelist probing (out-of-tunnel diagnostics)
 * ------------------------------------------------------------------------- */

/**
 * Direct (non-tunneled) TCP+TLS/HTTP reachability probe to `url` bounded by
 * `timeout_ms` (0 defaults to 4000 ms). Returns JSON (caller must free):
 * {"ok":true,"statusCode":204,"durationMs":38,"remoteAddr":"1.2.3.4:443","error":""}
 */
char *tamizdat_ios_probe_direct(const char *url, uint32_t timeout_ms);

/**
 * Runs a comparative domestic-vs-foreign whitelist probe cycle (replaces
 * `SocksstubRunWhitelistProbeCycleJSON`). `config_json` may be NULL/`""` for defaults.
 * Returns JSON with `ok`, `classification`, `summary`, `domestic_pass`,
 * `domestic_total`, `foreign_pass`, `foreign_total`, `targets` (caller must free).
 */
char *tamizdat_ios_run_whitelist_probe_json(const char *config_json);

#ifdef __cplusplus
}
#endif

#endif /* TAMIZDAT_CORE_H */
