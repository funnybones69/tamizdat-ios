import Foundation

/// Yandex Telemost VKS room-transport settings (tamizdat native VKS upstream).
///
/// The native Telemost transport runs inside the PacketTunnel extension —
/// inside the same Rust `TamizdatCore` runtime — so the tunnel can route flows
/// directly through Yandex Telemost conference rooms (VP8/KCP over TURN
/// UDP/TCP/TLS:443). The main app owns the UI and writes overrides into the
/// App Group; the extension reads them at `startTunnel`, so changes apply on
/// the next VPN connect (or live via `refreshVKSLadder`).
///
/// Values resolve in this order:
///   1. an explicit operator override saved from Settings → Дополнительно
///      (empty field = "use the link");
///   2. the `wakedns` / `wakezone` / `telemost` (`vksrooms`) query params of
///      the active `tamizdat://` profile link (see `SamizdatURLCodec.vksParams`);
///   3. `defaultWakeDNS` when neither the override nor the link carries a
///      wake DNS server, and a derived wake zone — `w.` + the primary
///      profile host's registrable domain (see `derivedWakeZone`) — when
///      the link carries no `wakezone`. IP-literal hosts and hosts with
///      fewer than two labels derive no zone.
///
/// The room credential is the profile's shortid — the same identity the H2
/// tunnel authenticates with. There is no separate VKS wire key: beacon
/// selectors and the TXT answer are derived from the shortid.
///
/// Static pooled Telemost rooms (from `telemost=`/`vksrooms=` or the App Group
/// override) allow Telemost to connect even when strict mobile whitelists
/// block UDP/53 wake queries.
enum VKSPreferences {
    private static let appGroupID = "group.com.anarki.samizdat-test"

    private static let shortIDKey = "tamizdat.vks.shortIDHex"
    private static let wakeDNSKey = "tamizdat.vks.wakeDNS"
    private static let wakeZoneKey = "tamizdat.vks.wakeZone"
    private static let telemostRoomsKey = "tamizdat.vks.telemostRooms"

    /// Canonical sole VKS provider id.
    static let providerID = "telemost"
    static let providerDisplayName = "Telemost"

    /// Default wake DNS server when neither the operator override nor
    /// the profile link carries one.
    static let defaultWakeDNS = "77.88.8.8:53"

    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: appGroupID)
    }

    // -- TEST-BUILD DEFAULTS ---------------------------------------------
    // Nothing deployment-specific is baked into this repository: the
    // master shortid is the per-user identity, and the wake zone
    // identifies the operator's own infrastructure. Fill them in from
    // Settings → Дополнительно → Параметры Telemost (they live in the App
    // Group defaults) or pass them via the profile link.
    static let testDefaultShortIDHex = ""

    /// Explicit operator override for the 16-hex shortid. Empty string means
    /// "inherit from the active profile link".
    static var shortIDOverride: String {
        explicitShortID()
    }

    /// The stored override, ignoring empty AND the shipped test placeholder:
    /// a saved placeholder is not an operator choice (the server rejects it
    /// as "bad shortid"), so it must behave exactly like "unset".
    private static func explicitShortID() -> String {
        guard let stored = defaults?.string(forKey: shortIDKey) else { return "" }
        let s = trim(stored).lowercased()
        return s == testDefaultShortIDHex ? "" : s
    }

    /// First entry of a comma-separated rotation pool, else the value as-is.
    private static func firstShortID(_ raw: String) -> String {
        let s = trim(raw).lowercased()
        guard let comma = s.firstIndex(of: ",") else { return s }
        return String(s[..<comma])
    }

    /// The VKS beacon MUST carry the caller's real user shortid: the server
    /// shortid-proofs provider beacons and REJECTS any shortid that is not a
    /// valid user. Never resolve to the placeholder — derive from the active
    /// profile link (the identity the H2 tunnel authenticates with).
    static var shortIDHex: String {
        get {
            let explicit = explicitShortID()
            if !explicit.isEmpty { return explicit }
            // Unset: fall back to the identity the app mirrors into the App
            // Group. This file is compiled into the extension target too,
            // where ConfigStore is unavailable — the mirror is the shared
            // source both targets can read.
            let mirrored = firstShortID(VKSPreferences.connectPasswordMirror)
            if !mirrored.isEmpty { return mirrored }
            return testDefaultShortIDHex
        }
        set { defaults?.set(trim(newValue).lowercased(), forKey: shortIDKey) }
    }

    /// The shortid the Telemost beacon and native transport must carry.
    /// Prefers an explicit operator override (never the placeholder), then
    /// the identity from the active profile blob — the extension already
    /// holds it, so this works even when the App Group mirror was never written.
    static func beaconShortIDHex(profileBlob: String?) -> String {
        let explicit = explicitShortID()
        if !explicit.isEmpty { return explicit }
        if let blob = profileBlob, let peer = SamizdatURLCodec.h2PeerConfig(from: blob) {
            let s = firstShortID(peer.shortID)
            if !s.isEmpty { return s }
        }
        let mirrored = firstShortID(connectPasswordMirror)
        if !mirrored.isEmpty { return mirrored }
        return testDefaultShortIDHex
    }

    /// Explicit operator override for the wake DNS server. Writing an
    /// empty string clears the override (falls back to the link param /
    /// default). The resolved value comes from `wakeDNS(profileBlob:)`.
    static var wakeDNSOverride: String {
        get { defaults?.string(forKey: wakeDNSKey) ?? "" }
        set { defaults?.set(trim(newValue), forKey: wakeDNSKey) }
    }

    /// Explicit operator override for the wake zone. Writing an empty
    /// string clears the override. The resolved value comes from
    /// `wakeZone(profileBlob:)`.
    static var wakeZoneOverride: String {
        get { defaults?.string(forKey: wakeZoneKey) ?? "" }
        set { defaults?.set(trim(newValue), forKey: wakeZoneKey) }
    }

    /// Explicit operator override for static Telemost rooms (comma/newline-
    /// separated numeric IDs, `j/<id>`, or full `https://telemost.yandex.ru/j/<id>`
    /// URLs). Writing an empty string clears the override (falls back to the
    /// link's `telemost=`/`vksrooms=` param).
    static var telemostRoomsOverride: String {
        get { defaults?.string(forKey: telemostRoomsKey) ?? "" }
        set { defaults?.set(trim(newValue), forKey: telemostRoomsKey) }
    }

    /// On-demand wake beacon: the DNS server to send the wake query
    /// through (a whitelisted resolver, e.g. "77.88.8.8:53"). Resolution:
    /// explicit override → link's `wakedns` param → `defaultWakeDNS`.
    static func wakeDNS(profileBlob: String?) -> String {
        let explicit = trim(defaults?.string(forKey: wakeDNSKey) ?? "")
        if !explicit.isEmpty { return explicit }
        if let blob = profileBlob, let params = SamizdatURLCodec.vksParams(from: blob),
           !params.wakeDNS.isEmpty {
            return params.wakeDNS
        }
        return defaultWakeDNS
    }

    /// Host part (without `:port` or IPv6 brackets) of the resolved wake DNS
    /// server, used by `PacketTunnelProvider` to pin an excluded route so
    /// wake queries never loop into `utun`.
    static func wakeDNSHost(profileBlob: String?) -> String {
        let raw = wakeDNS(profileBlob: profileBlob)
        guard !raw.isEmpty else { return "" }
        if raw.hasPrefix("[") {
            guard let close = raw.firstIndex(of: "]") else { return "" }
            return String(raw[raw.index(after: raw.startIndex)..<close])
        }
        if let colon = raw.lastIndex(of: ":"), raw.firstIndex(of: ":") == colon {
            return String(raw[..<colon])
        }
        return raw
    }

    /// On-demand wake beacon: the zone the server's NS is authoritative
    /// for (e.g. "w.example.com"). Resolution: explicit override →
    /// link's `wakezone` param → derived zone (`derivedWakeZone`), so a
    /// profile link alone enables the beacon.
    static func wakeZone(profileBlob: String?) -> String {
        let explicit = trim(defaults?.string(forKey: wakeZoneKey) ?? "")
        if !explicit.isEmpty { return explicit }
        if let blob = profileBlob, let params = SamizdatURLCodec.vksParams(from: blob),
           !params.wakeZone.isEmpty {
            return params.wakeZone
        }
        return derivedWakeZone(profileBlob: profileBlob)
    }

    /// Wake zone implied by the active profile link: the wake server is
    /// expected under `w.<registrable domain>` of the primary tamizdat://
    /// host, so the operator never has to type a zone. Registrable domain
    /// is the last two DNS labels, lowercased, trailing dot stripped
    /// (`sync.ai-archive.ru` → `ai-archive.ru` → zone `w.ai-archive.ru`).
    /// IP-literal hosts and hosts with fewer than two labels yield "" —
    /// no zone, so the beacon stays disabled unless static rooms are set.
    static func derivedWakeZone(profileBlob: String?) -> String {
        guard let blob = profileBlob else { return "" }
        let primary = SamizdatURLCodec.split(blob).primary
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: primary),
              let scheme = components.scheme?.lowercased(),
              scheme == "tamizdat" || scheme == "samizdat",
              var host = components.host?.lowercased() else {
            return ""
        }
        if host.hasPrefix("[") {
            guard let close = host.firstIndex(of: "]") else { return "" }
            host = String(host[host.index(after: host.startIndex)..<close])
        }
        if host.hasSuffix(".") { host.removeLast() }
        if host.isEmpty { return "" }
        // IPv6 literal.
        if host.contains(":") { return "" }
        // IPv4 literal.
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        if octets.count == 4,
           octets.allSatisfy({ !$0.isEmpty && $0.allSatisfy { $0.isNumber } && (Int($0) ?? 256) <= 255 }) {
            return ""
        }
        let labels = host.split(separator: ".", omittingEmptySubsequences: true)
        guard labels.count >= 2 else { return "" }
        return "w." + labels.suffix(2).joined(separator: ".")
    }

    /// Resolved static Telemost room URLs (`https://telemost.yandex.ru/j/<id>`),
    /// deduplicated in order. Accepts bare numeric IDs, `j/<id>`, full URLs,
    /// or `telemost:<url>` strings from either the App Group override or the
    /// active profile link (`telemost=` / `vksrooms=`).
    static func staticTelemostRoomURLs(profileBlob: String?) -> [String] {
        let explicit = trim(defaults?.string(forKey: telemostRoomsKey) ?? "")
        let rawSource: String
        if !explicit.isEmpty {
            rawSource = explicit
        } else if let blob = profileBlob,
                  let params = SamizdatURLCodec.vksParams(from: blob),
                  !params.telemostRooms.isEmpty {
            rawSource = params.telemostRooms
        } else {
            return []
        }
        return normalizeTelemostRooms(rawSource)
    }

    /// Parses and normalizes a comma/whitespace/newline-separated list of
    /// Telemost rooms into canonical `https://telemost.yandex.ru/j/<id>` URLs.
    static func normalizeTelemostRooms(_ raw: String) -> [String] {
        let separators = CharacterSet(charactersIn: ",;\n\r\t ")
        var seen = Set<String>()
        var out: [String] = []
        for token in raw.components(separatedBy: separators) {
            guard let url = normalizeSingleTelemostRoom(token) else { continue }
            if seen.insert(url).inserted {
                out.append(url)
            }
        }
        return out
    }

    private static func normalizeSingleTelemostRoom(_ raw: String) -> String? {
        var s = trim(raw)
        if s.isEmpty { return nil }
        if s.lowercased().hasPrefix("telemost:") {
            s = String(s.dropFirst("telemost:".count))
            s = trim(s)
        }
        if s.isEmpty { return nil }

        // Bare numeric conference ID, e.g. "13704628620010".
        if s.allSatisfy({ $0.isASCII && $0.isNumber }) {
            return "https://telemost.yandex.ru/j/\(s)"
        }

        // Relative "j/<id>" or "/j/<id>" shorthand.
        let trimmedSlash = s.hasPrefix("/") ? String(s.dropFirst()) : s
        if trimmedSlash.lowercased().hasPrefix("j/") {
            let id = String(trimmedSlash.dropFirst(2))
                .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            guard !id.isEmpty, id.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
            return "https://telemost.yandex.ru/j/\(id)"
        }

        // Host without scheme, e.g. "telemost.yandex.ru/j/13704628620010".
        let candidate = s.contains("://") ? s : "https://\(s)"
        guard let components = URLComponents(string: candidate),
              let scheme = components.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let host = components.host?.lowercased(),
              !host.isEmpty else {
            return nil
        }
        let pathParts = components.path.split(separator: "/", omittingEmptySubsequences: true)
        if pathParts.count >= 2 && pathParts[0].lowercased() == "j" {
            let id = String(pathParts[1])
            if !id.isEmpty && id.allSatisfy({ $0.isASCII && $0.isNumber }) {
                return "https://\(host)/j/\(id)"
            }
        }
        // Fallback: accept a well-formed telemost URL as-is (trimmed).
        if host.contains("telemost") && !components.path.isEmpty && components.path != "/" {
            return candidate
        }
        return nil
    }

    /// Assembled comma-separated `telemost:<room>` spec list passed to Rust
    /// `tamizdat_ios_start_tunnel` / `tamizdat_ios_start_vks_native`.
    ///
    /// - When static Telemost rooms are configured (override or profile link),
    ///   emits `telemost:https://telemost.yandex.ru/j/<id>,...` so native dial
    ///   can fall back to real rooms if UDP/53 wake is blocked (or skip wake
    ///   altogether when `wakeZone` is empty).
    /// - Otherwise, when `wakeZone` is non-empty, emits `"telemost:stub"` so
    ///   the server assigns a room via DNS beacon TXT.
    /// - Returns `""` when neither static rooms nor a wake zone is available.
    static func telemostSpecs(profileBlob: String?) -> String {
        let rooms = staticTelemostRoomURLs(profileBlob: profileBlob)
        if !rooms.isEmpty {
            return rooms.map { "\(providerID):\($0)" }.joined(separator: ",")
        }
        if !wakeZone(profileBlob: profileBlob).isEmpty {
            return "\(providerID):stub"
        }
        return ""
    }

    /// True when the Telemost whitelist carrier can be raised: a valid 16-hex
    /// user shortid AND either a wake zone or at least one static room URL.
    static func isConfigured(profileBlob: String?) -> Bool {
        shortIDLooksValid(profileBlob: profileBlob)
            && (!wakeZone(profileBlob: profileBlob).isEmpty
                || !staticTelemostRoomURLs(profileBlob: profileBlob).isEmpty)
    }

    /// 16 hex characters — the master-shortid shape the native transport
    /// and the beacon derivation require.
    static func shortIDLooksValid(profileBlob: String?) -> Bool {
        let sid = beaconShortIDHex(profileBlob: profileBlob)
        return sid.count == 16 && sid.allSatisfy { $0.isHexDigit }
    }

    /// Mirror of the active profile's shortid, written by the main app so
    /// the extension (which cannot reach Keychain) can read the identity.
    /// Key name `tamizdat.vkConnectPassword` is preserved verbatim for upgrade
    /// compatibility with existing installs.
    private static let connectPasswordMirrorKey = "tamizdat.vkConnectPassword"
    private static var connectPasswordMirror: String {
        defaults?.string(forKey: connectPasswordMirrorKey) ?? ""
    }

    /// Written by the main app after every profile change so the extension
    /// sees the H2 identity without Keychain access. Passing nil clears
    /// the mirror so stale values cannot survive after the profile is
    /// removed.
    @discardableResult
    static func applyDerivedH2PeerConfig(_ config: SamizdatURLCodec.H2PeerConfig?) -> Bool {
        guard let config else {
            defaults?.set("", forKey: connectPasswordMirrorKey)
            return false
        }
        defaults?.set(config.shortID, forKey: connectPasswordMirrorKey)
        return true
    }

    private static func trim(_ raw: String) -> String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
