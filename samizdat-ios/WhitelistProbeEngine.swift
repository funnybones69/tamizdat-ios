import Foundation
import Network
import Security

struct WhitelistProbePathSelection {
    let interfaceIndex: UInt32?
    let interface: NWInterface?
    let summary: String
}

struct WhitelistProbeCycleResult {
    enum Classification: String {
        case normal
        case allowlist
        case error
    }

    struct Target {
        let group: String
        let host: String
        let pass: Bool
        let durationMs: Int64
    }

    let method: String
    let classification: Classification
    let domesticPass: Int
    let domesticTotal: Int
    let foreignPass: Int
    let foreignTotal: Int
    let targets: [Target]
    let error: String?
}

enum WhitelistProbeEngine {
    /// A pair of serial pings stays bounded and avoids Darwin ICMP socket
    /// identifier reuse races between the blocked and allowed controls.
    static let pingTimeout: TimeInterval = 3

    struct TLSTarget {
        let ip: String
        let sni: String
    }

    /// Fallback TCP+TLS:443 probe targets used only when ICMP is inconclusive
    /// (e.g. strict mobile whitelists that drop ICMP to 77.88.8.8 while still
    /// permitting TCP/TLS:443 to Yandex).
    ///
    /// All endpoints connect by IPv4 literal with explicit TLS SNI via
    /// `sec_protocol_options_set_tls_server_name` — zero DNS dependency, so
    /// probes never deadlock against a stalled `utun` DNS path.
    ///
    /// Foreign uses Google DNS `8.8.8.8:443` (SNI `dns.google`, cert SAN covers
    /// both `dns.google` and `8.8.8.8`): already excluded for ICMP and distinct
    /// from tunnel DNS (`1.0.0.1`, `8.8.4.4`), avoiding any iOS DDR DoH leak
    /// on `1.1.1.1`.
    static let tlsFallbackForeignTarget = TLSTarget(ip: "8.8.8.8", sni: "dns.google")

    /// Domestic allowlisted TLS:443 targets:
    ///   1. `77.88.8.8:443` (`common.dot.dns.yandex.net`) — already excluded
    ///      as domestic ICMP / wake DNS.
    ///   2. `77.88.8.1:443` (`common.dot.dns.yandex.net`) — secondary Yandex
    ///      DNS anycast IP (safe to exclude without bypassing web traffic).
    ///   3. `77.88.55.242:443` (`ya.ru`) — Yandex web IP reached via
    ///      `requiredInterface` only (NOT added to `excludedRoutes` so user
    ///      `ya.ru` traffic stays inside the VPN tunnel).
    static let tlsFallbackDomesticTargets: [TLSTarget] = [
        TLSTarget(ip: "77.88.8.8", sni: "common.dot.dns.yandex.net"),
        TLSTarget(ip: "77.88.8.1", sni: "common.dot.dns.yandex.net"),
        TLSTarget(ip: "77.88.55.242", sni: "ya.ru"),
    ]

    /// IPv4 literals safe to pin in `NEIPv4Settings.excludedRoutes` so TLS:443
    /// fallback probes bypass `utun` without leaking user web or DDR DoH traffic.
    static let tlsFallbackExcludedIPs: [String] = [
        "8.8.8.8",
        "77.88.8.8",
        "77.88.8.1",
    ]
    static let tlsFallbackTimeout: TimeInterval = 3

    /// Select the primary active physical interface whenever NWPath is
    /// satisfied and exposes at least one non-utun candidate. When multiple
    /// physical interfaces are up (e.g. Wi-Fi + Cellular), prefer the active
    /// primary type (Wi-Fi → wired → cellular → first available) so
    /// physical-interface-bound probes still run instead of bailing out.
    static func pathSelection(_ path: NWPath?) -> WhitelistProbePathSelection {
        guard let path else {
            return WhitelistProbePathSelection(
                interfaceIndex: nil,
                interface: nil,
                summary: "status=missing bind=default"
            )
        }

        let status: String
        switch path.status {
        case .satisfied: status = "satisfied"
        case .unsatisfied: status = "unsatisfied"
        case .requiresConnection: status = "requiresConnection"
        @unknown default: status = "unknown"
        }

        let physicalTypes: [(NWInterface.InterfaceType, String)] = [
            (.wifi, "wifi"),
            (.cellular, "cellular"),
            (.wiredEthernet, "wired")
        ]
        let usedKinds = physicalTypes.filter { path.usesInterfaceType($0.0) }
        let usedNames = usedKinds.map { $0.1 }

        var seenIndexes = Set<Int>()
        let candidates = path.availableInterfaces.filter { iface in
            guard usedKinds.contains(where: { $0.0 == iface.type }),
                  !iface.name.hasPrefix("utun"),
                  seenIndexes.insert(iface.index).inserted else {
                return false
            }
            return true
        }
        let candidateText = candidates
            .map { "\($0.name)#\($0.index)" }
            .sorted()
            .joined(separator: ",")
        let selectedInterface: NWInterface?
        if path.status == .satisfied, !candidates.isEmpty {
            if path.usesInterfaceType(.wifi),
               let wifi = candidates.first(where: { $0.type == .wifi }) {
                selectedInterface = wifi
            } else if path.usesInterfaceType(.wiredEthernet),
                      let wired = candidates.first(where: { $0.type == .wiredEthernet }) {
                selectedInterface = wired
            } else if path.usesInterfaceType(.cellular),
                      let cell = candidates.first(where: { $0.type == .cellular }) {
                selectedInterface = cell
            } else {
                selectedInterface = candidates.first
            }
        } else {
            selectedInterface = nil
        }
        let bindIndex: UInt32? = selectedInterface.map { UInt32($0.index) }
        let bindText = bindIndex.map(String.init) ?? "default"
        let summary = [
            "status=\(status)",
            "used=\(usedNames.isEmpty ? "other" : usedNames.joined(separator: "+"))",
            "candidates=\(candidateText.isEmpty ? "none" : candidateText)",
            "bind=\(bindText)",
            "expensive=\(path.isExpensive)",
            "constrained=\(path.isConstrained)",
            "ipv4=\(path.supportsIPv4)",
            "ipv6=\(path.supportsIPv6)",
            "dns=\(path.supportsDNS)"
        ].joined(separator: " ")
        return WhitelistProbePathSelection(
            interfaceIndex: bindIndex,
            interface: selectedInterface,
            summary: summary
        )
    }

    /// Runs serial ICMP echo probes first. If ICMP is inconclusive (e.g. a
    /// strict mobile whitelist drops ICMP to 77.88.8.8 while permitting
    /// TCP/TLS:443 to Yandex), falls back to a physical-interface-bound
    /// IP-literal TCP+TLS:443 probe with explicit SNI (zero DNS dependency).
    ///
    /// Inside the PacketTunnel extension, `allowDefaultRouteFallback` MUST be
    /// `false` so TCP/TLS fallback only executes when a concrete physical
    /// `NWInterface` is pinned via `NWParameters.requiredInterface` (never
    /// looping back through our own `utun`).
    static func run(
        interfaceIndex: UInt32? = nil,
        interface: NWInterface? = nil,
        allowDefaultRouteFallback: Bool = false
    ) -> WhitelistProbeCycleResult {
        let foreign = WhitelistProbePreferences.foreignControlTargets
        let domestic = WhitelistProbePreferences.domesticAllowlistedTargets
        guard !foreign.isEmpty, !domestic.isEmpty else {
            return WhitelistProbeCycleResult(
                method: "icmp_echo",
                classification: .error,
                domesticPass: 0,
                domesticTotal: domestic.count,
                foreignPass: 0,
                foreignTotal: foreign.count,
                targets: [],
                error: "missing ping target"
            )
        }

        // Keep probes serial. Besides making the log easy to read, this avoids
        // stale ICMP datagrams crossing immediately reused Darwin ping sockets.
        var targets: [WhitelistProbeCycleResult.Target] = []
        for host in foreign {
            targets.append(ping(group: "blocked", host: host, interfaceIndex: interfaceIndex))
        }
        for host in domestic {
            targets.append(ping(group: "allowed", host: host, interfaceIndex: interfaceIndex))
        }

        let foreignPass = targets.filter { $0.group == "blocked" && $0.pass }.count
        let domesticPass = targets.filter { $0.group == "allowed" && $0.pass }.count
        let icmpClassification = classify(domesticPass: domesticPass, foreignPass: foreignPass)

        if icmpClassification != .error {
            return WhitelistProbeCycleResult(
                method: "icmp_echo",
                classification: icmpClassification,
                domesticPass: domesticPass,
                domesticTotal: domestic.count,
                foreignPass: foreignPass,
                foreignTotal: foreign.count,
                targets: targets,
                error: nil
            )
        }

        // ICMP failed to reach the domestic control — try TCP+TLS:443 directly
        // on the physical interface (or default route when VPN is OFF).
        if interface != nil || allowDefaultRouteFallback {
            if let tlsResult = runTCPTLSFallback(interface: interface) {
                return tlsResult
            }
        }

        return WhitelistProbeCycleResult(
            method: "icmp_echo",
            classification: .error,
            domesticPass: domesticPass,
            domesticTotal: domestic.count,
            foreignPass: foreignPass,
            foreignTotal: foreign.count,
            targets: targets,
            error: "ping matrix is not decisive"
        )
    }

    static func runAsync(
        interfaceIndex: UInt32? = nil,
        interface: NWInterface? = nil,
        allowDefaultRouteFallback: Bool = false
    ) async -> WhitelistProbeCycleResult {
        await Task.detached(priority: .utility) {
            run(
                interfaceIndex: interfaceIndex,
                interface: interface,
                allowDefaultRouteFallback: allowDefaultRouteFallback
            )
        }.value
    }

    private static func classify(
        domesticPass: Int,
        foreignPass: Int
    ) -> WhitelistProbeCycleResult.Classification {
        if foreignPass > 0 {
            // If the foreign control replied directly outside the tunnel,
            // the network is NOT in default-deny whitelist mode even if the
            // domestic canary dropped ICMP/TLS.
            return .normal
        } else if domesticPass > 0 {
            return .allowlist
        } else {
            return .error
        }
    }

    private static func runTCPTLSFallback(interface: NWInterface?) -> WhitelistProbeCycleResult? {
        var targets: [WhitelistProbeCycleResult.Target] = []

        // Probe domestic Yandex TLS:443 IPv4 literals first; stop as soon as one passes.
        var domesticPass = 0
        for target in tlsFallbackDomesticTargets {
            let t = probeTLS443(group: "allowed", target: target, interface: interface)
            targets.append(t)
            if t.pass {
                domesticPass += 1
                break
            }
        }

        // Probe foreign control (8.8.8.8:443 / SNI dns.google) even if domestic
        // failed: if foreign passes directly, the network is free internet.
        let foreignTarget = probeTLS443(
            group: "blocked",
            target: tlsFallbackForeignTarget,
            interface: interface
        )
        targets.append(foreignTarget)
        let foreignPass = foreignTarget.pass ? 1 : 0

        guard domesticPass > 0 || foreignPass > 0 else {
            // Neither domestic nor foreign TLS:443 is reachable — device is
            // likely offline; keep the inconclusive `.error` classification.
            return nil
        }

        let domesticTotal = targets.filter { $0.group == "allowed" }.count
        let classification = classify(domesticPass: domesticPass, foreignPass: foreignPass)

        return WhitelistProbeCycleResult(
            method: "tls_443_fallback",
            classification: classification,
            domesticPass: domesticPass,
            domesticTotal: domesticTotal,
            foreignPass: foreignPass,
            foreignTotal: 1,
            targets: targets,
            error: classification == .error ? "tls fallback matrix is not decisive" : nil
        )
    }

    private static func isTerminalWaitingError(_ error: NWError) -> Bool {
        switch error {
        case .posix(let code):
            switch code {
            case .ENETUNREACH, .EHOSTUNREACH, .ECONNREFUSED, .ENETDOWN,
                 .EHOSTDOWN, .ECONNRESET, .EADDRNOTAVAIL, .EPERM, .EACCES:
                return true
            default:
                return false
            }
        case .tls:
            return true
        default:
            return false
        }
    }

    private static func probeTLS443(
        group: String,
        target: TLSTarget,
        interface: NWInterface?
    ) -> WhitelistProbeCycleResult.Target {
        let tlsOptions = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(
            tlsOptions.securityProtocolOptions,
            target.sni
        )
        let params = NWParameters(tls: tlsOptions)
        if let interface {
            params.requiredInterface = interface
        }
        let endpointHost: NWEndpoint.Host
        if let ipv4 = IPv4Address(target.ip) {
            endpointHost = .ipv4(ipv4)
        } else {
            endpointHost = NWEndpoint.Host(target.ip)
        }
        let connection = NWConnection(host: endpointHost, port: .https, using: params)
        let queue = DispatchQueue(label: "com.anarki.samizdat-test.tlsprobe", qos: .utility)
        let semaphore = DispatchSemaphore(value: 0)
        let lock = NSLock()
        let startedAt = Date()
        var settled = false
        var success = false
        var elapsed: TimeInterval = tlsFallbackTimeout

        func settle(_ ok: Bool) {
            lock.lock()
            guard !settled else {
                lock.unlock()
                return
            }
            settled = true
            success = ok
            elapsed = Date().timeIntervalSince(startedAt)
            lock.unlock()
            connection.stateUpdateHandler = nil
            connection.cancel()
            semaphore.signal()
        }

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                settle(true)
            case .failed, .cancelled:
                settle(false)
            case .waiting(let err):
                if isTerminalWaitingError(err) {
                    settle(false)
                }
            default:
                break
            }
        }
        connection.start(queue: queue)

        if semaphore.wait(timeout: .now() + tlsFallbackTimeout) == .timedOut {
            settle(false)
        }

        lock.lock()
        let result = WhitelistProbeCycleResult.Target(
            group: group,
            host: "\(target.ip):443(\(target.sni))",
            pass: success,
            durationMs: Int64((elapsed * 1_000).rounded())
        )
        lock.unlock()
        return result
    }

    static func shortLog(_ result: WhitelistProbeCycleResult) -> String {
        let verdict: String
        switch result.classification {
        case .normal: verdict = "free_internet"
        case .allowlist: verdict = "whitelist_active"
        case .error: verdict = "error_detecting"
        }
        return "method=\(result.method) verdict=\(verdict) blocked=\(result.foreignPass)/\(result.foreignTotal) allowed=\(result.domesticPass)/\(result.domesticTotal)"
    }

    static func detailedLogLines(_ result: WhitelistProbeCycleResult) -> [String] {
        var lines = [shortLog(result)]
        for target in result.targets {
            let outcome = target.pass ? "reply" : "timeout"
            lines.append("probe group=\(target.group) target=\(sanitize(target.host)) result=\(outcome) rtt=\(target.durationMs)ms")
        }
        if let error = result.error {
            lines.append("error=\(sanitize(error))")
        }
        return lines
    }

    private static func ping(
        group: String,
        host: String,
        interfaceIndex: UInt32?
    ) -> WhitelistProbeCycleResult.Target {
        let pinger = ICMPPinger(target: .hostname(host), interfaceIndex: interfaceIndex)
        let semaphore = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var success = false
        var elapsed = pingTimeout

        pinger.ping(timeout: pingTimeout) { ok, duration in
            lock.lock()
            success = ok
            elapsed = duration
            lock.unlock()
            semaphore.signal()
        }

        if semaphore.wait(timeout: .now() + pingTimeout + 1) == .timedOut {
            pinger.cancel()
        }
        lock.lock()
        let result = WhitelistProbeCycleResult.Target(
            group: group,
            host: host,
            pass: success,
            durationMs: Int64((elapsed * 1_000).rounded())
        )
        lock.unlock()
        return result
    }

    private static func sanitize(_ text: String) -> String {
        let oneLine = text
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
        if oneLine.count <= 120 { return oneLine }
        return String(oneLine.prefix(120)) + "…"
    }
}
