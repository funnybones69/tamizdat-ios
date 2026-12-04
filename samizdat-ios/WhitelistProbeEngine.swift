import Foundation
import Network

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

    /// Fallback TCP+TLS:443 probe targets used only when ICMP fails to reach
    /// the domestic control (strict mobile whitelists that block ICMP to
    /// 77.88.8.8 while still permitting TCP/TLS:443 to Yandex).
    /// Foreign uses Cloudflare's IPv4 literal `1.1.1.1:443` (valid IP SAN cert,
    /// zero DNS dependency, distinct from tunnel DNS `1.0.0.1` / `8.8.4.4`).
    static let tlsFallbackForeignHost = "1.1.1.1"
    static let tlsFallbackDomesticHosts = ["telemost.yandex.ru", "ya.ru"]
    static let tlsFallbackTimeout: TimeInterval = 3

    /// Select an explicit physical interface only when NWPath says that type
    /// is active and there is exactly one distinct non-utun candidate. Some
    /// iOS versions expose the same en0/index more than once; dedupe by index
    /// before deciding that the path is ambiguous.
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
        let selectedInterface: NWInterface? = (path.status == .satisfied && candidates.count == 1)
            ? candidates[0]
            : nil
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
    /// TCP+TLS:443 probe (`telemost.yandex.ru:443` / `ya.ru:443` vs
    /// `google.com:443`).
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
        if domesticPass > 0 && foreignPass > 0 {
            return .normal
        } else if domesticPass > 0 && foreignPass == 0 {
            return .allowlist
        } else {
            return .error
        }
    }

    private static func runTCPTLSFallback(interface: NWInterface?) -> WhitelistProbeCycleResult? {
        var targets: [WhitelistProbeCycleResult.Target] = []

        // Probe domestic Yandex TLS:443 first; stop as soon as one passes.
        var domesticPass = 0
        for host in tlsFallbackDomesticHosts {
            let t = probeTLS443(group: "allowed", host: host, interface: interface)
            targets.append(t)
            if t.pass {
                domesticPass += 1
                break
            }
        }
        guard domesticPass > 0 else {
            // Domestic TLS:443 also unreachable — device is likely offline;
            // keep the inconclusive `.error` classification.
            return nil
        }

        let foreignTarget = probeTLS443(
            group: "blocked",
            host: tlsFallbackForeignHost,
            interface: interface
        )
        targets.append(foreignTarget)
        let foreignPass = foreignTarget.pass ? 1 : 0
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

    private static func probeTLS443(
        group: String,
        host: String,
        interface: NWInterface?
    ) -> WhitelistProbeCycleResult.Target {
        let params = NWParameters.tls
        if let interface {
            params.requiredInterface = interface
        }
        let endpointHost = NWEndpoint.Host(host)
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
            host: "\(host):443",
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
