import Foundation
import Network
import NetworkExtension
import OSLog
import os
import Darwin
import TamizdatCore

// MARK: – C-ABI callback trampolines (invoked from Rust tokio worker threads)

/// Retained box passed as `TamizdatCallbacks.ctx`.
/// Released ONLY after `tamizdat_ios_stop_tunnel()` returns so no Rust worker
/// thread can ever observe a dangling pointer.
private final class CallbackContext {
    weak var provider: PacketTunnelProvider?
    private let activeLock = OSAllocatedUnfairLock<Bool>(initialState: true)

    init(provider: PacketTunnelProvider) {
        self.provider = provider
    }

    var isActive: Bool {
        get { activeLock.withLock { $0 } }
        set { activeLock.withLock { $0 = newValue } }
    }
}

private func tamizdatOnPacketOut(
    _ ctx: UnsafeMutableRawPointer?,
    _ data: UnsafePointer<UInt8>?,
    _ len: Int,
    _ ipVersion: UInt8
) {
    guard let ctx, let data, len > 0 else { return }
    let box = Unmanaged<CallbackContext>.fromOpaque(ctx).takeUnretainedValue()
    guard box.isActive, let provider = box.provider else { return }
    // Copy immediately — `data` is borrowed only for the duration of this call.
    let packet = Data(bytes: data, count: len)
    let proto: NSNumber = (ipVersion == 6) ? NSNumber(value: AF_INET6) : NSNumber(value: AF_INET)
    provider.emitCallbackPacket(packet, protocolNumber: proto)
}

private func tamizdatOnNotification(
    _ ctx: UnsafeMutableRawPointer?,
    _ json: UnsafePointer<CChar>?
) {
    guard let json else { return }
    if let ctx {
        let box = Unmanaged<CallbackContext>.fromOpaque(ctx).takeUnretainedValue()
        guard box.isActive else { return }
    }
    let jsonStr = String(cString: json)
    NotificationBridge.shared.handleNotificationJSON(jsonStr)
}

private func tamizdatOnRewireRequested(_ ctx: UnsafeMutableRawPointer?) {
    guard let ctx else { return }
    let box = Unmanaged<CallbackContext>.fromOpaque(ctx).takeUnretainedValue()
    guard box.isActive, let provider = box.provider else { return }
    DispatchQueue.global(qos: .userInitiated).async { [weak provider] in
        provider?.handleRustAutoRewireRequest()
    }
}

/// Rust-powered PacketTunnelProvider using `TamizdatCore.xcframework`.
///
/// Runs the entire tunnel data plane (`smoltcp` L3->L4 netstack + low-memory
/// HTTP/2 & VKS upstream client + background ping prober) in-process on a
/// bounded 2-thread tokio runtime with zero GC pause/sawtooth:
///
///   1. Installs `NEPacketTunnelNetworkSettings` (198.18.0.1/24, MTU 1280,
///      excluded routes for upstream server + loopback + whitelist probes,
///      catch-all tunnel DNS 1.0.0.1 / 8.8.4.4 with `matchDomainsNoSearch=true`).
///   2. Extracts the kernel `utun` fd via KVO (`socket.fileDescriptor`) with
///      `AF_SYSTEM` fd-scan fallback, handing `utun_fd >= 0` directly to
///      `tamizdat_ios_start_tunnel` (zero-copy `DarwinUtunDevice`, Rust does
///      not close Swift's fd).
///   3. If KVO + scan both fail to resolve an fd, automatically falls back to
///      `utun_fd = -1` + `NEPacketTunnelFlow.readPackets`/`writePackets`
///      bridged via `tamizdat_ios_inject_packet` / `callbacks.on_packet_out`.
final class PacketTunnelProvider: NEPacketTunnelProvider {

    private struct MemoryPressureState {
        var lastNuclearCloseAt = Date.distantPast
        var didDumpDiagnostics = false
    }

    private let log = Logger(subsystem: "com.anarki.samizdat-test.tunnel", category: "extension")
    private let runningState = OSAllocatedUnfairLock<Bool>(initialState: false)
    private var isRunning: Bool {
        get { runningState.withLock { $0 } }
        set { runningState.withLock { $0 = newValue } }
    }

    private static let appGroupID = "group.com.anarki.samizdat-test"
    private static let logFileName = "extension-log.txt"
    private static let tunnelMTU: UInt32 = 1280
    private static let tunnelIPv4 = "198.18.0.1"
    private static let tunnelPrefix: Int = 24

    private var swiftHeartbeatTimer: DispatchSourceTimer?
    // Emit heartbeat log line only every 5 ticks (~150 s at 30 s cadence)
    // to keep disk writes minimal. Pressure events are logged immediately.
    private var hbTick: Int = 0
    private var swiftLogHandle: FileHandle?
    private var memPressureSrc: DispatchSourceMemoryPressure?
    private let memoryPressureState = OSAllocatedUnfairLock<MemoryPressureState>(initialState: .init())
    private static let memoryPressureCooldown: TimeInterval = 60

    // Callback context retained for the full lifetime of the Rust tunnel.
    private let callbackCtxLock = NSLock()
    private var callbackCtxPtr: UnsafeMutableRawPointer?
    private let packetWriteQueue = DispatchQueue(label: "com.anarki.samizdat-test.pktwrite", qos: .userInitiated)
    private let callbackModeFlag = OSAllocatedUnfairLock<Bool>(initialState: false)
    private var usingCallbackFlow: Bool {
        get { callbackModeFlag.withLock { $0 } }
        set { callbackModeFlag.withLock { $0 = newValue } }
    }

    // Auto-reconnect on network change (Wi-Fi <-> cellular flip).
    // NWPathMonitor is permanently invalid after cancel(), so recreate it
    // on every startPathMonitor.
    private let pathMonitorLock = NSLock()
    private var _pathMonitor: NWPathMonitor?
    private var pathMonitor: NWPathMonitor? {
        get {
            pathMonitorLock.lock()
            defer { pathMonitorLock.unlock() }
            return _pathMonitor
        }
        set {
            pathMonitorLock.lock()
            _pathMonitor = newValue
            pathMonitorLock.unlock()
        }
    }
    private let pathMonitorQueue = DispatchQueue(label: "com.anarki.samizdat-test.path", qos: .utility)
    private var lastReconnectAt = Date.distantPast
    private struct PathState {
        var interfaceID: String? = nil
        var detectorSummary: String? = nil
        var satisfied: Bool = true
    }
    private let pathStateLock = OSAllocatedUnfairLock<PathState>(initialState: .init())
    private var lastPathInterfaceID: String? {
        get { pathStateLock.withLock { $0.interfaceID } }
        set { pathStateLock.withLock { $0.interfaceID = newValue } }
    }
    private var lastDetectorPathSummary: String? {
        get { pathStateLock.withLock { $0.detectorSummary } }
        set { pathStateLock.withLock { $0.detectorSummary = newValue } }
    }
    private var lastPathSatisfied: Bool {
        get { pathStateLock.withLock { $0.satisfied } }
        set { pathStateLock.withLock { $0.satisfied = newValue } }
    }

    // Timestamp when startTunnel completed. Surfaced as `uptimeSec` in status RPC.
    private let tunnelStartedAtLock = OSAllocatedUnfairLock<Date?>(initialState: nil)
    private var tunnelStartedAt: Date? {
        get { tunnelStartedAtLock.withLock { $0 } }
        set { tunnelStartedAtLock.withLock { $0 = newValue } }
    }

    // 1 while rewireUpstream is mid-flight so the main-app shield flips to
    // amber "Reconnecting..." immediately.
    private let rewiringFlag = OSAllocatedUnfairLock<Bool>(initialState: false)
    private var isRewiring: Bool {
        get { rewiringFlag.withLock { $0 } }
        set { rewiringFlag.withLock { $0 = newValue } }
    }

    // Dual-endpoint storage guarded behind one unfair lock.
    private struct BlobState {
        var combined: String = ""
        var primary: String = ""
        var backup: String? = nil
        var serverIP: String? = nil
    }
    private let blobLock = OSAllocatedUnfairLock<BlobState>(initialState: .init())
    private var combinedConfigBlob: String {
        get { blobLock.withLock { $0.combined } }
        set { blobLock.withLock { $0.combined = newValue } }
    }
    private var primaryBlob: String {
        get { blobLock.withLock { $0.primary } }
        set { blobLock.withLock { $0.primary = newValue } }
    }
    private var backupBlob: String? {
        get { blobLock.withLock { $0.backup } }
        set { blobLock.withLock { $0.backup = newValue } }
    }
    private var currentServerIP: String? {
        get { blobLock.withLock { $0.serverIP } }
        set { blobLock.withLock { $0.serverIP = newValue } }
    }

    /// The carrier the effective endpoint rides. Whitelist rides VKS rooms;
    /// Main always rides H2.
    private enum EffectiveUpstream: String {
        case h2
        case vks
    }

    private struct UpstreamPolicy {
        let endpointMode: EndpointMode
        let effectiveEndpoint: EndpointMode
        let upstream: EffectiveUpstream

        var usesVKS: Bool { upstream == .vks }
    }

    private let rewireQueue = DispatchQueue(label: "com.anarki.samizdat-test.rewire", qos: .userInitiated)
    private let rewireGenerationLock = OSAllocatedUnfairLock<Int>(initialState: 0)
    private var rewireGeneration: Int {
        get { rewireGenerationLock.withLock { $0 } }
        set { rewireGenerationLock.withLock { $0 = newValue } }
    }

    // Periodic out-of-tunnel cascade probe that flips between primary/backup.
    private let detectorLock = NSLock()
    private var _whitelistDetector: WhitelistDetector?
    private var whitelistDetector: WhitelistDetector? {
        get {
            detectorLock.lock()
            defer { detectorLock.unlock() }
            return _whitelistDetector
        }
        set {
            detectorLock.lock()
            _whitelistDetector = newValue
            detectorLock.unlock()
        }
    }

    // Heartbeat pps delta bookkeeping from TamizdatCore stats counters.
    private var lastTxPkts: Int64 = 0
    private var lastRxPkts: Int64 = 0

    // MARK: – Tunnel Lifecycle

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        openLogSink()
        attachRustLogSink()
        let coreVersion = Self.takeCString(tamizdat_ios_version())
        appendExtLog("info: PacketTunnelProvider startTunnel (TamizdatCore Rust \(coreVersion))")

        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let configBlob = proto.providerConfiguration?["configBlob"] as? String else {
            appendExtLog("error: missing configBlob in providerConfiguration")
            completionHandler(makeError("missing samizdat config"))
            return
        }
        let serverIP = proto.providerConfiguration?["serverIP"] as? String
        currentServerIP = serverIP

        let split = SamizdatURLCodec.split(configBlob)
        self.combinedConfigBlob = configBlob
        self.primaryBlob = split.primary
        self.backupBlob = split.backup
        let mode = EndpointModeStore.current
        let activeBlob = Self.pick(mode: mode, primary: split.primary, backup: split.backup)
        let policy = self.upstreamPolicy(mode: mode, backup: split.backup)
        appendExtLog("info: endpoint mode = \(mode.rawValue) effective=\(policy.effectiveEndpoint.rawValue) upstream=\(policy.upstream.rawValue) (backup configured: \(split.backup != nil))")
        if mode == .backup && !VKSPreferences.isConfigured(profileBlob: configBlob) {
            appendExtLog("warn: whitelist mode selected but VKS is not configured — no shortid in the profile link or Settings; traffic cannot flow until an identity is available")
        }

        let settings = makeNetworkSettings(serverIP: serverIP)
        appendExtLog("info: applying packet tunnel network settings")
        setTunnelNetworkSettings(settings) { error in
            // Strong self: NE requires completionHandler on every path.
            if let error {
                self.appendExtLog("error: setTunnelNetworkSettings: \(error.localizedDescription)")
                completionHandler(error)
                return
            }
            self.startRustTunnel(
                activeBlob: activeBlob,
                policy: policy,
                completionHandler: completionHandler
            )
        }
    }

    private func startRustTunnel(
        activeBlob: String,
        policy: UpstreamPolicy,
        completionHandler: @escaping (Error?) -> Void
    ) {
        // Ensure any leftover instance from a hot-restart is cleanly stopped.
        tamizdat_ios_stop_tunnel()
        releaseCallbackContext()

        // Prefer direct utun fd handoff via KVO (zero Swift packet bridge);
        // try AF_SYSTEM fd-scan second; if neither yields an fd, fall back to
        // CallbackTunDevice (`utun_fd = -1`) over NEPacketTunnelFlow.
        let kvoFD = (self.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32) ?? -1
        let scanFD = Self.findTunnelFileDescriptor(log: { line in self.appendExtLog(line) }) ?? -1
        appendExtLog("info: utun fd kvo=\(kvoFD) scan=\(scanFD)")

        let selectedFD: Int32
        let callbackMode: Bool
        if kvoFD >= 0 {
            selectedFD = kvoFD
            callbackMode = false
        } else if scanFD >= 0 {
            appendExtLog("warn: KVO fd unavailable, falling back to AF_SYSTEM fd scan")
            selectedFD = scanFD
            callbackMode = false
        } else {
            appendExtLog("warn: utun fd unavailable (KVO + scan both failed); falling back to NEPacketTunnelFlow callback mode")
            selectedFD = -1
            callbackMode = true
        }
        appendExtLog("info: starting TamizdatCore tunnel fd=\(selectedFD) callbackMode=\(callbackMode)")

        let configJSON = buildCoreConfigJSON(configBlob: activeBlob, policy: policy)
        let ctxPtr = installCallbackContext()
        var callbacks = TamizdatCallbacks(
            ctx: ctxPtr,
            on_packet_out: nil,
            on_notification: tamizdatOnNotification,
            on_rewire_requested: tamizdatOnRewireRequested
        )
        if callbackMode {
            callbacks.on_packet_out = tamizdatOnPacketOut
        }

        let rc: Int32 = configJSON.withCString { cjson in
            withUnsafePointer(to: &callbacks) { cbPtr in
                tamizdat_ios_start_tunnel(selectedFD, Self.tunnelMTU, cjson, cbPtr)
            }
        }
        guard rc == 0 else {
            let errMsg = Self.takeCString(tamizdat_ios_last_error())
            let detail = errMsg.isEmpty ? "tamizdat_ios_start_tunnel returned rc=\(rc)" : errMsg
            appendExtLog("error: TamizdatCore start failed: \(detail)")
            tamizdat_ios_stop_tunnel()
            releaseCallbackContext()
            completionHandler(makeError(detail))
            return
        }

        let vksProfileBlob = combinedConfigBlob.isEmpty ? activeBlob : combinedConfigBlob
        if policy.usesVKS && VKSPreferences.isConfigured(profileBlob: vksProfileBlob) {
            appendExtLog("info: [vks] NATIVE Telemost upstream configured in Rust core (specs=\(VKSPreferences.telemostSpecs(profileBlob: vksProfileBlob)))")
            ExtLog.info("[vks] NATIVE Telemost upstream configured in Rust core")
        } else {
            let vksReason = policy.usesVKS ? "Telemost not configured (missing shortid or wake zone/rooms)" : "endpoint is not whitelist"
            appendExtLog("info: [vks] chain inactive (\(vksReason))")
            ExtLog.info("[vks] chain inactive (\(vksReason))")
        }

        usingCallbackFlow = callbackMode
        isRunning = true
        tunnelStartedAt = Date()
        lastTxPkts = 0
        lastRxPkts = 0

        if callbackMode {
            startPacketFlowReadLoop()
        }

        startSwiftHeartbeat()
        startBurstProtection()
        startPathMonitor()
        startWhitelistDetectorIfNeeded()

        appendExtLog("info: TamizdatCore tunnel active")
        completionHandler(nil)
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        log.info("stopTunnel reason=\(reason.rawValue, privacy: .public)")
        isRunning = false
        usingCallbackFlow = false
        tunnelStartedAt = nil
        isRewiring = false
        appendExtLog("info: PacketTunnelProvider stopTunnel reason=\(reason.rawValue)")

        // Invalidate any queued rewire so it bails out cleanly.
        _ = nextRewireGeneration()
        whitelistDetector?.stop()
        whitelistDetector = nil
        // Keep WhitelistStatusStore intact across disconnects (main-app
        // WhitelistMonitor resumes on disconnect and refreshes status).
        pathMonitor?.cancel()
        pathMonitor = nil
        lastPathInterfaceID = nil
        lastDetectorPathSummary = nil

        swiftHeartbeatTimer?.cancel()
        swiftHeartbeatTimer = nil
        stopBurstProtection()

        // Mark callback context inactive before stopping Rust so any in-flight
        // callback returns immediately, then stop Rust and drain all tokio tasks
        // BEFORE releasing the retained CallbackContext pointer.
        deactivateCallbackContext()
        tamizdat_ios_stop_tunnel()
        releaseCallbackContext()

        // Close on logQueue: drain queued log writes before closing handle.
        logQueue.sync {
            try? swiftLogHandle?.close()
            swiftLogHandle = nil
        }
        completionHandler()
    }

    // MARK: – NEPacketTunnelFlow fallback (utun_fd == -1)

    private func startPacketFlowReadLoop() {
        guard isRunning, usingCallbackFlow else { return }
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.isRunning, self.usingCallbackFlow else { return }
            for packet in packets where !packet.isEmpty {
                packet.withUnsafeBytes { rawBuf in
                    guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return }
                    _ = tamizdat_ios_inject_packet(base, packet.count)
                }
            }
            self.startPacketFlowReadLoop()
        }
    }

    fileprivate func emitCallbackPacket(_ packet: Data, protocolNumber: NSNumber) {
        guard isRunning, usingCallbackFlow else { return }
        packetWriteQueue.async { [weak self] in
            guard let self, self.isRunning, self.usingCallbackFlow else { return }
            self.packetFlow.writePackets([packet], withProtocols: [protocolNumber])
        }
    }

    // MARK: – Auto-rewire callback & network path monitor

    fileprivate func handleRustAutoRewireRequest() {
        guard isRunning else { return }
        if shouldSuppressPingRewireForWhitelistCarrier() {
            return
        }
        appendExtLog("info: auto-rewire fired by Rust ping prober (consecutive fails)")
        rewireUpstream()
    }

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        pathMonitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            self?.onPathUpdate(path)
        }
        monitor.start(queue: pathMonitorQueue)
        appendExtLog("info: path monitor started")
    }

    private func onPathUpdate(_ path: Network.NWPath) {
        let satisfied = (path.status == .satisfied)
        let kind = describePath(path)
        let detectorPath = WhitelistProbeEngine.pathSelection(path)
        lastDetectorPathSummary = detectorPath.summary
        whitelistDetector?.notePathChange(
            satisfied: satisfied,
            fingerprint: detectorPath.summary
        )
        lastPathSatisfied = satisfied

        let prev = lastPathInterfaceID
        lastPathInterfaceID = kind

        if prev == nil {
            appendExtLog("info: path baseline = \(kind)")
            return
        }
        if prev == kind {
            return
        }
        if !satisfied {
            appendExtLog("info: path change \(prev ?? "?") → \(kind) — unsatisfied, deferring rewire to next satisfied path")
            return
        }
        lastReconnectAt = Date()

        appendExtLog("info: path change \(prev ?? "?") → \(kind) — rewiring upstream + force-closing stale flows")
        rewireUpstream()
    }

    private func describePath(_ path: Network.NWPath) -> String {
        if path.status != Network.NWPath.Status.satisfied {
            return "unsatisfied"
        }
        let activeType: NWInterface.InterfaceType?
        let typeName: String
        if path.usesInterfaceType(.wifi) {
            activeType = .wifi
            typeName = "wifi"
        } else if path.usesInterfaceType(.cellular) {
            activeType = .cellular
            typeName = "cellular"
        } else if path.usesInterfaceType(.wiredEthernet) {
            activeType = .wiredEthernet
            typeName = "wired"
        } else if path.usesInterfaceType(.loopback) {
            activeType = .loopback
            typeName = "loopback"
        } else {
            activeType = nil
            typeName = "other"
        }
        let names = path.availableInterfaces.compactMap { iface -> String? in
            guard !iface.name.hasPrefix("utun") else { return nil }
            if let activeType, iface.type != activeType { return nil }
            return iface.name
        }
        .sorted()
        .joined(separator: ",")
        return "\(typeName)[\(names)]"
    }

    private func shouldSuppressPingRewireForWhitelistCarrier() -> Bool {
        let policy = self.upstreamPolicy(mode: EndpointModeStore.current, backup: backupBlob)
        if policy.upstream != .h2 {
            appendExtLog("info: auto-rewire ignored — whitelist carrier owns upstream; preserving live flows")
            return true
        }
        return false
    }

    /// Rebuilds the Rust upstream client (H2 and/or VKS) and closes stale flows
    /// over the current default route without tearing down the TUN device.
    private func rewireUpstream() {
        let generation = nextRewireGeneration()
        isRewiring = true
        appendExtLog("info: rewire gen=\(generation) queued")

        rewireQueue.async { [weak self] in
            guard let self else { return }
            guard self.isRunning, self.rewireGeneration == generation else {
                self.appendExtLog("info: rewire gen=\(generation) skipped — superseded before start")
                self.finishRewireGeneration(generation)
                return
            }
            let mode = EndpointModeStore.current
            let policy = self.upstreamPolicy(mode: mode, backup: self.backupBlob)
            let blob = Self.pick(mode: mode, primary: self.primaryBlob, backup: self.backupBlob)
            guard !blob.isEmpty else {
                self.appendExtLog("warn: rewire gen=\(generation) skipped — empty config blob")
                self.finishRewireGeneration(generation)
                return
            }

            let vksProfileBlob = self.combinedConfigBlob.isEmpty ? blob : self.combinedConfigBlob
            self.appendExtLog("info: rewire gen=\(generation) start mode=\(mode.rawValue) effective=\(policy.effectiveEndpoint.rawValue) upstream=\(policy.upstream.rawValue)")
            if mode == .backup && !VKSPreferences.isConfigured(profileBlob: vksProfileBlob) {
                self.appendExtLog("warn: rewire gen=\(generation) whitelist mode without a VKS key — the dial path cannot start until a shortid is saved")
            }

            let vksActive = policy.usesVKS && VKSPreferences.isConfigured(profileBlob: vksProfileBlob)
            if !vksActive {
                // Stop any prior VKS room transport BEFORE publishing the new H2
                // upstream so `stop_vks()` never closes freshly opened H2 flows.
                _ = Self.takeCString(tamizdat_ios_stop_vks())
                self.appendExtLog("info: [vks] rewire — carrier is not VKS or has no shortid; room transport stopped")
            }

            let configJSON = self.buildCoreConfigJSON(configBlob: blob, policy: policy)
            let rc = configJSON.withCString { tamizdat_ios_rewire($0) }
            if rc != 0 {
                let err = Self.takeCString(tamizdat_ios_last_error())
                self.appendExtLog("warn: rewire gen=\(generation) tamizdat_ios_rewire rc=\(rc): \(err)")
            } else {
                self.appendExtLog("info: rewire gen=\(generation) ok — Rust upstream client rebuilt (stale flows closed once by core)")
                if vksActive {
                    // `tamizdat_ios_rewire` already armed native VKS from `configJSON.vks`.
                    self.appendExtLog("info: [vks] rewire armed native room transport via configJSON")
                }
            }

            self.finishRewireGeneration(generation)
        }
    }

    private func nextRewireGeneration() -> Int {
        rewireGenerationLock.withLock {
            $0 += 1
            return $0
        }
    }

    private func finishRewireGeneration(_ generation: Int) {
        if rewireGeneration == generation {
            isRewiring = false
        }
    }

    // MARK: – Endpoint & Policy Helpers

    private func whitelistTargetConfigured(backup: String?) -> Bool {
        VKSPreferences.isConfigured(profileBlob: combinedConfigBlob)
    }

    private func effectiveEndpoint(mode: EndpointMode, backup: String?) -> EndpointMode {
        let hasWhitelistTarget = whitelistTargetConfigured(backup: backup)
        switch mode {
        case .primary:
            return .primary
        case .backup:
            return .backup
        case .auto:
            guard hasWhitelistTarget else { return .primary }
            return WhitelistStatusStore.trustedAutoEndpoint
        }
    }

    private func upstreamPolicy(mode: EndpointMode, backup: String?) -> UpstreamPolicy {
        let effective = effectiveEndpoint(mode: mode, backup: backup)
        let upstream: EffectiveUpstream = (effective == .backup) ? .vks : .h2
        return UpstreamPolicy(endpointMode: mode, effectiveEndpoint: effective, upstream: upstream)
    }

    private static func upstreamModeRaw(_ policy: UpstreamPolicy) -> String {
        switch policy.upstream {
        case .vks: return "vks"
        case .h2:  return "main"
        }
    }

    private static func pick(mode: EndpointMode, primary: String, backup: String?) -> String {
        switch mode {
        case .primary:
            return primary
        case .backup:
            return backup ?? primary
        case .auto:
            return WhitelistStatusStore.trustedAutoEndpoint == .backup
                ? (backup ?? primary)
                : primary
        }
    }

    private func buildCoreConfigJSON(configBlob: String, policy: UpstreamPolicy) -> String {
        var root: [String: Any] = [
            "config_url": configBlob,
            "upstream_mode": Self.upstreamModeRaw(policy),
            "pool_variant": "v1",
            "ping_url": PingURLPreferences.url,
            "tun_ip": Self.tunnelIPv4,
            "tun_prefix": Self.tunnelPrefix,
            "fingerprint": "ios",
        ]
        let vksProfileBlob = combinedConfigBlob.isEmpty ? configBlob : combinedConfigBlob
        if policy.usesVKS && VKSPreferences.isConfigured(profileBlob: vksProfileBlob) {
            root["vks"] = [
                "mode": "native",
                "specs": VKSPreferences.telemostSpecs(profileBlob: vksProfileBlob),
                "short_id_hex": VKSPreferences.beaconShortIDHex(profileBlob: vksProfileBlob),
                "wake_dns": VKSPreferences.wakeDNS(profileBlob: vksProfileBlob),
                "wake_zone": VKSPreferences.wakeZone(profileBlob: vksProfileBlob),
            ]
        }
        guard let data = try? JSONSerialization.data(withJSONObject: root),
              let json = String(data: data, encoding: .utf8) else {
            return configBlob
        }
        return json
    }

    private static func startVKSNative(profileBlob: String) -> String {
        let specs = VKSPreferences.telemostSpecs(profileBlob: profileBlob)
        let shortID = VKSPreferences.beaconShortIDHex(profileBlob: profileBlob)
        let wakeDNS = VKSPreferences.wakeDNS(profileBlob: profileBlob)
        let wakeZone = VKSPreferences.wakeZone(profileBlob: profileBlob)
        return specs.withCString { cSpecs in
            shortID.withCString { cSid in
                wakeDNS.withCString { cDns in
                    wakeZone.withCString { cZone in
                        takeCString(tamizdat_ios_start_vks_native(cSpecs, cSid, cDns, cZone))
                    }
                }
            }
        }
    }

    // MARK: – WhitelistDetector lifecycle

    private func startWhitelistDetectorIfNeeded() {
        let mode = EndpointModeStore.current
        let hasWhitelistTarget = whitelistTargetConfigured(backup: backupBlob)
        appendExtLog("info: detector lifecycle check: mode=\(mode.rawValue) hasBackup=\(backupBlob != nil) hasWhitelistTarget=\(hasWhitelistTarget) running=\(whitelistDetector != nil)")
        guard mode == .auto else {
            if whitelistDetector != nil {
                appendExtLog("info: detector stopping (mode is \(mode.rawValue), not auto)")
                whitelistDetector?.stop()
                whitelistDetector = nil
            }
            WhitelistStatusStore.current = .unknown
            return
        }
        guard hasWhitelistTarget else {
            appendExtLog("warn: detector NOT started — auto mode requested but no whitelist target configured (save a profile with a shortid or set it in Settings → Дополнительно)")
            if whitelistDetector != nil {
                whitelistDetector?.stop()
                whitelistDetector = nil
            }
            WhitelistStatusStore.current = .error
            return
        }
        if whitelistDetector != nil {
            appendExtLog("info: detector already running")
            return
        }
        let detector = WhitelistDetector(
            log: { [weak self] line in self?.appendExtLog(line) },
            switchEndpoint: { [weak self] target in
                guard let self else { return }
                self.appendExtLog("info: detector requested switch → \(target.rawValue)")
                self.rewireUpstream()
            },
            pathProvider: { [weak self] in self?.pathMonitor?.currentPath }
        )
        if let summary = lastDetectorPathSummary {
            detector.notePathChange(
                satisfied: lastPathSatisfied,
                fingerprint: summary
            )
        }
        whitelistDetector = detector
        detector.start()
    }

    // MARK: – App <-> Extension IPC

    override func handleAppMessage(_ messageData: Data,
                                   completionHandler: ((Data?) -> Void)?) {
        let cmd = String(data: messageData, encoding: .utf8) ?? "ping"

        if cmd.hasPrefix("setConfigBlob\n") {
            let rest = String(cmd.dropFirst("setConfigBlob\n".count))
            let parts = rest.components(separatedBy: "\n")
            let ipRaw = parts.first ?? ""
            let blob = parts.dropFirst().joined(separator: "\n")
            let newIP: String? = (ipRaw.isEmpty || ipRaw == "-") ? nil : ipRaw
            let split = SamizdatURLCodec.split(blob)
            combinedConfigBlob = blob
            primaryBlob = split.primary
            backupBlob = split.backup
            appendExtLog("info: app pushed new active config (primary=\(split.primary.count) chars, serverIP=\(newIP ?? "nil"))")
            if let newIP, newIP != currentServerIP {
                currentServerIP = newIP
                setTunnelNetworkSettings(makeNetworkSettings(serverIP: newIP)) { [weak self] error in
                    if let error {
                        self?.appendExtLog("warn: setConfigBlob network settings: \(error.localizedDescription)")
                    } else {
                        self?.appendExtLog("info: setConfigBlob network settings re-applied for \(newIP)")
                    }
                    self?.rewireUpstream()
                    completionHandler?("configApplied".data(using: .utf8))
                }
                return
            }
            rewireUpstream()
            completionHandler?("configApplied".data(using: .utf8))
            return
        }

        if cmd.hasPrefix("uploadCreds\n") {
            let rest = cmd.dropFirst("uploadCreds\n".count)
            let parts = rest.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else {
                completionHandler?("error: bad request".data(using: .utf8))
                return
            }
            let provider = String(parts[0])
            let cookies = String(parts[1])
            appendExtLog("info: [vks] credentials upload requested provider=\(provider) bytes=\(cookies.utf8.count)")
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                let err = provider.withCString { cProv in
                    cookies.withCString { cCookies in
                        Self.takeCString(tamizdat_ios_upload_vks_creds(cProv, cCookies))
                    }
                }
                if err.isEmpty {
                    self?.appendExtLog("info: [vks] credentials upload \(provider): accepted")
                    completionHandler?("ok".data(using: .utf8))
                } else {
                    self?.appendExtLog("warn: [vks] credentials upload \(provider) failed: \(err)")
                    completionHandler?("error: \(err)".data(using: .utf8))
                }
            }
            return
        }

        switch cmd {
        case "ping":
            completionHandler?("pong".data(using: .utf8))

        case "switchEndpoint":
            let mode = EndpointModeStore.current
            appendExtLog("info: app requested endpoint switch → \(mode.rawValue)")
            startWhitelistDetectorIfNeeded()
            rewireUpstream()
            completionHandler?("switched:\(mode.rawValue)".data(using: .utf8))

        case "refreshPingURL":
            let url = PingURLPreferences.url
            appendExtLog("info: app requested ping URL refresh → \(url)")
            url.withCString { tamizdat_ios_set_ping_url($0) }
            completionHandler?("pingURLRefreshed".data(using: .utf8))

        case "refreshWhitelistProbes":
            appendExtLog("info: app requested whitelist probes refresh → foreign=\(WhitelistProbePreferences.testHost) domestic=\(WhitelistProbePreferences.whitelistHost)")
            whitelistDetector?.applyConfig()
            completionHandler?("whitelistProbesRefreshed".data(using: .utf8))

        case "refreshVKSLadder":
            let policy = self.upstreamPolicy(mode: EndpointModeStore.current, backup: backupBlob)
            let vksProfileBlob = combinedConfigBlob.isEmpty
                ? Self.pick(mode: EndpointModeStore.current, primary: primaryBlob, backup: backupBlob)
                : combinedConfigBlob
            appendExtLog("info: app requested Telemost VKS refresh → effective=\(policy.effectiveEndpoint.rawValue) specs=\(VKSPreferences.telemostSpecs(profileBlob: vksProfileBlob))")
            if policy.usesVKS && VKSPreferences.isConfigured(profileBlob: vksProfileBlob) {
                let vksStatus = Self.startVKSNative(profileBlob: vksProfileBlob)
                appendExtLog("info: [vks] Telemost refresh re-armed: \(vksStatus)")
            } else {
                _ = Self.takeCString(tamizdat_ios_stop_vks())
                appendExtLog("info: [vks] Telemost refresh — carrier inactive, room transport stopped")
            }
            completionHandler?("vksLadderRefreshed".data(using: .utf8))

        case "status":
            tamizdat_ios_note_foreground_poll()
            let stats = Self.fetchCoreStats()
            let coreRunning = Self.boolValue(stats, "running") ?? self.isRunning
            let rawShape = Self.stringValue(stats, "realShape")
            let realShape: String = coreRunning ? (rawShape.isEmpty ? "ShapeFull" : rawShape) : ""
            let uptime: Int64
            if let started = self.tunnelStartedAt {
                uptime = Int64(Date().timeIntervalSince(started))
            } else {
                uptime = Self.int64Value(stats, "uptimeSec")
            }
            let mode = EndpointModeStore.current
            let policy = self.upstreamPolicy(mode: mode, backup: backupBlob)
            let vksRunning = (Self.boolValue(stats, "vksRunning") ?? false)
                || (Self.boolValue(stats, "vksNativeRunning") ?? false)
            let actualUpstream = vksRunning ? "vks" : "h2"
            let loginRequired = Self.stringValue(stats, "loginRequired")
            let payload: [String: Any] = [
                "realShape":        realShape,
                "lockedFlows":      Self.intValue(stats, "lockedFlows"),
                "liteAlive":        Self.intValue(stats, "liteAlive"),
                "rttLiteMs":        Self.intValue(stats, "rttLiteMs", default: -1),
                "rttBulkMs":        Self.intValue(stats, "rttBulkMs", default: -1),
                "pingMs":           Self.intValue(stats, "pingMs", default: -1),
                "pingOK":           Self.boolValue(stats, "pingOK") ?? false,
                "pingFailed":       Self.boolValue(stats, "pingFailed") ?? false,
                "pingURL":          Self.stringValue(stats, "pingURL"),
                "rxBytes":          Self.int64Value(stats, "rxBytes"),
                "txBytes":          Self.int64Value(stats, "txBytes"),
                "uptimeSec":        uptime,
                "isRewiring":       self.isRewiring ? 1 : 0,
                "rewireGeneration": self.rewireGeneration,
                "endpointMode":     mode.rawValue,
                "effectiveEndpoint": policy.effectiveEndpoint.rawValue,
                "desiredUpstream":  policy.upstream.rawValue,
                "upstreamKind":     actualUpstream,
                "vksRunning":       vksRunning ? 1 : 0,
                "loginRequired":    loginRequired,
            ]
            let json = (try? JSONSerialization.data(withJSONObject: payload)) ?? Data()
            completionHandler?(json)

        default:
            completionHandler?(Data())
        }
    }

    // MARK: – utun fd discovery

    /// Enumerates open file descriptors and returns the highest-numbered
    /// `com.apple.net.utun_control` fd as a diagnostic fallback when KVO
    /// `socket.fileDescriptor` returns nil.
    private static func findTunnelFileDescriptor(log: (String) -> Void) -> Int32? {
        var ctlInfo = ctl_info()
        withUnsafeMutablePointer(to: &ctlInfo.ctl_name) {
            $0.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: $0.pointee)) {
                _ = strcpy($0, "com.apple.net.utun_control")
            }
        }
        var best: Int32 = -1
        var found: [String] = []
        for fd: Int32 in 0...1024 {
            var addr = sockaddr_ctl()
            var ret: Int32 = -1
            var len = socklen_t(MemoryLayout.size(ofValue: addr))
            withUnsafeMutablePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    ret = getpeername(fd, $0, &len)
                }
            }
            if ret != 0 || addr.sc_family != AF_SYSTEM {
                continue
            }
            if ctlInfo.ctl_id == 0 {
                ret = ioctl(fd, CTLIOCGINFO, &ctlInfo)
                if ret != 0 {
                    continue
                }
            }
            if addr.sc_id == ctlInfo.ctl_id {
                let unit = Int(addr.sc_unit) - 1
                found.append("fd=\(fd)→utun\(unit)")
                if fd > best {
                    best = fd
                }
            }
        }
        log("info: utun candidates: [\(found.joined(separator: ", "))]")
        return best >= 0 ? best : nil
    }

    private static func resolveProbeTargetIPv4(_ target: String, log: (String) -> Void) -> [String] {
        let trimmed = target.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return [] }
        var v4 = in_addr()
        if inet_pton(AF_INET, trimmed, &v4) == 1 {
            return [trimmed]
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, trimmed, &v6) == 1 {
            log("info: probe target \(trimmed) is IPv6 literal — skipping v4 exclusion")
            return []
        }

        let lock = NSLock()
        let sem = DispatchSemaphore(value: 0)
        var found: [String] = []
        var didSignal = false
        func signalOnce() {
            lock.lock()
            defer { lock.unlock() }
            if didSignal { return }
            didSignal = true
            sem.signal()
        }

        DispatchQueue.global(qos: .utility).async {
            var hints = addrinfo()
            hints.ai_family = AF_INET
            hints.ai_socktype = SOCK_STREAM
            var res: UnsafeMutablePointer<addrinfo>?
            defer { if let res = res { freeaddrinfo(res) } }
            guard getaddrinfo(trimmed, nil, &hints, &res) == 0 else {
                signalOnce()
                return
            }
            var localFound: [String] = []
            var seen = Set<String>()
            var cursor = res
            while let item = cursor {
                if item.pointee.ai_family == AF_INET, let raw = item.pointee.ai_addr {
                    var addr = raw.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                        $0.pointee.sin_addr
                    }
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                        let ip = String(cString: buf)
                        if seen.insert(ip).inserted { localFound.append(ip) }
                    }
                }
                cursor = item.pointee.ai_next
            }
            lock.lock()
            found = localFound
            lock.unlock()
            signalOnce()
        }
        _ = sem.wait(timeout: .now() + 2.0)
        lock.lock()
        let snapshot = found
        lock.unlock()
        return snapshot
    }

    // MARK: – Network settings

    private func makeNetworkSettings(serverIP: String?) -> NEPacketTunnelNetworkSettings {
        let remoteAddress = serverIP ?? "127.0.0.1"
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddress)
        settings.mtu = NSNumber(value: Self.tunnelMTU)

        let ipv4 = NEIPv4Settings(addresses: [Self.tunnelIPv4], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        if let serverIP {
            ipv4.excludedRoutes = [NEIPv4Route(destinationAddress: serverIP, subnetMask: "255.255.255.255")]
        }
        var excluded: [NEIPv4Route] = (ipv4.excludedRoutes ?? []) + [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
        ]

        var probeTargets: [String] = []
        probeTargets.append(contentsOf: WhitelistProbePreferences.foreignControlTargets)
        probeTargets.append(contentsOf: WhitelistProbePreferences.domesticAllowlistedTargets)
        probeTargets.append(contentsOf: WhitelistProbeEngine.tlsFallbackExcludedIPs)
        let wakeDNSHost = VKSPreferences.wakeDNSHost(profileBlob: combinedConfigBlob)
        if !wakeDNSHost.isEmpty {
            probeTargets.append(wakeDNSHost)
        }
        var addedProbeIPs = Set<String>()
        for target in probeTargets {
            let ips = Self.resolveProbeTargetIPv4(target, log: appendExtLog)
            if ips.isEmpty {
                appendExtLog("warn: probe target \(target) — could not resolve to IPv4, route skipped")
                continue
            }
            for ip in ips {
                if addedProbeIPs.contains(ip) {
                    appendExtLog("info: probe target \(target) → \(ip) already excluded (deduped)")
                    continue
                }
                addedProbeIPs.insert(ip)
                appendExtLog("info: probe target \(target) → excludedRoute \(ip)/32")
                excluded.append(NEIPv4Route(destinationAddress: ip, subnetMask: "255.255.255.255"))
            }
        }
        ipv4.excludedRoutes = excluded
        settings.ipv4Settings = ipv4
        settings.ipv6Settings = nil

        // Force all DNS queries through the tunnel via secondary anycast IPs
        // (1.0.0.1, 8.8.4.4) distinct from excluded whitelist canary IPs, with
        // matchDomainsNoSearch=true so iOS never leaks FQDNs to the ISP resolver.
        let dns = NEDNSSettings(servers: ["1.0.0.1", "8.8.4.4"])
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns

        return settings
    }

    // MARK: – Logging & Diagnostics (App Group file)

    private func openLogSink() {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupID
        ) else { return }
        let logURL = containerURL.appendingPathComponent(Self.logFileName)
        // Truncate in-place (no .atomic) so the shared inode stays intact across
        // both processes' open Rust log fds.
        try? Data().write(to: logURL)
        if let h = try? FileHandle(forWritingTo: logURL) {
            try? h.seekToEnd()
            logQueue.sync {
                swiftLogHandle = h
            }
        }
    }

    private func attachRustLogSink() {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupID
        ) else { return }
        let logURL = containerURL.appendingPathComponent(Self.logFileName)
        _ = logURL.path.withCString { tamizdat_ios_set_log_file($0) }
    }

    private func startBurstProtection() {
        memoryPressureState.withLock { $0 = MemoryPressureState() }
        let q = DispatchQueue(label: "com.anarki.samizdat-test.burst", qos: .userInitiated)
        let src = DispatchSource.makeMemoryPressureSource(eventMask: [.critical], queue: q)
        src.setEventHandler { [weak self] in
            _ = self?.handleCriticalMemoryPressure(reason: "kernel-critical")
        }
        src.activate()
        self.memPressureSrc = src
    }

    private func handleCriticalMemoryPressure(reason: String) -> Bool {
        let now = Date()
        let decision = memoryPressureState.withLock { state -> (run: Bool, dump: Bool) in
            guard now.timeIntervalSince(state.lastNuclearCloseAt) >= Self.memoryPressureCooldown else {
                return (false, false)
            }
            state.lastNuclearCloseAt = now
            let shouldDump = !state.didDumpDiagnostics
            state.didDumpDiagnostics = true
            return (true, shouldDump)
        }
        guard decision.run else { return false }

        if decision.dump {
            dumpDiagnosticsBeforeNuclear(reason: reason)
        }
        let closed = tamizdat_ios_close_all_flows()
        appendExtLog("warn: memorypressure CRITICAL reason=\(reason) — nuclear close (\(closed) flows); cooldown=60s")
        return true
    }

    private func dumpDiagnosticsBeforeNuclear(reason: String) {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupID
        ) else {
            appendExtLog("warn: diag-dump: appGroup container not available")
            return
        }
        let stamp = Int(Date().timeIntervalSince1970)
        let diagURL = containerURL.appendingPathComponent("diag-\(reason)-\(stamp).json")
        let statsJSON = Self.takeCString(tamizdat_ios_get_stats_json())
        let payload = statsJSON.isEmpty ? "{}" : statsJSON
        do {
            try Data(payload.utf8).write(to: diagURL, options: .atomic)
            appendExtLog("info: diag-dump → \(diagURL.lastPathComponent)")
        } catch {
            appendExtLog("warn: diag-dump failed: \(error.localizedDescription)")
        }
    }

    private func stopBurstProtection() {
        self.memPressureSrc?.cancel()
        self.memPressureSrc = nil
    }

    private func startSwiftHeartbeat() {
        let queue = DispatchQueue(label: "com.anarki.samizdat-test.swift-hb", qos: .userInitiated)
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(30))
        timer.setEventHandler { [weak self] in
            guard let self, self.isRunning else { return }
            let availBytes = os_proc_available_memory()
            let availKB = availBytes / 1024

            var nuclearFired = false
            if availBytes > 0 && availBytes < 8 * 1024 * 1024 {
                nuclearFired = self.handleCriticalMemoryPressure(reason: "avail8mib")
            }

            let stats = Self.fetchCoreStats()
            let rssKB = Self.int64Value(stats, "rssBytes") / 1024
            let tcpFlows = Self.intValue(stats, "activeTcpFlows")
            let udpFlows = Self.intValue(stats, "activeUdpFlows")
            let dnsMs = Self.int64Value(stats, "lastDnsMs")
            let dialMs = Self.int64Value(stats, "lastTcpDialMs")
            let txPkts = Self.int64Value(stats, "txPackets")
            let rxPkts = Self.int64Value(stats, "rxPackets")
            let inboundPPS = txPkts - self.lastTxPkts
            let outboundPPS = rxPkts - self.lastRxPkts
            self.lastTxPkts = txPkts
            self.lastRxPkts = rxPkts

            self.hbTick += 1
            if nuclearFired || (self.hbTick % 5) == 0 {
                let tunKind = self.usingCallbackFlow ? "cb" : "utun"
                self.appendExtLog(String(
                    format: "info: hb tun=%@ avail=%lldKB rust.rss=%lldKB flows=tcp:%d/udp:%d dns=%lldms dial=%lldms pkts.delta in=%lld out=%lld",
                    tunKind,
                    Int64(availKB),
                    rssKB,
                    tcpFlows, udpFlows,
                    dnsMs, dialMs,
                    inboundPPS, outboundPPS
                ))
            }
        }
        timer.resume()
        swiftHeartbeatTimer = timer
    }

    // MARK: – Callback context lifecycle

    private func installCallbackContext() -> UnsafeMutableRawPointer {
        callbackCtxLock.lock()
        defer { callbackCtxLock.unlock() }
        let box = CallbackContext(provider: self)
        let ptr = Unmanaged.passRetained(box).toOpaque()
        callbackCtxPtr = ptr
        return ptr
    }

    private func deactivateCallbackContext() {
        callbackCtxLock.lock()
        let ptr = callbackCtxPtr
        callbackCtxLock.unlock()
        if let ptr {
            Unmanaged<CallbackContext>.fromOpaque(ptr).takeUnretainedValue().isActive = false
        }
    }

    private func releaseCallbackContext() {
        callbackCtxLock.lock()
        let ptr = callbackCtxPtr
        callbackCtxPtr = nil
        callbackCtxLock.unlock()
        if let ptr {
            Unmanaged<CallbackContext>.fromOpaque(ptr).release()
        }
    }

    // MARK: – FFI / JSON helpers

    private static func takeCString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "" }
        defer { tamizdat_ios_free_string(ptr) }
        return String(cString: ptr)
    }

    private static func fetchCoreStats() -> [String: Any] {
        let raw = takeCString(tamizdat_ios_get_stats_json())
        guard let data = raw.data(using: .utf8),
              let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return [:]
        }
        return dict
    }

    private static func stringValue(_ dict: [String: Any], _ key: String) -> String {
        dict[key] as? String ?? ""
    }

    private static func boolValue(_ dict: [String: Any], _ key: String) -> Bool? {
        if let b = dict[key] as? Bool { return b }
        if let n = dict[key] as? NSNumber { return n.boolValue }
        return nil
    }

    private static func intValue(_ dict: [String: Any], _ key: String, default fallback: Int = 0) -> Int {
        if let n = dict[key] as? NSNumber { return n.intValue }
        return fallback
    }

    private static func int64Value(_ dict: [String: Any], _ key: String, default fallback: Int64 = 0) -> Int64 {
        if let n = dict[key] as? NSNumber { return n.int64Value }
        return fallback
    }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss.SSS"
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = .autoupdatingCurrent
        return f
    }()

    private func appendExtLog(_ message: String) {
        let stamp = Self.formatterLock.withLock { _ in
            Self.timeFormatter.string(from: Date())
        }
        let line = "\(stamp) \(message)\n"
        log.info("\(message, privacy: .public)")
        logQueue.async { [weak self] in
            guard let self, let h = self.swiftLogHandle else { return }
            do {
                _ = try h.seekToEnd()
                try h.write(contentsOf: Data(line.utf8))
                try h.synchronize()
            } catch {
                // best-effort
            }
        }
    }
    private let logQueue = DispatchQueue(label: "com.anarki.samizdat-test.extlog", qos: .utility)
    private static let formatterLock = OSAllocatedUnfairLock<Bool>(initialState: false)

    private func makeError(_ message: String) -> NSError {
        NSError(
            domain: "com.anarki.samizdat-test.tunnel",
            code: -1,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
    }
}
