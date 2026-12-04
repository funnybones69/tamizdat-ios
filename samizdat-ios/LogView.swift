import SwiftUI

/// IPA-D22: redesigned Logs screen — filter pills (All / Info / Warn /
/// Error / Crit with count badges), monospaced stream card, sticky
/// bottom action bar.
///
/// The legacy `LogView` took a `bridge` parameter so it could read
/// `bridge.logs`. We now create our own `SamizdatBridge` instance if
/// none is injected, which keeps the call site simpler (Logs can be
/// opened from Settings without a bridge handle).
struct LogView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.themeTokens) private var theme

    /// Optional injected bridge. When nil we spin up our own.
    var injectedBridge: SamizdatBridge? = nil

    @StateObject private var ownBridge = SamizdatBridge()

    private var bridge: SamizdatBridge { injectedBridge ?? ownBridge }

    @State private var visibleLevels: Set<LogLevel> = Set(LogLevel.allCases)
    @State private var autoScroll: Bool = true
    @State private var showClearConfirm: Bool = false
    @State private var copiedFlash: Bool = false
    @State private var critFlash: SendStatus = .idle
    @State private var shareFlash: SendStatus = .idle
    @State private var showShareSheet: Bool = false
    @State private var shareText: String = ""

    // Init form needed by some call sites; the default-init is fine
    // when injectedBridge is nil.
    init(injectedBridge: SamizdatBridge? = nil) {
        self.injectedBridge = injectedBridge
    }

    enum LogLevel: String, CaseIterable, Identifiable {
        case info, warn, error, crit
        var id: String { rawValue }
        var label: String {
            switch self {
            case .info:  return "Инфо"
            case .warn:  return "Вним."
            case .error: return "Ошибки"
            case .crit:  return "Крит"
            }
        }
        func dotColor(theme: ThemeTokens) -> Color {
            switch self {
            case .info:  return theme.blue
            case .warn:  return theme.amber
            case .error: return theme.red
            case .crit:  return theme.red
            }
        }
        func bgColor(theme: ThemeTokens) -> Color {
            switch self {
            case .info:  return theme.blueDim
            case .warn:  return theme.amberDim
            case .error: return theme.redDim
            case .crit:  return theme.redDim
            }
        }
    }

    enum SendStatus: Equatable {
        case idle, sending
        case sent
        case failed(String)
    }

    // Parsed lines computed from bridge.logs
    private var parsedLines: [ParsedLogLine] {
        bridge.logs.map { ParsedLogLine.from($0) }
    }

    private var levelCounts: [LogLevel: Int] {
        var counts: [LogLevel: Int] = [:]
        for line in parsedLines {
            counts[line.level, default: 0] += 1
        }
        return counts
    }

    private var filteredLines: [ParsedLogLine] {
        if visibleLevels.count == LogLevel.allCases.count { return parsedLines }
        return parsedLines.filter { visibleLevels.contains($0.level) }
    }

    var body: some View {
        ZStack {
            ThemeBackground(theme: theme)

            VStack(spacing: 0) {
                // ── Header ────────────────────────────────────────
                HStack {
                    Chip(label: "Закрыть") { dismiss() }
                    Spacer()
                    Text("Логи")
                        .font(.geist(.semibold, size: 16))
                        .foregroundStyle(theme.text)
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                    Spacer()
                    Button {
                        shareText = filteredLines.map { $0.raw }.joined(separator: "\n")
                        showShareSheet = true
                    } label: {
                        ZStack {
                            Circle().fill(theme.chip).frame(width: 34, height: 34)
                            Image(systemName: "square.and.arrow.up")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(theme.textDim)
                        }
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 20)
                .padding(.top, 8)
                .padding(.bottom, 6)

                Text("Поток")
                    .font(.geist(.bold, size: 32))
                    .tracking(-0.96)
                    .foregroundStyle(theme.text)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 20)
                    .padding(.top, 4)

                // Streaming status line
                HStack(spacing: 8) {
                    PulsingDot(color: theme.mint)
                    Text("записей: \(parsedLines.count) · \(autoScroll ? "авто" : "вручную")")
                        .font(.geistMono(.regular, size: 12.5))
                        .foregroundStyle(theme.textDim)
                }
                .padding(.horizontal, 20)
                .padding(.top, 4)
                .padding(.bottom, 6)
                .frame(maxWidth: .infinity, alignment: .leading)

                // ── Filter pills ─────────────────────────────────
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        Pill(label: "Все",
                             count: parsedLines.count,
                             dotColor: nil,
                             isActive: visibleLevels.count == LogLevel.allCases.count,
                             action: {
                                visibleLevels = Set(LogLevel.allCases)
                             })
                        ForEach(LogLevel.allCases) { level in
                            Pill(label: level.label,
                                 count: levelCounts[level] ?? 0,
                                 dotColor: level.dotColor(theme: theme),
                                 isActive: visibleLevels == [level],
                                 action: {
                                    visibleLevels = [level]
                                 })
                        }
                    }
                    .padding(.horizontal, 16)
                }
                .padding(.vertical, 10)

                // ── Stream card ───────────────────────────────────
                streamCard
                    .padding(.horizontal, 16)
                    .padding(.bottom, 12)

                // ── Sticky bottom action bar ─────────────────────
                actionBar
                    .padding(.horizontal, 16)
                    .padding(.bottom, 18)
            }
        }
        .preferredColorScheme(theme.isDark ? .dark : .light)
        .sheet(isPresented: $showShareSheet) {
            ShareSheet(activityItems: [shareText])
        }
    }

    private var streamCard: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(Array(filteredLines.enumerated()), id: \.offset) { idx, line in
                        logRow(line: line, isLast: idx == filteredLines.count - 1)
                            .id(idx)
                    }
                }
                .padding(.vertical, 10)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(theme.cardSolid)
            .clipShape(RoundedRectangle(cornerRadius: 18))
            .overlay(
                RoundedRectangle(cornerRadius: 18)
                    .strokeBorder(theme.cardBorder, lineWidth: 0.5)
            )
            .onChange(of: filteredLines.count) {
                guard autoScroll, !filteredLines.isEmpty else { return }
                withAnimation { proxy.scrollTo(filteredLines.count - 1, anchor: .bottom) }
            }
            // Once bridge.logs hits its 500-line cap the count stops changing
            // while content keeps sliding — also key on the tail line so
            // auto-scroll keeps working.
            .onChange(of: filteredLines.last?.raw) {
                guard autoScroll, !filteredLines.isEmpty else { return }
                withAnimation { proxy.scrollTo(filteredLines.count - 1, anchor: .bottom) }
            }
            .onAppear {
                guard !filteredLines.isEmpty else { return }
                proxy.scrollTo(filteredLines.count - 1, anchor: .bottom)
            }
        }
    }

    private func logRow(line: ParsedLogLine, isLast: Bool) -> some View {
        VStack(spacing: 0) {
            HStack(alignment: .top, spacing: 8) {
                Text(line.time)
                    .font(.geistMono(.regular, size: 11.5))
                    .foregroundStyle(theme.textMuted)
                    .lineLimit(1)
                Text(line.level.rawValue.uppercased())
                    .font(.geistMono(.bold, size: 10))
                    .tracking(0.4)
                    .padding(.horizontal, 6)
                    .frame(minHeight: 16)
                    .background(line.level.bgColor(theme: theme))
                    .foregroundStyle(line.level.dotColor(theme: theme))
                    .clipShape(RoundedRectangle(cornerRadius: 4))
                Text(line.tag)
                    .font(.geistMono(.regular, size: 11.5))
                    .foregroundStyle(theme.textDim)
                    .lineLimit(1)
                Text(line.message)
                    .font(.geistMono(.regular, size: 11.5))
                    .lineSpacing(2)
                    .foregroundStyle(theme.text)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 6)

            if !isLast {
                Rectangle()
                    .fill(theme.rowBorder)
                    .frame(height: 0.5)
            }
        }
    }

    private var actionBar: some View {
        HStack(spacing: 4) {
            ActionTile(icon: autoScroll ? "arrow.down.to.line" : "arrow.up.and.down",
                       label: "Авто",
                       tint: theme.text,
                       isActive: autoScroll) {
                autoScroll.toggle()
            }
            ActionTile(icon: copiedFlash ? "checkmark" : "doc.on.doc",
                       label: copiedFlash ? "Готово" : "Копия",
                       tint: theme.textDim,
                       isActive: false) {
                UIPasteboard.general.string = filteredLines.map { $0.raw }.joined(separator: "\n")
                copiedFlash = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { copiedFlash = false }
            }
            ActionTile(icon: "paperplane",
                       label: shareFlashLabel,
                       tint: theme.textDim,
                       isActive: false) {
                shareLogs()
            }
            ActionTile(icon: "exclamationmark.triangle",
                       label: critFlashLabel,
                       tint: theme.amber,
                       isActive: false) {
                sendLatestAutoDumpToTelegram()
            }
            ActionTile(icon: "trash",
                       label: showClearConfirm ? "Точно?" : "Очистить",
                       tint: theme.red,
                       isActive: showClearConfirm) {
                if showClearConfirm {
                    bridge.clearLogs()
                    showClearConfirm = false
                } else {
                    showClearConfirm = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) {
                        showClearConfirm = false
                    }
                }
            }
        }
        .padding(6)
        .background(theme.cardSolid)
        .clipShape(RoundedRectangle(cornerRadius: 18))
        .overlay(
            RoundedRectangle(cornerRadius: 18)
                .strokeBorder(theme.cardBorder, lineWidth: 0.5)
        )
    }

    private var critFlashLabel: String {
        switch critFlash {
        case .idle: return "Сбой"
        case .sending: return "Отправка…"
        case .sent: return "Готово"
        case .failed: return "Ошибка"
        }
    }

    private var shareFlashLabel: String {
        switch shareFlash {
        case .idle: return "Отправить"
        case .sending: return "Отправка…"
        case .sent: return "Готово"
        case .failed: return "Ошибка"
        }
    }

    /// IPA-D25 fix3: tap "Share" → send the visible logs directly to the
    /// configured Telegram bot, alternate pathing the iOS share sheet (which is
    /// flaky for large text payloads / Telegram in particular). If the
    /// bot isn't configured yet, fall back to the iOS share sheet so the
    /// button still works.
    private func shareLogs() {
        let text = filteredLines.map { $0.raw }.joined(separator: "\n")
        guard TelegramReporter.isConfigured else {
            // No bot — keep the legacy iOS share-sheet path so the
            // button isn't dead. User can configure bot in Settings →
            // Telegram for one-tap sending.
            shareText = text
            showShareSheet = true
            return
        }
        let caption = TelegramReporter.defaultCaption(extra: "logs (\(filteredLines.count) lines)")
        shareFlash = .sending
        TelegramReporter.sendLog(text: text, caption: caption) { result in
            switch result {
            case .success:
                shareFlash = .sent
                DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) {
                    if case .sent = shareFlash { shareFlash = .idle }
                }
            case .failure(let err):
                shareFlash = .failed(err.errorDescription ?? "Неизвестная ошибка")
                DispatchQueue.main.asyncAfter(deadline: .now() + 5.0) {
                    if case .failed = shareFlash { shareFlash = .idle }
                }
            }
        }
    }

    // MARK: – Crit (heap-dump upload to telegram, preserved from D11)

    private func sendLatestAutoDumpToTelegram() {
        guard TelegramReporter.isConfigured else {
            critFlash = .failed("Сначала укажите токен бота.")
            return
        }
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: SamizdatBridge.appGroupID
        ) else {
            critFlash = .failed("Нет доступа к контейнеру.")
            return
        }
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: containerURL,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            critFlash = .failed("Не удалось прочитать файлы.")
            return
        }
        let dumpFiles = entries
            .filter {
                let name = $0.lastPathComponent
                return (name.hasPrefix("diag-") && name.hasSuffix(".json")) ||
                       (name.hasPrefix("heap-") && name.hasSuffix(".pb.gz"))
            }
            .compactMap { url -> (URL, Date)? in
                let date = (try? url.resourceValues(forKeys: [.contentModificationDateKey])
                    .contentModificationDate) ?? .distantPast
                return (url, date)
            }
            .sorted { $0.1 > $1.1 }

        guard let latest = dumpFiles.first?.0 else {
            critFlash = .failed("Дамп не найден.")
            return
        }
        let latestName = latest.lastPathComponent
        let latestMime = latestName.hasSuffix(".json") ? "application/json" : "application/gzip"
        // defaultCaption touches UIDevice — compute on main before hopping.
        let caption = TelegramReporter.defaultCaption(extra: "auto-dump (\(latestName))")
        critFlash = .sending
        // Heap dumps can be hundreds of KB — keep the disk read off the
        // main thread; only UI state hops back.
        DispatchQueue.global(qos: .userInitiated).async {
            guard let data = try? Data(contentsOf: latest) else {
                DispatchQueue.main.async {
                    if case .sending = critFlash { critFlash = .failed("Не удалось прочитать \(latestName).") }
                }
                return
            }
            TelegramReporter.sendFile(
                data: data,
                filename: latestName,
                mimeType: latestMime,
                caption: caption
            ) { result in
                DispatchQueue.main.async {
                    switch result {
                    case .success:
                        critFlash = .sent
                        DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) {
                            if case .sent = critFlash { critFlash = .idle }
                        }
                    case .failure(let err):
                        critFlash = .failed(err.errorDescription ?? "Неизвестная ошибка")
                    }
                }
            }
        }
    }
}

// MARK: – Bottom action-bar tile

private struct ActionTile: View {
    @Environment(\.themeTokens) private var theme
    let icon: String
    let label: String
    let tint: Color
    let isActive: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(tint)
                Text(label)
                    .font(.geist(.semibold, size: 10.5))
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                    .foregroundStyle(isActive ? theme.text : theme.textDim)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
            .background(isActive ? theme.chip : Color.clear)
            .clipShape(RoundedRectangle(cornerRadius: 12))
        }
        .buttonStyle(.plain)
    }
}

// MARK: – Pulsing mint dot for the streaming indicator

private struct PulsingDot: View {
    let color: Color
    @State private var animate = false

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: 6, height: 6)
            .scaleEffect(animate ? 1.4 : 1.0)
            .opacity(animate ? 0.5 : 1.0)
            .onAppear {
                withAnimation(.easeInOut(duration: 1.6).repeatForever(autoreverses: true)) {
                    animate = true
                }
            }
    }
}

// MARK: – Parsed log line

struct ParsedLogLine: Identifiable, Equatable {
    let id = UUID()
    let raw: String
    let time: String
    let level: LogView.LogLevel
    let tag: String
    let message: String

    static func from(_ raw: String) -> ParsedLogLine {
        // Typical shape produced by the extension / Go side:
        //   "12:57:07.847 info: bridge: status connecting → connected"
        //   "13:00:10.598 info: detector cycle outcome=internetOK"
        //   "12:57:15.681 warn: bridge: log file stale 4s"
        //
        // Bridge events use the explicit `bridge:` prefix; Go side
        // uses `<tag>:` (e.g. `detector:`). We parse:
        //   time = up to first space
        //   level = up to first `:`
        //   then strip the `<tag>:` prefix if present and surface
        //         the tag separately.
        let trimmed = raw
        var time = ""
        var levelStr = "info"
        var rest = trimmed

        if let spaceIdx = trimmed.firstIndex(of: " ") {
            time = String(trimmed[..<spaceIdx])
            rest = String(trimmed[trimmed.index(after: spaceIdx)...])
        }
        if let colonIdx = rest.firstIndex(of: ":") {
            let prefix = String(rest[..<colonIdx]).lowercased()
            switch prefix {
            case "info", "warn", "error", "crit":
                levelStr = prefix
                rest = String(rest[rest.index(after: colonIdx)...])
                    .trimmingCharacters(in: .whitespaces)
            default: break
            }
        }
        // Try to split off `<tag>: rest`
        var tag = ""
        var message = rest
        if let colonIdx = rest.firstIndex(of: ":") {
            let candidateTag = String(rest[..<colonIdx])
            // Tag heuristic: short, no spaces.
            if !candidateTag.contains(" ") && candidateTag.count < 24 {
                tag = candidateTag
                message = String(rest[rest.index(after: colonIdx)...])
                    .trimmingCharacters(in: .whitespaces)
            }
        }
        let level = LogView.LogLevel(rawValue: levelStr) ?? .info
        return ParsedLogLine(raw: raw, time: time, level: level, tag: tag, message: message)
    }
}

// MARK: – UIActivityViewController bridge for Share

private struct ShareSheet: UIViewControllerRepresentable {
    let activityItems: [Any]
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: activityItems, applicationActivities: nil)
    }
    func updateUIViewController(_ vc: UIActivityViewController, context: Context) {}
}
