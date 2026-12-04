import SwiftUI
import Foundation
import UserNotifications

/// Настройки — единый минимальный экран. Все пользовательские строки —
/// русские; оформление — дизайн-токены (Geist, ThemeTokens, mint).
///
/// Структура:
///   Подключение      → Профиль (список профилей), Режим (Авто/Обычный/Белые списки)
///   Белые списки     → статус Telemost + вход в Яндекс (обновление cookies)
///   Уведомления      → «Переключение режима» + строка про заблокированные
///   Оформление       → Системная / Светлая / Тёмная
///   Дополнительно ›  → push-экран: Параметры Telemost, Детектор белых списков,
///                      Проверка связи, Логи ›, Telegram для логов ›
///   О приложении     → версия, GitHub
///
/// Навигация внутри шита — NavigationStack (push, не sheets).
/// Сохранение кнопкой — только там, где значение нужно провалидировать
/// (профиль, параметры Telemost); остальное применяется сразу при изменении.
struct SettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.themeTokens) private var theme

    /// Called whenever the user changes endpoints. The parent uses this
    /// to refresh `hasConfig` and re-derive whitelist state.
    var onConfigChanged: (Bool) -> Void = { _ in }

    /// Theme picker is rendered here but the *root* view (App.swift /
    /// ContentView) reads `ThemePreferences.current` to compute the
    /// environment value. To make the picker change propagate live, we
    /// post a Notification on change; the root listens and re-renders.
    @State private var selectedTheme: SettingsThemeOption = SettingsThemeOption.current

    @State private var notificationsEnabled: Bool = NotificationPreferences.enabled
    @State private var permissionStatus: UNAuthorizationStatus = .notDetermined
    @State private var permissionDeniedAlert: Bool = false

    /// Зеркало EndpointModeStore: UserDefaults-обёртка без наблюдения,
    /// поэтому храним локальный @State для мгновенной перерисовки.
    @State private var mode: EndpointMode = EndpointModeStore.current

    /// True when the server reported Telemost needs fresh Yandex cookies.
    @State private var telemostLoginRequired: Bool = false
    /// True while the VPN tunnel is connected (in-tunnel cookie upload works
    /// over either H2 or Telemost).
    @State private var isVPNConnected: Bool = false
    @State private var showTelemostLogin: Bool = false
    @State private var telemostUploadSuccess: Bool = false

    var body: some View {
        NavigationStack {
            ZStack {
                ThemeBackground(theme: theme)

                ScrollView {
                    VStack(spacing: 0) {
                        // ── Подключение ──────────────────────────
                        SectionLabel(text: "Подключение")
                        connectionCard
                            .padding(.horizontal, 16)

                        // ── Белые списки (Telemost) ───────────────
                        SectionLabel(text: "Белые списки")
                            .padding(.top, 22)
                        telemostCard
                            .padding(.horizontal, 16)

                        // ── Уведомления ───────────────────────────
                        SectionLabel(text: "Уведомления")
                            .padding(.top, 22)
                        notificationsCard
                            .padding(.horizontal, 16)

                        // ── Оформление ────────────────────────────
                        SectionLabel(text: "Оформление")
                            .padding(.top, 22)
                        appearanceCard
                            .padding(.horizontal, 16)

                        // ── Дополнительно ─────────────────────────
                        SectionLabel(text: "Дополнительно")
                            .padding(.top, 22)
                        advancedCard
                            .padding(.horizontal, 16)

                        // ── О приложении ──────────────────────────
                        SectionLabel(text: "О приложении")
                            .padding(.top, 22)
                        aboutCard
                            .padding(.horizontal, 16)

                        Color.clear.frame(height: 28)
                    }
                }
            }
            .preferredColorScheme(theme.isDark ? .dark : .light)
            .navigationTitle("Настройки")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Chip(label: "Готово") { dismiss() }
                }
            }
            .task {
                permissionStatus = await NotificationPreferences.currentSystemAuthorization()
            }
            .task {
                while !Task.isCancelled {
                    let status = await VPNProfileStore.shared.connectionStatus()
                    let connected = (status == .connected)
                    if connected != isVPNConnected { isVPNConnected = connected }
                    let snap = await VPNProfileStore.shared.fetchTamizdatStatus()
                    let needsTelemost = snap.loginRequired
                        .split(separator: ",")
                        .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                        .contains(VKSPreferences.providerID)
                    if needsTelemost != telemostLoginRequired {
                        telemostLoginRequired = needsTelemost
                    }
                    try? await Task.sleep(for: .seconds(3))
                }
            }
            .sheet(isPresented: $showTelemostLogin) {
                ProviderLoginSheet {
                    telemostLoginRequired = false
                    telemostUploadSuccess = true
                    pushTelemostUpdate()
                }
                .environment(\.themeTokens, theme)
            }
            .alert("Уведомления не выданы", isPresented: $permissionDeniedAlert) {
                Button("Открыть настройки") { openSystemSettings() }
                Button("Отмена", role: .cancel) { }
            } message: {
                Text("Включите уведомления для Tamizdat в настройках iOS.")
            }
        }
    }

    // MARK: – Подключение

    private var connectionCard: some View {
        CardContainer(padding: 0) {
            NavigationLink {
                EndpointsView { saved in
                    onConfigChanged(saved)
                }
                .environment(\.themeTokens, theme)
            } label: {
                DesignRow(
                    icon: IconCard(systemName: "key.fill", bg: theme.mintDim, fg: theme.mint),
                    title: "Профиль",
                    sub: profileSubtitle,
                    isLast: false
                ) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(theme.textMuted)
                }
            }
            .buttonStyle(.plain)

            modeRow
        }
    }

    private var profileSubtitle: String {
        let blob = ConfigStore.shared.load() ?? ""
        guard !blob.isEmpty else { return "Не настроен" }
        let primary = SamizdatURLCodec.split(blob).primary
        if let host = Self.endpointHost(primary) { return host }
        return "tamizdat://"
    }

    /// Режим: [ Авто | Обычный | Белые списки ]. Смена применяется сразу —
    /// запись EndpointModeStore (единственный writer) + живой rewire
    /// через switchEndpoint.
    private var modeRow: some View {
        VStack(spacing: 10) {
            HStack(spacing: 14) {
                IconCard(systemName: "arrow.triangle.branch",
                         bg: theme.blueDim, fg: theme.blue)
                Text("Режим")
                    .font(.geist(.medium, size: 16))
                    .tracking(-0.16)
                    .foregroundStyle(theme.text)
                Spacer(minLength: 8)
            }
            segmentedControl(
                options: EndpointMode.allCases,
                selection: Binding(
                    get: { mode },
                    set: { newValue in
                        guard newValue != mode else { return }
                        mode = newValue
                        EndpointModeStore.current = newValue
                        // Report immediately so the parent re-derives
                        // `currentMode` and starts/stops WhitelistMonitor
                        // without waiting for the 2 s status poll.
                        onConfigChanged(ConfigStore.shared.load() != nil)
                        Task {
                            _ = await VPNProfileStore.shared.switchEndpoint(to: newValue)
                        }
                    }
                ),
                label: { $0.modeSegmentLabel }
            )
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
    }

    // MARK: – Белые списки (Telemost)

    /// Компактный статус единственного БС-канала (Яндекс Телемост) и кнопка
    /// входа в Яндекс для обновления серверных cookies через активный туннель
    /// (`vks-creds.tamizdat.invalid:80`).
    private var telemostCard: some View {
        let blob = ConfigStore.shared.load() ?? ""
        let shortIDOK = VKSPreferences.shortIDLooksValid(profileBlob: blob)
        let configured = VKSPreferences.isConfigured(profileBlob: blob)
        let staticRooms = VKSPreferences.staticTelemostRoomURLs(profileBlob: blob)

        let iconName: String = {
            if telemostLoginRequired || !configured {
                return "exclamationmark.triangle.fill"
            }
            return "video.fill"
        }()
        let iconBg: Color = {
            if telemostLoginRequired { return theme.redDim }
            if !configured { return theme.amberDim }
            return theme.mintDim
        }()
        let iconFg: Color = {
            if telemostLoginRequired { return theme.red }
            if !configured { return theme.amber }
            return theme.mint
        }()
        let subtitle: String = {
            if !shortIDOK {
                return "Нет shortid в профиле"
            }
            if !configured {
                return "Нет зоны wake или комнат"
            }
            if telemostLoginRequired {
                return isVPNConnected
                    ? "Нужен вход в Яндекс"
                    : "Нужен вход · подключите VPN"
            }
            if telemostUploadSuccess {
                return "Вход в Яндекс обновлён"
            }
            if !staticRooms.isEmpty {
                return "Готов · комнат: \(staticRooms.count)"
            }
            return "Готов · через wake DNS"
        }()

        return CardContainer(padding: 0) {
            HStack(spacing: 14) {
                IconCard(systemName: iconName, bg: iconBg, fg: iconFg)
                VStack(alignment: .leading, spacing: 2) {
                    Text(VKSPreferences.providerDisplayName)
                        .font(.geist(.medium, size: 16))
                        .tracking(-0.16)
                        .foregroundStyle(theme.text)
                    Text(subtitle)
                        .font(.geist(.regular, size: 12.5))
                        .foregroundStyle(telemostLoginRequired ? theme.red : theme.textDim)
                }
                Spacer(minLength: 8)
                Button {
                    telemostUploadSuccess = false
                    showTelemostLogin = true
                } label: {
                    Text("Войти в Яндекс")
                        .font(.geist(.semibold, size: 12.5))
                        .tracking(-0.12)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(
                            Capsule().fill(
                                telemostLoginRequired
                                    ? theme.red
                                    : (isVPNConnected ? theme.chipActive : theme.chip)
                            )
                        )
                        .foregroundStyle(
                            telemostLoginRequired
                                ? Color.white
                                : (isVPNConnected ? theme.chipActiveText : theme.textMuted)
                        )
                }
                .buttonStyle(.plain)
                .disabled(!isVPNConnected)
                .opacity(isVPNConnected ? 1.0 : 0.55)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
        }
    }

    /// Живое применение параметров Telemost в работающий туннель (no-op при
    /// отключённом VPN — следующий connect читает те же ключи).
    private func pushTelemostUpdate() {
        Task { await VPNProfileStore.shared.refreshVKSLadder() }
    }

    // MARK: – Уведомления

    private var notificationsCard: some View {
        CardContainer(padding: 0) {
            DesignRow(
                icon: IconCard(systemName: "bell.badge", bg: theme.blueDim, fg: theme.blue),
                title: "Переключение режима",
                isLast: permissionStatus != .denied || !notificationsEnabled
            ) {
                Toggle("", isOn: $notificationsEnabled)
                    .labelsHidden()
                    .tint(theme.mint)
                    .onChange(of: notificationsEnabled) { _, newValue in
                        if newValue {
                            // onChange's action closure is nonisolated, so a
                            // bare Task{} runs handleEnableNotifications on the
                            // global executor — mutating @State permissionStatus /
                            // notificationsEnabled / permissionDeniedAlert off main.
                            Task { @MainActor in
                                await handleEnableNotifications()
                            }
                        } else {
                            NotificationPreferences.enabled = false
                        }
                    }
            }
            if permissionStatus == .denied && notificationsEnabled {
                DesignRow(
                    icon: IconCard(systemName: "exclamationmark.triangle.fill",
                                   bg: theme.amberDim, fg: theme.amber),
                    title: "Уведомления заблокированы",
                    isLast: true
                ) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(theme.textMuted)
                }
                .contentShape(Rectangle())
                .onTapGesture { openSystemSettings() }
            }
        }
    }

    // MARK: – Оформление

    /// [ Системная | Светлая | Тёмная ]. Светлая = cream-токены, Тёмная =
    /// dark-токены, Системная следует за iOS.
    private var appearanceCard: some View {
        CardContainer(padding: 0) {
            VStack(spacing: 10) {
                HStack(spacing: 14) {
                    IconCard(systemName: "paintpalette.fill",
                             bg: theme.chip, fg: theme.text)
                    Text("Тема")
                        .font(.geist(.medium, size: 16))
                        .tracking(-0.16)
                        .foregroundStyle(theme.text)
                    Spacer(minLength: 8)
                }
                .padding(.horizontal, 16)
                .padding(.top, 14)

                segmentedControl(
                    options: SettingsThemeOption.allCases,
                    selection: Binding(
                        get: { selectedTheme },
                        set: { newValue in
                            selectedTheme = newValue
                            SettingsThemeOption.current = newValue
                            // Propagate to root immediately
                            NotificationCenter.default.post(name: .tamizdatThemeChanged, object: nil)
                        }
                    ),
                    label: { $0.label }
                )
                .padding(.horizontal, 16)
                .padding(.bottom, 14)
            }
        }
    }

    // MARK: – Дополнительно

    private var advancedCard: some View {
        CardContainer(padding: 0) {
            NavigationLink {
                AdvancedView()
                    .environment(\.themeTokens, theme)
            } label: {
                DesignRow(
                    icon: IconCard(systemName: "slider.horizontal.3",
                                   bg: theme.chip, fg: theme.textDim),
                    title: "Дополнительно",
                    isLast: true
                ) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(theme.textMuted)
                }
            }
            .buttonStyle(.plain)
        }
    }

    // MARK: – О приложении

    private var aboutCard: some View {
        CardContainer(padding: 0) {
            DesignRow(
                icon: IconCard(systemName: "info.circle",
                               bg: theme.chip, fg: theme.textDim),
                title: "Версия",
                sub: versionLabel,
                isLast: false
            ) {
                EmptyView()
            }
            DesignRow(
                icon: IconCard(systemName: "arrow.up.right.square",
                               bg: theme.chip, fg: theme.textDim),
                title: "Проект на GitHub",
                sub: "github.com/funnybones69/tamizdat",
                isLast: true
            ) {
                Image(systemName: "chevron.right")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(theme.textMuted)
            }
            .contentShape(Rectangle())
            .onTapGesture {
                if let url = URL(string: "https://github.com/funnybones69/tamizdat") {
                    UIApplication.shared.open(url)
                }
            }
        }
    }

    // MARK: – Единый сегмент-контрол

    /// Один и тот же стиль сегментов для Режима и Темы: чип-фон, активная
    /// плашка chipActive, текст semibold 13.
    private func segmentedControl<Option: Identifiable & Equatable>(
        options: [Option],
        selection: Binding<Option>,
        label: @escaping (Option) -> String
    ) -> some View {
        HStack(spacing: 2) {
            ForEach(options) { option in
                let active = selection.wrappedValue == option
                Button {
                    selection.wrappedValue = option
                } label: {
                    Text(label(option))
                        .font(.geist(.semibold, size: 13))
                        .tracking(-0.13)
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                        .padding(.horizontal, 4)
                        .background(active ? theme.chipActive : Color.clear)
                        .foregroundStyle(active ? theme.chipActiveText : theme.text)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .background(theme.chip)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    // MARK: – Helpers

    private var versionLabel: String {
        let info = Bundle.main.infoDictionary
        let marketing = info?["CFBundleShortVersionString"] as? String ?? "?"
        let build = info?["CFBundleVersion"] as? String ?? "?"
        return "\(marketing) (\(build))"
    }

    private func openSystemSettings() {
        guard let url = URL(string: UIApplication.openSettingsURLString) else { return }
        UIApplication.shared.open(url)
    }

    private func handleEnableNotifications() async {
        let granted = await NotificationPreferences.requestPermission()
        permissionStatus = await NotificationPreferences.currentSystemAuthorization()
        if granted {
            NotificationPreferences.enabled = true
        } else {
            NotificationPreferences.enabled = false
            notificationsEnabled = false
            permissionDeniedAlert = true
        }
    }

    /// Best-effort host:port parse for a tamizdat:// URL (row subtitle).
    static func endpointHost(_ s: String) -> String? {
        guard !s.isEmpty else { return nil }
        let probe = s
            .replacingOccurrences(of: "tamizdat://", with: "https://")
            .replacingOccurrences(of: "samizdat://", with: "https://")
        guard let u = URL(string: probe), let host = u.host else { return nil }
        if let port = u.port { return "\(host):\(port)" }
        return host
    }
}

// MARK: – Тема: Системная / Светлая / Тёмная

/// Расширенная опция темы: «Системная» следует за iOS, «Светлая» = cream,
/// «Тёмная» = dark. Хранится в UserDefaults.standard под тем же ключом,
/// что и раньше (`tamizdat.theme`); значение "system" — новое, резолвится
/// через `ThemePreferences.current`.
enum SettingsThemeOption: String, CaseIterable, Identifiable {
    case system
    case cream
    case dark

    var id: String { rawValue }

    var label: String {
        switch self {
        case .system: return "Системная"
        case .cream:  return "Светлая"
        case .dark:   return "Тёмная"
        }
    }

    static var current: SettingsThemeOption {
        get {
            let raw = UserDefaults.standard.string(forKey: "tamizdat.theme")
                ?? AppTheme.cream.rawValue
            return SettingsThemeOption(rawValue: raw) ?? .cream
        }
        set {
            UserDefaults.standard.set(newValue.rawValue, forKey: "tamizdat.theme")
        }
    }
}

// MARK: – EndpointMode: подписи сегментов

extension EndpointMode {
    /// Подпись в сегмент-контроле «Режим».
    var modeSegmentLabel: String {
        switch self {
        case .primary: return "Обычный"
        case .backup:  return "Белые списки"
        case .auto:    return "Авто"
        }
    }
}

// MARK: – Дополнительно (push-экран)

/// Дополнительно: параметры Telemost (override'ы с плейсхолдерами из ссылки),
/// детектор белых списков, проверка связи, логи, Telegram для логов.
private struct AdvancedView: View {
    @Environment(\.themeTokens) private var theme

    // Параметры Telemost — черновики; применяются кнопкой «Сохранить»
    // (shortid нужно валидировать). Пустое поле = брать значение из ссылки.
    @State private var vksShortIDDraft: String = VKSPreferences.shortIDOverride
    @State private var vksWakeDNSDraft: String = VKSPreferences.wakeDNSOverride
    @State private var vksWakeZoneDraft: String = VKSPreferences.wakeZoneOverride
    @State private var vksTelemostRoomsDraft: String = VKSPreferences.telemostRoomsOverride
    @State private var vksFeedback: String = ""

    // Детектор белых списков.
    @State private var testHostDraft: String = WhitelistProbePreferences.testHost
    @State private var whitelistHostDraft: String = WhitelistProbePreferences.whitelistHost
    @State private var wlIntervalDraft: Int = WhitelistProbePreferences.probeInterval

    // Проверка связи.
    @State private var pingURLDraft: String = PingURLPreferences.url

    var body: some View {
        ZStack {
            ThemeBackground(theme: theme)

            ScrollView {
                VStack(spacing: 0) {
                    SectionLabel(text: "Параметры Telemost")
                    vksParamsCard
                        .padding(.horizontal, 16)

                    SectionLabel(text: "Детектор белых списков")
                        .padding(.top, 22)
                    detectorCard
                        .padding(.horizontal, 16)

                    SectionLabel(text: "Проверка связи")
                        .padding(.top, 22)
                    probeURLCard
                        .padding(.horizontal, 16)

                    SectionLabel(text: "Диагностика")
                        .padding(.top, 22)
                    diagnosticsCard
                        .padding(.horizontal, 16)

                    Color.clear.frame(height: 28)
                }
            }
        }
        .preferredColorScheme(theme.isDark ? .dark : .light)
        .navigationTitle("Дополнительно")
        .navigationBarTitleDisplayMode(.inline)
    }

    // MARK: Параметры Telemost

    private var activeProfileBlob: String {
        ConfigStore.shared.load() ?? ""
    }

    /// Что придёт из ссылки, если поле оставить пустым.
    private var linkParams: SamizdatURLCodec.VKSParams? {
        let blob = activeProfileBlob
        return blob.isEmpty ? nil : SamizdatURLCodec.vksParams(from: blob)
    }

    private var vksParamsCard: some View {
        CardContainer(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    IconCard(systemName: "network",
                             bg: theme.mintDim, fg: theme.mint)
                    Text("Параметры Telemost")
                        .font(.geist(.medium, size: 16))
                        .tracking(-0.16)
                        .foregroundStyle(theme.text)
                    Spacer()
                }

                vksField("shortid",
                         placeholder: linkShortIDPlaceholder,
                         text: $vksShortIDDraft)
                vksField("Wake DNS",
                         placeholder: linkWakeDNSPlaceholder,
                         text: $vksWakeDNSDraft)
                vksField("Зона",
                         placeholder: linkWakeZonePlaceholder,
                         text: $vksWakeZoneDraft)
                vksField("Комнаты (URL/ID)",
                         placeholder: linkTelemostRoomsPlaceholder,
                         text: $vksTelemostRoomsDraft)

                if !vksFeedback.isEmpty {
                    Text(vksFeedback)
                        .font(.geistMono(.regular, size: 11))
                        .foregroundStyle(theme.textDim)
                }

                Button(action: saveVKSParams) {
                    Text("Сохранить")
                        .font(.geist(.semibold, size: 13))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(theme.mint)
                        .foregroundStyle(theme.mintInk)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)
            }
        }
    }

    private var linkShortIDPlaceholder: String {
        if linkParams != nil {
            let peer = SamizdatURLCodec.h2PeerConfig(from: activeProfileBlob)
            if let s = peer?.shortID, !s.isEmpty { return "из ссылки: \(s)" }
        }
        return "hex из ссылки"
    }

    private var linkWakeDNSPlaceholder: String {
        if let dns = linkParams?.wakeDNS, !dns.isEmpty {
            return "из ссылки: \(dns)"
        }
        return "по умолчанию: \(VKSPreferences.defaultWakeDNS)"
    }

    private var linkWakeZonePlaceholder: String {
        if let zone = linkParams?.wakeZone, !zone.isEmpty {
            return "из ссылки: \(zone)"
        }
        let derived = VKSPreferences.derivedWakeZone(profileBlob: activeProfileBlob)
        if !derived.isEmpty { return "по умолчанию: \(derived)" }
        return "из ссылки (нет)"
    }

    private var linkTelemostRoomsPlaceholder: String {
        if let rooms = linkParams?.telemostRooms, !rooms.isEmpty {
            return "из ссылки: \(rooms)"
        }
        return "опц.: ID или https://telemost.yandex.ru/j/…"
    }

    private func vksField(_ label: String, placeholder: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.geist(.medium, size: 12))
                .foregroundStyle(theme.textMuted)
            TextField(placeholder, text: text)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled(true)
                .font(.geistMono(.regular, size: 12.5))
                .foregroundStyle(theme.text)
                .padding(.horizontal, 8)
                .padding(.vertical, 7)
                .background(theme.chip)
                .clipShape(RoundedRectangle(cornerRadius: 10))
        }
    }

    private func saveVKSParams() {
        let shortIDDraft = vksShortIDDraft.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !shortIDDraft.isEmpty && !(shortIDDraft.count == 16 && shortIDDraft.allSatisfy({ $0.isHexDigit })) {
            vksFeedback = "Нужно 16 hex-символов shortid."
            return
        }
        let roomsDraft = vksTelemostRoomsDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        if !roomsDraft.isEmpty && VKSPreferences.normalizeTelemostRooms(roomsDraft).isEmpty {
            vksFeedback = "Не удалось распознать комнаты Telemost (нужен ID или URL)."
            return
        }
        VKSPreferences.shortIDHex = vksShortIDDraft
        VKSPreferences.wakeDNSOverride = vksWakeDNSDraft
        VKSPreferences.wakeZoneOverride = vksWakeZoneDraft
        VKSPreferences.telemostRoomsOverride = roomsDraft
        // Re-sync drafts with the normalized persisted values.
        vksShortIDDraft = VKSPreferences.shortIDOverride
        vksWakeDNSDraft = VKSPreferences.wakeDNSOverride
        vksWakeZoneDraft = VKSPreferences.wakeZoneOverride
        vksTelemostRoomsDraft = VKSPreferences.telemostRoomsOverride

        let blob = activeProfileBlob
        let staticCount = VKSPreferences.staticTelemostRoomURLs(profileBlob: blob).count
        if !VKSPreferences.shortIDLooksValid(profileBlob: blob) {
            vksFeedback = "Сохранено. Нет shortid в профиле — белые списки не заработают."
        } else if !VKSPreferences.isConfigured(profileBlob: blob) {
            vksFeedback = "Сохранено. Укажите зону wake или статические комнаты Telemost."
        } else if staticCount > 0 {
            vksFeedback = "Сохранено. Telemost готов (комнат в пуле: \(staticCount))."
        } else {
            vksFeedback = "Сохранено. Telemost готов (через wake DNS)."
        }
        Task { await VPNProfileStore.shared.refreshVKSLadder() }
    }

    // MARK: Детектор белых списков

    private var detectorCard: some View {
        CardContainer(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    IconCard(systemName: "shield.lefthalf.filled",
                             bg: theme.amberDim, fg: theme.amber)
                    Text("Детектор белых списков")
                        .font(.geist(.medium, size: 16))
                        .tracking(-0.16)
                        .foregroundStyle(theme.text)
                    Spacer()
                }

                detectorField("Заблокированный хост", placeholder: "8.8.8.8", text: $testHostDraft)
                detectorField("Разрешённый хост", placeholder: "77.88.8.8", text: $whitelistHostDraft)

                Text("Интервал опроса (секунды)")
                    .font(.geist(.medium, size: 12))
                    .foregroundStyle(theme.textMuted)
                Stepper(value: $wlIntervalDraft, in: 5...120) {
                    Text("\(wlIntervalDraft) с")
                        .font(.geistMono(.regular, size: 14))
                        .foregroundStyle(theme.text)
                }
                .tint(theme.mint)
                .onChange(of: wlIntervalDraft) { _, newValue in
                    WhitelistProbePreferences.probeInterval = newValue
                    WhitelistStatusStore.resetDetectionProgress()
                    Task { await VPNProfileStore.shared.refreshWhitelistProbes() }
                }

                Button(action: saveDetector) {
                    Text("Сохранить")
                        .font(.geist(.semibold, size: 13))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(theme.mint)
                        .foregroundStyle(theme.mintInk)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func detectorField(_ label: String, placeholder: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.geist(.medium, size: 12))
                .foregroundStyle(theme.textMuted)
            TextField(placeholder, text: text)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled(true)
                .keyboardType(.URL)
                .font(.geistMono(.regular, size: 12.5))
                .foregroundStyle(theme.text)
                .padding(.horizontal, 12)
                .padding(.vertical, 11)
                .background(theme.chip)
                .clipShape(RoundedRectangle(cornerRadius: 14))
                .onSubmit { saveDetector() }
        }
    }

    private func saveDetector() {
        WhitelistProbePreferences.testHost = testHostDraft
        WhitelistProbePreferences.whitelistHost = whitelistHostDraft
        WhitelistProbePreferences.probeInterval = wlIntervalDraft
        WhitelistStatusStore.resetDetectionProgress()
        // Re-sync drafts so blank-saves snap back to the resolved default.
        testHostDraft = WhitelistProbePreferences.testHost
        whitelistHostDraft = WhitelistProbePreferences.whitelistHost
        wlIntervalDraft = WhitelistProbePreferences.probeInterval
        Task { await VPNProfileStore.shared.refreshWhitelistProbes() }
    }

    // MARK: Проверка связи

    private var probeURLCard: some View {
        CardContainer(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    IconCard(systemName: "waveform.path.ecg",
                             bg: theme.mintDim, fg: theme.mint)
                    Text("Проверка связи")
                        .font(.geist(.medium, size: 16))
                        .tracking(-0.16)
                        .foregroundStyle(theme.text)
                    Spacer()
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Адрес проверки")
                        .font(.geist(.medium, size: 12))
                        .foregroundStyle(theme.textMuted)
                    TextField("https://ya.ru", text: $pingURLDraft)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .keyboardType(.URL)
                        .font(.geistMono(.regular, size: 12.5))
                        .foregroundStyle(theme.text)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 11)
                        .background(theme.chip)
                        .clipShape(RoundedRectangle(cornerRadius: 14))
                        .onSubmit { saveProbeURL() }
                }

                HStack(spacing: 8) {
                    Button(action: saveProbeURL) {
                        Text("Сохранить")
                            .font(.geist(.semibold, size: 13))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(theme.mint)
                            .foregroundStyle(theme.mintInk)
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                    .buttonStyle(.plain)
                    Button(action: resetProbeURL) {
                        Text("Сбросить")
                            .font(.geist(.semibold, size: 13))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(theme.chip)
                            .foregroundStyle(theme.text)
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private func saveProbeURL() {
        let trimmed = pingURLDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        PingURLPreferences.url = trimmed
        pingURLDraft = PingURLPreferences.url
        Task { await VPNProfileStore.shared.refreshPingURL() }
    }

    private func resetProbeURL() {
        PingURLPreferences.resetToDefault()
        pingURLDraft = PingURLPreferences.url
        Task { await VPNProfileStore.shared.refreshPingURL() }
    }

    // MARK: Диагностика

    private var diagnosticsCard: some View {
        CardContainer(padding: 0) {
            NavigationLink {
                LogView()
                    .environment(\.themeTokens, theme)
            } label: {
                DesignRow(
                    icon: IconCard(systemName: "doc.text",
                                   bg: theme.chip, fg: theme.textDim),
                    title: "Логи",
                    isLast: false
                ) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(theme.textMuted)
                }
            }
            .buttonStyle(.plain)

            NavigationLink {
                TelegramSettingsView()
                    .environment(\.themeTokens, theme)
            } label: {
                DesignRow(
                    icon: IconCard(systemName: "paperplane.fill",
                                   bg: theme.chip, fg: theme.textDim),
                    title: "Telegram для логов",
                    isLast: true
                ) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(theme.textMuted)
                }
            }
            .buttonStyle(.plain)
        }
    }
}

/// Notification name used to flip the theme live without dismissing the
/// Settings sheet. App.swift / ContentView listens and re-reads the
/// theme to update the environment.
extension Notification.Name {
    static let tamizdatThemeChanged = Notification.Name("tamizdat.themeChanged")
}
