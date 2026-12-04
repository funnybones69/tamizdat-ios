import SwiftUI
import WebKit

/// In-app Yandex Passport login for Telemost room creation cookies.
///
/// The user signs in inside a throwaway (non-persistent) web view; once the
/// Yandex `Session_id` cookie appears it is sent to the server through the
/// active tunnel (`POST vks-creds.tamizdat.invalid:80/creds/telemost`) and the
/// web view's storage is dropped with the sheet. Cookies are never logged or
/// kept on the phone.
struct ProviderLoginSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.themeTokens) private var theme

    /// Called after the server accepted the new Yandex session.
    var onSuccess: () -> Void = {}

    @State private var phase: Phase = .browsing
    @State private var uploadStarted = false
    @State private var retryNonce = 0
    @State private var uploadTask: Task<Void, Never>?

    enum Phase: Equatable {
        case browsing
        case uploading
        case failed(String)
    }

    var body: some View {
        NavigationStack {
            ZStack(alignment: .bottom) {
                LoginWebView(
                    startURL: ProviderLogin.startURL,
                    retryNonce: retryNonce,
                    isSessionReady: { ProviderLogin.isSessionReady($0) },
                    onSession: { cookies in handleSession(cookies) }
                )
                .ignoresSafeArea(edges: .bottom)

                if phase != .browsing {
                    statusBanner
                        .padding(16)
                }
            }
            .preferredColorScheme(theme.isDark ? .dark : .light)
            .navigationTitle("Вход в Яндекс (Telemost)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Chip(label: "Отмена") { dismiss() }
                }
            }
            .onDisappear {
                uploadTask?.cancel()
                uploadTask = nil
            }
        }
    }

    @ViewBuilder
    private var statusBanner: some View {
        HStack(spacing: 10) {
            switch phase {
            case .uploading:
                ProgressView()
                Text("Отправляю на сервер…")
                    .font(.geist(.medium, size: 14))
                    .foregroundStyle(theme.text)
            case .failed(let message):
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(theme.red)
                Text(message)
                    .font(.geist(.medium, size: 14))
                    .foregroundStyle(theme.text)
                Spacer(minLength: 8)
                Chip(label: "Ещё раз") {
                    uploadTask?.cancel()
                    uploadTask = nil
                    uploadStarted = false
                    phase = .browsing
                    retryNonce += 1
                }
            case .browsing:
                EmptyView()
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(theme.cardSolid)
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }

    private func handleSession(_ cookies: [HTTPCookie]) {
        guard !uploadStarted else { return }
        uploadStarted = true
        phase = .uploading
        let header = ProviderLogin.cookieHeader(cookies)
        uploadTask?.cancel()
        uploadTask = Task { @MainActor in
            let error = await VPNProfileStore.shared.uploadVKSCredentials(
                provider: VKSPreferences.providerID,
                cookieHeader: header
            )
            guard !Task.isCancelled else { return }
            uploadTask = nil
            if let error {
                phase = .failed("Сервер не принял вход: \(error)")
            } else {
                onSuccess()
                dismiss()
            }
        }
    }
}

/// Yandex Telemost login rules: where to start, which cookies form the
/// session, and how to tell that the user finished signing in.
enum ProviderLogin {
    static let startURL = URL(
        string: "https://passport.yandex.ru/auth?retpath=https%3A%2F%2Ftelemost.yandex.ru%2F"
    )!

    private static let domainSuffix = "yandex.ru"

    private static func belongs(_ cookie: HTTPCookie) -> Bool {
        let domain = cookie.domain.hasPrefix(".") ? String(cookie.domain.dropFirst()) : cookie.domain
        return domain == domainSuffix || domain.hasSuffix("." + domainSuffix)
    }

    /// Telemost: a logged-in `Session_id` carries the Yandex uid after "|".
    static func isSessionReady(_ cookies: [HTTPCookie]) -> Bool {
        cookies.contains { belongs($0) && $0.name == "Session_id" && $0.value.contains("|") }
    }

    /// `name=value; name=value` over Yandex cookies, de-duplicated by name
    /// (the most specific domain wins).
    static func cookieHeader(_ cookies: [HTTPCookie]) -> String {
        var byName: [String: HTTPCookie] = [:]
        for cookie in cookies where belongs(cookie) {
            if let existing = byName[cookie.name], existing.domain.count >= cookie.domain.count {
                continue
            }
            byName[cookie.name] = cookie
        }
        return byName.values
            .sorted { $0.name < $1.name }
            .map { "\($0.name)=\($0.value)" }
            .joined(separator: "; ")
    }
}

/// WKWebView on a non-persistent data store: nothing survives the sheet.
private struct LoginWebView: UIViewRepresentable {
    let startURL: URL
    let retryNonce: Int
    let isSessionReady: ([HTTPCookie]) -> Bool
    let onSession: ([HTTPCookie]) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(
            initialRetryNonce: retryNonce,
            isSessionReady: isSessionReady,
            onSession: onSession
        )
    }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator
        webView.allowsBackForwardNavigationGestures = true
        context.coordinator.attach(webView)
        webView.load(URLRequest(url: startURL))
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        context.coordinator.updateCallbacks(
            isSessionReady: isSessionReady,
            onSession: onSession
        )
        context.coordinator.retryIfNeeded(nonce: retryNonce)
    }

    static func dismantleUIView(_ webView: WKWebView, coordinator: Coordinator) {
        coordinator.detach()
        webView.stopLoading()
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        private var isSessionReady: ([HTTPCookie]) -> Bool
        private var onSession: ([HTTPCookie]) -> Void
        private weak var webView: WKWebView?
        private var timer: Timer?
        private var delivered = false
        private var lastRetryNonce: Int

        init(initialRetryNonce: Int,
             isSessionReady: @escaping ([HTTPCookie]) -> Bool,
             onSession: @escaping ([HTTPCookie]) -> Void) {
            self.lastRetryNonce = initialRetryNonce
            self.isSessionReady = isSessionReady
            self.onSession = onSession
        }

        deinit {
            timer?.invalidate()
        }

        func attach(_ webView: WKWebView) {
            self.webView = webView
            startPolling()
        }

        func detach() {
            timer?.invalidate()
            timer = nil
        }

        func updateCallbacks(isSessionReady: @escaping ([HTTPCookie]) -> Bool,
                             onSession: @escaping ([HTTPCookie]) -> Void) {
            self.isSessionReady = isSessionReady
            self.onSession = onSession
        }

        func retryIfNeeded(nonce: Int) {
            guard nonce != lastRetryNonce else { return }
            lastRetryNonce = nonce
            delivered = false
            startPolling()
            // Re-read cookies immediately: if the user already completed login
            // and only the server upload failed, re-trigger upload without
            // forcing a second sign-in.
            checkCookies()
        }

        private func startPolling() {
            timer?.invalidate()
            // Some logins finish via XHR without a navigation; poll as well.
            timer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
                self?.checkCookies()
            }
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            checkCookies()
        }

        private func checkCookies() {
            guard !delivered, let store = webView?.configuration.websiteDataStore.httpCookieStore else { return }
            store.getAllCookies { [weak self] cookies in
                DispatchQueue.main.async {
                    guard let self, !self.delivered, self.isSessionReady(cookies) else { return }
                    self.delivered = true
                    self.detach()
                    self.onSession(cookies)
                }
            }
        }
    }
}
