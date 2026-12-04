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
                    uploadStarted = false
                    phase = .browsing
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
        Task {
            let error = await VPNProfileStore.shared.uploadVKSCredentials(
                provider: VKSPreferences.providerID,
                cookieHeader: header
            )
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
    let isSessionReady: ([HTTPCookie]) -> Bool
    let onSession: ([HTTPCookie]) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(isSessionReady: isSessionReady, onSession: onSession)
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

    func updateUIView(_ webView: WKWebView, context: Context) {}

    static func dismantleUIView(_ webView: WKWebView, coordinator: Coordinator) {
        coordinator.detach()
        webView.stopLoading()
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        private let isSessionReady: ([HTTPCookie]) -> Bool
        private let onSession: ([HTTPCookie]) -> Void
        private weak var webView: WKWebView?
        private var timer: Timer?
        private var delivered = false

        init(isSessionReady: @escaping ([HTTPCookie]) -> Bool,
             onSession: @escaping ([HTTPCookie]) -> Void) {
            self.isSessionReady = isSessionReady
            self.onSession = onSession
        }

        func attach(_ webView: WKWebView) {
            self.webView = webView
            // Some logins finish via XHR without a navigation; poll as well.
            timer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
                self?.checkCookies()
            }
        }

        func detach() {
            timer?.invalidate()
            timer = nil
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            checkCookies()
        }

        private func checkCookies() {
            guard !delivered, let store = webView?.configuration.websiteDataStore.httpCookieStore else { return }
            store.getAllCookies { [weak self] cookies in
                guard let self, !self.delivered, self.isSessionReady(cookies) else { return }
                self.delivered = true
                self.detach()
                DispatchQueue.main.async { self.onSession(cookies) }
            }
        }
    }
}
