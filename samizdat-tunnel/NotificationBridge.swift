import Foundation
import UserNotifications

/// Bridges Rust-core `on_notification` callbacks (server-pushed
/// `CoverConfigBundle.Notification`) into:
///   1. App Group UserDefaults under `tamizdat.lastNotification` — so the
///      foreground app can render an alert on resume / observer fire.
///   2. `UNUserNotificationCenter` local notification — so the user still
///      sees the message when the app is backgrounded.
///   3. Darwin CFNotification — wakes the foreground app to re-read App
///      Group UserDefaults reactively.
///
/// Gated on `NotificationPreferences.enabled` (reusing the existing
/// whitelist-alerts toggle). The OS-level UN notification post is skipped
/// when the toggle is off, but the App Group persist + Darwin wake still
/// fire so an in-app banner can render if the app happens to be foregrounded.
final class NotificationBridge {
    static let shared = NotificationBridge()

    private init() {}

    /// Parses a UTF-8 JSON notification emitted by `TamizdatCallbacks.on_notification`
    /// (`{"code":"...","title":"...","body":"...","locale":"...","postedAt":...}`)
    /// and dispatches persistence + local notification off the Rust callback thread.
    func handleNotificationJSON(_ json: String) {
        guard let data = json.data(using: .utf8) else { return }
        let payload: NotificationPayload
        if let decoded = try? JSONDecoder().decode(NotificationPayload.self, from: data) {
            if decoded.postedAt > 0 {
                payload = decoded
            } else {
                payload = NotificationPayload(
                    code: decoded.code,
                    title: decoded.title,
                    body: decoded.body,
                    locale: decoded.locale,
                    postedAt: Date().timeIntervalSince1970
                )
            }
        } else if let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            let posted = (obj["postedAt"] as? TimeInterval) ?? Date().timeIntervalSince1970
            payload = NotificationPayload(
                code: (obj["code"] as? String) ?? "",
                title: (obj["title"] as? String) ?? "",
                body: (obj["body"] as? String) ?? "",
                locale: (obj["locale"] as? String) ?? "",
                postedAt: posted > 0 ? posted : Date().timeIntervalSince1970
            )
        } else {
            return
        }
        deliver(payload)
    }

    /// Direct field-based delivery helper.
    func onNotification(_ code: String?, title: String?, body: String?, locale: String?) {
        let payload = NotificationPayload(
            code: code ?? "",
            title: title ?? "",
            body: body ?? "",
            locale: locale ?? "",
            postedAt: Date().timeIntervalSince1970
        )
        deliver(payload)
    }

    // MARK: - Internals

    private func deliver(_ payload: NotificationPayload) {
        DispatchQueue.global(qos: .userInitiated).async {
            Self.persist(payload)
            Self.postLocal(payload)
            Self.postDarwin()
        }
    }

    private static func persist(_ p: NotificationPayload) {
        guard let defaults = UserDefaults(suiteName: ServerNotificationConstants.appGroupID) else {
            return
        }
        if let data = try? JSONEncoder().encode(p) {
            defaults.set(data, forKey: ServerNotificationConstants.userDefaultsKey)
        }
    }

    private static func postLocal(_ p: NotificationPayload) {
        // Gate OS-level banner on the user-facing toggle. App Group persist +
        // Darwin wake already happened, so a foregrounded app still gets an
        // in-app alert via the observer.
        guard NotificationPreferences.enabled else { return }

        let content = UNMutableNotificationContent()
        content.title = p.title.isEmpty ? "Tamizdat" : p.title
        if !p.body.isEmpty { content.body = p.body }
        content.sound = .default
        content.categoryIdentifier = ServerNotificationConstants.unCategoryIdentifier
        // `code` as identifier → a re-delivered same-code notification
        // replaces the existing one in Notification Center (no double-buzz).
        let id = ServerNotificationConstants.unIdentifierPrefix + p.code
        let req = UNNotificationRequest(identifier: id, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req) { _ in /* best-effort */ }
    }

    private static func postDarwin() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(ServerNotificationConstants.darwinNotificationName),
            nil, nil, true
        )
    }
}
