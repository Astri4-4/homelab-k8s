import UIKit
import WebKit
import UserNotifications

/// Native push notifications (APNs). The page asks for them ("enablePush" message); this asks iOS, registers with
/// APNs and hands the token back to the page, which registers it with Tower using the signed-in session.
/// Needs the app signed with the Push capability (paid Apple Developer team, SideStore keeps aps-environment).
@MainActor
final class PushBridge: NSObject, WKScriptMessageHandler {
    static let shared = PushBridge()

    weak var webView: WKWebView?
    private var status = "notDetermined"
    private var error: String?
    private var token: String? {
        get { UserDefaults.standard.string(forKey: "apnsToken") }
        set { UserDefaults.standard.set(newValue, forKey: "apnsToken") }
    }

    /// At launch: if already allowed, refresh the token (APNs may change it).
    func start() {
        Task {
            let settings = await UNUserNotificationCenter.current().notificationSettings()
            status = Self.name(settings.authorizationStatus)
            if settings.authorizationStatus == .authorized { UIApplication.shared.registerForRemoteNotifications() }
            publish()
        }
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        // only the Tower page itself (links to other hosts open in Safari anyway)
        guard message.frameInfo.isMainFrame, message.frameInfo.request.url?.host == webView?.url?.host,
              (message.body as? [String: Any])?["action"] as? String == "enablePush" else { return }
        Task {
            let granted = (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
            status = granted ? "authorized" : "denied"
            if granted { UIApplication.shared.registerForRemoteNotifications() }
            publish()
        }
    }

    func didRegister(_ deviceToken: Data) {
        token = deviceToken.map { String(format: "%02x", $0) }.joined()
        error = nil
        publish()
    }

    func didFail(_ e: Error) {
        error = e.localizedDescription   // e.g. no aps-environment in this build's signature
        publish()
    }

    /// Gives the page the current state: window.towerNative, then window.towerNativeUpdate(...)
    func publish() {
        guard let webView else { return }
        var state: [String: Any] = ["status": status, "label": "\(UIDevice.current.model) · Tower app"]
        if let token { state["apns"] = ["token": token, "topic": Bundle.main.bundleIdentifier ?? "", "sandbox": Self.sandbox] }
        if let error { state["error"] = error }
        guard let data = try? JSONSerialization.data(withJSONObject: state), let json = String(data: data, encoding: .utf8) else { return }
        webView.evaluateJavaScript("window.towerNative = \(json); window.towerNativeUpdate && window.towerNativeUpdate(window.towerNative);")
    }

    private static func name(_ s: UNAuthorizationStatus) -> String {
        switch s {
        case .authorized, .provisional, .ephemeral: return "authorized"
        case .denied: return "denied"
        default: return "notDetermined"
        }
    }

    /// Whether APNs gives sandbox tokens: development-signed builds (SideStore, Xcode) carry aps-environment
    /// "development" in their embedded profile; App Store builds have no embedded profile.
    static let sandbox: Bool = {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url) else { return false }
        return apsEnvironment(provisioningProfile: data) != "production"
    }()

    /// The aps-environment entitlement of an embedded.mobileprovision (a CMS envelope around an XML plist).
    nonisolated static func apsEnvironment(provisioningProfile data: Data) -> String? {
        guard let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex),
              let plist = try? PropertyListSerialization.propertyList(from: Data(data[start.lowerBound..<end.upperBound]), format: nil),
              let entitlements = (plist as? [String: Any])?["Entitlements"] as? [String: Any] else { return nil }
        return entitlements["aps-environment"] as? String
    }
}

/// Receives the APNs token and shows notifications while the app is in front.
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        Task { @MainActor in PushBridge.shared.start() }
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Task { @MainActor in PushBridge.shared.didRegister(deviceToken) }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        Task { @MainActor in PushBridge.shared.didFail(error) }
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .list, .sound])
    }
}
