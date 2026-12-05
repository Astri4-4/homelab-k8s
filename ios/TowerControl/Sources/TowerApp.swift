import SwiftUI
import WebKit
import Security

@main
struct TowerApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        WindowGroup { RootView() }
    }
}

let towerBackground = Color(red: 0x11 / 255, green: 0x11 / 255, blue: 0x11 / 255)

// MARK: - Settings (URL + user in UserDefaults, password in the Keychain)

final class Settings: ObservableObject {
    @AppStorage("serverURL") var serverURL = "http://tower.home.sachaguerin.fr"
    @AppStorage("username") var username = "admin"
    @Published var password: String = Keychain.read() ?? ""

    var isComplete: Bool { url != nil }   // the account is optional: the page has its own sign-in
    var url: URL? {
        guard let u = URL(string: serverURL.trimmingCharacters(in: .whitespaces)), let s = u.scheme, ["http", "https"].contains(s), u.host != nil else { return nil }
        return u
    }
    func savePassword(_ value: String) { password = value; Keychain.write(value) }
}

enum Keychain {
    private static let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "tower-control", kSecAttrAccount as String: "basic-auth"]

    static func read() -> String? {
        var q = query
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func write(_ value: String) {
        SecItemDelete(query as CFDictionary)
        var q = query
        q[kSecValueData as String] = Data(value.utf8)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        SecItemAdd(q as CFDictionary, nil)
    }
}

// MARK: - Root

struct RootView: View {
    @StateObject private var settings = Settings()
    @StateObject private var web = WebState()
    @State private var showSettings = false

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            towerBackground.ignoresSafeArea()
            if settings.isComplete, let url = settings.url {
                TowerWebView(url: url, settings: settings, state: web)
                    .ignoresSafeArea(edges: .bottom)
                if let error = web.error {
                    ErrorView(message: error, retry: { web.reloadToken += 1 }, openSettings: { showSettings = true })
                }
                if web.loading && web.error == nil {
                    ProgressView().tint(.white).frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                Button { showSettings = true } label: {
                    Image(systemName: "gearshape.fill")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(.white)
                        .frame(width: 44, height: 44)
                        .background(.ultraThinMaterial, in: Circle())
                }
                .accessibilityLabel("Settings")
                .padding(16)
            } else {
                SettingsView(settings: settings, firstRun: true) { web.reloadToken += 1 }
            }
        }
        .preferredColorScheme(.dark)
        .sheet(isPresented: $showSettings) {
            NavigationStack { SettingsView(settings: settings, firstRun: false) { showSettings = false; web.error = nil; web.reloadToken += 1 } }
        }
    }
}

struct ErrorView: View {
    let message: String
    let retry: () -> Void
    let openSettings: () -> Void

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: "antenna.radiowaves.left.and.right.slash").font(.system(size: 40)).foregroundStyle(.secondary)
            Text("Can't reach Tower Control").font(.headline)
            Text(message).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Text("Tower is only reachable on the home network (or over the VPN).").font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
            HStack {
                Button("Retry", action: retry).buttonStyle(.borderedProminent)
                Button("Settings", action: openSettings).buttonStyle(.bordered)
            }
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(towerBackground)
    }
}

// MARK: - Settings screen

struct SettingsView: View {
    @ObservedObject var settings: Settings
    let firstRun: Bool
    let onSave: () -> Void
    @State private var url = ""
    @State private var user = ""
    @State private var password = ""

    var body: some View {
        Form {
            Section {
                TextField("http://tower.home.example.fr", text: $url)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
            } header: { Text("Tower Control URL") } footer: { Text("The address of the Tower Control page in your homelab.") }
            Section {
                TextField("Username", text: $user).textInputAutocapitalization(.never).autocorrectionDisabled()
                SecureField("Password", text: $password)
            } header: { Text("Account (optional)") } footer: {
                Text("Your Tower account, used to sign in automatically. Leave empty to sign in on the page. Create an account on the page with an invitation code.")
            }
            Section {
                Button(firstRun ? "Connect" : "Save") {
                    settings.serverURL = url.trimmingCharacters(in: .whitespaces)
                    settings.username = user.trimmingCharacters(in: .whitespaces)
                    settings.savePassword(password)
                    onSave()
                }
                .disabled(URL(string: url)?.host == nil)
            }
        }
        .navigationTitle(firstRun ? "Tower Control" : "Settings")
        .scrollContentBackground(.hidden)
        .background(towerBackground)
        .onAppear { url = settings.serverURL; user = settings.username; password = settings.password }
    }
}

// MARK: - Web view

final class WebState: ObservableObject {
    @Published var loading = true
    @Published var error: String?
    @Published var reloadToken = 0
}

struct TowerWebView: UIViewRepresentable {
    let url: URL
    let settings: Settings
    @ObservedObject var state: WebState

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        config.userContentController.add(PushBridge.shared, name: "tower")   // page -> app: "enablePush"
        let view = WKWebView(frame: .zero, configuration: config)
        view.navigationDelegate = context.coordinator
        view.uiDelegate = context.coordinator
        view.isOpaque = false
        view.backgroundColor = UIColor(red: 0x11 / 255, green: 0x11 / 255, blue: 0x11 / 255, alpha: 1)
        view.scrollView.backgroundColor = view.backgroundColor
        view.allowsBackForwardNavigationGestures = true
        let refresh = UIRefreshControl()
        refresh.tintColor = .white
        refresh.addTarget(context.coordinator, action: #selector(Coordinator.pullToRefresh(_:)), for: .valueChanged)
        view.scrollView.refreshControl = refresh
        PushBridge.shared.webView = view
        context.coordinator.load(view)
        return view
    }

    func updateUIView(_ view: WKWebView, context: Context) {
        let c = context.coordinator
        c.parent = self
        if c.loadedToken != state.reloadToken || c.loadedURL != url { c.load(view) }
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        var parent: TowerWebView
        var loadedToken = -1
        var loadedURL: URL?
        private var authAttempts = 0

        init(_ parent: TowerWebView) { self.parent = parent }

        func load(_ view: WKWebView) {
            loadedToken = parent.state.reloadToken
            loadedURL = parent.url
            authAttempts = 0
            setState(loading: true, error: nil)
            var request = URLRequest(url: parent.url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
            // Send the saved account up front: Tower answers with a session cookie and skips its sign-in page.
            // Without a saved password (or if it is wrong) the page shows its own sign-in form.
            let user = parent.settings.username, password = parent.settings.password
            if !user.isEmpty, !password.isEmpty, let token = "\(user):\(password)".data(using: .utf8)?.base64EncodedString() {
                request.setValue("Basic \(token)", forHTTPHeaderField: "Authorization")
            }
            view.load(request)
        }

        @objc func pullToRefresh(_ sender: UIRefreshControl) {
            (sender.superview?.superview as? WKWebView)?.reload()
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { sender.endRefreshing() }
        }

        private func setState(loading: Bool, error: String?) {
            DispatchQueue.main.async {
                self.parent.state.loading = loading
                self.parent.state.error = error
            }
        }

        // Basic auth from the stored credentials; a second challenge means they are wrong.
        func webView(_ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            let method = challenge.protectionSpace.authenticationMethod
            guard method == NSURLAuthenticationMethodHTTPBasic || method == NSURLAuthenticationMethodDefault else {
                completionHandler(.performDefaultHandling, nil); return
            }
            authAttempts += 1
            if authAttempts > 1 || challenge.previousFailureCount > 0 {
                setState(loading: false, error: "Wrong username or password.")
                completionHandler(.cancelAuthenticationChallenge, nil); return
            }
            completionHandler(.useCredential, URLCredential(user: parent.settings.username, password: parent.settings.password, persistence: .forSession))
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            setState(loading: false, error: nil)
            Task { @MainActor in PushBridge.shared.publish() }   // the page gets the push state (and refreshes the token on Tower)
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { fail(error) }
        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) { fail(error) }

        private func fail(_ error: Error) {
            let e = error as NSError
            if e.domain == NSURLErrorDomain && e.code == NSURLErrorCancelled { return } // superseded navigation, or our own auth cancel
            setState(loading: false, error: e.localizedDescription)
        }

        // Links to other homelab UIs (Grafana, Kibana, ...) open in Safari.
        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            if let target = action.request.url, target.host != parent.url.host, action.navigationType == .linkActivated || action.targetFrame == nil {
                UIApplication.shared.open(target)
                decisionHandler(.cancel); return
            }
            decisionHandler(.allow)
        }

        func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
            if let target = action.request.url { UIApplication.shared.open(target) }
            return nil
        }
    }
}
