import Foundation
import Testing

@testable import AuthKitCore

/// Runs against the server's dev stack (`compose.yaml`) when these are set:
/// `AUTHKIT_INTEGRATION_URL` (auth service, e.g. http://localhost:3130) and
/// `AUTHKIT_FAKE_BACKEND_URL` (fake-backend, e.g. http://localhost:3230).
/// On the simulator, pass them as `TEST_RUNNER_AUTHKIT_…` to `xcodebuild test`.
enum DevStack {
    static let env = ProcessInfo.processInfo.environment
    static let authURL = env["AUTHKIT_INTEGRATION_URL"].flatMap(URL.init(string:))
    static let backendURL = env["AUTHKIT_FAKE_BACKEND_URL"].flatMap(URL.init(string:))
    static var enabled: Bool { authURL != nil && backendURL != nil }

    static func uniqueEmail() -> String {
        "ios-\(UUID().uuidString.prefix(8).lowercased())@example.com"
    }

    /// The newest sign-in code fake-backend received for `email`.
    static func latestCode(for email: String) async throws -> String {
        struct Emails: Decodable {
            struct Email: Decodable {
                var type: String
                var data: [String: JSONValue]
            }
            var emails: [Email]
        }
        var components = URLComponents(
            url: backendURL!.appendingPathComponent("test/emails"), resolvingAgainstBaseURL: false)!
        components.queryItems = [URLQueryItem(name: "to", value: email)]
        for _ in 0..<20 {
            let (data, _) = try await URLSession.shared.data(from: components.url!)
            let emails = try JSONDecoder().decode(Emails.self, from: data).emails
            if let code = emails.first(where: { $0.type == "sign-in-code" })?.data["code"]?.displayString {
                return code
            }
            try await Task.sleep(for: .milliseconds(250))
        }
        throw AuthError.invalidResponse("No sign-in code for \(email)")
    }

    /// Email-link pages the stack was started with (scripts/integration.sh).
    static let emailLinks = EmailLinkURLs(
        magicLink: URL(string: env["MAGIC_LINK_URL"] ?? "https://localhost/auth/magic-link"),
        resetPassword: URL(string: env["RESET_PASSWORD_URL"] ?? "https://localhost/auth/reset-password"),
        verifyEmail: URL(string: env["VERIFY_EMAIL_URL"] ?? "https://localhost/auth/verify-email"))

    /// The `url` of the newest email of `type` fake-backend received for `email`, once at least `count` arrived.
    static func latestLink(_ type: String, for email: String, count: Int = 1) async throws -> URL {
        struct Emails: Decodable {
            struct Email: Decodable {
                var type: String
                var data: [String: JSONValue]
            }
            var emails: [Email]
        }
        var components = URLComponents(
            url: backendURL!.appendingPathComponent("test/emails"), resolvingAgainstBaseURL: false)!
        components.queryItems = [URLQueryItem(name: "to", value: email)]
        for _ in 0..<20 {
            let (data, _) = try await URLSession.shared.data(from: components.url!)
            let emails = try JSONDecoder().decode(Emails.self, from: data).emails
            let matching = emails.filter { $0.type == type }
            if matching.count >= count, let link = matching.first?.data["url"]?.stringValue.flatMap(URL.init(string:)) {
                return link
            }
            try await Task.sleep(for: .milliseconds(250))
        }
        throw AuthError.invalidResponse("No \(type) email for \(email)")
    }

    static func setGate(deny: Bool, message: String? = nil) async throws {
        var request = URLRequest(url: backendURL!.appendingPathComponent("test/deny"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        var body: [String: Any] = ["deny": deny]
        if let message { body["message"] = message }
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        _ = try await URLSession.shared.data(for: request)
    }

    @MainActor
    static func client(store: InMemoryCredentialStore = InMemoryCredentialStore(), baseURL: URL? = nil) -> AuthClient {
        AuthClient(configuration: AuthConfiguration(baseURL: baseURL ?? authURL!, store: store, emailLinks: emailLinks))
    }
}

@MainActor
@Suite(.serialized, .enabled(if: DevStack.enabled, "Set AUTHKIT_INTEGRATION_URL and AUTHKIT_FAKE_BACKEND_URL"))
struct DevStackTests {
    @Test func serverVersionIsSupported() async throws {
        struct Health: Decodable {
            var ok: Bool
            var version: String
        }
        let (data, _) = try await URLSession.shared.data(from: DevStack.authURL!.appendingPathComponent("health"))
        let health = try JSONDecoder().decode(Health.self, from: data)
        #expect(health.ok)
        #expect(AuthKitVersion.supports(serverVersion: health.version), "server \(health.version)")
    }

    @Test func emailCodeSignInGetsJWTAndSurvivesRestore() async throws {
        let store = InMemoryCredentialStore()
        let client = DevStack.client(store: store)
        let email = DevStack.uniqueEmail()

        try await client.sendEmailCode(to: email)
        let user = try await client.verifyEmailCode(email: email, code: try await DevStack.latestCode(for: email))
        #expect(user.email == email)
        #expect(user.emailVerified)
        #expect(client.state == .signedIn(user))

        let jwt = try await client.backendToken()
        #expect(jwt.subject == user.id)
        #expect(jwt.email == email)
        #expect(jwt.emailVerified == true)
        #expect(jwt.raw.split(separator: ".").count == 3)
        let lifetime = try #require(jwt.expiresAt).timeIntervalSince(try #require(jwt.issuedAt))
        #expect(lifetime == 15 * 60)
        #expect(try await client.backendToken() == jwt)

        // A second client on the same store resumes the session.
        let relaunched = DevStack.client(store: store)
        await relaunched.restore()
        #expect(relaunched.state == .signedIn(user))
        #expect(try await relaunched.listAccounts().allSatisfy { $0.providerId != "apple" })
        #expect(try await relaunched.listPasskeys().isEmpty)

        // Sign out ends the session on the server too.
        await client.signOut()
        #expect(client.state == .signedOut)
        await relaunched.restore()
        #expect(relaunched.state == .signedOut)
    }

    @Test func passkeyRegisterThenSignIn() async throws {
        let passkeys = SoftwarePasskeys()
        let client = AuthClient(
            configuration: AuthConfiguration(baseURL: DevStack.authURL!, store: InMemoryCredentialStore()),
            apple: SystemAppleSignIn(), passkeys: passkeys, web: SystemWebAuthentication())
        let email = DevStack.uniqueEmail()
        try await client.sendEmailCode(to: email)
        let user = try await client.verifyEmailCode(email: email, code: try await DevStack.latestCode(for: email))

        let passkey = try await client.registerPasskey(name: "Software key")
        #expect(try await client.listPasskeys().map(\.id) == [passkey.id])

        await client.signOut()
        let signedIn = try await client.signInWithPasskey()
        #expect(signedIn.id == user.id)
        #expect(try await client.backendToken().subject == user.id)

        try await client.deletePasskey(id: passkey.id)
        #expect(try await client.listPasskeys().isEmpty)
    }

    /// An app may pass a session with a real cookie jar (`URLSession.shared` uses `HTTPCookieStorage.shared`).
    /// It must not matter: the challenge cookie is used once and never stored, so sign-out isn't refused with
    /// 403 MISSING_OR_NULL_ORIGIN.
    @Test func passkeySignInThenSignOutWithCookieKeepingSession() async throws {
        let jar = HTTPCookieStorage.shared
        let host = DevStack.authURL!.host!
        func clearJar() { for c in jar.cookies ?? [] where c.domain.contains(host) { jar.deleteCookie(c) } }
        clearJar()
        defer { clearJar() }
        let config = URLSessionConfiguration.default
        config.httpCookieStorage = jar
        config.httpShouldSetCookies = true
        let client = AuthClient(
            configuration: AuthConfiguration(
                baseURL: DevStack.authURL!, store: InMemoryCredentialStore(),
                urlSession: URLSession(configuration: config)),
            apple: SystemAppleSignIn(), passkeys: SoftwarePasskeys(), web: SystemWebAuthentication())
        let email = DevStack.uniqueEmail()
        try await client.sendEmailCode(to: email)
        try await client.verifyEmailCode(email: email, code: try await DevStack.latestCode(for: email))
        try await client.registerPasskey()
        await client.signOut()

        try await client.signInWithPasskey()
        #expect((jar.cookies ?? []).filter { $0.domain.contains(host) }.isEmpty)
        let bearer = try #require(client.currentSessionToken)
        await client.signOut()

        // The server ended that session, so sign-out wasn't refused.
        var check = URLRequest(url: DevStack.authURL!.appendingPathComponent("api/auth/get-session"))
        check.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        check.httpShouldHandleCookies = false
        let (data, _) = try await URLSession.shared.data(for: check)
        #expect(String(decoding: data, as: UTF8.self) == "null")
    }

    /// The auth URL under the other loopback name (127.0.0.1 vs localhost), so it isn't BETTER_AUTH_URL's host.
    static func otherHost() -> (url: URL, trustedOrigin: String) {
        var components = URLComponents(url: DevStack.authURL!, resolvingAgainstBaseURL: false)!
        let trusted = "\(components.scheme!)://\(components.host!)\(components.port.map { ":\($0)" } ?? "")"
        components.host = components.host == "localhost" ? "127.0.0.1" : "localhost"
        return (components.url!, trusted)
    }

    /// Plain calls under another host work because they carry no Origin (one would get 403 INVALID_ORIGIN).
    @Test func otherHostPlainCallsSendNoOrigin() async throws {
        let client = DevStack.client(baseURL: Self.otherHost().url)
        let email = DevStack.uniqueEmail()
        try await client.sendEmailCode(to: email)
        try await client.verifyEmailCode(email: email, code: try await DevStack.latestCode(for: email))
        #expect(try await client.deleteAccount() == .deleted)
    }

    /// Passkey verify under another host works with the app's Origin override.
    @Test func otherHostPasskeyWithOriginOverride() async throws {
        let (url, trusted) = Self.otherHost()
        let client = AuthClient(
            configuration: AuthConfiguration(baseURL: url, store: InMemoryCredentialStore(), requestOrigin: trusted),
            apple: SystemAppleSignIn(), passkeys: SoftwarePasskeys(), web: SystemWebAuthentication())
        let email = DevStack.uniqueEmail()
        try await client.sendEmailCode(to: email)
        let user = try await client.verifyEmailCode(email: email, code: try await DevStack.latestCode(for: email))
        try await client.registerPasskey()
        await client.signOut()
        #expect(try await client.signInWithPasskey().id == user.id)
    }

    // MARK: Sign-in methods (server 0.1.4+)

    @Test func configListsWhatTheStackTurnedOn() async throws {
        let config = try await DevStack.client().fetchConfig()
        // The dev stack turns every method on; the script turns Google on with placeholder values; Apple has no keys.
        #expect(config.methods == [.emailPassword, .emailOTP, .magicLink, .passkey, .google])
        #expect(AuthKitVersion.supports(serverVersion: config.version))
    }

    @Test func passwordSignUpVerifyAndSignIn() async throws {
        let client = DevStack.client()
        let email = DevStack.uniqueEmail()
        let password = "correct-horse-\(UUID().uuidString.prefix(6))"

        #expect(try await client.signUp(email: email, password: password, name: "Ada") == .verificationEmailSent)
        #expect(client.state == .signedOut)
        await #expect(throws: AuthError.emailNotVerified) { try await client.signIn(email: email, password: password) }

        _ = try await DevStack.latestLink("verify-email", for: email)
        try await client.resendVerificationEmail(to: email)
        let link = try await DevStack.latestLink("verify-email", for: email, count: 2)
        #expect(DevStack.emailLinks.verifyEmail.map { EmailLinkURLs.samePage($0, link) } == true)
        #expect(try await client.handle(url: link) == .emailVerified)
        #expect(client.state == .signedOut)

        let user = try await client.signIn(email: email, password: password)
        #expect(user.email == email && user.emailVerified && user.name == "Ada")
        #expect(try await client.backendToken().subject == user.id)

        do {
            try await client.signIn(email: email, password: "wrong-password")
            Issue.record("wrong password accepted")
        } catch AuthError.server(401, let code, _) {
            #expect(code == "INVALID_EMAIL_OR_PASSWORD")
        }
        #expect(client.state == .signedIn(user))

        // Signing up again with the same email looks the same and signs nothing in.
        #expect(
            try await DevStack.client().signUp(email: email, password: "other-password", name: "X")
                == .verificationEmailSent)
    }

    func verifiedPasswordUser() async throws -> (email: String, password: String) {
        let email = DevStack.uniqueEmail()
        let password = "pw-\(UUID().uuidString)"
        let client = DevStack.client()
        _ = try await client.signUp(email: email, password: password, name: "Pat")
        _ = try await client.handle(url: try await DevStack.latestLink("verify-email", for: email))
        return (email, password)
    }

    @Test func changePasswordKeepsThisDeviceAndEndsOthers() async throws {
        let (email, password) = try await verifiedPasswordUser()
        let phone = DevStack.client()
        let tablet = DevStack.client()
        try await phone.signIn(email: email, password: password)
        try await tablet.signIn(email: email, password: password)
        let oldToken = phone.currentSessionToken

        try await phone.changePassword(current: password, new: "new-\(password)")
        #expect(phone.currentSessionToken != oldToken)
        #expect(try await phone.backendToken().email == email)
        await phone.restore()
        #expect(phone.state.user?.email == email)

        await tablet.restore()
        #expect(tablet.state == .signedOut)

        do {
            try await phone.changePassword(current: "not-it", new: "whatever-123")
            Issue.record("wrong current password accepted")
        } catch AuthError.server(400, let code, _) {
            #expect(code == "INVALID_PASSWORD")
        }
        try await DevStack.client().signIn(email: email, password: "new-\(password)")
    }

    @Test func forgotPasswordResetEndsSessions() async throws {
        let (email, password) = try await verifiedPasswordUser()
        let client = DevStack.client()
        try await client.signIn(email: email, password: password)

        try await DevStack.client().requestPasswordReset(email: email)
        try await DevStack.client().requestPasswordReset(email: DevStack.uniqueEmail())  // unknown: same answer
        let link = try await DevStack.latestLink("reset-password", for: email)
        guard case .resetPassword(let token)? = try await DevStack.client().handle(url: link) else {
            Issue.record("not a reset link: \(link)")
            return
        }
        try await DevStack.client().resetPassword(token: token, newPassword: "reset-\(password)")
        await #expect(throws: AuthError.self) {
            try await DevStack.client().resetPassword(token: token, newPassword: "again-\(password)")
        }

        await client.restore()
        #expect(client.state == .signedOut)
        await #expect(throws: AuthError.self) { try await client.signIn(email: email, password: password) }
        try await client.signIn(email: email, password: "reset-\(password)")
    }

    @Test func magicLinkSignsInOnce() async throws {
        let client = DevStack.client()
        let email = DevStack.uniqueEmail()
        try await client.sendMagicLink(to: email, name: "Mo")
        let link = try await DevStack.latestLink("magic-link", for: email)
        guard case .signedIn(let user)? = try await client.handle(url: link) else {
            Issue.record("magic link didn't sign in")
            return
        }
        #expect(user.email == email && user.emailVerified)
        #expect(try await client.backendToken().subject == user.id)

        do {
            _ = try await DevStack.client().handle(url: link)
            Issue.record("magic link worked twice")
        } catch AuthError.server(400, let code, _) {
            #expect(code == "INVALID_TOKEN")
        }
    }

    @Test func magicLinkAsksTheGate() async throws {
        try await DevStack.setGate(deny: true, message: "Invite only for now.")
        defer { Task { try? await DevStack.setGate(deny: false) } }
        let client = DevStack.client()
        let email = DevStack.uniqueEmail()
        try await client.sendMagicLink(to: email)
        do {
            _ = try await client.handle(url: try await DevStack.latestLink("magic-link", for: email))
            Issue.record("gate let a magic-link user in")
        } catch AuthError.signUpNotAllowed(let message) {
            #expect(message == "Invite only for now.")
        }
        try await DevStack.setGate(deny: false)
    }

    // MARK: Linking through a redirect provider (server 0.1.3+)

    static let appLink = URL(string: "authkit-dev://auth/callback")!

    func signedInClient(browser: HTTPBrowser) async throws -> AuthClient {
        let client = AuthClient(
            configuration: AuthConfiguration(baseURL: DevStack.authURL!, store: InMemoryCredentialStore()),
            apple: SystemAppleSignIn(), passkeys: SystemPasskeys(), web: browser)
        let email = DevStack.uniqueEmail()
        try await client.sendEmailCode(to: email)
        try await client.verifyEmailCode(email: email, code: try await DevStack.latestCode(for: email))
        return client
    }

    @Test func linkIntentValidatesRedirectAndProvider() async throws {
        let browser = HTTPBrowser()
        let client = try await signedInClient(browser: browser)
        do {
            try await client.linkWithRedirect(provider: "google", redirect: URL(string: "https://evil.example/cb")!)
            Issue.record("bad redirect accepted")
        } catch AuthError.server(400, let code, _) {
            #expect(code == "INVALID_REDIRECT")
        }
        do {
            try await client.linkWithRedirect(provider: "github", redirect: Self.appLink)
            Issue.record("unknown provider accepted")
        } catch AuthError.server(400, let code, _) {
            #expect(code == "PROVIDER_NOT_FOUND")
        }
        #expect(browser.visits.isEmpty)

        // The client always sends a valid challenge; check the server's rule with a raw call.
        var raw = URLRequest(url: DevStack.authURL!.appendingPathComponent("api/auth-kit/native/link-intent"))
        raw.httpMethod = "POST"
        raw.setValue("application/json", forHTTPHeaderField: "Content-Type")
        raw.setValue("Bearer \(client.currentSessionToken!)", forHTTPHeaderField: "Authorization")
        raw.httpBody = try JSONSerialization.data(withJSONObject: [
            "provider": "google", "redirect": Self.appLink.absoluteString, "codeChallenge": "short",
        ])
        let (data, response) = try await URLSession.shared.data(for: raw)
        #expect((response as? HTTPURLResponse)?.statusCode == 400)
        #expect(String(decoding: data, as: UTF8.self).contains("INVALID_CODE_CHALLENGE"))
    }

    /// The provider can't run without real keys, so the browser stands in for its return with a ticket the
    /// server never issued: the client's confirm call reaches the real server and is refused.
    @Test func confirmRejectsATicketTheServerDidNotIssue() async throws {
        let browser = HTTPBrowser()
        browser.forcedResult = URL(string: "\(Self.appLink.absoluteString)?result=pending&ticket=not-a-real-ticket")
        let client = try await signedInClient(browser: browser)
        do {
            try await client.linkWithRedirect(provider: "google", redirect: Self.appLink)
            Issue.record("a made-up ticket linked")
        } catch AuthError.server(400, let code, _) {
            #expect(code == "INVALID_TICKET")
        }
        #expect(browser.visits.first?.firstLocation?.host == "accounts.google.com")
        #expect(client.state.user != nil)
        #expect(try await client.listAccounts().isEmpty)
    }

    /// Needs the Google provider on (scripts/integration.sh sets placeholder client values). The real provider
    /// round trip needs real keys; this checks the URL goes to Google with no credentials and works only once.
    @Test func linkURLCarriesNoTokenAndIsSingleUse() async throws {
        let browser = HTTPBrowser()
        browser.extraOpens = 1
        let client = try await signedInClient(browser: browser)
        let rawToken = try #require(client.currentSessionToken?.split(separator: ".").first.map(String.init))

        do {
            try await client.linkWithRedirect(provider: "google", redirect: Self.appLink)
            Issue.record("a reused link code linked")
        } catch AuthError.server(400, let code, _) {
            #expect(code == "invalid_link_code")
        }

        #expect(browser.visits.count == 2)
        let first = try #require(browser.visits.first)
        #expect(first.opened.host == DevStack.authURL!.host)
        #expect(first.opened.path == "/api/auth-kit/native/link")
        #expect(!first.opened.absoluteString.contains(rawToken))
        let provider = try #require(first.firstLocation)
        #expect(provider.host == "accounts.google.com")
        #expect(!provider.absoluteString.contains(rawToken))
        #expect(!first.setCookies.joined().contains(rawToken))
        #expect(client.state.user != nil)
    }

    @Test func wrongCodeIsRejected() async throws {
        let client = DevStack.client()
        let email = DevStack.uniqueEmail()
        try await client.sendEmailCode(to: email)
        let code = try await DevStack.latestCode(for: email)
        let wrong = code == "000000" ? "111111" : "000000"
        do {
            try await client.verifyEmailCode(email: email, code: wrong)
            Issue.record("wrong code accepted")
        } catch AuthError.server(let status, _, _) {
            #expect(status == 400 || status == 403)
        }
        #expect(client.state == .signedOut)
    }

    @Test func signUpGateDenialCarriesBackendMessage() async throws {
        try await DevStack.setGate(deny: true, message: "Invite only for now.")
        defer { Task { try? await DevStack.setGate(deny: false) } }
        let client = DevStack.client()
        let email = DevStack.uniqueEmail()
        do {
            try await client.sendEmailCode(to: email)
            try await client.verifyEmailCode(email: email, code: try await DevStack.latestCode(for: email))
            Issue.record("gate let a new user in")
        } catch AuthError.signUpNotAllowed(let message) {
            #expect(message == "Invite only for now.")
        }
        try await DevStack.setGate(deny: false)
    }

    @Test func deleteAccountSignsOut() async throws {
        let client = DevStack.client()
        let email = DevStack.uniqueEmail()
        try await client.sendEmailCode(to: email)
        try await client.verifyEmailCode(email: email, code: try await DevStack.latestCode(for: email))
        #expect(try await client.deleteAccount() == .deleted)
        #expect(client.state == .signedOut)
    }
}
