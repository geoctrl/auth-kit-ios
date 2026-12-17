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
        AuthClient(configuration: AuthConfiguration(baseURL: baseURL ?? authURL!, store: store))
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
