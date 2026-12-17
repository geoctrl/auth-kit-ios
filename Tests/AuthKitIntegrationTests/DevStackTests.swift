import AuthKitCore
import Foundation
import Testing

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
    static func client(store: InMemoryCredentialStore = InMemoryCredentialStore()) -> AuthClient {
        AuthClient(configuration: AuthConfiguration(baseURL: authURL!, store: store))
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
