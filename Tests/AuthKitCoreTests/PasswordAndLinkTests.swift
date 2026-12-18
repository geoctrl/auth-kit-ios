import AuthKitTestSupport
import Foundation
import Testing

@testable import AuthKitCore

@MainActor
@Suite struct ConfigTests {
    @Test func fetchConfigKeepsOrderAndUnknownMethods() async throws {
        let h = Harness()
        h.server.on(
            "GET", "/api/auth-kit/config",
            .json(200, ["methods": ["email-password", "magic-link", "carrier-pigeon"], "version": "0.1.4"]))
        let config = try await h.client.fetchConfig()
        #expect(config.methods == [.emailPassword, .magicLink, SignInMethod(rawValue: "carrier-pigeon")])
        #expect(config.has(.magicLink) && !config.has(.passkey))
        #expect(config.version == "0.1.4")
        #expect(h.server.requests.first?.header("Authorization") == nil)
    }
}

@MainActor
@Suite struct PasswordTests {
    @Test func signUpWithVerificationRequiredDoesNotSignIn() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-up/email", .json(200, ["token": NSNull(), "user": Fixtures.user]))
        #expect(
            try await h.client.signUp(email: " A@B.com", password: "hunter22!", name: " Ada ") == .verificationEmailSent
        )
        #expect(h.client.state == .signedOut)
        #expect(h.storedToken == nil)
        #expect(
            h.server.requests.first?.json as NSDictionary? == [
                "email": "a@b.com", "password": "hunter22!", "name": "Ada",
            ])
    }

    @Test func signUpWithoutVerificationSignsIn() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-up/email", h.signInResponse())
        #expect(
            try await h.client.signUp(email: "a@b.com", password: "hunter22!", name: "Ada")
                == .signedIn(Fixtures.authUser))
        #expect(h.storedToken == "session-2")
    }

    @Test func signUpGate() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-up/email", .error(403, code: "SIGN_UP_NOT_ALLOWED", message: "Invite only"))
        await #expect(throws: AuthError.signUpNotAllowed(message: "Invite only")) {
            try await h.client.signUp(email: "a@b.com", password: "hunter22!", name: "Ada")
        }
    }

    @Test func signInStoresSession() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/email", h.signInResponse())
        try await h.client.signIn(email: "a@b.com", password: "hunter22!")
        #expect(h.client.state == .signedIn(Fixtures.authUser))
        #expect(h.server.requests.first?.header("Origin") == nil)
    }

    @Test func wrongPasswordIsNotASessionError() async {
        let h = Harness()
        h.server.on(
            "POST", "/api/auth/sign-in/email", .error(401, code: "INVALID_EMAIL_OR_PASSWORD", message: "Invalid"))
        await #expect(throws: AuthError.server(status: 401, code: "INVALID_EMAIL_OR_PASSWORD", message: "Invalid")) {
            try await h.client.signIn(email: "a@b.com", password: "nope")
        }
    }

    @Test func wrongPasswordWhileSignedInKeepsSession() async {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/sign-in/email", .error(401, code: "INVALID_EMAIL_OR_PASSWORD"))
        _ = try? await h.client.signIn(email: "a@b.com", password: "nope")
        #expect(h.client.state == .signedIn(Fixtures.authUser))
        #expect(h.storedToken == "session-1")
    }

    @Test func unverifiedEmail() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/email", .error(403, code: "EMAIL_NOT_VERIFIED"))
        h.server.on("POST", "/api/auth/send-verification-email", .json(200, ["status": true]))
        await #expect(throws: AuthError.emailNotVerified) { try await h.client.signIn(email: "a@b.com", password: "x") }
        try await h.client.resendVerificationEmail(to: "A@b.com")
        #expect(
            h.server.requests("POST", "/api/auth/send-verification-email").first?.json["email"] as? String == "a@b.com")
    }

    @Test func verifyEmailExpiredToken() async {
        let h = Harness()
        h.server.on("GET", "/api/auth/verify-email", .error(401, code: "TOKEN_EXPIRED"))
        await #expect(throws: AuthError.server(status: 401, code: "TOKEN_EXPIRED", message: "nope")) {
            try await h.client.verifyEmail(token: "t")
        }
    }

    @Test func requestAndResetPassword() async throws {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/request-password-reset", .json(200, ["status": true]))
        h.server.on("POST", "/api/auth/reset-password", .json(200, ["status": true]))
        try await h.client.requestPasswordReset(email: "a@b.com")
        try await h.client.resetPassword(token: "reset-1", newPassword: "new-password")
        #expect(
            h.server.requests("POST", "/api/auth/reset-password").first?.json as NSDictionary?
                == ["token": "reset-1", "newPassword": "new-password"])
        #expect(h.server.requests("POST", "/api/auth/reset-password").first?.header("Authorization") == nil)
        // The server ended every session, this one included.
        #expect(h.client.state == .signedOut)
    }

    @Test func changePasswordStoresTheNewToken() async throws {
        let h = Harness(signedIn: true)
        h.server.on("GET", "/api/auth/token", .json(200, ["token": Fixtures.jwt(exp: h.clock.now + 900)]))
        _ = try await h.client.backendToken()
        h.server.on("POST", "/api/auth/change-password", h.signInResponse(token: "session-new"))
        try await h.client.changePassword(current: "old-password", new: "new-password")
        let r = try #require(h.server.requests("POST", "/api/auth/change-password").first)
        #expect(r.header("Authorization") == "Bearer session-1")
        #expect(
            r.json as NSDictionary == [
                "currentPassword": "old-password", "newPassword": "new-password", "revokeOtherSessions": true,
            ])
        #expect(h.storedToken == "session-new")
        _ = try await h.client.backendToken()
        #expect(h.server.requests("GET", "/api/auth/token").last?.header("Authorization") == "Bearer session-new")
    }

    @Test func changePasswordWithoutRevokeKeepsToken() async throws {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/change-password", .json(200, ["token": NSNull(), "user": Fixtures.user]))
        try await h.client.changePassword(current: "a", new: "b", revokeOtherSessions: false)
        #expect(h.storedToken == "session-1")
    }

    @Test func changePasswordWrongCurrent() async {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/change-password", .error(400, code: "INVALID_PASSWORD"))
        await #expect(throws: AuthError.server(status: 400, code: "INVALID_PASSWORD", message: "nope")) {
            try await h.client.changePassword(current: "a", new: "b")
        }
        #expect(h.client.state == .signedIn(Fixtures.authUser))
    }
}

@MainActor
@Suite struct EmailLinkTests {
    static let links = EmailLinkURLs(
        magicLink: URL(string: "https://my.example.com/auth/magic-link")!,
        resetPassword: URL(string: "https://my.example.com/auth/reset-password")!,
        verifyEmail: URL(string: "myapp://auth/verify-email")!)

    @Test func magicLinkSendAndVerify() async throws {
        let h = Harness(emailLinks: Self.links)
        h.server.on("POST", "/api/auth/sign-in/magic-link", .json(200, ["status": true]))
        h.server.on(
            "GET", "/api/auth/magic-link/verify",
            .json(
                200, ["token": "ml-session", "user": Fixtures.user, "session": [:]],
                headers: ["set-auth-token": "ml-session"]))
        try await h.client.sendMagicLink(to: "A@b.com")
        #expect(h.server.requests.first?.json as NSDictionary? == ["email": "a@b.com"])

        let result = try await h.client.handle(url: URL(string: "https://my.example.com/auth/magic-link/?token=ml-1")!)
        #expect(result == .signedIn(Fixtures.authUser))
        let verify = try #require(h.server.requests("GET", "/api/auth/magic-link/verify").first)
        #expect(verify.query == ["token": "ml-1"])
        #expect(h.storedToken == "ml-session")
    }

    @Test func verifyEmailLink() async throws {
        let h = Harness(emailLinks: Self.links)
        h.server.on("GET", "/api/auth/verify-email", .json(200, ["status": true]))
        #expect(try await h.client.handle(url: URL(string: "myapp://auth/verify-email?token=v-1")!) == .emailVerified)
        #expect(h.server.requests.first?.query == ["token": "v-1"])
        #expect(h.client.state == .signedOut)
    }

    @Test func resetLinkReturnsToken() async throws {
        let h = Harness(emailLinks: Self.links)
        let result = try await h.client.handle(
            url: URL(string: "https://my.example.com/auth/reset-password?token=r-1")!)
        #expect(result == .resetPassword(token: "r-1"))
        #expect(h.server.requests.isEmpty)
    }

    @Test func otherURLsAreNotOurs() async throws {
        let h = Harness(emailLinks: Self.links)
        for url in [
            "https://my.example.com/auth/magic-linkx?token=1", "http://my.example.com/auth/magic-link?token=1",
            "https://evil.example.com/auth/magic-link?token=1", "myapp://other?token=1",
        ] {
            #expect(try await h.client.handle(url: URL(string: url)!) == nil, "\(url)")
        }
        #expect(
            try await Harness().client.handle(url: URL(string: "https://my.example.com/auth/magic-link?token=1")!)
                == nil)
        #expect(h.server.requests.isEmpty)
    }

    @Test func ourURLWithoutTokenThrows() async {
        let h = Harness(emailLinks: Self.links)
        await #expect(throws: AuthError.invalidResponse("Link has no token")) {
            try await h.client.handle(url: URL(string: "myapp://auth/verify-email")!)
        }
    }

    @Test func usedMagicLink() async {
        let h = Harness(emailLinks: Self.links)
        h.server.on("GET", "/api/auth/magic-link/verify", .error(400, code: "INVALID_TOKEN"))
        await #expect(throws: AuthError.server(status: 400, code: "INVALID_TOKEN", message: "nope")) {
            try await h.client.handle(url: URL(string: "https://my.example.com/auth/magic-link?token=old")!)
        }
        #expect(h.client.state == .signedOut)
    }
}
