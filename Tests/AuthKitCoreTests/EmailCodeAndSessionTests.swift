import AuthKitTestSupport
import Foundation
import Testing

@testable import AuthKitCore

@MainActor
@Suite struct EmailCodeTests {
    @Test func sendEmailCodePostsSignInType() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/email-otp/send-verification-otp", .json(200, ["success": true]))
        try await h.client.sendEmailCode(to: "  A@B.com ")
        let r = try #require(h.server.requests.first)
        #expect(r.json["email"] as? String == "a@b.com")
        #expect(r.json["type"] as? String == "sign-in")
        #expect(r.header("Origin") == nil)
        #expect(r.header("Authorization") == nil)
        #expect(!r.handlesCookies)
    }

    @Test func verifyEmailCodeSignsInAndStoresToken() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/email-otp", h.signInResponse())
        let user = try await h.client.verifyEmailCode(email: "a@b.com", code: " 123456 ")
        #expect(user == Fixtures.authUser)
        #expect(h.client.state == .signedIn(Fixtures.authUser))
        #expect(h.storedToken == "session-2")
        #expect(try h.store.read("user") != nil)
        let body = h.server.requests.first!.json
        #expect(body["otp"] as? String == "123456")
    }

    @Test func tokenFromBodyWhenHeaderMissing() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/email-otp", .json(200, ["token": "body-token", "user": Fixtures.user]))
        try await h.client.verifyEmailCode(email: "a@b.com", code: "1")
        #expect(h.storedToken == "body-token")
    }

    @Test func signUpGateDenialSurfacesBackendMessage() async throws {
        let h = Harness()
        h.server.on(
            "POST", "/api/auth/sign-in/email-otp",
            .error(403, code: "SIGN_UP_NOT_ALLOWED", message: "Full Plate is invite-only for now."))
        await #expect(throws: AuthError.signUpNotAllowed(message: "Full Plate is invite-only for now.")) {
            try await h.client.verifyEmailCode(email: "a@b.com", code: "1")
        }
        #expect(h.client.state == .signedOut)
    }

    @Test func wrongCodeIsAServerError() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/email-otp", .error(400, code: "INVALID_OTP", message: "Invalid OTP"))
        await #expect(throws: AuthError.server(status: 400, code: "INVALID_OTP", message: "Invalid OTP")) {
            try await h.client.verifyEmailCode(email: "a@b.com", code: "1")
        }
    }

    @Test func networkFailureIsNetworkError() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/email-otp/send-verification-otp", .networkFailure)
        do {
            try await h.client.sendEmailCode(to: "a@b.com")
            Issue.record("expected throw")
        } catch let error as AuthError {
            guard case .network = error else { throw error }
        }
    }
}

@MainActor
@Suite struct SessionTests {
    @Test func noStoredTokenStartsSignedOut() async {
        let h = Harness()
        #expect(h.client.state == .signedOut)
        await h.client.restore()
        #expect(h.client.state == .signedOut)
        #expect(h.server.requests.isEmpty)
    }

    @Test func storedSessionShowsSavedUserBeforeRestore() {
        let h = Harness(signedIn: true)
        #expect(h.client.state == .signedIn(Fixtures.authUser))
    }

    @Test func storedTokenWithoutUserIsUnknown() {
        let h = Harness(signedIn: true, savedUser: false)
        #expect(h.client.state == .unknown)
    }

    @Test func restoreConfirmsSessionWithBearer() async throws {
        let h = Harness(signedIn: true, savedUser: false)
        var renamed = Fixtures.user
        renamed["name"] = "Ada L"
        h.server.on("GET", "/api/auth/get-session", .json(200, ["session": ["token": "session-1"], "user": renamed]))
        await h.client.restore()
        #expect(h.client.currentUser?.name == "Ada L")
        #expect(h.server.requests.first?.header("Authorization") == "Bearer session-1")
    }

    @Test func restoreWithNullSessionSignsOut() async {
        let h = Harness(signedIn: true)
        h.server.on("GET", "/api/auth/get-session", .json(200, NSNull()))
        await h.client.restore()
        #expect(h.client.state == .signedOut)
        #expect(h.storedToken == nil)
    }

    @Test func restoreWith401SignsOut() async {
        let h = Harness(signedIn: true)
        h.server.on("GET", "/api/auth/get-session", .error(401, code: "UNAUTHORIZED"))
        await h.client.restore()
        #expect(h.client.state == .signedOut)
    }

    @Test func restoreOfflineKeepsSavedUser() async {
        let h = Harness(signedIn: true)
        h.server.on("GET", "/api/auth/get-session", .networkFailure)
        await h.client.restore()
        #expect(h.client.state == .signedIn(Fixtures.authUser))
        #expect(h.storedToken == "session-1")
    }

    @Test func stateUpdatesYieldsCurrentThenChanges() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/email-otp", h.signInResponse())
        h.server.on("POST", "/api/auth/sign-out", .json(200, ["success": true]))
        var iterator = h.client.stateUpdates().makeAsyncIterator()
        #expect(await iterator.next() == .signedOut)
        try await h.client.verifyEmailCode(email: "a@b.com", code: "1")
        #expect(await iterator.next() == .signedIn(Fixtures.authUser))
        await h.client.signOut()
        #expect(await iterator.next() == .signedOut)
    }

    @Test func signOutClearsLocallyEvenIfServerFails() async {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/sign-out", .networkFailure)
        await h.client.signOut()
        #expect(h.client.state == .signedOut)
        #expect(h.storedToken == nil)
        #expect(h.server.requests("POST", "/api/auth/sign-out").first?.header("Authorization") == "Bearer session-1")
    }

    @Test func refreshUserWithoutSessionThrows() async {
        let h = Harness()
        await #expect(throws: AuthError.notSignedIn) { try await h.client.refreshUser() }
    }
}
