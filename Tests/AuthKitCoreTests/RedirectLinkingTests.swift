import AuthKitTestSupport
import CryptoKit
import Foundation
import Testing

@testable import AuthKitCore

@MainActor
@Suite struct RedirectLinkingTests {
    static let redirect = URL(string: "myapp://auth/link")!
    static let linkURL = "https://auth.example.com/api/auth-kit/native/link?code=abc"
    static let accounts: [[String: Any]] = [["id": "acc-9", "providerId": "microsoft", "accountId": "m1"]]
    static let verifier = LinkVerifier(verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")

    func harness(callback: String) -> Harness {
        let h = Harness(signedIn: true)
        h.web.result = .success(URL(string: callback)!)
        h.server.on("POST", "/api/auth-kit/native/link-intent", .json(200, ["url": Self.linkURL, "expiresIn": 180]))
        h.server.on(
            "POST", "/api/auth-kit/native/link-confirm", .json(200, ["linked": true, "providerId": "microsoft"]))
        h.server.on("GET", "/api/auth/list-accounts", .json(200, Self.accounts))
        return h
    }

    func link(_ h: Harness) async throws -> [LinkedAccount] {
        try await h.client.linkWithRedirect(provider: "microsoft", redirect: Self.redirect, verifier: Self.verifier)
    }

    @Test func verifierAndChallengeFollowRFC7636() {
        // RFC 7636 appendix B.
        #expect(Self.verifier.challenge == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        let fresh = LinkVerifier()
        #expect((43...128).contains(fresh.verifier.count))
        #expect(fresh.verifier.allSatisfy { $0.isLetter || $0.isNumber || "-._~".contains($0) })
        #expect(fresh.challenge.count == 43)
        #expect(LinkVerifier().verifier != fresh.verifier)
    }

    @Test func pendingTicketIsConfirmedWithVerifier() async throws {
        let h = harness(callback: "myapp://auth/link?result=pending&ticket=t-123")
        let accounts = try await link(h)
        #expect(accounts.map(\.providerId) == ["microsoft"])

        let intent = try #require(h.server.requests("POST", "/api/auth-kit/native/link-intent").first)
        #expect(intent.header("Authorization") == "Bearer session-1")
        #expect(
            intent.json as NSDictionary == [
                "provider": "microsoft", "redirect": "myapp://auth/link",
                "codeChallenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ])
        let opened = try #require(h.web.opened.first)
        #expect(opened.url.absoluteString == Self.linkURL)
        #expect(opened.callback == Self.redirect)

        let confirm = try #require(h.server.requests("POST", "/api/auth-kit/native/link-confirm").first)
        #expect(confirm.header("Authorization") == "Bearer session-1")
        #expect(
            confirm.json as NSDictionary == [
                "ticket": "t-123", "codeVerifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            ])
        #expect(h.server.requests("GET", "/api/auth/list-accounts").count == 1)
    }

    @Test func alreadyLinkedSkipsConfirm() async throws {
        let h = harness(callback: "myapp://auth/link?result=linked")
        #expect(try await link(h).count == 1)
        #expect(h.server.requests("POST", "/api/auth-kit/native/link-confirm").isEmpty)
    }

    @Test func pendingWithoutTicketIsInvalid() async {
        let h = harness(callback: "myapp://auth/link?result=pending")
        await #expect(throws: AuthError.invalidResponse("Link callback has no ticket")) { try await link(h) }
        #expect(h.server.requests("POST", "/api/auth-kit/native/link-confirm").isEmpty)
    }

    @Test(arguments: [
        (400, "INVALID_TICKET"), (403, "INVALID_CODE_VERIFIER"), (403, "USER_MISMATCH"),
        (409, "ACCOUNT_ALREADY_LINKED"),
    ])
    func confirmErrorsAreThrown(status: Int, code: String) async {
        let h = harness(callback: "myapp://auth/link?result=pending&ticket=t-1")
        h.server.on("POST", "/api/auth-kit/native/link-confirm", .error(status, code: code, message: "m"))
        await #expect(throws: AuthError.server(status: status, code: code, message: "m")) { try await link(h) }
        #expect(h.client.state == .signedIn(Fixtures.authUser))
    }

    @Test func signedOutDuringBrowserDoesNotConfirm() async throws {
        let h = harness(callback: "myapp://auth/link?result=pending&ticket=t-1")
        h.server.on("POST", "/api/auth/sign-out", .json(200, ["success": true]))
        let client = h.client
        h.web.onOpen = { Task { await client.signOut() } }
        h.web.delay = 0.1
        await #expect(throws: AuthError.sessionExpired) { try await link(h) }
        #expect(h.server.requests("POST", "/api/auth-kit/native/link-confirm").isEmpty)
    }

    @Test func errorCallbackThrowsItsCode() async {
        let h = harness(callback: "myapp://auth/link?error=account_already_linked_to_different_user")
        await #expect(
            throws: AuthError.server(status: 400, code: "account_already_linked_to_different_user", message: nil)
        ) { try await link(h) }
        #expect(h.server.requests("GET", "/api/auth/list-accounts").isEmpty)
    }

    @Test func sessionExpiredCallbackWithDeadSessionSignsOut() async {
        let h = harness(callback: "myapp://auth/link?error=session_expired")
        h.server.on("GET", "/api/auth/list-accounts", .error(401, code: "UNAUTHORIZED"))
        await #expect(throws: AuthError.sessionExpired) { try await link(h) }
        #expect(h.client.state == .signedOut)
    }

    @Test func rejectedIntentNeverOpensBrowser() async {
        let h = harness(callback: "myapp://auth/link?result=pending&ticket=t")
        h.server.on("POST", "/api/auth-kit/native/link-intent", .error(400, code: "INVALID_REDIRECT", message: "m"))
        await #expect(throws: AuthError.server(status: 400, code: "INVALID_REDIRECT", message: "m")) {
            try await link(h)
        }
        #expect(h.web.opened.isEmpty)
    }

    @Test func rateLimitCarriesRetryAfter() async {
        let h = harness(callback: "myapp://auth/link")
        h.server.on(
            "POST", "/api/auth-kit/native/link-intent",
            .json(429, ["code": "TOO_MANY_REQUESTS", "message": "slow down"], headers: ["Retry-After": "42"]))
        await #expect(throws: AuthError.rateLimited(retryAfter: 42)) { try await link(h) }
    }

    @Test func canceledBrowserThrowsCanceled() async {
        let h = harness(callback: "myapp://auth/link")
        h.web.result = .failure(.canceled)
        await #expect(throws: AuthError.canceled) { try await link(h) }
        #expect(h.server.requests("GET", "/api/auth/list-accounts").isEmpty)
    }

    @Test func needsSession() async {
        let h = Harness()
        await #expect(throws: AuthError.notSignedIn) {
            try await h.client.linkWithRedirect(provider: "microsoft", redirect: Self.redirect)
        }
    }

    /// 0.1.3 rules for our own routes: JSON content type, no Origin.
    @Test func ownRoutesSendJSONAndNoOrigin() async throws {
        let h = harness(callback: "myapp://auth/link?result=pending&ticket=t-1")
        _ = try await link(h)
        h.server.on("POST", "/api/auth/sign-in/social", h.signInResponse())
        h.server.on("POST", "/api/auth-kit/apple/authorization-code", .json(200, ["ok": true]))
        try await h.client.signInWithApple()
        let own = h.server.requests.filter { $0.method == "POST" && $0.path.hasPrefix("/api/auth-kit/") }
        #expect(own.count == 3)
        for r in own {
            #expect(r.header("Content-Type") == "application/json", "\(r.path)")
            #expect(r.header("Origin") == nil, "\(r.path)")
            #expect(r.header("Cookie") == nil, "\(r.path)")
        }
    }
}
