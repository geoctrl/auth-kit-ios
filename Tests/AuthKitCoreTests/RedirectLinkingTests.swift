import AuthKitTestSupport
import Foundation
import Testing

@testable import AuthKitCore

@MainActor
@Suite struct RedirectLinkingTests {
    static let redirect = URL(string: "myapp://auth/link")!
    static let linkURL = "https://auth.example.com/api/auth-kit/native/link?code=abc"
    static let accounts: [[String: Any]] = [["id": "acc-9", "providerId": "microsoft", "accountId": "m1"]]

    func harness(callback: String) -> Harness {
        let h = Harness(signedIn: true)
        h.web.result = .success(URL(string: callback)!)
        h.server.on("POST", "/api/auth-kit/native/link-intent", .json(200, ["url": Self.linkURL, "expiresIn": 180]))
        h.server.on("GET", "/api/auth/list-accounts", .json(200, Self.accounts))
        return h
    }

    @Test func linksAndReturnsRefreshedAccounts() async throws {
        let h = harness(callback: "myapp://auth/link?result=linked")
        let accounts = try await h.client.linkWithRedirect(provider: "microsoft", redirect: Self.redirect)
        #expect(accounts.map(\.providerId) == ["microsoft"])

        let intent = try #require(h.server.requests("POST", "/api/auth-kit/native/link-intent").first)
        #expect(intent.header("Authorization") == "Bearer session-1")
        #expect(intent.header("Origin") == nil)
        #expect(intent.json as NSDictionary == ["provider": "microsoft", "redirect": "myapp://auth/link"])
        let opened = try #require(h.web.opened.first)
        #expect(opened.url.absoluteString == Self.linkURL)
        #expect(opened.callback == Self.redirect)
        #expect(h.server.requests("GET", "/api/auth/list-accounts").count == 1)
    }

    @Test func missingResultStillRefreshes() async throws {
        let h = harness(callback: "myapp://auth/link")
        #expect(try await h.client.linkWithRedirect(provider: "microsoft", redirect: Self.redirect).count == 1)
    }

    @Test func errorCallbackThrowsItsCode() async {
        let h = harness(callback: "myapp://auth/link?error=account_already_linked_to_different_user")
        await #expect(
            throws: AuthError.server(status: 400, code: "account_already_linked_to_different_user", message: nil)
        ) {
            try await h.client.linkWithRedirect(provider: "microsoft", redirect: Self.redirect)
        }
        #expect(h.server.requests("GET", "/api/auth/list-accounts").isEmpty)
    }

    @Test func sessionExpiredCallbackWithDeadSessionSignsOut() async {
        let h = harness(callback: "myapp://auth/link?error=session_expired")
        h.server.on("GET", "/api/auth/list-accounts", .error(401, code: "UNAUTHORIZED"))
        await #expect(throws: AuthError.sessionExpired) {
            try await h.client.linkWithRedirect(provider: "microsoft", redirect: Self.redirect)
        }
        #expect(h.client.state == .signedOut)
    }

    @Test func sessionExpiredCallbackWithLiveSessionKeepsCode() async {
        let h = harness(callback: "myapp://auth/link?error=session_expired")
        await #expect(throws: AuthError.server(status: 400, code: "session_expired", message: nil)) {
            try await h.client.linkWithRedirect(provider: "microsoft", redirect: Self.redirect)
        }
        #expect(h.client.state == .signedIn(Fixtures.authUser))
    }

    @Test func rejectedIntentNeverOpensBrowser() async {
        let h = harness(callback: "myapp://auth/link?result=linked")
        h.server.on(
            "POST", "/api/auth-kit/native/link-intent",
            .error(400, code: "INVALID_REDIRECT", message: "redirect is not an allowed app link"))
        await #expect(
            throws: AuthError.server(
                status: 400, code: "INVALID_REDIRECT", message: "redirect is not an allowed app link")
        ) {
            try await h.client.linkWithRedirect(provider: "microsoft", redirect: Self.redirect)
        }
        #expect(h.web.opened.isEmpty)
    }

    @Test func canceledBrowserThrowsCanceled() async {
        let h = harness(callback: "myapp://auth/link?result=linked")
        h.web.result = .failure(.canceled)
        await #expect(throws: AuthError.canceled) {
            try await h.client.linkWithRedirect(provider: "microsoft", redirect: Self.redirect)
        }
        #expect(h.server.requests("GET", "/api/auth/list-accounts").isEmpty)
    }

    @Test func needsSession() async {
        let h = Harness()
        await #expect(throws: AuthError.notSignedIn) {
            try await h.client.linkWithRedirect(provider: "microsoft", redirect: Self.redirect)
        }
    }
}
