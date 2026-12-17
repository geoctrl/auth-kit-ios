import Foundation
import Testing

@testable import AuthKitCore

@MainActor
@Suite struct AppleTests {
    @Test func firstAppleSignInSendsNameNonceAndCode() async throws {
        let h = Harness()
        h.apple.credential = AppleIDCredential(
            identityToken: "apple-jwt", authorizationCode: "auth-code", givenName: "Ada", familyName: "Lovelace",
            email: "a@b.com")
        h.server.on("POST", "/api/auth/sign-in/social", h.signInResponse())
        h.server.on("POST", "/api/auth-kit/apple/authorization-code", .json(200, ["ok": true]))

        try await h.client.signInWithApple()

        let nonce = try #require(h.apple.nonces.first)
        let body = h.server.requests("POST", "/api/auth/sign-in/social").first!.json
        #expect(body["provider"] as? String == "apple")
        let idToken = body["idToken"] as! [String: Any]
        #expect(idToken["token"] as? String == "apple-jwt")
        #expect(idToken["nonce"] as? String == nonce.hashed)
        let name = (idToken["user"] as! [String: Any])["name"] as! [String: Any]
        #expect(name["firstName"] as? String == "Ada")
        #expect(name["lastName"] as? String == "Lovelace")

        let handoff = try #require(h.server.requests("POST", "/api/auth-kit/apple/authorization-code").first)
        #expect(handoff.json["code"] as? String == "auth-code")
        #expect(handoff.header("Authorization") == "Bearer session-2")
    }

    @Test func laterAppleSignInSendsNoUser() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/social", h.signInResponse())
        h.server.on("POST", "/api/auth-kit/apple/authorization-code", .json(200, ["ok": true]))
        try await h.client.signInWithApple()
        let idToken = h.server.requests("POST", "/api/auth/sign-in/social").first!.json["idToken"] as! [String: Any]
        #expect(idToken["user"] == nil)
    }

    @Test func codeHandoffFailureDoesNotFailSignIn() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/social", h.signInResponse())
        h.server.on("POST", "/api/auth-kit/apple/authorization-code", .error(500, code: "BOOM"))
        try await h.client.signInWithApple()
        #expect(h.client.state == .signedIn(Fixtures.authUser))
    }

    @Test func canceledSheetThrowsCanceled() async {
        let h = Harness()
        h.apple.error = .canceled
        await #expect(throws: AuthError.canceled) { try await h.client.signInWithApple() }
        #expect(h.server.requests.isEmpty)
    }

    @Test func nonceHashIsSHA256Hex() {
        let nonce = AppleNonce(raw: "abc")
        #expect(nonce.hashed == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        #expect(AppleNonce.random() != AppleNonce.random())
    }

    @Test func linkAppleUsesLinkSocialWithBearer() async throws {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/link-social", .json(200, ["url": "", "redirect": false, "status": true]))
        h.server.on("POST", "/api/auth-kit/apple/authorization-code", .json(200, ["ok": true]))
        try await h.client.linkApple()
        let r = try #require(h.server.requests("POST", "/api/auth/link-social").first)
        #expect(r.header("Authorization") == "Bearer session-1")
        #expect(r.json["provider"] as? String == "apple")
        #expect(h.server.requests("POST", "/api/auth-kit/apple/authorization-code").count == 1)
    }
}

@MainActor
struct FakeGoogle: SocialIDTokenProvider {
    let providerID = "google"
    func idToken() async throws -> SocialIDToken {
        SocialIDToken(provider: "google", token: "google-jwt", accessToken: "access")
    }
}

@MainActor
@Suite struct SocialProviderTests {
    @Test func signInWithProviderPostsIDToken() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/social", h.signInResponse())
        try await h.client.signIn(with: FakeGoogle())
        let body = h.server.requests.first!.json
        #expect(body["provider"] as? String == "google")
        let idToken = body["idToken"] as! [String: Any]
        #expect(idToken["token"] as? String == "google-jwt")
        #expect(idToken["accessToken"] as? String == "access")
        #expect(idToken["nonce"] == nil)
    }

    @Test func socialSignInWithoutUserFetchesSession() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/social", h.signInResponse(includeUser: false))
        h.server.on("GET", "/api/auth/get-session", .json(200, ["session": [:], "user": Fixtures.user]))
        let user = try await h.client.signIn(with: FakeGoogle())
        #expect(user == Fixtures.authUser)
        #expect(h.server.requests("GET", "/api/auth/get-session").first?.header("Authorization") == "Bearer session-2")
    }
}

@MainActor
@Suite struct RedirectTests {
    @Test func redirectSignInOpensStartAndVerifiesOneTimeToken() async throws {
        let h = Harness()
        h.server.on(
            "POST", "/api/auth/one-time-token/verify",
            .json(200, ["session": ["token": "session-ott"], "user": Fixtures.user]))
        let redirect = URL(string: "myapp://auth")!
        try await h.client.signInWithRedirect(provider: "microsoft", redirect: redirect)

        let opened = try #require(h.web.opened.first)
        let c = URLComponents(url: opened.url, resolvingAgainstBaseURL: false)!
        #expect(c.host == "auth.example.com")
        #expect(c.path == "/api/auth-kit/native/start")
        #expect(c.queryItems?.first { $0.name == "provider" }?.value == "microsoft")
        #expect(c.queryItems?.first { $0.name == "redirect" }?.value == "myapp://auth")
        #expect(opened.callback == redirect)
        #expect(h.server.requests.first?.json["token"] as? String == "ott-1")
        #expect(h.storedToken == "session-ott")
    }

    @Test func redirectErrorThrows() async {
        let h = Harness()
        await #expect(throws: AuthError.server(status: 400, code: "access_denied", message: nil)) {
            try await h.client.completeRedirect(URL(string: "myapp://auth?error=access_denied")!)
        }
    }

    @Test func redirectWithoutTokenThrows() async {
        let h = Harness()
        await #expect(throws: AuthError.invalidResponse("Redirect has no token")) {
            try await h.client.completeRedirect(URL(string: "myapp://auth")!)
        }
    }

    @Test func canceledBrowserThrowsCanceled() async {
        let h = Harness()
        h.web.result = .failure(.canceled)
        await #expect(throws: AuthError.canceled) {
            try await h.client.signInWithRedirect(provider: "github", redirect: URL(string: "myapp://auth")!)
        }
    }
}
