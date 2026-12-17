import AuthKitTestSupport
import Foundation
import Testing

@testable import AuthKitCore

@MainActor
@Suite struct PasskeyTests {
    static let challenge = Data("challenge-bytes".utf8)
    static let cookie = "better-auth-passkey=abc123; Path=/; HttpOnly; Secure; SameSite=Lax"

    @Test func signInEchoesChallengeCookieAndOrigin() async throws {
        let h = Harness()
        h.server.on(
            "GET", "/api/auth/passkey/generate-authenticate-options",
            .json(
                200,
                [
                    "challenge": Self.challenge.base64URLEncoded, "rpId": "example.com",
                    "userVerification": "preferred",
                    "allowCredentials": [["id": Data([5, 5]).base64URLEncoded, "type": "public-key"]],
                ], headers: ["Set-Cookie": Self.cookie]))
        h.server.on(
            "POST", "/api/auth/passkey/verify-authentication",
            .json(200, ["session": ["token": "pk-session"], "user": Fixtures.user]))

        try await h.client.signInWithPasskey()

        let request = try #require(h.passkeys.assertions.first)
        #expect(request.challenge == Self.challenge)
        #expect(request.relyingPartyID == "example.com")
        #expect(request.allowedCredentialIDs == [Data([5, 5])])
        #expect(request.userVerification == "preferred")

        let verify = try #require(h.server.requests("POST", "/api/auth/passkey/verify-authentication").first)
        #expect(verify.header("Cookie") == "better-auth-passkey=abc123")
        #expect(verify.header("Origin") == "https://auth.example.com")
        let response = verify.json["response"] as! [String: Any]
        #expect(response["id"] as? String == Data([1, 2, 3]).base64URLEncoded)
        #expect(response["rawId"] as? String == Data([1, 2, 3]).base64URLEncoded)
        #expect(response["type"] as? String == "public-key")
        #expect(response["authenticatorAttachment"] as? String == "platform")
        let inner = response["response"] as! [String: Any]
        #expect(inner["clientDataJSON"] as? String == Data("client".utf8).base64URLEncoded)
        #expect(inner["authenticatorData"] as? String == Data([7]).base64URLEncoded)
        #expect(inner["signature"] as? String == Data([8]).base64URLEncoded)
        #expect(inner["userHandle"] as? String == Data("user-1".utf8).base64URLEncoded)

        #expect(h.storedToken == "pk-session")
        #expect(h.client.state == .signedIn(Fixtures.authUser))
    }

    @Test func onlyVerifyCarriesOriginAndCookieThenNothingDoes() async throws {
        let h = Harness()
        h.server.on(
            "GET", "/api/auth/passkey/generate-authenticate-options",
            .json(200, ["challenge": Self.challenge.base64URLEncoded], headers: ["Set-Cookie": Self.cookie]))
        h.server.on("POST", "/api/auth/passkey/verify-authentication", h.signInResponse())
        h.server.on("POST", "/api/auth/sign-out", .json(200, ["success": true]))

        try await h.client.signInWithPasskey()
        await h.client.signOut()

        let options = try #require(h.server.requests("GET", "/api/auth/passkey/generate-authenticate-options").first)
        #expect(options.header("Origin") == nil)
        let verify = try #require(h.server.requests("POST", "/api/auth/passkey/verify-authentication").first)
        #expect(verify.header("Origin") == "https://auth.example.com")
        let signOut = try #require(h.server.requests("POST", "/api/auth/sign-out").first)
        #expect(signOut.header("Origin") == nil)
        #expect(signOut.header("Cookie") == nil)
        #expect(h.server.requests.allSatisfy { !$0.handlesCookies })
    }

    @Test func appOverridesOriginValue() async throws {
        let h = Harness(requestOrigin: "http://localhost:3100")
        h.server.on(
            "GET", "/api/auth/passkey/generate-authenticate-options",
            .json(200, ["challenge": Self.challenge.base64URLEncoded], headers: ["Set-Cookie": Self.cookie]))
        h.server.on("POST", "/api/auth/passkey/verify-authentication", h.signInResponse())
        try await h.client.signInWithPasskey()
        let verify = try #require(h.server.requests("POST", "/api/auth/passkey/verify-authentication").first)
        #expect(verify.header("Origin") == "http://localhost:3100")
    }

    @Test func configuredRelyingPartyOverridesServer() async throws {
        let h = Harness(rpID: "fullplate.app")
        h.server.on(
            "GET", "/api/auth/passkey/generate-authenticate-options",
            .json(200, ["challenge": Self.challenge.base64URLEncoded, "rpId": "localhost"]))
        h.server.on("POST", "/api/auth/passkey/verify-authentication", h.signInResponse())
        try await h.client.signInWithPasskey()
        #expect(h.passkeys.assertions.first?.relyingPartyID == "fullplate.app")
    }

    @Test func registerSendsAttestationWithBearerAndCookie() async throws {
        let h = Harness(signedIn: true)
        h.server.on(
            "GET", "/api/auth/passkey/generate-register-options",
            .json(
                200,
                [
                    "challenge": Self.challenge.base64URLEncoded,
                    "rp": ["id": "example.com", "name": "Example"],
                    "user": ["id": Data("user-1".utf8).base64URLEncoded, "name": "a@b.com", "displayName": "Ada"],
                    "excludeCredentials": [["id": Data([4]).base64URLEncoded, "type": "public-key"]],
                    "authenticatorSelection": ["userVerification": "required", "residentKey": "preferred"],
                    "pubKeyCredParams": [["alg": -7, "type": "public-key"]],
                ], headers: ["Set-Cookie": Self.cookie]))
        h.server.on(
            "POST", "/api/auth/passkey/verify-registration",
            .json(200, ["id": "pk-1", "name": "iPhone", "deviceType": "multiDevice", "userId": "user-1"]))

        let passkey = try await h.client.registerPasskey(name: "iPhone")
        #expect(passkey.id == "pk-1")

        let request = try #require(h.passkeys.registrations.first)
        #expect(request.relyingPartyID == "example.com")
        #expect(request.userID == Data("user-1".utf8))
        #expect(request.userName == "a@b.com")
        #expect(request.excludedCredentialIDs == [Data([4])])
        #expect(request.userVerification == "required")

        let options = h.server.requests("GET", "/api/auth/passkey/generate-register-options").first!
        #expect(options.header("Authorization") == "Bearer session-1")
        let verify = h.server.requests("POST", "/api/auth/passkey/verify-registration").first!
        #expect(verify.header("Authorization") == "Bearer session-1")
        #expect(verify.header("Cookie") == "better-auth-passkey=abc123")
        #expect(verify.json["name"] as? String == "iPhone")
        let inner = (verify.json["response"] as! [String: Any])["response"] as! [String: Any]
        #expect(inner["attestationObject"] as? String == Data([9, 9]).base64URLEncoded)
        #expect(inner["transports"] as? [String] == ["internal", "hybrid"])
    }

    @Test func registerNeedsSession() async {
        let h = Harness()
        await #expect(throws: AuthError.notSignedIn) { try await h.client.registerPasskey() }
    }

    @Test func canceledPasskeySheetDoesNotVerify() async {
        let h = Harness()
        h.server.on(
            "GET", "/api/auth/passkey/generate-authenticate-options",
            .json(200, ["challenge": Self.challenge.base64URLEncoded]))
        h.passkeys.error = .canceled
        await #expect(throws: AuthError.canceled) { try await h.client.signInWithPasskey() }
        #expect(h.server.requests("POST", "/api/auth/passkey/verify-authentication").isEmpty)
    }

    @Test func listAndDeletePasskeys() async throws {
        let h = Harness(signedIn: true)
        h.server.on("GET", "/api/auth/passkey/list-user-passkeys", .json(200, [["id": "pk-1", "name": "iPhone"]]))
        h.server.on("POST", "/api/auth/passkey/delete-passkey", .json(200, ["status": true]))
        #expect(try await h.client.listPasskeys() == [Passkey(id: "pk-1", name: "iPhone")])
        try await h.client.deletePasskey(id: "pk-1")
        #expect(h.server.requests("POST", "/api/auth/passkey/delete-passkey").first?.json["id"] as? String == "pk-1")
    }

    @Test func badChallengeIsInvalidResponse() async {
        let h = Harness()
        h.server.on("GET", "/api/auth/passkey/generate-authenticate-options", .json(200, ["challenge": "!"]))
        await #expect(throws: AuthError.invalidResponse("Passkey challenge isn't base64url")) {
            try await h.client.signInWithPasskey()
        }
    }
}
