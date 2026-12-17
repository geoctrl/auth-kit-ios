import AuthKitTestSupport
import Foundation
import Testing

@testable import AuthKitCore

@MainActor
@Suite struct AccountTests {
    @Test func listAccounts() async throws {
        let h = Harness(signedIn: true)
        h.server.on(
            "GET", "/api/auth/list-accounts",
            .json(
                200,
                [
                    ["id": "acc-1", "providerId": "apple", "accountId": "001.apple", "userId": "user-1", "scopes": []],
                    ["id": "acc-2", "providerId": "google", "accountId": "1234", "userId": "user-1"],
                ]))
        let accounts = try await h.client.listAccounts()
        #expect(accounts.map(\.providerId) == ["apple", "google"])
        #expect(h.server.requests.first?.header("Authorization") == "Bearer session-1")
    }

    @Test func unlinkSendsBetterAuthAccountID() async throws {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/unlink-account", .json(200, ["status": true]))
        try await h.client.unlinkAccount(LinkedAccount(id: "acc-2", providerId: "google", accountId: "1234"))
        let body = h.server.requests.first!.json
        #expect(body as NSDictionary == ["accountId": "acc-2"])
    }

    @Test func unlinkWithStaleSessionAsksToSignInAgain() async throws {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/unlink-account", .error(403, code: "SESSION_NOT_FRESH"))
        await #expect(throws: AuthError.reauthenticationRequired) { try await h.client.unlinkAccount(accountId: "a") }
        #expect(h.client.state == .signedIn(Fixtures.authUser))
    }

    @Test func linkIDToken() async throws {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/link-social", .json(200, ["url": "", "redirect": false, "status": true]))
        try await h.client.link(with: FakeGoogle())
        #expect(h.server.requests.first?.json["provider"] as? String == "google")
    }

    @Test func expiredSessionOnAccountCallSignsOut() async throws {
        let h = Harness(signedIn: true)
        h.server.on("GET", "/api/auth/list-accounts", .error(401, code: "UNAUTHORIZED"))
        await #expect(throws: AuthError.sessionExpired) { try await h.client.listAccounts() }
        #expect(h.client.state == .signedOut)
    }

    @Test func deleteAccountSignsOut() async throws {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/delete-user", .json(200, ["success": true, "message": "User deleted"]))
        #expect(try await h.client.deleteAccount() == .deleted)
        #expect(h.client.state == .signedOut)
        #expect(h.storedToken == nil)
    }

    @Test func deleteAccountWithEmailConfirmationStaysSignedIn() async throws {
        let h = Harness(signedIn: true)
        h.server.on(
            "POST", "/api/auth/delete-user", .json(200, ["success": true, "message": "Verification email sent"]))
        #expect(try await h.client.deleteAccount() == .verificationEmailSent)
        #expect(h.client.state == .signedIn(Fixtures.authUser))
    }

    @Test func deleteAccountWithStaleSession() async throws {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/delete-user", .error(400, code: "SESSION_EXPIRED"))
        await #expect(throws: AuthError.reauthenticationRequired) { try await h.client.deleteAccount() }
    }

    @Test func accountCallsNeedSession() async {
        let h = Harness()
        await #expect(throws: AuthError.notSignedIn) { try await h.client.listAccounts() }
        await #expect(throws: AuthError.notSignedIn) { try await h.client.deleteAccount() }
        await #expect(throws: AuthError.notSignedIn) { try await h.client.linkApple() }
    }
}

@Suite struct StoreTests {
    @Test func inMemoryStore() throws {
        let s = InMemoryCredentialStore()
        try s.write(Data("x".utf8), for: "k")
        #expect(try s.read("k") == Data("x".utf8))
        try s.delete("k")
        #expect(try s.read("k") == nil)
    }

    /// Hostless test bundles on the simulator get errSecMissingEntitlement (-34018); run where the Keychain works.
    static let keychainUsable: Bool = {
        let probe = KeychainCredentialStore(service: "authkit-tests-probe")
        do {
            try probe.write(Data([1]), for: "probe")
            try probe.delete("probe")
            return true
        } catch {
            return false
        }
    }()

    #if os(iOS)
        @Test(.enabled(if: StoreTests.keychainUsable, "Keychain needs an entitlement this test host lacks"))
        func keychainRoundTrip() throws {
            let s = KeychainCredentialStore(service: "authkit-tests-\(UUID().uuidString)")
            #expect(try s.read("token") == nil)
            try s.write(Data("one".utf8), for: "token")
            try s.write(Data("two".utf8), for: "token")
            #expect(try s.read("token") == Data("two".utf8))
            try s.delete("token")
            try s.delete("token")
            #expect(try s.read("token") == nil)
        }
    #endif
}
