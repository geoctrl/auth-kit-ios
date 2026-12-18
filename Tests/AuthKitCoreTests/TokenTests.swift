import AuthKitTestSupport
import Foundation
import Testing
import os

@testable import AuthKitCore

@MainActor
@Suite struct BackendTokenTests {
    func serveTokens(_ h: Harness, lifetime: TimeInterval = 900, delay: TimeInterval = 0) -> OSAllocatedUnfairLock<Int>
    {
        let count = OSAllocatedUnfairLock(initialState: 0)
        let clock = h.clock
        h.server.on("GET", "/api/auth/token") { _ in
            let n = count.withLock {
                $0 += 1; return $0
            }
            return .json(200, ["token": Fixtures.jwt(exp: clock.now + lifetime, sub: "user-\(n)")], delay: delay)
        }
        return count
    }

    @Test func fetchesWithSessionBearerAndCaches() async throws {
        let h = Harness(signedIn: true)
        let count = serveTokens(h)
        let a = try await h.client.backendToken()
        let b = try await h.client.backendToken()
        #expect(a == b)
        #expect(count.withLock { $0 } == 1)
        #expect(h.server.requests.first?.header("Authorization") == "Bearer session-1")
        #expect(a.email == "a@b.com")
        #expect(a.audience == "https://api.example.com")
    }

    @Test func refreshesWhenUnderSixtySecondsLeft() async throws {
        let h = Harness(signedIn: true)
        let count = serveTokens(h)
        _ = try await h.client.backendToken()
        h.clock.advance(900 - 61)
        _ = try await h.client.backendToken()
        #expect(count.withLock { $0 } == 1)
        h.clock.advance(2)
        let fresh = try await h.client.backendToken()
        #expect(count.withLock { $0 } == 2)
        #expect(fresh.subject == "user-2")
    }

    @Test func concurrentCallsShareOneFetch() async throws {
        let h = Harness(signedIn: true)
        let count = serveTokens(h, delay: 0.2)
        let client = h.client
        let subjects = try await withThrowingTaskGroup(of: String?.self) { group in
            for _ in 0..<20 { group.addTask { try await client.backendToken().subject } }
            var seen = Set<String?>()
            for try await subject in group { seen.insert(subject) }
            return seen
        }
        #expect(subjects == ["user-1"])
        #expect(count.withLock { $0 } == 1)
    }

    @Test func tokenEndpoint401SignsOut() async throws {
        let h = Harness(signedIn: true)
        h.server.on("GET", "/api/auth/token", .error(401, code: "UNAUTHORIZED"))
        await #expect(throws: AuthError.sessionExpired) { try await h.client.backendToken() }
        #expect(h.client.state == .signedOut)
        #expect(h.storedToken == nil)
    }

    @Test func signedOutHasNoToken() async {
        let h = Harness()
        await #expect(throws: AuthError.notSignedIn) { try await h.client.backendToken() }
    }

    @Test func signInDropsCachedToken() async throws {
        let h = Harness(signedIn: true)
        let count = serveTokens(h)
        h.server.on("POST", "/api/auth/sign-in/email-otp", h.signInResponse())
        _ = try await h.client.backendToken()
        try await h.client.verifyEmailCode(email: "a@b.com", code: "1")
        _ = try await h.client.backendToken()
        #expect(count.withLock { $0 } == 2)
        #expect(h.server.requests("GET", "/api/auth/token").last?.header("Authorization") == "Bearer session-2")
    }

    @Test func authorizedRequestAddsJWT() async throws {
        let h = Harness(signedIn: true)
        _ = serveTokens(h)
        h.server.on("GET", "/api/me", .json(200, ["ok": true]))
        let request = URLRequest(url: URL(string: "https://api.example.com/api/me")!)
        let (_, response) = try await h.client.authorizedRequest(request, using: h.server.session)
        #expect(response.statusCode == 200)
        let jwt = try await h.client.backendToken()
        #expect(h.server.requests("GET", "/api/me").first?.header("Authorization") == "Bearer \(jwt.raw)")
    }

    @Test func authorizedRequestRetriesOnceOn401() async throws {
        let h = Harness(signedIn: true)
        let count = serveTokens(h)
        let calls = OSAllocatedUnfairLock(initialState: 0)
        h.server.on("GET", "/api/me") { _ in
            calls.withLock {
                $0 += 1; return $0
            } == 1 ? .json(401, ["error": "expired"]) : .json(200, ["ok": true])
        }
        let request = URLRequest(url: URL(string: "https://api.example.com/api/me")!)
        let (_, response) = try await h.client.authorizedRequest(request, using: h.server.session)
        #expect(response.statusCode == 200)
        #expect(count.withLock { $0 } == 2)
        let auths = h.server.requests("GET", "/api/me").map { $0.header("Authorization") }
        #expect(auths.count == 2)
        #expect(auths[0] != auths[1])
    }

    @Test func authorizedRequestGivesUpAfterSecond401() async throws {
        let h = Harness(signedIn: true)
        let count = serveTokens(h)
        h.server.on("GET", "/api/me", .json(401, ["error": "nope"]))
        let request = URLRequest(url: URL(string: "https://api.example.com/api/me")!)
        let (_, response) = try await h.client.authorizedRequest(request, using: h.server.session)
        #expect(response.statusCode == 401)
        #expect(h.server.requests("GET", "/api/me").count == 2)
        #expect(count.withLock { $0 } == 2)
        #expect(h.client.state != .signedOut)
    }

    @Test func rejectedTokenAlreadyReplacedIsNotRefetched() async throws {
        let h = Harness(signedIn: true)
        let count = serveTokens(h)
        let first = try await h.client.backendToken()
        let second = try await h.client.refreshBackendToken(rejecting: first.raw)
        let third = try await h.client.refreshBackendToken(rejecting: first.raw)
        #expect(second == third)
        #expect(count.withLock { $0 } == 2)
    }
}

@Suite struct JWTTests {
    @Test func decodesClaims() throws {
        let exp = Date(timeIntervalSince1970: 1_800_000_900)
        let jwt = try JWT(Fixtures.jwt(exp: exp))
        #expect(jwt.expiresAt == exp)
        #expect(jwt.subject == "user-1")
        #expect(jwt.emailVerified == true)
        #expect(jwt.claims["name"] == .null)
        #expect(jwt.issuer == "https://auth.example.com")
        #expect(jwt.orgID == nil)
    }

    @Test func rejectsGarbage() {
        #expect(throws: AuthError.self) { try JWT("not-a-jwt") }
        #expect(throws: AuthError.self) { try JWT("a.!!!.c") }
    }

    @Test func base64URLRoundTrip() {
        for n in 0..<40 {
            let data = Data((0..<n).map { UInt8(($0 * 37) % 256) })
            let encoded = data.base64URLEncoded
            #expect(!encoded.contains("=") && !encoded.contains("+") && !encoded.contains("/"))
            #expect(Data(base64URLEncoded: encoded) == data)
        }
        #expect(Data(base64URLEncoded: "a") == nil)
    }

    @Test func jsonValueDisplay() throws {
        let v = try JSONDecoder().decode(JSONValue.self, from: Data(#"{"a":[1,true,null,"x",1.5]}"#.utf8))
        #expect(v.displayString == #"{"a":[1,true,null,"x",1.5]}"#)
    }
}

@Suite struct VersionTests {
    @Test func supportedServerRange() {
        #expect(AuthKitVersion.current == "0.2.0")
        #expect(!AuthKitVersion.supports(serverVersion: "0.1.3"))
        #expect(AuthKitVersion.supports(serverVersion: "0.1.4"))
        #expect(AuthKitVersion.supports(serverVersion: "0.1.12"))
        #expect(!AuthKitVersion.supports(serverVersion: "0.2.0"))
        #expect(!AuthKitVersion.supports(serverVersion: "1.1.0"))
        #expect(!AuthKitVersion.supports(serverVersion: "garbage"))
    }
}
