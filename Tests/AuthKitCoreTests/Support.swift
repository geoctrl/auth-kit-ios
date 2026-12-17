import Foundation
import os

@testable import AuthKitCore

/// Routes requests from one test's URLSession to that test's handlers.
final class MockServer: Sendable {
    struct Request: Sendable {
        var method: String
        var path: String
        var query: [String: String]
        var headers: [String: String]
        var body: Data?

        func header(_ name: String) -> String? {
            headers.first { $0.key.caseInsensitiveCompare(name) == .orderedSame }?.value
        }

        var json: [String: Any] {
            body.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
        }
    }

    struct Response: Sendable {
        var status: Int
        var headers: [String: String] = [:]
        var body: Data = Data()
        var delay: TimeInterval = 0

        static func json(_ status: Int = 200, _ object: Any, headers: [String: String] = [:], delay: TimeInterval = 0)
            -> Response
        {
            var h = headers
            h["Content-Type"] = "application/json"
            let data = (try? JSONSerialization.data(withJSONObject: object, options: [.fragmentsAllowed])) ?? Data()
            return Response(status: status, headers: h, body: data, delay: delay)
        }

        static func error(_ status: Int, code: String, message: String = "nope") -> Response {
            .json(status, ["code": code, "message": message])
        }

        static let networkFailure = Response(status: -1)
    }

    typealias Handler = @Sendable (Request) -> Response

    let id = UUID().uuidString
    private let state = OSAllocatedUnfairLock<(routes: [String: Handler], log: [Request])>(initialState: ([:], []))

    init() { MockURLProtocol.register(self) }
    deinit { MockURLProtocol.unregister(id) }

    func on(_ method: String, _ path: String, _ handler: @escaping Handler) {
        state.withLock { $0.routes["\(method) \(path)"] = handler }
    }

    func on(_ method: String, _ path: String, _ response: Response) {
        on(method, path) { _ in response }
    }

    var requests: [Request] { state.withLock { $0.log } }

    func requests(_ method: String, _ path: String) -> [Request] {
        requests.filter { $0.method == method && $0.path == path }
    }

    func handle(_ r: Request) -> Response {
        let handler = state.withLock { s -> Handler? in
            s.log.append(r)
            return s.routes["\(r.method) \(r.path)"]
        }
        return handler?(r) ?? .json(404, ["code": "NOT_FOUND", "message": "\(r.method) \(r.path)"])
    }

    var session: URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        config.httpAdditionalHeaders = ["X-Mock-ID": id]
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        return URLSession(configuration: config)
    }
}

final class MockURLProtocol: URLProtocol, @unchecked Sendable {
    private static let servers = OSAllocatedUnfairLock<[String: MockServer]>(initialState: [:])

    static func register(_ s: MockServer) { servers.withLock { $0[s.id] = s } }
    static func unregister(_ id: String) { _ = servers.withLock { $0.removeValue(forKey: id) } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let request = self.request
        guard let id = request.value(forHTTPHeaderField: "X-Mock-ID"),
            let server = Self.servers.withLock({ $0[id] }), let url = request.url
        else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        var query: [String: String] = [:]
        for item in components?.queryItems ?? [] { query[item.name] = item.value }
        let recorded = MockServer.Request(
            method: request.httpMethod ?? "GET", path: url.path, query: query,
            headers: request.allHTTPHeaderFields ?? [:], body: Self.body(of: request))
        let response = server.handle(recorded)
        let deliver: @Sendable () -> Void = { [weak self] in
            guard let self else { return }
            if response.status < 0 {
                self.client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
                return
            }
            let http = HTTPURLResponse(
                url: url, statusCode: response.status, httpVersion: "HTTP/1.1", headerFields: response.headers)!
            self.client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
            self.client?.urlProtocol(self, didLoad: response.body)
            self.client?.urlProtocolDidFinishLoading(self)
        }
        if response.delay > 0 {
            DispatchQueue.global().asyncAfter(deadline: .now() + response.delay, execute: deliver)
        } else {
            deliver()
        }
    }

    override func stopLoading() {}

    private static func body(of request: URLRequest) -> Data? {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return nil }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let n = stream.read(&buffer, maxLength: buffer.count)
            if n <= 0 { break }
            data.append(buffer, count: n)
        }
        return data
    }
}

@MainActor
final class FakeApple: AppleSignInPresenting {
    var credential: AppleIDCredential
    var error: AuthError?
    var nonces: [AppleNonce] = []

    init(
        _ credential: AppleIDCredential = AppleIDCredential(
            identityToken: "apple-id-token", authorizationCode: "code-1")
    ) {
        self.credential = credential
    }

    func credential(nonce: AppleNonce) async throws -> AppleIDCredential {
        nonces.append(nonce)
        if let error { throw error }
        return credential
    }
}

@MainActor
final class FakePasskeys: PasskeyPresenting {
    var registrations: [PasskeyRegistrationRequest] = []
    var assertions: [PasskeyAssertionRequest] = []
    var error: AuthError?

    func register(_ request: PasskeyRegistrationRequest) async throws -> PasskeyRegistrationResult {
        registrations.append(request)
        if let error { throw error }
        return PasskeyRegistrationResult(
            credentialID: Data([1, 2, 3]), clientDataJSON: Data("client".utf8), attestationObject: Data([9, 9]))
    }

    func assert(_ request: PasskeyAssertionRequest) async throws -> PasskeyAssertionResult {
        assertions.append(request)
        if let error { throw error }
        return PasskeyAssertionResult(
            credentialID: Data([1, 2, 3]), clientDataJSON: Data("client".utf8), authenticatorData: Data([7]),
            signature: Data([8]), userID: Data("user-1".utf8))
    }
}

@MainActor
final class FakeWeb: WebAuthenticationPresenting {
    var result: Result<URL, AuthError>
    var opened: [(url: URL, callback: URL)] = []

    init(_ result: Result<URL, AuthError> = .success(URL(string: "myapp://auth?token=ott-1")!)) {
        self.result = result
    }

    func authenticate(url: URL, callback: URL) async throws -> URL {
        opened.append((url, callback))
        return try result.get()
    }
}

/// A clock tests can move.
final class TestClock: Sendable {
    private let value = OSAllocatedUnfairLock(initialState: Date(timeIntervalSince1970: 1_800_000_000))
    var now: Date { value.withLock { $0 } }
    func advance(_ seconds: TimeInterval) { value.withLock { $0 += seconds } }
}

enum Fixtures {
    static let baseURL = URL(string: "https://auth.example.com")!
    static var user: [String: Any] {
        [
            "id": "user-1", "email": "a@b.com", "emailVerified": true, "name": "Ada",
            "createdAt": "2026-12-17T00:00:00.000Z", "updatedAt": "2026-12-17T00:00:00.000Z",
        ]
    }
    static let authUser = AuthUser(id: "user-1", email: "a@b.com", emailVerified: true, name: "Ada")

    static func jwt(exp: Date, sub: String = "user-1") -> String {
        let header = Data(#"{"alg":"ES256","kid":"k1"}"#.utf8).base64URLEncoded
        let payload: [String: Any] = [
            "sub": sub, "exp": Int(exp.timeIntervalSince1970), "iat": Int(exp.timeIntervalSince1970) - 900,
            "email": "a@b.com", "email_verified": true, "name": NSNull(), "iss": "https://auth.example.com",
            "aud": "https://api.example.com",
        ]
        let body = try! JSONSerialization.data(withJSONObject: payload).base64URLEncoded
        return "\(header).\(body).c2ln"
    }
}

@MainActor
struct Harness {
    let server = MockServer()
    let store: InMemoryCredentialStore
    let apple = FakeApple()
    let passkeys = FakePasskeys()
    let web = FakeWeb()
    let clock = TestClock()
    let client: AuthClient

    init(signedIn: Bool = false, savedUser: Bool = true, rpID: String? = nil) {
        var initial: [String: Data] = [:]
        if signedIn {
            initial[CredentialKey.sessionToken] = Data("session-1".utf8)
            if savedUser { initial[CredentialKey.user] = try! JSONEncoder().encode(Fixtures.authUser) }
        }
        store = InMemoryCredentialStore(initial)
        let config = AuthConfiguration(
            baseURL: Fixtures.baseURL, store: store, urlSession: server.session, passkeyRelyingPartyID: rpID)
        let clock = self.clock
        client = AuthClient(
            configuration: config, apple: apple, passkeys: passkeys, web: web, now: { clock.now })
    }

    var storedToken: String? {
        (try? store.read(CredentialKey.sessionToken)).flatMap { $0.flatMap { String(data: $0, encoding: .utf8) } }
    }

    /// Answers sign-in calls like Better Auth: a session token in `set-auth-token`.
    func signInResponse(token: String = "session-2", includeUser: Bool = true) -> MockServer.Response {
        var body: [String: Any] = ["token": token]
        if includeUser { body["user"] = Fixtures.user }
        return .json(200, body, headers: ["set-auth-token": token])
    }
}
