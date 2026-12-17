import Foundation

/// A backend JWT from `GET /api/auth/token`. Decoded for its expiry and claims; never verified here
/// (the app's backend does that against the JWKS).
public struct JWT: Sendable, Equatable {
    public let raw: String
    public let claims: [String: JSONValue]

    public init(_ raw: String) throws {
        let parts = raw.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let payload = Data(base64URLEncoded: String(parts[1])) else {
            throw AuthError.invalidResponse("Malformed JWT")
        }
        guard let claims = try? JSONDecoder().decode([String: JSONValue].self, from: payload) else {
            throw AuthError.invalidResponse("JWT payload isn't a JSON object")
        }
        self.raw = raw
        self.claims = claims
    }

    public var expiresAt: Date? { claims["exp"]?.doubleValue.map(Date.init(timeIntervalSince1970:)) }
    public var issuedAt: Date? { claims["iat"]?.doubleValue.map(Date.init(timeIntervalSince1970:)) }
    public var subject: String? { claims["sub"]?.stringValue }
    public var email: String? { claims["email"]?.stringValue }
    public var emailVerified: Bool? { claims["email_verified"]?.boolValue }
    public var name: String? { claims["name"]?.stringValue }
    public var issuer: String? { claims["iss"]?.stringValue }
    public var audience: String? { claims["aud"]?.stringValue }
    public var orgID: String? { claims["org_id"]?.stringValue }
    public var orgRole: String? { claims["org_role"]?.stringValue }
}

/// Caches the backend JWT, refreshes it near expiry, and shares one fetch among concurrent callers.
actor BackendTokenCache {
    private let fetch: @Sendable () async throws -> String
    private let now: @Sendable () -> Date
    private let leeway: TimeInterval
    private var cached: JWT?
    private var inFlight: Task<JWT, any Error>?
    private var generation = 0

    init(
        leeway: TimeInterval, now: @escaping @Sendable () -> Date = Date.init,
        fetch: @escaping @Sendable () async throws -> String
    ) {
        self.leeway = leeway
        self.now = now
        self.fetch = fetch
    }

    /// A JWT with more than `leeway` seconds left. Pass `rejected` (a token the backend just answered 401 to)
    /// to force a new one; if another caller already replaced it, that replacement is returned.
    func token(rejected: String? = nil) async throws -> JWT {
        if let cached, cached.raw != rejected, isFresh(cached) { return cached }
        if let inFlight { return try await inFlight.value }

        let startedIn = generation
        let fetch = self.fetch
        let task = Task { try JWT(try await fetch()) }
        inFlight = task
        do {
            let jwt = try await task.value
            if inFlight == task { inFlight = nil }
            if startedIn == generation { cached = jwt }
            return jwt
        } catch {
            if inFlight == task { inFlight = nil }
            throw error
        }
    }

    /// Forget everything (sign-in, sign-out). A fetch already running won't be cached.
    func clear() {
        cached = nil
        inFlight = nil
        generation += 1
    }

    private func isFresh(_ jwt: JWT) -> Bool {
        guard let exp = jwt.expiresAt else { return false }
        return exp.timeIntervalSince(now()) > leeway
    }
}
