import Foundation

struct APIResponse: Sendable {
    let data: Data
    let http: HTTPURLResponse

    /// The session token the bearer plugin returns on every sign-in.
    var sessionTokenHeader: String? {
        http.value(forHTTPHeaderField: "set-auth-token").flatMap { $0.isEmpty ? nil : $0 }
    }

    func decode<T: Decodable>(_ type: T.Type) throws -> T {
        do {
            return try JSONDecoder().decode(T.self, from: data)
        } catch {
            throw AuthError.invalidResponse("\(T.self): \(error)")
        }
    }

    /// Cookies the response set, to hand back on the next call of a two-step flow.
    var cookies: [HTTPCookie] {
        guard let url = http.url else { return [] }
        let fields = http.allHeaderFields.reduce(into: [String: String]()) { result, pair in
            if let k = pair.key as? String, let v = pair.value as? String { result[k] = v }
        }
        return HTTPCookie.cookies(withResponseHeaderFields: fields, for: url)
    }
}

/// Paths on the auth service.
enum Endpoint {
    static let sendEmailCode = "/api/auth/email-otp/send-verification-otp"
    static let signInEmailCode = "/api/auth/sign-in/email-otp"
    static let signInSocial = "/api/auth/sign-in/social"
    static let appleAuthorizationCode = "/api/auth-kit/apple/authorization-code"
    static let nativeStart = "/api/auth-kit/native/start"
    static let nativeLinkIntent = "/api/auth-kit/native/link-intent"
    static let nativeLinkConfirm = "/api/auth-kit/native/link-confirm"
    static let verifyOneTimeToken = "/api/auth/one-time-token/verify"
    static let passkeyRegisterOptions = "/api/auth/passkey/generate-register-options"
    static let passkeyVerifyRegistration = "/api/auth/passkey/verify-registration"
    static let passkeyAuthenticateOptions = "/api/auth/passkey/generate-authenticate-options"
    static let passkeyVerifyAuthentication = "/api/auth/passkey/verify-authentication"
    static let passkeyList = "/api/auth/passkey/list-user-passkeys"
    static let passkeyDelete = "/api/auth/passkey/delete-passkey"
    static let getSession = "/api/auth/get-session"
    static let token = "/api/auth/token"
    static let signOut = "/api/auth/sign-out"
    static let listAccounts = "/api/auth/list-accounts"
    static let linkSocial = "/api/auth/link-social"
    static let unlinkAccount = "/api/auth/unlink-account"
    static let deleteUser = "/api/auth/delete-user"
    static let updateUser = "/api/auth/update-user"
}

struct BetterAuthError: Decodable {
    let code: String?
    let message: String?
}

/// Thin JSON-over-HTTP layer for the auth service.
struct AuthAPI: Sendable {
    let baseURL: URL
    let origin: String
    let session: URLSession

    init(configuration: AuthConfiguration) {
        baseURL = configuration.baseURL
        origin = configuration.origin
        session = configuration.urlSession
    }

    func url(_ path: String, query: [URLQueryItem] = []) -> URL {
        var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false)!
        let basePath = components.path.hasSuffix("/") ? String(components.path.dropLast()) : components.path
        components.path = basePath + path
        components.queryItems = query.isEmpty ? nil : query
        return components.url!
    }

    func get(_ path: String, query: [URLQueryItem] = [], bearer: String? = nil, cookies: [HTTPCookie] = [])
        async throws -> APIResponse
    {
        try await send("GET", path, query: query, body: nil, bearer: bearer, cookies: cookies)
    }

    /// `cookies` is for the passkey challenge only: a call that echoes it also sends `Origin`, which Better Auth
    /// requires on any POST with a cookie. No other call sends either (an `Origin` that isn't the server's own
    /// host gets `403 INVALID_ORIGIN`).
    func post(
        _ path: String, json: some Encodable & Sendable = EmptyBody(), bearer: String? = nil,
        cookies: [HTTPCookie] = []
    ) async throws -> APIResponse {
        let body: Data
        do {
            body = try JSONEncoder().encode(json)
        } catch {
            throw AuthError.invalidResponse("Couldn't encode request: \(error)")
        }
        return try await send("POST", path, query: [], body: body, bearer: bearer, cookies: cookies)
    }

    private func send(
        _ method: String, _ path: String, query: [URLQueryItem], body: Data?, bearer: String?,
        cookies: [HTTPCookie]
    ) async throws -> APIResponse {
        var request = URLRequest(url: url(path, query: query))
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        // Never use the session's cookie jar: a leftover passkey cookie would make later POSTs fail the CSRF check.
        request.httpShouldHandleCookies = false
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if let bearer { request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
        if !cookies.isEmpty {
            for (k, v) in HTTPCookie.requestHeaderFields(with: cookies) { request.setValue(v, forHTTPHeaderField: k) }
            request.setValue(origin, forHTTPHeaderField: "Origin")
        }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch let error as URLError where error.code == .cancelled {
            throw AuthError.canceled
        } catch is CancellationError {
            throw AuthError.canceled
        } catch {
            throw AuthError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else { throw AuthError.invalidResponse("Not HTTP") }
        guard (200..<300).contains(http.statusCode) else {
            throw Self.error(
                status: http.statusCode, data: data, retryAfter: http.value(forHTTPHeaderField: "Retry-After"))
        }
        return APIResponse(data: data, http: http)
    }

    static func error(status: Int, data: Data, retryAfter: String? = nil) -> AuthError {
        let body = try? JSONDecoder().decode(BetterAuthError.self, from: data)
        if status == 401 { return .unauthorized }
        if status == 429 { return .rateLimited(retryAfter: retryAfter.flatMap { TimeInterval($0) }) }
        if status == 403, body?.code == "SIGN_UP_NOT_ALLOWED" { return .signUpNotAllowed(message: body?.message) }
        return .server(status: status, code: body?.code, message: body?.message)
    }
}

struct EmptyBody: Codable, Sendable {}
