import Foundation

/// Everything an app tells AuthKit about its auth service.
public struct AuthConfiguration: Sendable {
    /// The auth service origin, e.g. `https://auth.fullplate.app` or `http://localhost:3100`.
    public var baseURL: URL
    /// Where the session token and cached user live. Defaults to the Keychain.
    public var store: any CredentialStore
    /// The session used for calls to the auth service. Defaults to ``URLSession/authKitDefault``.
    public var urlSession: URLSession
    /// Passkey relying party id (e.g. `fullplate.app`). When nil, the id the server sends in its options is used.
    public var passkeyRelyingPartyID: String?
    /// Refresh the backend JWT when fewer than this many seconds remain.
    public var tokenRefreshLeeway: TimeInterval

    public init(
        baseURL: URL,
        store: any CredentialStore = KeychainCredentialStore(),
        urlSession: URLSession = .authKitDefault,
        passkeyRelyingPartyID: String? = nil,
        tokenRefreshLeeway: TimeInterval = 60
    ) {
        self.baseURL = baseURL
        self.store = store
        self.urlSession = urlSession
        self.passkeyRelyingPartyID = passkeyRelyingPartyID
        self.tokenRefreshLeeway = tokenRefreshLeeway
    }

    /// `scheme://host[:port]` of ``baseURL``. Sent as `Origin`, which Better Auth trusts by default.
    var origin: String {
        var components = URLComponents()
        components.scheme = baseURL.scheme
        components.host = baseURL.host
        components.port = baseURL.port
        return components.string ?? baseURL.absoluteString
    }
}

extension URLSession {
    /// An ephemeral session with no cookie storage and no cache. AuthKit authenticates with the bearer
    /// session token and handles the one cookie it needs (the passkey challenge) itself.
    public static let authKitDefault: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: configuration)
    }()
}
