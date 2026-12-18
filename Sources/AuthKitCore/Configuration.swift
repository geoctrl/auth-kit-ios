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
    /// The `Origin` header sent on the passkey `verify-*` calls, the only calls that carry it. Defaults to the
    /// ``baseURL`` origin. Set it to the server's `BETTER_AUTH_URL` origin (or a `TRUSTED_ORIGINS` entry) when the
    /// app reaches the server under another host, e.g. a LAN IP in development.
    public var requestOrigin: String?
    /// The app pages the server's emails link to (`MAGIC_LINK_URL`, `RESET_PASSWORD_URL`, `VERIFY_EMAIL_URL`).
    /// Make them universal links; ``AuthClient/handle(url:)`` recognises them.
    public var emailLinks: EmailLinkURLs

    public init(
        baseURL: URL,
        store: any CredentialStore = KeychainCredentialStore(),
        urlSession: URLSession = .authKitDefault,
        passkeyRelyingPartyID: String? = nil,
        tokenRefreshLeeway: TimeInterval = 60,
        requestOrigin: String? = nil,
        emailLinks: EmailLinkURLs = .init()
    ) {
        self.baseURL = baseURL
        self.store = store
        self.urlSession = urlSession
        self.passkeyRelyingPartyID = passkeyRelyingPartyID
        self.tokenRefreshLeeway = tokenRefreshLeeway
        self.requestOrigin = requestOrigin
        self.emailLinks = emailLinks
    }

    /// ``requestOrigin``, else `scheme://host[:port]` of ``baseURL`` (Better Auth trusts its own origin).
    var origin: String {
        if let requestOrigin, !requestOrigin.isEmpty { return requestOrigin }
        var components = URLComponents()
        components.scheme = baseURL.scheme
        components.host = baseURL.host
        components.port = baseURL.port
        return components.string ?? baseURL.absoluteString
    }
}

extension URLSession {
    /// An ephemeral session with no cookie storage and no cache. AuthKit authenticates with the bearer
    /// session token and handles the one cookie it needs (the passkey challenge) itself. Whatever session you
    /// pass instead, AuthKit's requests never read or write its cookie storage.
    public static let authKitDefault: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: configuration)
    }()
}
