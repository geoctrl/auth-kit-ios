import Foundation

/// The app pages the server's emails link to, each emailed as `<url>?token=<token>`. Set the same URLs on the
/// server (`MAGIC_LINK_URL`, `RESET_PASSWORD_URL`, `VERIFY_EMAIL_URL`).
public struct EmailLinkURLs: Sendable, Equatable {
    public var magicLink: URL?
    public var resetPassword: URL?
    public var verifyEmail: URL?

    public init(magicLink: URL? = nil, resetPassword: URL? = nil, verifyEmail: URL? = nil) {
        self.magicLink = magicLink
        self.resetPassword = resetPassword
        self.verifyEmail = verifyEmail
    }

    enum Kind { case magicLink, resetPassword, verifyEmail }

    /// Which page `url` is (same scheme, host, port and path, ignoring a trailing slash), and its token.
    func match(_ url: URL) -> (kind: Kind, token: String?)? {
        let candidates: [(Kind, URL?)] = [
            (.magicLink, magicLink), (.resetPassword, resetPassword), (.verifyEmail, verifyEmail),
        ]
        for case let (kind, page?) in candidates where Self.samePage(page, url) {
            let token = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?
                .first { $0.name == "token" }?.value
            return (kind, token?.isEmpty == false ? token : nil)
        }
        return nil
    }

    static func samePage(_ a: URL, _ b: URL) -> Bool {
        func path(_ u: URL) -> String {
            let p = URLComponents(url: u, resolvingAgainstBaseURL: false)?.path ?? ""
            return p.hasSuffix("/") ? String(p.dropLast()) : p
        }
        return a.scheme?.lowercased() == b.scheme?.lowercased() && a.host?.lowercased() == b.host?.lowercased()
            && a.port == b.port && path(a) == path(b)
    }
}

/// What ``AuthClient/handle(url:)`` did with an email link.
public enum EmailLinkResult: Equatable, Sendable {
    /// A magic link: the person is now signed in.
    case signedIn(AuthUser)
    /// A verification link: the email is verified. Verifying doesn't sign in.
    case emailVerified
    /// A password-reset link: show a new-password screen and call ``AuthClient/resetPassword(token:newPassword:)``.
    case resetPassword(token: String)
}

/// Sign-in methods the server has on (`GET /api/auth-kit/config`).
public struct SignInMethod: RawRepresentable, Hashable, Sendable, Codable {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    public static let emailPassword = SignInMethod(rawValue: "email-password")
    public static let emailOTP = SignInMethod(rawValue: "email-otp")
    public static let magicLink = SignInMethod(rawValue: "magic-link")
    public static let passkey = SignInMethod(rawValue: "passkey")
    public static let google = SignInMethod(rawValue: "google")
    public static let apple = SignInMethod(rawValue: "apple")
}

/// The server's public config.
public struct ServerConfig: Sendable, Equatable, Decodable {
    /// In the server's order. Unknown future values are kept as-is.
    public var methods: [SignInMethod]
    public var version: String

    public init(methods: [SignInMethod], version: String) {
        self.methods = methods
        self.version = version
    }

    public func has(_ method: SignInMethod) -> Bool { methods.contains(method) }
}

/// What ``AuthClient/signUp(email:password:name:)`` did.
public enum SignUpResult: Equatable, Sendable {
    /// The server emailed a verification link; sign in after following it. Also the answer for a taken email,
    /// so sign-up doesn't reveal who has an account.
    case verificationEmailSent
    /// Verification isn't required on this server: signed in.
    case signedIn(AuthUser)
}
