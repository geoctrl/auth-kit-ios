import Foundation

/// Errors thrown by AuthKit. Descriptions are neutral English; apps with their own copy should switch on the case.
public enum AuthError: Error, Equatable, Sendable {
    /// The auth service couldn't be reached (offline, timeout, TLS…). Not a verdict on the session.
    case network(String)
    /// The auth service answered with an error. `code` and `message` come from Better Auth's `{code, message}` body.
    case server(status: Int, code: String?, message: String?)
    /// The auth service rejected the session token.
    case unauthorized
    /// The app's sign-up gate refused this person (`403 SIGN_UP_NOT_ALLOWED`). `message` comes from the app's backend.
    case signUpNotAllowed(message: String?)
    /// The call needs a signed-in user and there isn't one.
    case notSignedIn
    /// The session ended (signed out elsewhere or expired); the client is now signed out.
    case sessionExpired
    /// Password sign-in refused until the email is verified (`403 EMAIL_NOT_VERIFIED`). Offer to resend the email.
    case emailNotVerified
    /// Too many requests (`429`). `retryAfter` is the server's `Retry-After`, in seconds, when it sent one.
    case rateLimited(retryAfter: TimeInterval?)
    /// The call needs a recent sign-in (unlink, delete account). Sign in again, then retry.
    case reauthenticationRequired
    /// The person closed the sheet or browser.
    case canceled
    /// A platform sheet (Apple, passkey, browser) failed or returned nothing usable.
    case credentialUnavailable(String)
    /// The response wasn't what the contract describes.
    case invalidResponse(String)
    /// A Keychain call failed with this `OSStatus`.
    case keychain(Int32)
}

extension AuthError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .network: "Can't reach the server. Check your connection and try again."
        case .server(_, _, let message): message ?? "Something went wrong. Try again."
        case .unauthorized, .sessionExpired: "Your session ended. Please sign in again."
        case .signUpNotAllowed(let message): message ?? "Sign-up isn't open for this email."
        case .notSignedIn: "You're signed out."
        case .emailNotVerified: "Verify your email first. Check your inbox for the link."
        case .rateLimited: "Too many tries. Wait a minute, then try again."
        case .reauthenticationRequired: "For your security, sign in again to do this."
        case .canceled: "Canceled."
        case .credentialUnavailable: "Sign-in didn't finish. Try again."
        case .invalidResponse: "The server sent something unexpected. Try again."
        case .keychain: "Couldn't save your session securely."
        }
    }
}
