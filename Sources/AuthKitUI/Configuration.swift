import AuthKitCore
import SwiftUI

/// Every word the screens show. Neutral English defaults; apps pass their own in their own voice.
public struct AuthUIStrings: Sendable {
    // Sign-in
    public var signInTitle = "Sign in"
    public var signInSubtitle: String? = nil
    public var continueWithGoogle = "Continue with Google"
    public var signInWithPasskey = "Sign in with a passkey"
    public var orDivider = "or"
    public var emailPlaceholder = "Email"
    public var sendCode = "Email me a code"
    public var codeTitle = "Check your email"
    public var codeSentTo: @Sendable (String) -> String = { "We sent a code to \($0)." }
    public var codePlaceholder = "Code"
    public var verifyCode = "Sign in"
    public var resendCode = "Send a new code"
    public var useDifferentEmail = "Use a different email"
    // Account
    public var accountTitle = "Account"
    public var signInMethodsHeader = "Sign-in methods"
    public var emailCodeMethod = "Email code"
    public var connectHeader = "Connect another sign-in method"
    public var connectApple = "Connect Apple"
    public var connectGoogle = "Connect Google"
    public var connectProvider: @Sendable (String) -> String = { "Connect \($0)" }
    public var addPasskey = "Add a passkey"
    public var passkeyFallbackName = "Passkey"
    public var remove = "Remove"
    public var signOut = "Sign out"
    public var deleteAccount = "Delete account"
    public var deleteConfirmTitle = "Delete your account?"
    public var deleteConfirmMessage = "This deletes your account and its data. It can't be undone."
    public var deleteConfirmButton = "Delete account"
    public var cancel = "Cancel"
    public var deleteEmailSent = "Check your email to confirm deleting your account."
    // Errors
    public var genericError = "Something went wrong. Try again."
    public var networkError = "Can't reach the server. Check your connection and try again."
    public var invalidEmail = "Enter a valid email address."
    public var invalidCode = "That code didn't work. Check it and try again."
    public var codeExpired = "That code has expired. Send a new one."
    public var tooManyAttempts = "Too many tries. Wait a minute, then send a new code."
    public var signUpNotAllowed = "Sign-up isn't open for this email."
    public var sessionExpired = "Your session ended. Please sign in again."
    public var reauthenticationRequired = "For your security, sign out and sign in again, then try once more."
    public var linkEmailUnverified = "That account's email isn't verified, so it can't be connected."
    public var linkTakenByAnotherUser = "That account is already connected to a different user."
    public var linkExpired = "That took too long. Try connecting again."
    public var linkFailed = "Couldn't connect that account. Try again."
    public var linkAlreadyLinked = "That account is already connected."
    /// Display names for provider ids from `/list-accounts`.
    public var providerNames: [String: String] = [
        "apple": "Apple", "google": "Google", "credential": "Email and password",
    ]

    public init() {}

    public func providerName(_ id: String) -> String {
        providerNames[id] ?? id.capitalized
    }

    /// The message for an error, or nil when there's nothing to say (the person canceled).
    public func message(for error: any Error) -> String? {
        guard let error = error as? AuthError else { return genericError }
        switch error {
        case .canceled: return nil
        case .network: return networkError
        case .signUpNotAllowed(let message): return message ?? signUpNotAllowed
        case .unauthorized, .sessionExpired, .notSignedIn: return sessionExpired
        case .reauthenticationRequired: return reauthenticationRequired
        case .rateLimited: return tooManyAttempts
        case .server(_, let code, _):
            switch code {
            case "INVALID_OTP", "INVALID_CODE": return invalidCode
            case "OTP_EXPIRED": return codeExpired
            case "TOO_MANY_ATTEMPTS", "TOO_MANY_REQUESTS": return tooManyAttempts
            case "INVALID_EMAIL": return invalidEmail
            case "unable_to_link_account": return linkEmailUnverified
            case "account_already_linked_to_different_user": return linkTakenByAnotherUser
            case "invalid_link_code": return linkExpired
            case "session_expired": return reauthenticationRequired
            case "ACCOUNT_ALREADY_LINKED": return linkAlreadyLinked
            case "INVALID_TICKET", "INVALID_CODE_VERIFIER", "USER_MISMATCH", "link_failed": return linkFailed
            default: return genericError
            }
        default: return genericError
        }
    }
}

/// Colors and shapes. Defaults follow the system.
public struct AuthUITheme: Sendable {
    public var accent: Color = .accentColor
    public var onAccent: Color = .white
    public var secondaryButtonBackground: Color = .secondary.opacity(0.15)
    public var destructive: Color = .red
    public var cornerRadius: CGFloat = 12
    public var buttonHeight: CGFloat = 50
    public var titleFont: Font = .largeTitle.bold()
    public var bodyFont: Font = .body

    public init() {}
}

/// A provider with no native SDK, linked through the browser (server 0.1.2+).
public struct AuthUIRedirectProvider: Sendable, Hashable, Identifiable {
    /// Better Auth provider id, e.g. `microsoft`.
    public var id: String
    public var name: String

    public init(id: String, name: String) {
        self.id = id
        self.name = name
    }
}

/// What the screens offer.
public struct AuthUIMethods: Sendable {
    public var apple = true
    public var emailCode = true
    public var passkey = true
    /// Shown under "connect another sign-in method" when ``redirectURL`` is set.
    public var redirectProviders: [AuthUIRedirectProvider] = []
    /// The app link the browser returns to; must be in the server's `NATIVE_REDIRECT_URLS`.
    public var redirectURL: URL?

    public init(
        apple: Bool = true, emailCode: Bool = true, passkey: Bool = true,
        redirectProviders: [AuthUIRedirectProvider] = [], redirectURL: URL? = nil
    ) {
        self.apple = apple
        self.emailCode = emailCode
        self.passkey = passkey
        self.redirectProviders = redirectProviders
        self.redirectURL = redirectURL
    }
}

public struct AuthUIConfiguration: Sendable {
    public var strings: AuthUIStrings
    public var theme: AuthUITheme
    public var methods: AuthUIMethods

    public init(strings: AuthUIStrings = .init(), theme: AuthUITheme = .init(), methods: AuthUIMethods = .init()) {
        self.strings = strings
        self.theme = theme
        self.methods = methods
    }
}
