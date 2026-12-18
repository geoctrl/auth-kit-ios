import AuthKitCore
import AuthenticationServices
import Foundation
import Observation

/// State and actions behind ``AuthSignInView``. Usable on its own for a custom screen.
@MainActor
@Observable
public final class SignInModel {
    public enum Step: Equatable, Sendable {
        case start
        case signUp
        case forgotPassword
        case enterCode(email: String)
        case checkEmail(CheckEmail)
    }

    /// Which email the person is waiting for.
    public enum CheckEmail: Equatable, Sendable {
        case verify(email: String)
        case magicLink(email: String)
        case passwordReset(email: String)
    }

    public var step: Step = .start
    public var email = ""
    public var password = ""
    public var name = ""
    public var code = ""
    public private(set) var isBusy = false
    public private(set) var errorMessage: String?
    public private(set) var infoMessage: String?
    /// Set after a password sign-in was refused for an unverified email: offer ``resendVerification()``.
    public private(set) var unverifiedEmail: String?
    /// What the server has on; nil until ``loadConfig()`` succeeds.
    public private(set) var serverMethods: [SignInMethod]?

    @ObservationIgnored public let client: AuthClient
    @ObservationIgnored public let strings: AuthUIStrings
    @ObservationIgnored public let methods: AuthUIMethods
    @ObservationIgnored private var appleNonce: AppleNonce?

    public init(client: AuthClient, strings: AuthUIStrings = .init(), methods: AuthUIMethods = .init()) {
        self.client = client
        self.strings = strings
        self.methods = methods
    }

    /// Asks the server which methods are on. Offline, the app's ``AuthUIMethods`` alone decide.
    public func loadConfig() async {
        if let config = try? await client.fetchConfig() { serverMethods = config.methods }
    }

    /// Whether to offer `method`: the app allows it and the server has it on.
    public func offers(_ method: SignInMethod) -> Bool {
        methods.allows(method) && (serverMethods?.contains(method) ?? true)
    }

    public var hasEmailMethods: Bool { offers(.emailPassword) || offers(.magicLink) || offers(.emailOTP) }

    public var canSubmitEmail: Bool { !isBusy && Self.looksLikeEmail(email) }
    public var canSignInWithPassword: Bool { canSubmitEmail && !password.isEmpty }
    public var canSignUp: Bool {
        canSubmitEmail && password.count >= 8 && !name.trimmingCharacters(in: .whitespaces).isEmpty
    }
    public var canVerify: Bool { !isBusy && code.trimmingCharacters(in: .whitespaces).count >= 4 }

    private var trimmedEmail: String { email.trimmingCharacters(in: .whitespacesAndNewlines) }

    private func requireEmail() -> String? {
        guard Self.looksLikeEmail(email) else {
            errorMessage = strings.invalidEmail
            return nil
        }
        return trimmedEmail
    }

    // MARK: Navigation

    public func show(_ step: Step) {
        self.step = step
        errorMessage = nil
        infoMessage = nil
        unverifiedEmail = nil
        if step == .start || step == .signUp { code = "" }
    }

    public func useDifferentEmail() {
        show(.start)
    }

    // MARK: Password

    public func signInWithPassword() async {
        guard let address = requireEmail() else { return }
        unverifiedEmail = nil
        do {
            try await perform { try await self.client.signIn(email: address, password: self.password) }
            password = ""
        } catch AuthError.emailNotVerified {
            unverifiedEmail = address
        } catch {}
    }

    public func signUp() async {
        guard let address = requireEmail() else { return }
        var result: SignUpResult?
        try? await perform {
            result = try await self.client.signUp(email: address, password: self.password, name: self.name)
        }
        if result == .verificationEmailSent {
            password = ""
            show(.checkEmail(.verify(email: address)))
        }
    }

    public func resendVerification() async {
        guard let address = unverifiedEmail ?? verifyingEmail else { return }
        if (try? await perform({ try await self.client.resendVerificationEmail(to: address) })) != nil {
            if case .start = step {
                show(.checkEmail(.verify(email: address)))
            } else {
                infoMessage = strings.emailResent
            }
        }
    }

    private var verifyingEmail: String? {
        if case .checkEmail(.verify(let email)) = step { return email }
        return nil
    }

    public func sendPasswordReset() async {
        guard let address = requireEmail() else { return }
        if (try? await perform({ try await self.client.requestPasswordReset(email: address) })) != nil {
            show(.checkEmail(.passwordReset(email: address)))
        }
    }

    // MARK: Magic link and code

    public func sendMagicLink() async {
        guard let address = requireEmail() else { return }
        if (try? await perform({ try await self.client.sendMagicLink(to: address) })) != nil {
            show(.checkEmail(.magicLink(email: address)))
        }
    }

    /// "Send it again" on a check-your-email step.
    public func resendEmail() async {
        guard case .checkEmail(let kind) = step else { return }
        let sent: Void?
        switch kind {
        case .verify(let address):
            sent = try? await perform { try await self.client.resendVerificationEmail(to: address) }
        case .magicLink(let address): sent = try? await perform { try await self.client.sendMagicLink(to: address) }
        case .passwordReset(let address):
            sent = try? await perform { try await self.client.requestPasswordReset(email: address) }
        }
        if sent != nil { infoMessage = strings.emailResent }
    }

    public func sendCode() async {
        guard let address = requireEmail() else { return }
        if (try? await perform({ try await self.client.sendEmailCode(to: address) })) != nil {
            show(.enterCode(email: address))
        }
    }

    public func resendCode() async {
        guard case .enterCode(let address) = step else { return }
        try? await perform { try await self.client.sendEmailCode(to: address) }
    }

    public func verifyCode() async {
        guard case .enterCode(let address) = step else { return }
        try? await perform { try await self.client.verifyEmailCode(email: address, code: self.code) }
    }

    // MARK: Social and passkey

    public func signInWithPasskey() async {
        try? await perform { try await self.client.signInWithPasskey() }
    }

    public func signIn(with provider: any SocialIDTokenProvider) async {
        try? await perform { try await self.client.signIn(with: provider) }
    }

    /// For `SignInWithAppleButton`'s `onRequest`.
    public func prepareAppleRequest(_ request: ASAuthorizationAppleIDRequest) {
        let nonce = AppleNonce.random()
        appleNonce = nonce
        request.configure(for: nonce)
    }

    /// For `SignInWithAppleButton`'s `onCompletion`.
    public func completeApple(_ result: Result<ASAuthorization, any Error>) async {
        guard let nonce = appleNonce else { return }
        appleNonce = nil
        switch result {
        case .success(let authorization):
            try? await perform {
                try await self.client.signInWithApple(credential: AppleIDCredential(authorization), nonce: nonce)
            }
        case .failure(let error):
            if let e = error as? ASAuthorizationError, e.code == .canceled { return }
            errorMessage = strings.genericError
        }
    }

    public func clearError() { errorMessage = nil }

    /// Runs `action` with the busy flag; failures set ``errorMessage`` and rethrow.
    private func perform<T>(_ action: @escaping () async throws -> T) async throws {
        guard !isBusy else { throw CancellationError() }
        isBusy = true
        errorMessage = nil
        infoMessage = nil
        defer { isBusy = false }
        do {
            _ = try await action()
        } catch {
            errorMessage = strings.message(for: error)
            throw error
        }
    }

    nonisolated static func looksLikeEmail(_ s: String) -> Bool {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let at = t.firstIndex(of: "@"), !t.contains(" ") else { return false }
        let domain = t[t.index(after: at)...]
        return at != t.startIndex && domain.contains(".") && !domain.hasPrefix(".") && !domain.hasSuffix(".")
    }
}
