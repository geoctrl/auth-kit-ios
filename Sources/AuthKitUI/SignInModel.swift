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
        case enterCode(email: String)
    }

    public var step: Step = .start
    public var email = ""
    public var code = ""
    public private(set) var isBusy = false
    public private(set) var errorMessage: String?

    @ObservationIgnored public let client: AuthClient
    @ObservationIgnored public let strings: AuthUIStrings
    @ObservationIgnored private var appleNonce: AppleNonce?

    public init(client: AuthClient, strings: AuthUIStrings = .init()) {
        self.client = client
        self.strings = strings
    }

    public var canSendCode: Bool { !isBusy && Self.looksLikeEmail(email) }
    public var canVerify: Bool { !isBusy && code.trimmingCharacters(in: .whitespaces).count >= 4 }

    public func sendCode() async {
        guard Self.looksLikeEmail(email) else {
            errorMessage = strings.invalidEmail
            return
        }
        let address = email.trimmingCharacters(in: .whitespacesAndNewlines)
        if await run({ try await self.client.sendEmailCode(to: address) }) {
            code = ""
            step = .enterCode(email: address)
        }
    }

    public func resendCode() async {
        guard case .enterCode(let address) = step else { return }
        await run { try await self.client.sendEmailCode(to: address) }
    }

    public func verifyCode() async {
        guard case .enterCode(let address) = step else { return }
        await run { try await self.client.verifyEmailCode(email: address, code: self.code) }
    }

    public func useDifferentEmail() {
        step = .start
        code = ""
        errorMessage = nil
    }

    public func signInWithPasskey() async {
        await run { try await self.client.signInWithPasskey() }
    }

    public func signIn(with provider: any SocialIDTokenProvider) async {
        await run { try await self.client.signIn(with: provider) }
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
            await run {
                try await self.client.signInWithApple(credential: AppleIDCredential(authorization), nonce: nonce)
            }
        case .failure(let error):
            if let e = error as? ASAuthorizationError, e.code == .canceled { return }
            errorMessage = strings.genericError
        }
    }

    public func clearError() { errorMessage = nil }

    @discardableResult
    private func run(_ action: @escaping () async throws -> some Any) async -> Bool {
        guard !isBusy else { return false }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            _ = try await action()
            return true
        } catch {
            errorMessage = strings.message(for: error)
            return false
        }
    }

    nonisolated static func looksLikeEmail(_ s: String) -> Bool {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let at = t.firstIndex(of: "@"), !t.contains(" ") else { return false }
        let domain = t[t.index(after: at)...]
        return at != t.startIndex && domain.contains(".") && !domain.hasPrefix(".") && !domain.hasSuffix(".")
    }
}
