import AuthenticationServices
import CryptoKit
import Foundation

/// A one-off nonce for Sign in with Apple. `hashed` goes in the Apple request and, unchanged, to the auth
/// service, which accepts a token nonce equal to it (see "Native client notes" in the
/// client contract, https://github.com/geoctrl/auth-kit-server/blob/main/docs/contract.md).
public struct AppleNonce: Sendable, Equatable {
    public let raw: String
    public var hashed: String { Self.sha256Hex(raw) }

    public init(raw: String) { self.raw = raw }

    public static func random() -> AppleNonce {
        var bytes = [UInt8](repeating: 0, count: 32)
        for i in bytes.indices { bytes[i] = UInt8.random(in: 0...255) }
        return AppleNonce(raw: Data(bytes).base64URLEncoded)
    }

    static func sha256Hex(_ s: String) -> String {
        SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

/// What AuthKit needs from Apple's credential.
public struct AppleIDCredential: Sendable, Equatable {
    public var identityToken: String
    public var authorizationCode: String?
    /// Only present the first time this Apple ID signs in to the app.
    public var givenName: String?
    public var familyName: String?
    public var email: String?

    public init(
        identityToken: String, authorizationCode: String?, givenName: String? = nil, familyName: String? = nil,
        email: String? = nil
    ) {
        self.identityToken = identityToken
        self.authorizationCode = authorizationCode
        self.givenName = givenName
        self.familyName = familyName
        self.email = email
    }

    /// From `SignInWithAppleButton`'s completion, or your own `ASAuthorizationController`.
    public init(_ credential: ASAuthorizationAppleIDCredential) throws {
        guard let tokenData = credential.identityToken, let token = String(data: tokenData, encoding: .utf8) else {
            throw AuthError.credentialUnavailable("Apple returned no identity token")
        }
        self.init(
            identityToken: token,
            authorizationCode: credential.authorizationCode.flatMap { String(data: $0, encoding: .utf8) },
            givenName: credential.fullName?.givenName,
            familyName: credential.fullName?.familyName,
            email: credential.email
        )
    }

    public init(_ authorization: ASAuthorization) throws {
        guard let credential = authorization.credential as? ASAuthorizationAppleIDCredential else {
            throw AuthError.credentialUnavailable("Not an Apple ID credential")
        }
        try self.init(credential)
    }
}

extension ASAuthorizationAppleIDRequest {
    /// Asks for name and email and sets the nonce. Use in `SignInWithAppleButton`'s `onRequest`.
    public func configure(for nonce: AppleNonce) {
        requestedScopes = [.fullName, .email]
        self.nonce = nonce.hashed
    }
}

/// Shows the Apple sheet. Swappable for tests.
@MainActor
public protocol AppleSignInPresenting {
    func credential(nonce: AppleNonce) async throws -> AppleIDCredential
}

@MainActor
public final class SystemAppleSignIn: AppleSignInPresenting {
    public init() {}

    public func credential(nonce: AppleNonce) async throws -> AppleIDCredential {
        let request = ASAuthorizationAppleIDProvider().createRequest()
        request.configure(for: nonce)
        let authorization = try await AuthorizationRunner().perform([request])
        return try AppleIDCredential(authorization)
    }
}
