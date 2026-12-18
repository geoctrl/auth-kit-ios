import CryptoKit
import Foundation

struct SendCodeBody: Encodable, Sendable {
    var email: String
    var type = "sign-in"
}

struct VerifyCodeBody: Encodable, Sendable {
    var email: String
    var otp: String
}

struct SocialBody: Encodable, Sendable {
    struct IDToken: Encodable, Sendable {
        struct User: Encodable, Sendable {
            struct Name: Encodable, Sendable {
                var firstName: String?
                var lastName: String?
            }
            var name: Name?
            var email: String?
        }
        var token: String
        var nonce: String?
        var accessToken: String?
        var user: User?
    }
    var provider: String
    var idToken: IDToken

    init(_ t: SocialIDToken) {
        provider = t.provider
        let hasName = (t.givenName?.isEmpty == false) || (t.familyName?.isEmpty == false)
        let user =
            hasName || t.email != nil
            ? IDToken.User(
                name: hasName ? .init(firstName: t.givenName, lastName: t.familyName) : nil, email: t.email)
            : nil
        idToken = IDToken(token: t.token, nonce: t.nonce, accessToken: t.accessToken, user: user)
    }
}

struct TokenBody: Codable, Sendable {
    var token: String
}

struct LinkIntentBody: Encodable, Sendable {
    var provider: String
    var redirect: String
    var codeChallenge: String
}

struct LinkConfirmBody: Encodable, Sendable {
    var ticket: String
    var codeVerifier: String
}

/// PKCE-style proof that the app confirming a link is the one that started it. Kept in memory only.
struct LinkVerifier: Sendable {
    let verifier: String

    init() {
        var generator = SystemRandomNumberGenerator()
        verifier = Data((0..<32).map { _ in UInt8.random(in: 0...255, using: &generator) }).base64URLEncoded
    }

    init(verifier: String) { self.verifier = verifier }

    /// base64url-no-pad(SHA-256(verifier)), 43 characters.
    var challenge: String { Data(SHA256.hash(data: Data(verifier.utf8))).base64URLEncoded }
}

struct LinkIntentResponse: Decodable, Sendable {
    var url: URL
    var expiresIn: Int?
}

struct EmailBody: Encodable, Sendable {
    var email: String
}

struct SignUpBody: Encodable, Sendable {
    var email: String
    var password: String
    var name: String
}

struct PasswordSignInBody: Encodable, Sendable {
    var email: String
    var password: String
}

struct MagicLinkBody: Encodable, Sendable {
    var email: String
    var name: String?
}

struct ResetPasswordBody: Encodable, Sendable {
    var token: String
    var newPassword: String
}

struct ChangePasswordBody: Encodable, Sendable {
    var currentPassword: String
    var newPassword: String
    var revokeOtherSessions: Bool
}

struct CodeBody: Encodable, Sendable {
    var code: String
}

struct VerifyRegistrationBody: Encodable, Sendable {
    var response: RegistrationResponseJSON
    var name: String?
}

struct VerifyAuthenticationBody: Encodable, Sendable {
    var response: AuthenticationResponseJSON
}

struct UnlinkBody: Encodable, Sendable {
    var accountId: String
}

struct IDBody: Encodable, Sendable {
    var id: String
}

/// Sign-in responses: `{token, user}` (email code, social), `{session, user}` (passkey, one-time token).
struct SignInResponse: Decodable, Sendable {
    struct Session: Decodable, Sendable {
        var token: String?
    }
    var token: String?
    var user: AuthUser?
    var session: Session?
}

struct SessionEnvelope: Decodable, Sendable {
    var user: AuthUser
}

struct DeleteUserResponse: Decodable, Sendable {
    var success: Bool?
    var message: String?
}
