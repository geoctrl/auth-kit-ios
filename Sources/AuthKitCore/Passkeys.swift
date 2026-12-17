import AuthenticationServices
import Foundation

// MARK: - WebAuthn JSON (simplewebauthn shapes, as Better Auth's passkey plugin speaks them)

struct CredentialDescriptorJSON: Codable, Sendable {
    var id: String
    var type: String?
    var transports: [String]?
}

struct CreationOptionsJSON: Decodable, Sendable {
    struct RP: Decodable, Sendable {
        var id: String?
        var name: String?
    }
    struct User: Decodable, Sendable {
        var id: String
        var name: String
        var displayName: String?
    }
    struct Selection: Decodable, Sendable {
        var userVerification: String?
    }
    var challenge: String
    var rp: RP
    var user: User
    var excludeCredentials: [CredentialDescriptorJSON]?
    var authenticatorSelection: Selection?
}

struct RequestOptionsJSON: Decodable, Sendable {
    var challenge: String
    var rpId: String?
    var allowCredentials: [CredentialDescriptorJSON]?
    var userVerification: String?
}

struct RegistrationResponseJSON: Codable, Sendable, Equatable {
    struct Response: Codable, Sendable, Equatable {
        var clientDataJSON: String
        var attestationObject: String
        var transports: [String]
    }
    var id: String
    var rawId: String
    var type = "public-key"
    var response: Response
    var authenticatorAttachment: String?
    var clientExtensionResults: [String: String] = [:]
}

struct AuthenticationResponseJSON: Codable, Sendable, Equatable {
    struct Response: Codable, Sendable, Equatable {
        var clientDataJSON: String
        var authenticatorData: String
        var signature: String
        var userHandle: String?
    }
    var id: String
    var rawId: String
    var type = "public-key"
    var response: Response
    var authenticatorAttachment: String?
    var clientExtensionResults: [String: String] = [:]
}

// MARK: - Platform-neutral requests and results

public struct PasskeyRegistrationRequest: Sendable, Equatable {
    public var relyingPartyID: String
    public var challenge: Data
    public var userID: Data
    public var userName: String
    public var excludedCredentialIDs: [Data]
    public var userVerification: String?
}

public struct PasskeyRegistrationResult: Sendable, Equatable {
    public var credentialID: Data
    public var clientDataJSON: Data
    public var attestationObject: Data
    public var attachment: String

    public init(credentialID: Data, clientDataJSON: Data, attestationObject: Data, attachment: String = "platform") {
        self.credentialID = credentialID
        self.clientDataJSON = clientDataJSON
        self.attestationObject = attestationObject
        self.attachment = attachment
    }
}

public struct PasskeyAssertionRequest: Sendable, Equatable {
    public var relyingPartyID: String
    public var challenge: Data
    public var allowedCredentialIDs: [Data]
    public var userVerification: String?
}

public struct PasskeyAssertionResult: Sendable, Equatable {
    public var credentialID: Data
    public var clientDataJSON: Data
    public var authenticatorData: Data
    public var signature: Data
    public var userID: Data?
    public var attachment: String

    public init(
        credentialID: Data, clientDataJSON: Data, authenticatorData: Data, signature: Data, userID: Data?,
        attachment: String = "platform"
    ) {
        self.credentialID = credentialID
        self.clientDataJSON = clientDataJSON
        self.authenticatorData = authenticatorData
        self.signature = signature
        self.userID = userID
        self.attachment = attachment
    }
}

enum WebAuthnMapper {
    static func registrationRequest(_ o: CreationOptionsJSON, fallbackRPID: String) throws
        -> PasskeyRegistrationRequest
    {
        guard let challenge = Data(base64URLEncoded: o.challenge) else {
            throw AuthError.invalidResponse("Passkey challenge isn't base64url")
        }
        return PasskeyRegistrationRequest(
            relyingPartyID: o.rp.id ?? fallbackRPID,
            challenge: challenge,
            // simplewebauthn sends user.id base64url-encoded; fall back to its UTF-8 bytes.
            userID: Data(base64URLEncoded: o.user.id) ?? Data(o.user.id.utf8),
            userName: o.user.name,
            excludedCredentialIDs: (o.excludeCredentials ?? []).compactMap { Data(base64URLEncoded: $0.id) },
            userVerification: o.authenticatorSelection?.userVerification
        )
    }

    static func assertionRequest(_ o: RequestOptionsJSON, fallbackRPID: String) throws -> PasskeyAssertionRequest {
        guard let challenge = Data(base64URLEncoded: o.challenge) else {
            throw AuthError.invalidResponse("Passkey challenge isn't base64url")
        }
        return PasskeyAssertionRequest(
            relyingPartyID: o.rpId ?? fallbackRPID,
            challenge: challenge,
            allowedCredentialIDs: (o.allowCredentials ?? []).compactMap { Data(base64URLEncoded: $0.id) },
            userVerification: o.userVerification
        )
    }

    static func json(_ r: PasskeyRegistrationResult) -> RegistrationResponseJSON {
        let id = r.credentialID.base64URLEncoded
        return RegistrationResponseJSON(
            id: id, rawId: id,
            response: .init(
                clientDataJSON: r.clientDataJSON.base64URLEncoded,
                attestationObject: r.attestationObject.base64URLEncoded,
                transports: r.attachment == "platform" ? ["internal", "hybrid"] : []
            ),
            authenticatorAttachment: r.attachment
        )
    }

    static func json(_ r: PasskeyAssertionResult) -> AuthenticationResponseJSON {
        let id = r.credentialID.base64URLEncoded
        return AuthenticationResponseJSON(
            id: id, rawId: id,
            response: .init(
                clientDataJSON: r.clientDataJSON.base64URLEncoded,
                authenticatorData: r.authenticatorData.base64URLEncoded,
                signature: r.signature.base64URLEncoded,
                userHandle: r.userID.map(\.base64URLEncoded)
            ),
            authenticatorAttachment: r.attachment
        )
    }
}

// MARK: - The system sheet

/// Creates and uses passkeys. Swappable for tests.
@MainActor
public protocol PasskeyPresenting {
    func register(_ request: PasskeyRegistrationRequest) async throws -> PasskeyRegistrationResult
    func assert(_ request: PasskeyAssertionRequest) async throws -> PasskeyAssertionResult
}

/// Platform passkeys (iCloud Keychain and password managers) through `ASAuthorizationController`.
/// The app needs the `webcredentials:<rpID>` associated domain.
@MainActor
public final class SystemPasskeys: PasskeyPresenting {
    public init() {}

    public func register(_ r: PasskeyRegistrationRequest) async throws -> PasskeyRegistrationResult {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: r.relyingPartyID)
        let request = provider.createCredentialRegistrationRequest(
            challenge: r.challenge, name: r.userName, userID: r.userID)
        if let uv = r.userVerification { request.userVerificationPreference = .init(rawValue: uv) }
        if #available(iOS 17.4, macOS 14.4, *) {
            request.excludedCredentials = r.excludedCredentialIDs.map {
                ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
            }
        }
        let authorization = try await AuthorizationRunner().perform([request])
        guard let credential = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration,
            let attestation = credential.rawAttestationObject
        else { throw AuthError.credentialUnavailable("No passkey registration returned") }
        return PasskeyRegistrationResult(
            credentialID: credential.credentialID,
            clientDataJSON: credential.rawClientDataJSON,
            attestationObject: attestation,
            attachment: credential.attachment == .crossPlatform ? "cross-platform" : "platform"
        )
    }

    public func assert(_ r: PasskeyAssertionRequest) async throws -> PasskeyAssertionResult {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: r.relyingPartyID)
        let request = provider.createCredentialAssertionRequest(challenge: r.challenge)
        if let uv = r.userVerification { request.userVerificationPreference = .init(rawValue: uv) }
        request.allowedCredentials = r.allowedCredentialIDs.map {
            ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
        }
        let authorization = try await AuthorizationRunner().perform([request])
        guard let credential = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion else {
            throw AuthError.credentialUnavailable("No passkey assertion returned")
        }
        return PasskeyAssertionResult(
            credentialID: credential.credentialID,
            clientDataJSON: credential.rawClientDataJSON,
            authenticatorData: credential.rawAuthenticatorData,
            signature: credential.signature,
            userID: credential.userID,
            attachment: credential.attachment == .crossPlatform ? "cross-platform" : "platform"
        )
    }
}
