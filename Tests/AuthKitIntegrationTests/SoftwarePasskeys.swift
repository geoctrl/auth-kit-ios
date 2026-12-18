import AuthKitCore
import CryptoKit
import Foundation

/// A software WebAuthn authenticator standing in for the iOS passkey sheet. It produces what
/// `ASAuthorizationPlatformPublicKeyCredential*` returns, with `clientDataJSON.origin = https://<rpID>`
/// as iOS does, so the server-side checks run exactly as for a phone.
@MainActor
final class SoftwarePasskeys: PasskeyPresenting {
    private var credentials: [Data: (key: P256.Signing.PrivateKey, userID: Data)] = [:]
    private var counter: UInt32 = 0

    func register(_ r: PasskeyRegistrationRequest) async throws -> PasskeyRegistrationResult {
        let key = P256.Signing.PrivateKey()
        let credentialID = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        credentials[credentialID] = (key, r.userID)
        let clientData = Self.clientData(type: "webauthn.create", challenge: r.challenge, rpID: r.relyingPartyID)

        let raw = key.publicKey.rawRepresentation  // x || y
        let cose = CBOR.map([
            (.int(1), .int(2)),  // kty: EC2
            (.int(3), .int(-7)),  // alg: ES256
            (.int(-1), .int(1)),  // crv: P-256
            (.int(-2), .bytes(raw.prefix(32))),
            (.int(-3), .bytes(raw.suffix(32))),
        ])
        var authData = Self.rpHash(r.relyingPartyID)
        authData.append(0x45)  // UP | UV | AT
        authData.append(contentsOf: [0, 0, 0, 0])
        authData.append(Data(count: 16))  // AAGUID
        authData.append(contentsOf: [UInt8(credentialID.count >> 8), UInt8(credentialID.count & 0xff)])
        authData.append(credentialID)
        authData.append(cose.encoded)

        let attestation = CBOR.map([
            (.text("fmt"), .text("none")),
            (.text("attStmt"), .map([])),
            (.text("authData"), .bytes(authData)),
        ])
        return PasskeyRegistrationResult(
            credentialID: credentialID, clientDataJSON: clientData, attestationObject: attestation.encoded)
    }

    func assert(_ r: PasskeyAssertionRequest) async throws -> PasskeyAssertionResult {
        let allowed = r.allowedCredentialIDs
        guard let (id, credential) = credentials.first(where: { allowed.isEmpty || allowed.contains($0.key) }) else {
            throw AuthError.credentialUnavailable("No software passkey")
        }
        counter += 1
        let clientData = Self.clientData(type: "webauthn.get", challenge: r.challenge, rpID: r.relyingPartyID)
        var authData = Self.rpHash(r.relyingPartyID)
        authData.append(0x05)  // UP | UV
        let counterBytes: [UInt8] = [
            UInt8(truncatingIfNeeded: counter >> 24), UInt8(truncatingIfNeeded: counter >> 16),
            UInt8(truncatingIfNeeded: counter >> 8), UInt8(truncatingIfNeeded: counter),
        ]
        authData.append(contentsOf: counterBytes)
        let signature = try credential.key.signature(for: authData + Data(SHA256.hash(data: clientData)))
        return PasskeyAssertionResult(
            credentialID: id, clientDataJSON: clientData, authenticatorData: authData,
            signature: signature.derRepresentation, userID: credential.userID)
    }

    private static func rpHash(_ rpID: String) -> Data { Data(SHA256.hash(data: Data(rpID.utf8))) }

    private static func clientData(type: String, challenge: Data, rpID: String) -> Data {
        let challenge = challenge.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let json = #"{"type":"\#(type)","challenge":"\#(challenge)","origin":"https://\#(rpID)","crossOrigin":false}"#
        return Data(json.utf8)
    }
}

/// Just enough CBOR for an attestation object.
indirect enum CBOR {
    case int(Int)
    case bytes(Data)
    case text(String)
    case map([(CBOR, CBOR)])

    var encoded: Data {
        switch self {
        case .int(let n) where n >= 0: return Self.head(0, UInt64(n))
        case .int(let n): return Self.head(1, UInt64(-1 - n))
        case .bytes(let d): return Self.head(2, UInt64(d.count)) + d
        case .text(let s): return Self.head(3, UInt64(s.utf8.count)) + Data(s.utf8)
        case .map(let pairs):
            var data: Data = Self.head(5, UInt64(pairs.count))
            for (key, value) in pairs {
                data.append(key.encoded)
                data.append(value.encoded)
            }
            return data
        }
    }

    private static func head(_ major: UInt8, _ value: UInt64) -> Data {
        let m = major << 5
        switch value {
        case 0..<24: return Data([m | UInt8(value)])
        case 24..<256: return Data([m | 24, UInt8(value)])
        case 256..<65536: return Data([m | 25, UInt8(value >> 8), UInt8(value & 0xff)])
        default:
            let v = UInt32(truncatingIfNeeded: value)
            let bytes: [UInt8] = [
                m | 26, UInt8(truncatingIfNeeded: v >> 24), UInt8(truncatingIfNeeded: v >> 16),
                UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v),
            ]
            return Data(bytes)
        }
    }
}
