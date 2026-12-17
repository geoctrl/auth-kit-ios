import Foundation

/// The signed-in person, as the auth service describes them.
public struct AuthUser: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    public var email: String
    public var emailVerified: Bool
    public var name: String?
    public var image: String?

    public init(id: String, email: String, emailVerified: Bool, name: String? = nil, image: String? = nil) {
        self.id = id
        self.email = email
        self.emailVerified = emailVerified
        self.name = name
        self.image = image
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        email = try c.decode(String.self, forKey: .email)
        emailVerified = try c.decodeIfPresent(Bool.self, forKey: .emailVerified) ?? false
        let rawName = try c.decodeIfPresent(String.self, forKey: .name)
        name = rawName?.isEmpty == true ? nil : rawName
        image = try c.decodeIfPresent(String.self, forKey: .image)
    }
}

/// Where the client stands.
public enum AuthState: Equatable, Sendable {
    /// Not known yet: a stored session exists and hasn't been checked, with no saved user to show.
    case unknown
    case signedOut
    case signedIn(AuthUser)

    public var user: AuthUser? {
        if case .signedIn(let user) = self { return user }
        return nil
    }
}

/// A sign-in method linked to the user (`GET /list-accounts`).
public struct LinkedAccount: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    /// `credential`, `apple`, `google`, … Email-code users may have none.
    public var providerId: String
    public var accountId: String

    public init(id: String, providerId: String, accountId: String) {
        self.id = id
        self.providerId = providerId
        self.accountId = accountId
    }
}

/// A passkey registered to the user.
public struct Passkey: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    public var name: String?
    public var deviceType: String?
    public var createdAt: String?

    public init(id: String, name: String? = nil, deviceType: String? = nil, createdAt: String? = nil) {
        self.id = id
        self.name = name
        self.deviceType = deviceType
        self.createdAt = createdAt
    }
}

/// What `deleteAccount()` did.
public enum DeleteAccountResult: Equatable, Sendable {
    /// The account is gone and the client is signed out.
    case deleted
    /// The server emailed a confirmation link; the account goes when the person follows it.
    case verificationEmailSent
}

/// An ID token from a native provider SDK, ready for `POST /sign-in/social`.
public struct SocialIDToken: Sendable, Equatable {
    public var provider: String
    public var token: String
    public var nonce: String?
    public var accessToken: String?
    public var givenName: String?
    public var familyName: String?
    public var email: String?

    public init(
        provider: String, token: String, nonce: String? = nil, accessToken: String? = nil,
        givenName: String? = nil, familyName: String? = nil, email: String? = nil
    ) {
        self.provider = provider
        self.token = token
        self.nonce = nonce
        self.accessToken = accessToken
        self.givenName = givenName
        self.familyName = familyName
        self.email = email
    }
}

/// Something that can get a provider ID token from a native SDK (Google, for one: see `AuthKitGoogle`).
@MainActor
public protocol SocialIDTokenProvider {
    /// Better Auth provider id, e.g. `google`.
    var providerID: String { get }
    func idToken() async throws -> SocialIDToken
}

/// Any JSON value. Used for JWT claims.
public enum JSONValue: Codable, Equatable, Hashable, Sendable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: any Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self = .null
        } else if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? c.decode(Double.self) {
            self = .number(n)
        } else if let s = try? c.decode(String.self) {
            self = .string(s)
        } else if let a = try? c.decode([JSONValue].self) {
            self = .array(a)
        } else {
            self = .object(try c.decode([String: JSONValue].self))
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .number(let n): try c.encode(n)
        case .string(let s): try c.encode(s)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        }
    }

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var doubleValue: Double? {
        if case .number(let n) = self { return n }
        return nil
    }

    public var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    /// A short text form for display.
    public var displayString: String {
        switch self {
        case .null: "null"
        case .bool(let b): String(b)
        case .number(let n): n.rounded() == n && abs(n) < 1e15 ? String(Int64(n)) : String(n)
        case .string(let s): s
        case .array, .object:
            (try? String(decoding: JSONEncoder.sorted.encode(self), as: UTF8.self)) ?? ""
        }
    }
}

extension JSONEncoder {
    static var sorted: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys]
        return e
    }
}
