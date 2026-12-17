import Foundation
import Security
import os

/// Where AuthKit keeps the session token and the last known user. Small values, keyed by name.
public protocol CredentialStore: Sendable {
    func read(_ key: String) throws -> Data?
    func write(_ data: Data, for key: String) throws
    func delete(_ key: String) throws
}

enum CredentialKey {
    static let sessionToken = "session-token"
    static let user = "user"
}

/// Keychain storage (generic passwords). Readable after first unlock so background refresh works.
public struct KeychainCredentialStore: CredentialStore {
    public var service: String
    public var accessGroup: String?

    public init(service: String = "authkit", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    private func query(_ key: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    public func read(_ key: String) throws -> Data? {
        var q = query(key)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw AuthError.keychain(status) }
        return result as? Data
    }

    public func write(_ data: Data, for key: String) throws {
        let update: [String: Any] = [kSecValueData as String: data]
        let status = SecItemUpdate(query(key) as CFDictionary, update as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { throw AuthError.keychain(status) }
        var add = query(key)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        guard addStatus == errSecSuccess else { throw AuthError.keychain(addStatus) }
    }

    public func delete(_ key: String) throws {
        let status = SecItemDelete(query(key) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw AuthError.keychain(status) }
    }
}

/// Memory-only storage, for previews and tests. Nothing survives a relaunch.
public final class InMemoryCredentialStore: CredentialStore {
    private let values = OSAllocatedUnfairLock<[String: Data]>(initialState: [:])

    public init(_ initial: [String: Data] = [:]) {
        values.withLock { $0 = initial }
    }

    public func read(_ key: String) throws -> Data? { values.withLock { $0[key] } }
    public func write(_ data: Data, for key: String) throws { values.withLock { $0[key] = data } }
    public func delete(_ key: String) throws { _ = values.withLock { $0.removeValue(forKey: key) } }
}
