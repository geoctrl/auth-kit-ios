import AuthKitCore
import Foundation
import Observation

/// State and actions behind ``AuthAccountView``.
@MainActor
@Observable
public final class AccountModel {
    public private(set) var accounts: [LinkedAccount] = []
    public private(set) var passkeys: [Passkey] = []
    public private(set) var isBusy = false
    public private(set) var isLoaded = false
    public private(set) var errorMessage: String?
    public private(set) var infoMessage: String?

    /// What the server has on; nil until loaded (or if it couldn't be fetched).
    public private(set) var serverMethods: [SignInMethod]?

    @ObservationIgnored public let client: AuthClient
    @ObservationIgnored public let strings: AuthUIStrings
    @ObservationIgnored public let methods: AuthUIMethods

    public init(client: AuthClient, strings: AuthUIStrings = .init(), methods: AuthUIMethods = .init()) {
        self.client = client
        self.strings = strings
        self.methods = methods
    }

    /// Whether to offer `method`: the app allows it and the server has it on.
    public func offers(_ method: SignInMethod) -> Bool {
        methods.allows(method) && (serverMethods?.contains(method) ?? true)
    }

    public var user: AuthUser? { client.currentUser }

    /// The person has a password (a `credential` account) and can change it.
    public var hasPassword: Bool { isLinked("credential") }

    /// Changes the password and signs out other devices; this one gets a new session.
    public func changePassword(current: String, new: String) async -> Bool {
        var changed = false
        await run {
            try await self.client.changePassword(current: current, new: new, revokeOtherSessions: true)
            self.infoMessage = self.strings.passwordChanged
            changed = true
        }
        return changed
    }

    public func isLinked(_ providerID: String) -> Bool {
        accounts.contains { $0.providerId == providerID }
    }

    public func load() async {
        await run {
            if let config = try? await self.client.fetchConfig() { self.serverMethods = config.methods }
            self.accounts = try await self.client.listAccounts()
            // Passkeys may be off on this server (their endpoints 404); then there's nothing to list.
            self.passkeys = self.offers(.passkey) ? (try? await self.client.listPasskeys()) ?? [] : []
            self.isLoaded = true
        }
    }

    public func unlink(_ account: LinkedAccount) async {
        await run {
            try await self.client.unlinkAccount(account)
            self.accounts.removeAll { $0.id == account.id }
        }
    }

    public func linkApple() async {
        await run {
            try await self.client.linkApple()
            self.accounts = try await self.client.listAccounts()
        }
    }

    public func link(with provider: any SocialIDTokenProvider) async {
        await run {
            try await self.client.link(with: provider)
            self.accounts = try await self.client.listAccounts()
        }
    }

    /// Links a redirect-only provider in the browser, then shows the server's list.
    public func link(redirectProvider: String, redirect: URL) async {
        await run {
            self.accounts = try await self.client.linkWithRedirect(provider: redirectProvider, redirect: redirect)
        }
    }

    public func addPasskey(name: String? = nil) async {
        await run {
            let passkey = try await self.client.registerPasskey(name: name)
            self.passkeys.append(passkey)
        }
    }

    public func deletePasskey(_ passkey: Passkey) async {
        await run {
            try await self.client.deletePasskey(id: passkey.id)
            self.passkeys.removeAll { $0.id == passkey.id }
        }
    }

    public func signOut() async {
        await client.signOut()
    }

    public func deleteAccount() async {
        await run {
            if try await self.client.deleteAccount() == .verificationEmailSent {
                self.infoMessage = self.strings.deleteEmailSent
            }
        }
    }

    public func clearMessages() {
        errorMessage = nil
        infoMessage = nil
    }

    private func run(_ action: @escaping () async throws -> Void) async {
        guard !isBusy else { return }
        isBusy = true
        errorMessage = nil
        infoMessage = nil
        defer { isBusy = false }
        do {
            try await action()
        } catch {
            errorMessage = strings.message(for: error)
        }
    }
}
