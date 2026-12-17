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

    @ObservationIgnored public let client: AuthClient
    @ObservationIgnored public let strings: AuthUIStrings

    public init(client: AuthClient, strings: AuthUIStrings = .init()) {
        self.client = client
        self.strings = strings
    }

    public var user: AuthUser? { client.currentUser }

    public func isLinked(_ providerID: String) -> Bool {
        accounts.contains { $0.providerId == providerID }
    }

    public func load() async {
        await run {
            async let accounts = self.client.listAccounts()
            async let passkeys = self.client.listPasskeys()
            (self.accounts, self.passkeys) = try await (accounts, passkeys)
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
        defer { isBusy = false }
        do {
            try await action()
        } catch {
            errorMessage = strings.message(for: error)
        }
    }
}
