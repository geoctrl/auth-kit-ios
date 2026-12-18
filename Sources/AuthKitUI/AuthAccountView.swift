import AuthKitCore
import SwiftUI

/// Account settings: linked sign-in methods, passkeys, "connect another sign-in method", sign out,
/// and delete account (an App Store requirement).
public struct AuthAccountView: View {
    @State private var model: AccountModel
    @State private var confirmingDelete = false
    @State private var currentPassword = ""
    @State private var newPassword = ""
    private let configuration: AuthUIConfiguration
    private let google: (any SocialIDTokenProvider)?

    public init(
        client: AuthClient, configuration: AuthUIConfiguration = .init(), google: (any SocialIDTokenProvider)? = nil
    ) {
        _model = State(
            initialValue: AccountModel(client: client, strings: configuration.strings, methods: configuration.methods))
        self.configuration = configuration
        self.google = google
    }

    private var strings: AuthUIStrings { configuration.strings }
    private var theme: AuthUITheme { configuration.theme }

    public var body: some View {
        Form {
            if let user = model.user {
                Section {
                    VStack(alignment: .leading, spacing: 2) {
                        if let name = user.name { Text(name).font(.headline) }
                        Text(user.email).foregroundStyle(.secondary)
                    }
                }
            }

            Section(strings.signInMethodsHeader) {
                if model.accounts.isEmpty && model.passkeys.isEmpty && model.isLoaded {
                    Label(strings.emailCodeMethod, systemImage: "envelope")
                }
                ForEach(model.accounts) { account in
                    HStack {
                        Text(strings.providerName(account.providerId))
                        Spacer()
                        Button(strings.remove, role: .destructive) { Task { await model.unlink(account) } }
                    }
                }
                ForEach(model.passkeys) { passkey in
                    HStack {
                        Label(passkey.name ?? strings.passkeyFallbackName, systemImage: "person.badge.key")
                        Spacer()
                        Button(strings.remove, role: .destructive) { Task { await model.deletePasskey(passkey) } }
                    }
                }
            }

            if model.hasPassword && model.offers(.emailPassword) {
                Section(strings.passwordHeader) {
                    SecureField(strings.currentPasswordPlaceholder, text: $currentPassword)
                        .passwordField(.password)
                    SecureField(strings.newPasswordPlaceholder, text: $newPassword)
                        .passwordField(.newPassword)
                    Button(strings.changePasswordButton) {
                        Task {
                            if await model.changePassword(current: currentPassword, new: newPassword) {
                                currentPassword = ""
                                newPassword = ""
                            }
                        }
                    }
                    .disabled(currentPassword.isEmpty || newPassword.count < 8)
                }
            }

            Section(strings.connectHeader) {
                if model.offers(.apple) && !model.isLinked("apple") {
                    Button {
                        Task { await model.linkApple() }
                    } label: {
                        Label(strings.connectApple, systemImage: "apple.logo")
                    }
                }
                if let google, model.offers(.google), !model.isLinked(google.providerID) {
                    Button(strings.connectGoogle) { Task { await model.link(with: google) } }
                }
                if let redirect = configuration.methods.redirectURL {
                    ForEach(configuration.methods.redirectProviders.filter { !model.isLinked($0.id) }) { provider in
                        Button(strings.connectProvider(provider.name)) {
                            Task { await model.link(redirectProvider: provider.id, redirect: redirect) }
                        }
                    }
                }
                if model.offers(.passkey) {
                    Button {
                        Task { await model.addPasskey(name: Self.deviceName) }
                    } label: {
                        Label(strings.addPasskey, systemImage: "plus")
                    }
                }
            }
            .tint(theme.accent)

            if model.errorMessage != nil || model.infoMessage != nil {
                Section {
                    ErrorText(message: model.errorMessage, color: theme.destructive)
                    ErrorText(message: model.infoMessage, color: .secondary)
                }
            }

            Section {
                Button(strings.signOut) { Task { await model.signOut() } }
                Button(strings.deleteAccount, role: .destructive) { confirmingDelete = true }
            }
        }
        .navigationTitle(strings.accountTitle)
        .disabled(model.isBusy)
        .task { await model.load() }
        .confirmationDialog(strings.deleteConfirmTitle, isPresented: $confirmingDelete, titleVisibility: .visible) {
            Button(strings.deleteConfirmButton, role: .destructive) { Task { await model.deleteAccount() } }
            Button(strings.cancel, role: .cancel) {}
        } message: {
            Text(strings.deleteConfirmMessage)
        }
    }

    private static var deviceName: String? {
        #if os(iOS)
            UIDevice.current.model
        #else
            Host.current().localizedName
        #endif
    }
}
