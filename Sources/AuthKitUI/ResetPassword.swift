import AuthKitCore
import Observation
import SwiftUI

/// State and actions behind ``AuthResetPasswordView``.
@MainActor
@Observable
public final class ResetPasswordModel {
    public var newPassword = ""
    public var confirmPassword = ""
    public private(set) var isBusy = false
    public private(set) var errorMessage: String?
    /// True once the password is saved. The person then signs in with it.
    public private(set) var isDone = false

    @ObservationIgnored public let client: AuthClient
    @ObservationIgnored public let token: String
    @ObservationIgnored public let strings: AuthUIStrings

    public init(client: AuthClient, token: String, strings: AuthUIStrings = .init()) {
        self.client = client
        self.token = token
        self.strings = strings
    }

    public var canSubmit: Bool { !isBusy && newPassword.count >= 8 && !confirmPassword.isEmpty }

    public func submit() async {
        guard newPassword == confirmPassword else {
            errorMessage = strings.passwordsDontMatch
            return
        }
        guard !isBusy else { return }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            try await client.resetPassword(token: token, newPassword: newPassword)
            newPassword = ""
            confirmPassword = ""
            isDone = true
        } catch {
            errorMessage = strings.message(for: error)
        }
    }
}

/// The new-password screen for a reset link. Show it for ``EmailLinkResult/resetPassword(token:)`` from
/// `AuthClient.handle(url:)`. `onDone` runs when the person taps "back to sign in" after saving.
public struct AuthResetPasswordView: View {
    @State private var model: ResetPasswordModel
    private let configuration: AuthUIConfiguration
    private let onDone: () -> Void

    public init(
        client: AuthClient, token: String, configuration: AuthUIConfiguration = .init(),
        onDone: @escaping () -> Void = {}
    ) {
        _model = State(initialValue: ResetPasswordModel(client: client, token: token, strings: configuration.strings))
        self.configuration = configuration
        self.onDone = onDone
    }

    private var strings: AuthUIStrings { configuration.strings }
    private var theme: AuthUITheme { configuration.theme }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text(strings.resetPasswordTitle).font(theme.titleFont)
                if model.isDone {
                    Text(strings.passwordReset).font(theme.bodyFont).foregroundStyle(.secondary)
                    Button(strings.backToSignIn, action: onDone)
                        .buttonStyle(AuthButtonStyle(kind: .primary, theme: theme))
                } else {
                    SecureField(strings.newPasswordPlaceholder, text: $model.newPassword)
                        .passwordField(.newPassword).authFieldStyle(theme)
                    SecureField(strings.confirmPasswordPlaceholder, text: $model.confirmPassword)
                        .passwordField(.newPassword).authFieldStyle(theme)
                    Text(strings.passwordRule).font(.footnote).foregroundStyle(.secondary)
                    Button(strings.resetPasswordButton) { Task { await model.submit() } }
                        .buttonStyle(AuthButtonStyle(kind: .primary, theme: theme))
                        .disabled(!model.canSubmit)
                    ErrorText(message: model.errorMessage, color: theme.destructive)
                }
            }
            .padding(24)
            .frame(maxWidth: 480)
            .frame(maxWidth: .infinity)
        }
        .disabled(model.isBusy)
        .overlay { if model.isBusy { ProgressView() } }
    }
}
