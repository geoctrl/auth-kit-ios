import AuthKitCore
import AuthenticationServices
import SwiftUI

/// A complete sign-in screen: Apple, Google (when given a provider), passkey, and email code.
/// It signs in through `client`; watch `client.state` to move on.
public struct AuthSignInView: View {
    @State private var model: SignInModel
    private let configuration: AuthUIConfiguration
    private let google: (any SocialIDTokenProvider)?
    @Environment(\.colorScheme) private var colorScheme
    @FocusState private var focused: Field?

    enum Field { case email, code }

    public init(
        client: AuthClient, configuration: AuthUIConfiguration = .init(), google: (any SocialIDTokenProvider)? = nil
    ) {
        _model = State(initialValue: SignInModel(client: client, strings: configuration.strings))
        self.configuration = configuration
        self.google = google
    }

    private var strings: AuthUIStrings { configuration.strings }
    private var theme: AuthUITheme { configuration.theme }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                switch model.step {
                case .start: start
                case .enterCode(let email): codeEntry(email)
                }
            }
            .padding(24)
            .frame(maxWidth: 480)
            .frame(maxWidth: .infinity)
        }
        .disabled(model.isBusy)
        .overlay { if model.isBusy { ProgressView() } }
        .animation(.default, value: model.step)
    }

    @ViewBuilder private var start: some View {
        Text(strings.signInTitle).font(theme.titleFont)
        if let subtitle = strings.signInSubtitle {
            Text(subtitle).font(theme.bodyFont).foregroundStyle(.secondary)
        }
        VStack(spacing: 12) {
            if configuration.methods.apple {
                SignInWithAppleButton(.continue) { request in
                    model.prepareAppleRequest(request)
                } onCompletion: { result in
                    Task { await model.completeApple(result) }
                }
                .signInWithAppleButtonStyle(colorScheme == .dark ? .white : .black)
                .frame(height: theme.buttonHeight)
                .clipShape(RoundedRectangle(cornerRadius: theme.cornerRadius, style: .continuous))
            }
            if let google {
                Button(strings.continueWithGoogle) { Task { await model.signIn(with: google) } }
                    .buttonStyle(AuthButtonStyle(kind: .secondary, theme: theme))
            }
            if configuration.methods.passkey {
                Button {
                    Task { await model.signInWithPasskey() }
                } label: {
                    Label(strings.signInWithPasskey, systemImage: "person.badge.key")
                }
                .buttonStyle(AuthButtonStyle(kind: .secondary, theme: theme))
            }
        }
        .padding(.top, 8)

        if configuration.methods.emailCode {
            if configuration.methods.apple || configuration.methods.passkey || google != nil {
                HStack {
                    VStack { Divider() }
                    Text(strings.orDivider).font(.footnote).foregroundStyle(.secondary)
                    VStack { Divider() }
                }
            }
            TextField(strings.emailPlaceholder, text: $model.email)
                .emailField()
                .focused($focused, equals: .email)
                .submitLabel(.send)
                .onSubmit { Task { await model.sendCode() } }
                .authFieldStyle(theme)
            Button(strings.sendCode) { Task { await model.sendCode() } }
                .buttonStyle(AuthButtonStyle(kind: .primary, theme: theme))
                .disabled(!model.canSendCode)
        }
        ErrorText(message: model.errorMessage, color: theme.destructive)
    }

    @ViewBuilder private func codeEntry(_ email: String) -> some View {
        Text(strings.codeTitle).font(theme.titleFont)
        Text(strings.codeSentTo(email)).font(theme.bodyFont).foregroundStyle(.secondary)
        TextField(strings.codePlaceholder, text: $model.code)
            .oneTimeCodeField()
            .focused($focused, equals: .code)
            .onSubmit { Task { await model.verifyCode() } }
            .authFieldStyle(theme)
            .onAppear { focused = .code }
        Button(strings.verifyCode) { Task { await model.verifyCode() } }
            .buttonStyle(AuthButtonStyle(kind: .primary, theme: theme))
            .disabled(!model.canVerify)
        ErrorText(message: model.errorMessage, color: theme.destructive)
        HStack {
            Button(strings.resendCode) { Task { await model.resendCode() } }
            Spacer()
            Button(strings.useDifferentEmail) { model.useDifferentEmail() }
        }
        .font(.footnote)
        .tint(theme.accent)
    }
}
