import AuthKitCore
import AuthenticationServices
import SwiftUI

/// A complete sign-in screen. It offers what the app allows (``AuthUIMethods``) and the server has on: Apple,
/// Google (when given a provider), passkey, email and password (with sign-up and forgot password), magic link
/// and email code. It signs in through `client`; watch `client.state` to move on.
public struct AuthSignInView: View {
    @State private var model: SignInModel
    private let configuration: AuthUIConfiguration
    private let google: (any SocialIDTokenProvider)?
    @Environment(\.colorScheme) private var colorScheme
    @FocusState private var focused: Field?

    enum Field { case name, email, password, code }

    public init(
        client: AuthClient, configuration: AuthUIConfiguration = .init(), google: (any SocialIDTokenProvider)? = nil
    ) {
        _model = State(
            initialValue: SignInModel(client: client, strings: configuration.strings, methods: configuration.methods))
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
                case .signUp: signUp
                case .forgotPassword: forgotPassword
                case .enterCode(let email): codeEntry(email)
                case .checkEmail(let kind): checkEmail(kind)
                }
            }
            .padding(24)
            .frame(maxWidth: 480)
            .frame(maxWidth: .infinity)
        }
        .disabled(model.isBusy)
        .overlay { if model.isBusy { ProgressView() } }
        .animation(.default, value: model.step)
        .task { await model.loadConfig() }
    }

    // MARK: Start

    private var showsGoogle: Bool { google != nil && model.offers(.google) }

    @ViewBuilder private var start: some View {
        Text(strings.signInTitle).font(theme.titleFont)
        if let subtitle = strings.signInSubtitle {
            Text(subtitle).font(theme.bodyFont).foregroundStyle(.secondary)
        }
        let hasButtons = model.offers(.apple) || showsGoogle || model.offers(.passkey)
        if hasButtons {
            VStack(spacing: 12) {
                if model.offers(.apple) {
                    SignInWithAppleButton(.continue) { request in
                        model.prepareAppleRequest(request)
                    } onCompletion: { result in
                        Task { await model.completeApple(result) }
                    }
                    .signInWithAppleButtonStyle(colorScheme == .dark ? .white : .black)
                    .frame(height: theme.buttonHeight)
                    .clipShape(RoundedRectangle(cornerRadius: theme.cornerRadius, style: .continuous))
                }
                if let google, showsGoogle {
                    Button(strings.continueWithGoogle) { Task { await model.signIn(with: google) } }
                        .buttonStyle(AuthButtonStyle(kind: .secondary, theme: theme))
                }
                if model.offers(.passkey) {
                    Button {
                        Task { await model.signInWithPasskey() }
                    } label: {
                        Label(strings.signInWithPasskey, systemImage: "person.badge.key")
                    }
                    .buttonStyle(AuthButtonStyle(kind: .secondary, theme: theme))
                }
            }
            .padding(.top, 8)
        }

        if model.hasEmailMethods {
            if hasButtons { divider }
            emailField
            if model.offers(.emailPassword) {
                passwordField(strings.passwordPlaceholder, content: .password)
                Button(strings.signInWithPassword) { Task { await model.signInWithPassword() } }
                    .buttonStyle(AuthButtonStyle(kind: .primary, theme: theme))
                    .disabled(!model.canSignInWithPassword)
            }
            if model.offers(.magicLink) {
                Button(strings.sendMagicLink) { Task { await model.sendMagicLink() } }
                    .buttonStyle(
                        AuthButtonStyle(kind: model.offers(.emailPassword) ? .secondary : .primary, theme: theme)
                    )
                    .disabled(!model.canSubmitEmail)
            }
            if model.offers(.emailOTP) {
                Button(strings.sendCode) { Task { await model.sendCode() } }
                    .buttonStyle(
                        AuthButtonStyle(
                            kind: model.offers(.emailPassword) || model.offers(.magicLink) ? .secondary : .primary,
                            theme: theme)
                    )
                    .disabled(!model.canSubmitEmail)
            }
        }
        messages
        if let _ = model.unverifiedEmail {
            Button(strings.resendVerification) { Task { await model.resendVerification() } }
                .font(.footnote).tint(theme.accent)
        }
        if model.offers(.emailPassword) {
            HStack {
                Button(strings.forgotPasswordLink) { model.show(.forgotPassword) }
                Spacer()
                Button(strings.createAccountLink) { model.show(.signUp) }
            }
            .font(.footnote)
            .tint(theme.accent)
        }
    }

    private var divider: some View {
        HStack {
            VStack { Divider() }
            Text(strings.orDivider).font(.footnote).foregroundStyle(.secondary)
            VStack { Divider() }
        }
    }

    private var emailField: some View {
        TextField(strings.emailPlaceholder, text: $model.email)
            .emailField()
            .focused($focused, equals: .email)
            .authFieldStyle(theme)
    }

    private func passwordField(_ placeholder: String, content: PasswordContent) -> some View {
        SecureField(placeholder, text: $model.password)
            .passwordField(content)
            .focused($focused, equals: .password)
            .authFieldStyle(theme)
    }

    @ViewBuilder private var messages: some View {
        ErrorText(message: model.errorMessage, color: theme.destructive)
        ErrorText(message: model.infoMessage, color: .secondary)
    }

    // MARK: Sign up

    @ViewBuilder private var signUp: some View {
        Text(strings.signUpTitle).font(theme.titleFont)
        TextField(strings.namePlaceholder, text: $model.name)
            .nameField()
            .focused($focused, equals: .name)
            .authFieldStyle(theme)
        emailField
        passwordField(strings.passwordPlaceholder, content: .newPassword)
        Text(strings.passwordRule).font(.footnote).foregroundStyle(.secondary)
        Button(strings.signUpButton) { Task { await model.signUp() } }
            .buttonStyle(AuthButtonStyle(kind: .primary, theme: theme))
            .disabled(!model.canSignUp)
        messages
        Button(strings.haveAccountLink) { model.show(.start) }
            .font(.footnote).tint(theme.accent)
    }

    // MARK: Forgot password

    @ViewBuilder private var forgotPassword: some View {
        Text(strings.forgotPasswordTitle).font(theme.titleFont)
        Text(strings.forgotPasswordMessage).font(theme.bodyFont).foregroundStyle(.secondary)
        emailField
        Button(strings.sendResetLink) { Task { await model.sendPasswordReset() } }
            .buttonStyle(AuthButtonStyle(kind: .primary, theme: theme))
            .disabled(!model.canSubmitEmail)
        messages
        Button(strings.backToSignIn) { model.show(.start) }
            .font(.footnote).tint(theme.accent)
    }

    // MARK: Check your email

    @ViewBuilder private func checkEmail(_ kind: SignInModel.CheckEmail) -> some View {
        Text(strings.checkEmailTitle).font(theme.titleFont)
        Group {
            switch kind {
            case .verify(let email): Text(strings.verifyEmailSentTo(email))
            case .magicLink(let email): Text(strings.magicLinkSentTo(email))
            case .passwordReset(let email): Text(strings.resetLinkSentTo(email))
            }
        }
        .font(theme.bodyFont).foregroundStyle(.secondary)
        Button(strings.resendEmail) { Task { await model.resendEmail() } }
            .buttonStyle(AuthButtonStyle(kind: .secondary, theme: theme))
        messages
        Button(strings.backToSignIn) { model.show(.start) }
            .font(.footnote).tint(theme.accent)
    }

    // MARK: Email code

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
        messages
        HStack {
            Button(strings.resendCode) { Task { await model.resendCode() } }
            Spacer()
            Button(strings.useDifferentEmail) { model.useDifferentEmail() }
        }
        .font(.footnote)
        .tint(theme.accent)
    }
}
