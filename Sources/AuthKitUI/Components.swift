import SwiftUI

struct AuthButtonStyle: ButtonStyle {
    enum Kind {
        case primary, secondary, destructive
    }
    var kind: Kind
    var theme: AuthUITheme
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(theme.bodyFont.weight(.semibold))
            .frame(maxWidth: .infinity, minHeight: theme.buttonHeight)
            .foregroundStyle(foreground)
            .background(background, in: RoundedRectangle(cornerRadius: theme.cornerRadius, style: .continuous))
            .opacity(configuration.isPressed ? 0.7 : isEnabled ? 1 : 0.5)
            .contentShape(Rectangle())
    }

    private var foreground: Color {
        switch kind {
        case .primary: theme.onAccent
        case .secondary: .primary
        case .destructive: theme.destructive
        }
    }

    private var background: Color {
        switch kind {
        case .primary: theme.accent
        case .secondary, .destructive: theme.secondaryButtonBackground
        }
    }
}

enum PasswordContent { case password, newPassword }

struct ErrorText: View {
    var message: String?
    var color: Color = .red

    var body: some View {
        if let message {
            Text(message)
                .font(.footnote)
                .foregroundStyle(color)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityAddTraits(.isStaticText)
        }
    }
}

extension View {
    @ViewBuilder func emailField() -> some View {
        #if os(iOS)
            self.textContentType(.emailAddress).keyboardType(.emailAddress)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
        #else
            self.textContentType(.emailAddress).autocorrectionDisabled()
        #endif
    }

    @ViewBuilder func oneTimeCodeField() -> some View {
        #if os(iOS)
            self.textContentType(.oneTimeCode).keyboardType(.numberPad)
        #else
            self
        #endif
    }

    @ViewBuilder func passwordField(_ content: PasswordContent) -> some View {
        switch content {
        case .password: self.textContentType(.password)
        case .newPassword: self.textContentType(.newPassword)
        }
    }

    @ViewBuilder func nameField() -> some View {
        #if os(iOS)
            self.textContentType(.name).textInputAutocapitalization(.words)
        #else
            self.textContentType(.name)
        #endif
    }

    func authFieldStyle(_ theme: AuthUITheme) -> some View {
        self.padding(.horizontal, 14)
            .frame(minHeight: theme.buttonHeight)
            .background(
                theme.secondaryButtonBackground,
                in: RoundedRectangle(cornerRadius: theme.cornerRadius, style: .continuous))
    }
}
