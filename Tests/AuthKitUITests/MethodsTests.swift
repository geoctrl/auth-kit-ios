import AuthKitCore
import AuthKitTestSupport
import Foundation
import Testing

@testable import AuthKitUI

@MainActor
@Suite struct SignInMethodsTests {
    func model(_ h: Harness, server: [String]?, app: AuthUIMethods = .init()) async -> SignInModel {
        if let server {
            h.server.on("GET", "/api/auth-kit/config", .json(200, ["methods": server, "version": "0.1.4"]))
        } else {
            h.server.on("GET", "/api/auth-kit/config", .networkFailure)
        }
        let m = SignInModel(client: h.client, methods: app)
        await m.loadConfig()
        return m
    }

    @Test func offersWhatTheServerHasOn() async {
        // Full Plate's set: password, magic link, Google, Apple.
        let m = await model(Harness(), server: ["email-password", "magic-link", "google", "apple"])
        #expect(m.offers(.emailPassword) && m.offers(.magicLink) && m.offers(.google) && m.offers(.apple))
        #expect(!m.offers(.emailOTP) && !m.offers(.passkey))
        #expect(m.hasEmailMethods)
    }

    @Test func appCanTurnOffWhatTheServerHas() async {
        let m = await model(Harness(), server: ["email-password", "passkey"], app: .init(passkey: false))
        #expect(m.offers(.emailPassword) && !m.offers(.passkey))
    }

    @Test func offlineFallsBackToAppMethods() async {
        let m = await model(Harness(), server: nil, app: .init(magicLink: false))
        #expect(m.serverMethods == nil)
        #expect(m.offers(.emailPassword) && !m.offers(.magicLink))
    }

    @Test func noEmailMethods() async {
        let m = await model(Harness(), server: ["google", "apple"])
        #expect(!m.hasEmailMethods)
    }
}

@MainActor
@Suite struct PasswordFlowTests {
    @Test func signInWithPassword() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/email", h.signInResponse())
        let m = SignInModel(client: h.client)
        m.email = "a@b.com"
        #expect(!m.canSignInWithPassword)
        m.password = "secret-pw"
        #expect(m.canSignInWithPassword)
        await m.signInWithPassword()
        #expect(h.client.state == .signedIn(Fixtures.authUser))
        #expect(m.password.isEmpty)
    }

    @Test func wrongPassword() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/email", .error(401, code: "INVALID_EMAIL_OR_PASSWORD"))
        let m = SignInModel(client: h.client)
        m.email = "a@b.com"
        m.password = "nope"
        await m.signInWithPassword()
        #expect(m.errorMessage == AuthUIStrings().wrongEmailOrPassword)
        #expect(m.unverifiedEmail == nil)
    }

    @Test func unverifiedOffersResendThenCheckEmail() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/email", .error(403, code: "EMAIL_NOT_VERIFIED"))
        h.server.on("POST", "/api/auth/send-verification-email", .json(200, ["status": true]))
        let m = SignInModel(client: h.client)
        m.email = "a@b.com"
        m.password = "secret-pw"
        await m.signInWithPassword()
        #expect(m.errorMessage == AuthUIStrings().emailNotVerified)
        #expect(m.unverifiedEmail == "a@b.com")
        await m.resendVerification()
        #expect(m.step == .checkEmail(.verify(email: "a@b.com")))
        await m.resendEmail()
        #expect(m.infoMessage == AuthUIStrings().emailResent)
        #expect(h.server.requests("POST", "/api/auth/send-verification-email").count == 2)
    }

    @Test func signUpGoesToCheckEmail() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-up/email", .json(200, ["token": NSNull(), "user": Fixtures.user]))
        let m = SignInModel(client: h.client)
        m.show(.signUp)
        m.email = "a@b.com"
        m.name = "Ada"
        m.password = "short"
        #expect(!m.canSignUp)
        m.password = "long-enough"
        #expect(m.canSignUp)
        await m.signUp()
        #expect(m.step == .checkEmail(.verify(email: "a@b.com")))
        #expect(h.client.state == .signedOut)
    }

    @Test func signUpGateMessage() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-up/email", .error(403, code: "SIGN_UP_NOT_ALLOWED", message: "Invite only"))
        let m = SignInModel(client: h.client)
        m.show(.signUp)
        m.email = "a@b.com"
        m.name = "Ada"
        m.password = "long-enough"
        await m.signUp()
        #expect(m.errorMessage == "Invite only")
        #expect(m.step == .signUp)
    }

    @Test func forgotPasswordGoesToCheckEmail() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/request-password-reset", .json(200, ["status": true]))
        let m = SignInModel(client: h.client)
        m.show(.forgotPassword)
        m.email = "a@b.com"
        await m.sendPasswordReset()
        #expect(m.step == .checkEmail(.passwordReset(email: "a@b.com")))
        await m.resendEmail()
        #expect(h.server.requests("POST", "/api/auth/request-password-reset").count == 2)
    }

    @Test func magicLinkGoesToCheckEmail() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/magic-link", .json(200, ["status": true]))
        let m = SignInModel(client: h.client)
        m.email = "a@b.com"
        await m.sendMagicLink()
        #expect(m.step == .checkEmail(.magicLink(email: "a@b.com")))
        m.show(.start)
        #expect(m.step == .start && m.errorMessage == nil)
    }

    @Test func badEmailDoesNotCall() async {
        let h = Harness()
        let m = SignInModel(client: h.client)
        m.email = "nope"
        await m.sendMagicLink()
        await m.sendPasswordReset()
        #expect(m.errorMessage == AuthUIStrings().invalidEmail)
        #expect(h.server.requests.isEmpty)
    }
}

@MainActor
@Suite struct ResetPasswordModelTests {
    @Test func resetsAndFinishes() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/reset-password", .json(200, ["status": true]))
        let m = ResetPasswordModel(client: h.client, token: "r-1")
        m.newPassword = "new-password"
        m.confirmPassword = "new-password"
        #expect(m.canSubmit)
        await m.submit()
        #expect(m.isDone)
        #expect(h.server.requests.first?.json["token"] as? String == "r-1")
    }

    @Test func mismatchDoesNotCall() async {
        let h = Harness()
        let m = ResetPasswordModel(client: h.client, token: "r-1")
        m.newPassword = "new-password"
        m.confirmPassword = "new-passwordx"
        await m.submit()
        #expect(m.errorMessage == AuthUIStrings().passwordsDontMatch)
        #expect(h.server.requests.isEmpty)
    }

    @Test func usedLink() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/reset-password", .error(400, code: "INVALID_TOKEN"))
        let m = ResetPasswordModel(client: h.client, token: "old")
        m.newPassword = "new-password"
        m.confirmPassword = "new-password"
        await m.submit()
        #expect(m.errorMessage == AuthUIStrings().emailLinkInvalid)
        #expect(!m.isDone)
    }
}

@MainActor
@Suite struct ChangePasswordModelTests {
    @Test func changePassword() async {
        let h = Harness(signedIn: true)
        h.server.on(
            "GET", "/api/auth/list-accounts",
            .json(200, [["id": "a1", "providerId": "credential", "accountId": "user-1"]]))
        h.server.on("GET", "/api/auth/passkey/list-user-passkeys", .json(200, []))
        h.server.on("POST", "/api/auth/change-password", h.signInResponse(token: "session-new"))
        let m = AccountModel(client: h.client)
        await m.load()
        #expect(m.hasPassword)
        #expect(await m.changePassword(current: "old-password", new: "new-password"))
        #expect(m.infoMessage == AuthUIStrings().passwordChanged)
        #expect(h.storedToken == "session-new")
    }

    @Test func wrongCurrentPassword() async {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/change-password", .error(400, code: "INVALID_PASSWORD"))
        let m = AccountModel(client: h.client)
        #expect(!(await m.changePassword(current: "x", new: "new-password")))
        #expect(m.errorMessage == AuthUIStrings().wrongCurrentPassword)
    }
}

@MainActor
@Suite struct AccountMethodsTests {
    @Test func passkeysOffSkipsTheirEndpoint() async {
        let h = Harness(signedIn: true)
        h.server.on(
            "GET", "/api/auth-kit/config",
            .json(200, ["methods": ["email-password", "magic-link", "google", "apple"], "version": "0.1.4"]))
        h.server.on(
            "GET", "/api/auth/list-accounts", .json(200, [["id": "a1", "providerId": "credential", "accountId": "u"]]))
        let m = AccountModel(client: h.client)
        await m.load()
        #expect(m.isLoaded && m.errorMessage == nil)
        #expect(!m.offers(.passkey) && m.offers(.apple) && m.hasPassword)
        #expect(h.server.requests("GET", "/api/auth/passkey/list-user-passkeys").isEmpty)
    }

    @Test func configUnavailableStillLoads() async {
        let h = Harness(signedIn: true)
        h.server.on("GET", "/api/auth-kit/config", .networkFailure)
        h.server.on("GET", "/api/auth/list-accounts", .json(200, []))
        h.server.on("GET", "/api/auth/passkey/list-user-passkeys", .error(404, code: "NOT_FOUND"))
        let m = AccountModel(client: h.client)
        await m.load()
        #expect(m.isLoaded && m.errorMessage == nil && m.passkeys.isEmpty)
    }
}

@MainActor
@Suite struct NewViewsSmokeTests {
    @Test func bodiesBuild() {
        let h = Harness(signedIn: true)
        _ = AuthResetPasswordView(client: h.client, token: "t").body
        _ =
            AuthSignInView(client: h.client, configuration: .init(methods: .init(emailCode: false, passkey: false)))
            .body
    }
}
