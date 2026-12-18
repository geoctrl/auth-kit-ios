import AuthKitCore
import AuthKitTestSupport
import AuthenticationServices
import Foundation
import SwiftUI
import Testing

@testable import AuthKitUI

@MainActor
@Suite struct SignInModelTests {
    @Test func emailCodeFlow() async throws {
        let h = Harness()
        h.server.on("POST", "/api/auth/email-otp/send-verification-otp", .json(200, ["success": true]))
        h.server.on("POST", "/api/auth/sign-in/email-otp", h.signInResponse())
        let model = SignInModel(client: h.client)

        model.email = "a@b"
        #expect(!model.canSubmitEmail)
        model.email = " a@b.com "
        #expect(model.canSubmitEmail)
        await model.sendCode()
        #expect(model.step == .enterCode(email: "a@b.com"))

        model.code = "12"
        #expect(!model.canVerify)
        model.code = "123456"
        await model.verifyCode()
        #expect(model.errorMessage == nil)
        #expect(h.client.state == .signedIn(Fixtures.authUser))
    }

    @Test func invalidEmailShowsMessageWithoutCalling() async {
        let h = Harness()
        let model = SignInModel(client: h.client)
        model.email = "nope"
        await model.sendCode()
        #expect(model.errorMessage == AuthUIStrings().invalidEmail)
        #expect(h.server.requests.isEmpty)
    }

    @Test func wrongCodeUsesAppStrings() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/email-otp/send-verification-otp", .json(200, ["success": true]))
        h.server.on("POST", "/api/auth/sign-in/email-otp", .error(400, code: "INVALID_OTP"))
        var strings = AuthUIStrings()
        strings.invalidCode = "Nope, try again"
        let model = SignInModel(client: h.client, strings: strings)
        model.email = "a@b.com"
        await model.sendCode()
        model.code = "000000"
        await model.verifyCode()
        #expect(model.errorMessage == "Nope, try again")
        #expect(model.step == .enterCode(email: "a@b.com"))
    }

    @Test func gateMessageFromBackendWins() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/email-otp/send-verification-otp", .json(200, ["success": true]))
        h.server.on(
            "POST", "/api/auth/sign-in/email-otp", .error(403, code: "SIGN_UP_NOT_ALLOWED", message: "Invite only"))
        let model = SignInModel(client: h.client)
        model.email = "a@b.com"
        await model.sendCode()
        model.code = "123456"
        await model.verifyCode()
        #expect(model.errorMessage == "Invite only")
    }

    @Test func useDifferentEmailResets() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/email-otp/send-verification-otp", .json(200, ["success": true]))
        let model = SignInModel(client: h.client)
        model.email = "a@b.com"
        await model.sendCode()
        model.code = "1"
        model.useDifferentEmail()
        #expect(model.step == .start)
        #expect(model.code.isEmpty)
    }

    @Test func resendSendsAgain() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/email-otp/send-verification-otp", .json(200, ["success": true]))
        let model = SignInModel(client: h.client)
        model.email = "a@b.com"
        await model.sendCode()
        await model.resendCode()
        #expect(h.server.requests("POST", "/api/auth/email-otp/send-verification-otp").count == 2)
    }

    @Test func canceledPasskeyShowsNothing() async {
        let h = Harness()
        h.server.on(
            "GET", "/api/auth/passkey/generate-authenticate-options",
            .json(200, ["challenge": Data("c".utf8).testBase64URL]))
        h.passkeys.error = .canceled
        let model = SignInModel(client: h.client)
        await model.signInWithPasskey()
        #expect(model.errorMessage == nil)
        #expect(!model.isBusy)
    }

    @Test func googleProviderSignsIn() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/sign-in/social", h.signInResponse())
        let model = SignInModel(client: h.client)
        await model.signIn(with: FakeGoogle())
        #expect(h.client.state == .signedIn(Fixtures.authUser))
    }

    @Test func appleButtonRequestGetsHashedNonce() {
        let h = Harness()
        let model = SignInModel(client: h.client)
        let request = ASAuthorizationAppleIDProvider().createRequest()
        model.prepareAppleRequest(request)
        #expect(request.nonce?.count == 64)
        #expect(request.requestedScopes == [.fullName, .email])
    }

    @Test func networkErrorMessage() async {
        let h = Harness()
        h.server.on("POST", "/api/auth/email-otp/send-verification-otp", .networkFailure)
        let model = SignInModel(client: h.client)
        model.email = "a@b.com"
        await model.sendCode()
        #expect(model.errorMessage == AuthUIStrings().networkError)
        #expect(model.step == .start)
    }
}

@MainActor
@Suite struct AccountModelTests {
    func loaded(_ h: Harness) async -> AccountModel {
        h.server.on(
            "GET", "/api/auth/list-accounts",
            .json(200, [["id": "acc-1", "providerId": "google", "accountId": "g1", "userId": "user-1"]]))
        h.server.on("GET", "/api/auth/passkey/list-user-passkeys", .json(200, [["id": "pk-1", "name": "iPhone"]]))
        let model = AccountModel(client: h.client)
        await model.load()
        return model
    }

    @Test func loadsAccountsAndPasskeys() async {
        let h = Harness(signedIn: true)
        let model = await loaded(h)
        #expect(model.isLoaded)
        #expect(model.accounts.map(\.id) == ["acc-1"])
        #expect(model.passkeys.map(\.id) == ["pk-1"])
        #expect(model.isLinked("google"))
        #expect(!model.isLinked("apple"))
        #expect(model.user == Fixtures.authUser)
    }

    @Test func unlinkRemovesRow() async {
        let h = Harness(signedIn: true)
        let model = await loaded(h)
        h.server.on("POST", "/api/auth/unlink-account", .json(200, ["status": true]))
        await model.unlink(model.accounts[0])
        #expect(model.accounts.isEmpty)
    }

    @Test func staleSessionOnUnlinkAsksToSignInAgain() async {
        let h = Harness(signedIn: true)
        let model = await loaded(h)
        h.server.on("POST", "/api/auth/unlink-account", .error(403, code: "SESSION_NOT_FRESH"))
        await model.unlink(model.accounts[0])
        #expect(model.errorMessage == AuthUIStrings().reauthenticationRequired)
        #expect(model.accounts.count == 1)
    }

    @Test func addAndDeletePasskey() async {
        let h = Harness(signedIn: true)
        let model = await loaded(h)
        h.server.on(
            "GET", "/api/auth/passkey/generate-register-options",
            .json(
                200,
                [
                    "challenge": Data("c".utf8).testBase64URL, "rp": ["id": "example.com", "name": "x"],
                    "user": ["id": Data("u".utf8).testBase64URL, "name": "a@b.com"],
                ]))
        h.server.on("POST", "/api/auth/passkey/verify-registration", .json(200, ["id": "pk-2", "name": "Mac"]))
        h.server.on("POST", "/api/auth/passkey/delete-passkey", .json(200, ["status": true]))
        await model.addPasskey(name: "Mac")
        #expect(model.passkeys.map(\.id) == ["pk-1", "pk-2"])
        await model.deletePasskey(model.passkeys[0])
        #expect(model.passkeys.map(\.id) == ["pk-2"])
    }

    @Test func linkAppleRefreshesAccounts() async {
        let h = Harness(signedIn: true)
        let model = await loaded(h)
        h.server.on("POST", "/api/auth/link-social", .json(200, ["status": true]))
        h.server.on("POST", "/api/auth-kit/apple/authorization-code", .json(200, ["ok": true]))
        h.server.on(
            "GET", "/api/auth/list-accounts",
            .json(
                200,
                [
                    ["id": "acc-1", "providerId": "google", "accountId": "g1"],
                    ["id": "acc-2", "providerId": "apple", "accountId": "a1"],
                ]))
        await model.linkApple()
        #expect(model.isLinked("apple"))
    }

    @Test func linkRedirectProviderShowsServerList() async throws {
        let h = Harness(signedIn: true)
        let model = await loaded(h)
        h.web.result = .success(URL(string: "myapp://auth/link?result=pending&ticket=t")!)
        h.server.on(
            "POST", "/api/auth-kit/native/link-confirm", .json(200, ["linked": true, "providerId": "microsoft"]))
        h.server.on(
            "POST", "/api/auth-kit/native/link-intent",
            .json(200, ["url": "https://auth.example.com/api/auth-kit/native/link?code=x", "expiresIn": 180]))
        h.server.on(
            "GET", "/api/auth/list-accounts",
            .json(
                200,
                [
                    ["id": "acc-1", "providerId": "google", "accountId": "g1"],
                    ["id": "acc-3", "providerId": "microsoft", "accountId": "m1"],
                ]))
        await model.link(redirectProvider: "microsoft", redirect: URL(string: "myapp://auth/link")!)
        #expect(model.isLinked("microsoft"))
        #expect(model.errorMessage == nil)
    }

    @Test func linkRedirectProviderErrorUsesAppStrings() async {
        let h = Harness(signedIn: true)
        let model = await loaded(h)
        h.web.result = .success(URL(string: "myapp://auth/link?error=unable_to_link_account")!)
        h.server.on(
            "POST", "/api/auth-kit/native/link-intent",
            .json(200, ["url": "https://auth.example.com/api/auth-kit/native/link?code=x"]))
        await model.link(redirectProvider: "microsoft", redirect: URL(string: "myapp://auth/link")!)
        #expect(model.errorMessage == AuthUIStrings().linkEmailUnverified)
    }

    @Test func deleteAccountSignsOut() async {
        let h = Harness(signedIn: true)
        let model = await loaded(h)
        h.server.on("POST", "/api/auth/delete-user", .json(200, ["success": true]))
        await model.deleteAccount()
        #expect(h.client.state == .signedOut)
        #expect(model.errorMessage == nil)
    }

    @Test func deleteAccountEmailConfirmation() async {
        let h = Harness(signedIn: true)
        let model = await loaded(h)
        h.server.on("POST", "/api/auth/delete-user", .json(200, ["message": "Verification email sent"]))
        await model.deleteAccount()
        #expect(model.infoMessage == AuthUIStrings().deleteEmailSent)
    }

    @Test func signOut() async {
        let h = Harness(signedIn: true)
        h.server.on("POST", "/api/auth/sign-out", .json(200, ["success": true]))
        await AccountModel(client: h.client).signOut()
        #expect(h.client.state == .signedOut)
    }
}

@Suite struct StringsTests {
    @Test func providerNames() {
        let s = AuthUIStrings()
        #expect(s.providerName("apple") == "Apple")
        #expect(s.providerName("github") == "Github")
    }

    @Test func messageMapping() {
        let s = AuthUIStrings()
        #expect(s.message(for: AuthError.canceled) == nil)
        #expect(s.message(for: AuthError.server(status: 400, code: "OTP_EXPIRED", message: nil)) == s.codeExpired)
        #expect(
            s.message(for: AuthError.server(status: 429, code: "TOO_MANY_REQUESTS", message: nil)) == s.tooManyAttempts)
        #expect(s.message(for: AuthError.sessionExpired) == s.sessionExpired)
        #expect(
            s.message(
                for: AuthError.server(status: 400, code: "account_already_linked_to_different_user", message: nil))
                == s.linkTakenByAnotherUser)
        #expect(s.connectProvider("Microsoft") == "Connect Microsoft")
        #expect(s.message(for: AuthError.rateLimited(retryAfter: 5)) == s.tooManyAttempts)
        #expect(
            s.message(for: AuthError.server(status: 409, code: "ACCOUNT_ALREADY_LINKED", message: nil))
                == s.linkAlreadyLinked)
        #expect(s.message(for: AuthError.server(status: 400, code: "INVALID_TICKET", message: nil)) == s.linkFailed)
        #expect(s.message(for: URLError(.badURL)) == s.genericError)
    }

    @Test func emailCheck() {
        #expect(SignInModel.looksLikeEmail("a@b.co"))
        #expect(!SignInModel.looksLikeEmail("@b.co"))
        #expect(!SignInModel.looksLikeEmail("a@b."))
        #expect(!SignInModel.looksLikeEmail("a b@c.d"))
    }
}

@MainActor
@Suite struct ViewSmokeTests {
    @Test func viewsBuildBodies() {
        let h = Harness(signedIn: true)
        var config = AuthUIConfiguration()
        config.strings.signInSubtitle = "Welcome back"
        config.methods.redirectProviders = [AuthUIRedirectProvider(id: "microsoft", name: "Microsoft")]
        config.methods.redirectURL = URL(string: "myapp://auth/link")
        _ = AuthSignInView(client: h.client, configuration: config, google: FakeGoogle()).body
        _ = AuthAccountView(client: h.client, configuration: config).body
    }
}
