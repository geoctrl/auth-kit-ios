import AuthenticationServices
import Foundation
import Observation
import os

/// The app's handle on auth: state, sign-in flows, account management, and JWTs for the app's backend.
///
/// Create one at launch, call ``restore()``, then watch ``state`` (SwiftUI) or ``stateUpdates()``.
@MainActor
@Observable
public final class AuthClient {
    /// Current state. Observable.
    public private(set) var state: AuthState

    public var currentUser: AuthUser? { state.user }

    public let configuration: AuthConfiguration

    @ObservationIgnored let api: AuthAPI
    @ObservationIgnored let store: any CredentialStore
    @ObservationIgnored let tokens: BackendTokenCache
    @ObservationIgnored let sessionToken: OSAllocatedUnfairLock<String?>
    @ObservationIgnored let apple: any AppleSignInPresenting
    @ObservationIgnored let passkeys: any PasskeyPresenting
    @ObservationIgnored let web: any WebAuthenticationPresenting
    @ObservationIgnored private var continuations: [UUID: AsyncStream<AuthState>.Continuation] = [:]

    public convenience init(configuration: AuthConfiguration) {
        self.init(
            configuration: configuration, apple: SystemAppleSignIn(), passkeys: SystemPasskeys(),
            web: SystemWebAuthentication())
    }

    /// Swap the system sheets, e.g. for previews and tests.
    public init(
        configuration: AuthConfiguration,
        apple: any AppleSignInPresenting,
        passkeys: any PasskeyPresenting,
        web: any WebAuthenticationPresenting,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.configuration = configuration
        self.apple = apple
        self.passkeys = passkeys
        self.web = web
        let api = AuthAPI(configuration: configuration)
        self.api = api
        store = configuration.store

        let storedToken = (try? configuration.store.read(CredentialKey.sessionToken)).flatMap {
            $0.flatMap { String(data: $0, encoding: .utf8) }
        }
        let storedUser = (try? configuration.store.read(CredentialKey.user)).flatMap {
            $0.flatMap { try? JSONDecoder().decode(AuthUser.self, from: $0) }
        }
        let lock = OSAllocatedUnfairLock<String?>(initialState: storedToken)
        sessionToken = lock
        if storedToken == nil {
            state = .signedOut
        } else if let storedUser {
            state = .signedIn(storedUser)
        } else {
            state = .unknown
        }

        let owner = WeakClient()
        let expired: @Sendable () async -> Void = { await owner.client?.sessionDidExpire() }
        tokens = BackendTokenCache(leeway: configuration.tokenRefreshLeeway, now: now) {
            guard let bearer = lock.withLock({ $0 }) else { throw AuthError.notSignedIn }
            do {
                return try await api.get(Endpoint.token, bearer: bearer).decode(TokenBody.self).token
            } catch AuthError.unauthorized {
                await expired()
                throw AuthError.sessionExpired
            }
        }
        owner.client = self
    }

    // MARK: State

    /// The current state, then every change. Each call returns a new stream.
    public func stateUpdates() -> AsyncStream<AuthState> {
        let (stream, continuation) = AsyncStream.makeStream(of: AuthState.self, bufferingPolicy: .bufferingNewest(16))
        let id = UUID()
        continuations[id] = continuation
        continuation.yield(state)
        continuation.onTermination = { [weak self] _ in
            Task { @MainActor in self?.continuations[id] = nil }
        }
        return stream
    }

    private func setState(_ new: AuthState) {
        guard new != state else { return }
        state = new
        for continuation in continuations.values { continuation.yield(new) }
    }

    /// Confirms a stored session with `GET /get-session`. Offline, the saved user stays signed in.
    public func restore() async {
        guard let bearer = currentSessionToken else {
            setState(.signedOut)
            return
        }
        do {
            let user = try await fetchSessionUser(bearer: bearer)
            guard currentSessionToken == bearer else { return }
            if let user {
                saveUser(user)
                setState(.signedIn(user))
            } else {
                clearLocalSession()
            }
        } catch AuthError.unauthorized {
            if currentSessionToken == bearer { clearLocalSession() }
        } catch {
            // Network or server trouble isn't a verdict on the session. Keep what we have.
        }
    }

    /// Reloads the user from the server.
    @discardableResult
    public func refreshUser() async throws -> AuthUser {
        let bearer = try requireSessionToken()
        guard let user = try await fetchSessionUser(bearer: bearer) else {
            sessionDidExpire()
            throw AuthError.sessionExpired
        }
        saveUser(user)
        setState(.signedIn(user))
        return user
    }

    var currentSessionToken: String? { sessionToken.withLock { $0 } }

    // MARK: Email code

    /// Emails a sign-in code (`POST /email-otp/send-verification-otp`).
    public func sendEmailCode(to email: String) async throws {
        _ = try await api.post(Endpoint.sendEmailCode, json: SendCodeBody(email: normalized(email)))
    }

    /// Signs in with the emailed code.
    @discardableResult
    public func verifyEmailCode(email: String, code: String) async throws -> AuthUser {
        let body = VerifyCodeBody(email: normalized(email), otp: code.trimmingCharacters(in: .whitespaces))
        return try await completeSignIn(try await api.post(Endpoint.signInEmailCode, json: body))
    }

    // MARK: Server config

    /// The sign-in methods the server has on (`GET /api/auth-kit/config`). Show only these.
    public func fetchConfig() async throws -> ServerConfig {
        try await api.get(Endpoint.config).decode(ServerConfig.self)
    }

    // MARK: Email and password

    /// Creates a password account. On servers that require verification (the default) nothing signs in: the person
    /// gets a verification email, and a taken email gets the same answer.
    public func signUp(email: String, password: String, name: String) async throws -> SignUpResult {
        let body = SignUpBody(
            email: normalized(email), password: password, name: name.trimmingCharacters(in: .whitespacesAndNewlines))
        let response = try await api.post(Endpoint.signUpEmail, json: body)
        let decoded = try response.decode(SignInResponse.self)
        guard response.sessionTokenHeader != nil || decoded.token != nil else { return .verificationEmailSent }
        return .signedIn(try await completeSignIn(response))
    }

    /// Signs in with email and password. Throws ``AuthError/emailNotVerified`` until the email is verified
    /// (offer ``resendVerificationEmail(to:)``), and `server(401, "INVALID_EMAIL_OR_PASSWORD")` for a wrong pair.
    @discardableResult
    public func signIn(email: String, password: String) async throws -> AuthUser {
        try await completeSignIn(
            try await api.post(
                Endpoint.signInEmail, json: PasswordSignInBody(email: normalized(email), password: password)))
    }

    public func resendVerificationEmail(to email: String) async throws {
        _ = try await api.post(Endpoint.sendVerificationEmail, json: EmailBody(email: normalized(email)))
    }

    /// Verifies an email from the token in a verification link. Doesn't sign in; refreshes the user if signed in.
    public func verifyEmail(token: String) async throws {
        _ = try await api.get(Endpoint.verifyEmail, query: [URLQueryItem(name: "token", value: token)])
        if currentSessionToken != nil { _ = try? await refreshUser() }
    }

    /// Emails a reset link if the account exists. Always succeeds, so it doesn't reveal who has an account.
    public func requestPasswordReset(email: String) async throws {
        _ = try await api.post(Endpoint.requestPasswordReset, json: EmailBody(email: normalized(email)))
    }

    /// Sets a new password from a reset link's token. The server ends every session the person has, so this
    /// client signs out too; sign in with the new password.
    public func resetPassword(token: String, newPassword: String) async throws {
        _ = try await api.post(Endpoint.resetPassword, json: ResetPasswordBody(token: token, newPassword: newPassword))
        if currentSessionToken != nil { clearLocalSession() }
    }

    /// Changes the signed-in person's password. With `revokeOtherSessions` the server ends every other session
    /// and issues this device a new session token, which is stored. A wrong current password is
    /// `server(400, "INVALID_PASSWORD")`.
    public func changePassword(current: String, new: String, revokeOtherSessions: Bool = true) async throws {
        let bearer = try requireSessionToken()
        let body = ChangePasswordBody(
            currentPassword: current, newPassword: new, revokeOtherSessions: revokeOtherSessions)
        let response = try await authed { try await self.api.post(Endpoint.changePassword, json: body, bearer: bearer) }
        let decoded = try? response.decode(SignInResponse.self)
        if let token = response.sessionTokenHeader ?? decoded?.token, token != bearer, currentSessionToken == bearer {
            sessionToken.withLock { $0 = token }
            await tokens.clear()
            try? store.write(Data(token.utf8), for: CredentialKey.sessionToken)
        }
        if let user = decoded?.user {
            saveUser(user)
            setState(.signedIn(user))
        }
    }

    // MARK: Magic link

    /// Emails a sign-in link (to the server's `MAGIC_LINK_URL`). `name` is used if this creates the account.
    public func sendMagicLink(to email: String, name: String? = nil) async throws {
        _ = try await api.post(Endpoint.sendMagicLink, json: MagicLinkBody(email: normalized(email), name: name))
    }

    /// Signs in with the token from a magic link.
    @discardableResult
    public func verifyMagicLink(token: String) async throws -> AuthUser {
        try await completeSignIn(
            try await api.get(Endpoint.verifyMagicLink, query: [URLQueryItem(name: "token", value: token)]))
    }

    // MARK: Email links

    /// Handles a URL the app was opened with (universal link or `onOpenURL`). Returns nil when it isn't one of
    /// ``AuthConfiguration/emailLinks``. Magic links sign in, verification links verify, reset links return their
    /// token for a new-password screen.
    public func handle(url: URL) async throws -> EmailLinkResult? {
        guard let (kind, token) = configuration.emailLinks.match(url) else { return nil }
        guard let token else { throw AuthError.invalidResponse("Link has no token") }
        switch kind {
        case .magicLink: return .signedIn(try await verifyMagicLink(token: token))
        case .verifyEmail:
            try await verifyEmail(token: token)
            return .emailVerified
        case .resetPassword: return .resetPassword(token: token)
        }
    }

    // MARK: Social ID tokens

    /// Signs in with an ID token from a native provider SDK (`POST /sign-in/social`).
    @discardableResult
    public func signIn(idToken: SocialIDToken) async throws -> AuthUser {
        try await completeSignIn(try await api.post(Endpoint.signInSocial, json: SocialBody(idToken)))
    }

    /// Gets an ID token from `provider` (e.g. Google) and signs in with it.
    @discardableResult
    public func signIn(with provider: any SocialIDTokenProvider) async throws -> AuthUser {
        try await signIn(idToken: try await provider.idToken())
    }

    // MARK: Apple

    /// Shows the Apple sheet and signs in.
    @discardableResult
    public func signInWithApple() async throws -> AuthUser {
        let nonce = AppleNonce.random()
        let credential = try await apple.credential(nonce: nonce)
        return try await signInWithApple(credential: credential, nonce: nonce)
    }

    /// Signs in with a credential you got yourself (e.g. from `SignInWithAppleButton`, after
    /// `request.configure(for: nonce)`). Saves the name Apple sends on first sign-in and hands the
    /// authorization code to the server so it can revoke Apple tokens when the account is deleted.
    @discardableResult
    public func signInWithApple(credential: AppleIDCredential, nonce: AppleNonce) async throws -> AuthUser {
        let user = try await signIn(idToken: appleIDToken(credential, nonce: nonce))
        await sendAppleAuthorizationCode(credential.authorizationCode)
        return user
    }

    private func appleIDToken(_ c: AppleIDCredential, nonce: AppleNonce) -> SocialIDToken {
        SocialIDToken(
            provider: "apple", token: c.identityToken, nonce: nonce.hashed,
            givenName: c.givenName, familyName: c.familyName, email: c.email)
    }

    /// Best effort: a failure here only means the server can't revoke Apple's tokens on deletion.
    private func sendAppleAuthorizationCode(_ code: String?) async {
        guard let code, let bearer = currentSessionToken else { return }
        _ = try? await api.post(Endpoint.appleAuthorizationCode, json: CodeBody(code: code), bearer: bearer)
    }

    // MARK: Passkeys

    /// Shows the passkey sheet and signs in.
    @discardableResult
    public func signInWithPasskey() async throws -> AuthUser {
        let options = try await api.get(Endpoint.passkeyAuthenticateOptions)
        let request = try WebAuthnMapper.assertionRequest(
            try options.decode(RequestOptionsJSON.self), fallbackRPID: rpIDFallback)
        let result = try await passkeys.assert(rpOverride(request))
        let response = try await api.post(
            Endpoint.passkeyVerifyAuthentication,
            json: VerifyAuthenticationBody(response: WebAuthnMapper.json(result)),
            cookies: options.cookies)
        return try await completeSignIn(response)
    }

    /// Creates a passkey for the signed-in user.
    @discardableResult
    public func registerPasskey(name: String? = nil) async throws -> Passkey {
        let bearer = try requireSessionToken()
        let options = try await authed { try await self.api.get(Endpoint.passkeyRegisterOptions, bearer: bearer) }
        var request = try WebAuthnMapper.registrationRequest(
            try options.decode(CreationOptionsJSON.self), fallbackRPID: rpIDFallback)
        if let rp = configuration.passkeyRelyingPartyID { request.relyingPartyID = rp }
        let result = try await passkeys.register(request)
        let response = try await authed {
            try await self.api.post(
                Endpoint.passkeyVerifyRegistration,
                json: VerifyRegistrationBody(response: WebAuthnMapper.json(result), name: name),
                bearer: bearer, cookies: options.cookies)
        }
        return try response.decode(Passkey.self)
    }

    public func listPasskeys() async throws -> [Passkey] {
        let bearer = try requireSessionToken()
        return try await authed { try await self.api.get(Endpoint.passkeyList, bearer: bearer) }
            .decode([Passkey].self)
    }

    public func deletePasskey(id: String) async throws {
        let bearer = try requireSessionToken()
        _ = try await authed { try await self.api.post(Endpoint.passkeyDelete, json: IDBody(id: id), bearer: bearer) }
    }

    private var rpIDFallback: String { configuration.passkeyRelyingPartyID ?? configuration.baseURL.host ?? "" }

    private func rpOverride(_ r: PasskeyAssertionRequest) -> PasskeyAssertionRequest {
        var r = r
        if let rp = configuration.passkeyRelyingPartyID { r.relyingPartyID = rp }
        return r
    }

    // MARK: Redirect sign-in

    /// Signs in through the server's browser flow, for providers with no native SDK.
    /// `redirect` is the app's universal link or custom-scheme URL; it must be in the server's `NATIVE_REDIRECT_URLS`.
    @discardableResult
    public func signInWithRedirect(provider: String, redirect: URL) async throws -> AuthUser {
        let start = api.url(
            Endpoint.nativeStart,
            query: [.init(name: "provider", value: provider), .init(name: "redirect", value: redirect.absoluteString)])
        let callback = try await web.authenticate(url: start, callback: redirect)
        return try await completeRedirect(callback)
    }

    /// Finishes a redirect sign-in from the URL the browser ended at (`<redirect>?token=<one-time token>`).
    @discardableResult
    public func completeRedirect(_ url: URL) async throws -> AuthUser {
        let items = try Self.callbackItems(url)
        guard let token = items.first(where: { $0.name == "token" })?.value, !token.isEmpty else {
            throw AuthError.invalidResponse("Redirect has no token")
        }
        return try await completeSignIn(try await api.post(Endpoint.verifyOneTimeToken, json: TokenBody(token: token)))
    }

    /// Query items of a callback URL; throws its `?error=` as ``AuthError/server(status:code:message:)`` (status 400).
    static func callbackItems(_ url: URL) throws -> [URLQueryItem] {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        if let error = items.first(where: { $0.name == "error" })?.value {
            throw AuthError.server(
                status: 400, code: error, message: items.first(where: { $0.name == "error_description" })?.value)
        }
        return items
    }

    // MARK: Linked sign-in methods

    /// Links a provider that has no native SDK, through the server's browser flow (server 0.1.3+). Use the native
    /// calls for Apple and Google (``linkApple()``, ``link(with:)``).
    ///
    /// Sends a code challenge with the link intent, opens the link URL in the browser sheet, and when the browser
    /// comes back with `?result=pending&ticket=…`, confirms that ticket with the matching verifier. Only tickets
    /// from a link started here are ever confirmed. `redirect` must be in the server's `NATIVE_REDIRECT_URLS`.
    ///
    /// Errors: `?error=<code>` from the browser and the confirm step's codes are thrown as
    /// ``AuthError/server(status:code:message:)`` (e.g. `invalid_link_code`, `session_expired`,
    /// `unable_to_link_account`, `account_already_linked_to_different_user`, `INVALID_TICKET`,
    /// `ACCOUNT_ALREADY_LINKED`). Returns the refreshed `/list-accounts`.
    @discardableResult
    public func linkWithRedirect(provider: String, redirect: URL) async throws -> [LinkedAccount] {
        try await linkWithRedirect(provider: provider, redirect: redirect, verifier: LinkVerifier())
    }

    func linkWithRedirect(provider: String, redirect: URL, verifier: LinkVerifier) async throws -> [LinkedAccount] {
        let bearer = try requireSessionToken()
        let body = LinkIntentBody(
            provider: provider, redirect: redirect.absoluteString, codeChallenge: verifier.challenge)
        let intent = try await authed {
            try await self.api.post(Endpoint.nativeLinkIntent, json: body, bearer: bearer)
        }.decode(LinkIntentResponse.self)
        let callback = try await web.authenticate(url: intent.url, callback: redirect)
        let items: [URLQueryItem]
        do {
            items = try Self.callbackItems(callback)
        } catch AuthError.server(let status, "session_expired", let message) {
            _ = try await listAccounts()  // throws sessionExpired (and signs out) if the session is gone
            throw AuthError.server(status: status, code: "session_expired", message: message)
        }
        let result = items.first { $0.name == "result" }?.value
        if result == "pending" {
            guard let ticket = items.first(where: { $0.name == "ticket" })?.value, !ticket.isEmpty else {
                throw AuthError.invalidResponse("Link callback has no ticket")
            }
            guard currentSessionToken == bearer else { throw AuthError.sessionExpired }
            _ = try await authed {
                try await self.api.post(
                    Endpoint.nativeLinkConfirm, json: LinkConfirmBody(ticket: ticket, codeVerifier: verifier.verifier),
                    bearer: bearer)
            }
        }
        // `linked` means it already was; anything else is only a hint. The list is the answer.
        return try await listAccounts()
    }

    public func listAccounts() async throws -> [LinkedAccount] {
        let bearer = try requireSessionToken()
        return try await authed { try await self.api.get(Endpoint.listAccounts, bearer: bearer) }
            .decode([LinkedAccount].self)
    }

    /// Links a provider ID token to the signed-in user (`POST /link-social`).
    public func link(idToken: SocialIDToken) async throws {
        let bearer = try requireSessionToken()
        _ = try await authed { try await self.api.post(Endpoint.linkSocial, json: SocialBody(idToken), bearer: bearer) }
    }

    public func link(with provider: any SocialIDTokenProvider) async throws {
        try await link(idToken: try await provider.idToken())
    }

    /// Shows the Apple sheet and links that Apple ID to the signed-in user.
    public func linkApple() async throws {
        _ = try requireSessionToken()
        let nonce = AppleNonce.random()
        let credential = try await apple.credential(nonce: nonce)
        try await link(idToken: appleIDToken(credential, nonce: nonce))
        await sendAppleAuthorizationCode(credential.authorizationCode)
    }

    /// Unlinks a sign-in method. Needs a fresh session: on ``AuthError/reauthenticationRequired``,
    /// have the person sign in again and retry.
    public func unlinkAccount(_ account: LinkedAccount) async throws {
        try await unlinkAccount(accountId: account.id)
    }

    /// `accountId` is the account's ``LinkedAccount/id`` (Better Auth's account id), not the provider's.
    public func unlinkAccount(accountId: String) async throws {
        let bearer = try requireSessionToken()
        _ = try await authed(needsFreshSession: true) {
            try await self.api.post(Endpoint.unlinkAccount, json: UnlinkBody(accountId: accountId), bearer: bearer)
        }
    }

    // MARK: Sign out and delete

    /// Ends the session on the server (best effort) and forgets it here.
    public func signOut() async {
        let bearer = currentSessionToken
        clearLocalSession()
        if let bearer { _ = try? await api.post(Endpoint.signOut, bearer: bearer) }
    }

    /// Deletes the account (`POST /delete-user`). Signs out unless the server only emailed a confirmation.
    /// Needs a fresh session: on ``AuthError/reauthenticationRequired``, have the person sign in again and retry.
    @discardableResult
    public func deleteAccount() async throws -> DeleteAccountResult {
        let bearer = try requireSessionToken()
        let response = try await authed(needsFreshSession: true) {
            try await self.api.post(Endpoint.deleteUser, bearer: bearer)
        }
        let body = try? response.decode(DeleteUserResponse.self)
        if body?.message?.localizedCaseInsensitiveContains("verification") == true {
            return .verificationEmailSent
        }
        clearLocalSession()
        return .deleted
    }

    // MARK: Backend JWT

    /// A JWT for the app's backend, refreshed when under the leeway (60 s) is left. Concurrent calls share one fetch.
    public nonisolated func backendToken() async throws -> JWT {
        try await tokens.token()
    }

    /// Discards `rejected` (a JWT the backend refused) and returns a new one.
    public nonisolated func refreshBackendToken(rejecting rejected: String? = nil) async throws -> JWT {
        try await tokens.token(rejected: rejected ?? "")
    }

    /// Sends `request` with `Authorization: Bearer <JWT>`. On a 401 it gets a new JWT and retries once.
    public nonisolated func authorizedRequest(_ request: URLRequest, using session: URLSession = .shared)
        async throws -> (Data, HTTPURLResponse)
    {
        let first = try await tokens.token()
        let (data, response) = try await send(request, jwt: first.raw, session: session)
        guard response.statusCode == 401 else { return (data, response) }
        let second = try await tokens.token(rejected: first.raw)
        return try await send(request, jwt: second.raw, session: session)
    }

    private nonisolated func send(_ request: URLRequest, jwt: String, session: URLSession) async throws
        -> (Data, HTTPURLResponse)
    {
        var request = request
        request.setValue("Bearer \(jwt)", forHTTPHeaderField: "Authorization")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw AuthError.invalidResponse("Not HTTP") }
        return (data, http)
    }

    // MARK: Internals

    private func completeSignIn(_ response: APIResponse) async throws -> AuthUser {
        let body = try response.decode(SignInResponse.self)
        guard let token = response.sessionTokenHeader ?? body.token ?? body.session?.token else {
            throw AuthError.invalidResponse("Sign-in returned no session token")
        }
        sessionToken.withLock { $0 = token }
        await tokens.clear()
        try? store.write(Data(token.utf8), for: CredentialKey.sessionToken)
        let user: AuthUser
        if let bodyUser = body.user {
            user = bodyUser
        } else if let fetched = try await fetchSessionUser(bearer: token) {
            user = fetched
        } else {
            throw AuthError.invalidResponse("Signed in, but the session has no user")
        }
        saveUser(user)
        setState(.signedIn(user))
        return user
    }

    private func fetchSessionUser(bearer: String) async throws -> AuthUser? {
        let response = try await api.get(Endpoint.getSession, bearer: bearer)
        return try response.decode(SessionEnvelope?.self)?.user
    }

    private func saveUser(_ user: AuthUser) {
        if let data = try? JSONEncoder().encode(user) { try? store.write(data, for: CredentialKey.user) }
    }

    private func requireSessionToken() throws -> String {
        guard let token = currentSessionToken else { throw AuthError.notSignedIn }
        return token
    }

    /// Runs an authenticated auth-service call; a 401 means the session is gone, so sign out locally.
    /// With `needsFreshSession`, a 403 (or Better Auth's `SESSION_EXPIRED`) means the session is too old for
    /// this call, not that it's gone.
    private func authed(needsFreshSession: Bool = false, _ call: () async throws -> APIResponse) async throws
        -> APIResponse
    {
        do {
            return try await call()
        } catch AuthError.unauthorized {
            sessionDidExpire()
            throw AuthError.sessionExpired
        } catch AuthError.server(let status, let code, _)
            where needsFreshSession && (status == 403 || code == "SESSION_EXPIRED" || code == "SESSION_NOT_FRESH")
        {
            throw AuthError.reauthenticationRequired
        }
    }

    func sessionDidExpire() {
        clearLocalSession()
    }

    private func clearLocalSession() {
        sessionToken.withLock { $0 = nil }
        try? store.delete(CredentialKey.sessionToken)
        try? store.delete(CredentialKey.user)
        let tokens = self.tokens
        Task { await tokens.clear() }
        setState(.signedOut)
    }

    private func normalized(_ email: String) -> String {
        email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }
}

@MainActor
private final class WeakClient {
    weak var client: AuthClient?
}
