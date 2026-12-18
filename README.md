# AuthKit (iOS)

Native sign-in for apps that run an auth-kit server (Better Auth). Email and password, magic links, email codes, Sign in with Apple, Google, passkeys, and browser sign-in for anything else. Each app turns on the methods it wants on the server; the client asks which are on. Session token in the Keychain, short-lived JWTs for your backend.

| Product | What | Dependencies |
|---|---|---|
| `AuthKitCore` | `AuthClient`: sign-in flows, session state, Keychain, backend JWTs, linked accounts, account deletion | none |
| `AuthKitGoogle` | `GoogleIDTokenProvider`: Google sign-in through the GoogleSignIn SDK | GoogleSignIn 9.x |
| `AuthKitUI` | `AuthSignInView`, `AuthAccountView`: SwiftUI screens; all copy and theme come from your app | none |

iOS 17+ (macOS 14+ also builds). Swift 6, strict concurrency.

**Supported server versions: `>=0.1.4 <0.2.0`** (`AuthKitVersion.supportedServer`). Tests pin `ghcr.io/geoctrl/auth-kit-server:0.1.4`. The server API is described in the [client contract](https://github.com/geoctrl/auth-kit-server/blob/main/docs/contract.md).

## Install

Swift Package Manager, from a plain tag. The repo is public; no token needed:

```swift
.package(url: "https://github.com/geoctrl/auth-kit-ios", from: "0.2.0")
```

Then add `AuthKitCore`, plus `AuthKitUI` and/or `AuthKitGoogle` if you want them. While changing the app and this package together, add the local checkout in Xcode instead (File → Add Package Dependencies → Add Local…), and switch back to a tag before shipping.

## Configure

```swift
import AuthKitCore

let auth = AuthClient(configuration: AuthConfiguration(
    baseURL: URL(string: "https://auth.fullplate.app")!,         // the auth service (AUTH_URL)
    store: KeychainCredentialStore(service: "app.fullplate.auth"), // optional; accessGroup for app extensions
    passkeyRelyingPartyID: "fullplate.app",                        // optional; defaults to the server's rpID
    emailLinks: EmailLinkURLs(                                     // the server's MAGIC_LINK_URL, RESET_PASSWORD_URL,
        magicLink: URL(string: "https://my.fullplate.app/auth/magic-link"),          // VERIFY_EMAIL_URL
        resetPassword: URL(string: "https://my.fullplate.app/auth/reset-password"),
        verifyEmail: URL(string: "https://my.fullplate.app/auth/verify-email"))
))
```

AuthKit sends no cookies and no `Origin` header, except on the two passkey `verify-*` calls, which echo the challenge cookie once and send `Origin`. That `Origin` is the `baseURL` origin unless you set `requestOrigin`. Set it when the app reaches the server under another host than its `BETTER_AUTH_URL` (a LAN IP in development, say). It never uses the `URLSession`'s cookie storage, so passing `URLSession.shared` is safe.

Create one `AuthClient` at launch and keep it (it's `@MainActor` and `@Observable`). Then:

```swift
await auth.restore()   // confirms a saved session; offline, the saved user stays signed in
```

### App setup

| For | Xcode | Server |
|---|---|---|
| Apple | *Sign in with Apple* capability | `APPLE_BUNDLE_IDS` includes your bundle id |
| Google | URL type = your reversed iOS client id; call `GoogleIDTokenProvider.handle(url)` in `onOpenURL` | `GOOGLE_CLIENT_IDS` includes the iOS client id |
| Passkeys | Associated Domains: `webcredentials:<rpID>`; serve the AASA file on `https://<rpID>` (no redirects) | `PASSKEY_RP_ID=<rpID>`, `PASSKEY_ORIGINS` includes `https://<rpID>` |
| Email links (magic link, reset, verify) | Associated Domains `applinks:<host>` for the pages; pass opened URLs to `auth.handle(url:)` | `MAGIC_LINK_URL`, `RESET_PASSWORD_URL`, `VERIFY_EMAIL_URL` = those pages (https) |
| Browser sign-in and linking | a custom URL scheme or universal link to return to | `NATIVE_REDIRECT_URLS` includes it |

The browser sheet (`ASWebAuthenticationSession`) keeps cookies for the whole flow, which the provider round trip needs. By default it also shares Safari's cookies; `SystemWebAuthentication(prefersEphemeralSession: true)` starts each flow with an empty jar instead.

AASA for passkeys, at `https://<rpID>/.well-known/apple-app-site-association`, served as `application/json` with no redirect:

```json
{ "webcredentials": { "apps": ["<TEAMID>.<bundle id>"] } }
```

## Use the core alone

```swift
// State: SwiftUI reads auth.state; elsewhere, iterate the stream.
switch auth.state {
case .unknown: ProgressView()
case .signedOut: SignInScreen()
case .signedIn(let user): Home(user: user)
}
for await state in auth.stateUpdates() { … }

// Which methods the server has on (show only these)
let config = try await auth.fetchConfig()        // config.has(.emailPassword), .magicLink, .apple…

// Email and password
switch try await auth.signUp(email: email, password: password, name: name) {
case .verificationEmailSent: showCheckYourEmail()   // also the answer for a taken email
case .signedIn: break                               // servers that don't require verification
}
try await auth.signIn(email: email, password: password)  // throws .emailNotVerified until verified
try await auth.resendVerificationEmail(to: email)
try await auth.requestPasswordReset(email: email)
try await auth.changePassword(current: old, new: new)    // other devices signed out; this one keeps going

// Magic link
try await auth.sendMagicLink(to: email)

// Email links: magic link signs in, verify verifies, reset gives you the token for a new-password screen
.onOpenURL { url in Task {
    switch try await auth.handle(url: url) {
    case .signedIn?: break                             // auth.state is now .signedIn
    case .emailVerified?: showSignIn(message: "Email verified")
    case .resetPassword(let token)?: showResetPassword(token)  // then auth.resetPassword(token:newPassword:)
    case nil: break                                     // not an auth link
    }
} }
// (universal links: .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { auth.handle(url: $0.webpageURL!) })

// Email code
try await auth.sendEmailCode(to: email)
try await auth.verifyEmailCode(email: email, code: code)

// Sign in with Apple (shows the sheet, sends the nonce, saves the first-sign-in name,
// hands Apple's authorization code to the server so it can revoke on deletion)
try await auth.signInWithApple()
//   or with SignInWithAppleButton:
//   let nonce = AppleNonce.random()
//   onRequest:    request.configure(for: nonce)
//   onCompletion: try await auth.signInWithApple(credential: AppleIDCredential(authorization), nonce: nonce)

// Google (AuthKitGoogle)
let google = GoogleIDTokenProvider(clientID: "<iOS client id>")
try await auth.signIn(with: google)

// Passkeys
try await auth.registerPasskey(name: "iPhone")   // signed in
try await auth.signInWithPasskey()

// Any other provider, through the server's browser flow and a one-time token
try await auth.signInWithRedirect(provider: "microsoft", redirect: URL(string: "myapp://auth/callback")!)

// Linked sign-in methods
let accounts = try await auth.listAccounts()     // can be [] for email-code users
try await auth.linkApple()
try await auth.link(with: google)
try await auth.linkWithRedirect(provider: "microsoft",        // providers with no native SDK: browser sheet,
                                redirect: URL(string: "myapp://auth/link")!)  // then a verifier-bound confirm;
                                                                              // returns the refreshed list
try await auth.unlinkAccount(accounts[0])        // needs a fresh session

// Sign out, delete
await auth.signOut()
try await auth.deleteAccount()                   // needs a fresh session
```

### Calling your backend

The backend checks a 15-minute JWT, not the session token. `AuthClient` fetches it from `/api/auth/token`, caches it, refreshes it when under 60 s remain, and shares one fetch between concurrent callers.

```swift
let (data, response) = try await auth.authorizedRequest(URLRequest(url: apiURL))  // retries once on a 401
// or, with your own transport:
let jwt = try await auth.backendToken()          // jwt.raw, jwt.subject, jwt.claims…
let fresh = try await auth.refreshBackendToken(rejecting: jwt.raw)
```

These are `nonisolated`; call them from anywhere. If the auth service rejects the session itself, the client signs out and throws `AuthError.sessionExpired`.

### Errors

Everything throws `AuthError`. The cases you'll handle:

| Case | Meaning |
|---|---|
| `.canceled` | the person closed a sheet; show nothing |
| `.network` | can't reach the server; the session is untouched |
| `.signUpNotAllowed(message:)` | your backend's sign-up gate said no; show its message |
| `.emailNotVerified` | password sign-in before the email is verified; offer `resendVerificationEmail` |
| `.reauthenticationRequired` | unlink/delete need a sign-in from the last day; sign in again, then retry |
| `.sessionExpired` | the session ended; the client is now signed out |
| `.rateLimited(retryAfter:)` | `429`; `retryAfter` is the server's `Retry-After` in seconds |
| `.server(status:code:message:)` | anything else, e.g. `INVALID_EMAIL_OR_PASSWORD`, `INVALID_PASSWORD`, `INVALID_TOKEN`, `INVALID_OTP`, `ACCOUNT_ALREADY_LINKED` |

## Use the screens (AuthKitUI)

```swift
import AuthKitUI

var strings = AuthUIStrings()
strings.signInTitle = "Welcome to Full Plate"
strings.signUpNotAllowed = "Full Plate is invite-only right now."
var theme = AuthUITheme()
theme.accent = .orange

let ui = AuthUIConfiguration(strings: strings, theme: theme)   // methods: all allowed; the server decides

AuthSignInView(client: auth, configuration: ui, google: google)   // google optional
AuthResetPasswordView(client: auth, token: token, configuration: ui) { showSignIn() }
NavigationStack { AuthAccountView(client: auth, configuration: ui, google: google) }
```

For providers without a native SDK, set `methods.redirectProviders` (e.g. `[.init(id: "microsoft", name: "Microsoft")]`) and `methods.redirectURL`; the account screen offers to connect them through the browser. Apple and Google always link natively.

The sign-in screen asks the server which methods are on (`fetchConfig`) and shows those the app also allows in `AuthUIMethods` (all by default; set one to `false` to hide it). Email and password comes with sign-up, "forgot password" and "check your email" steps, including resend for an unverified email; magic link and email code have their own steps. The sign-in screen signs in through `auth`; watch `auth.state` to move on. The account screen has "change password" for people with a password, and lists linked methods and passkeys, offers to connect Apple, Google and a passkey, and has sign out and delete account (with a confirmation). Every string is in `AuthUIStrings`, with neutral English defaults. For a custom layout, use `SignInModel` and `AccountModel` directly.

App Store rules to keep in mind: offering Google means also offering Sign in with Apple, and account deletion must be reachable in the app (`AuthAccountView` has it).

## Develop

```sh
swift build -Xswiftc -warnings-as-errors
swift test                                    # unit tests, URLProtocol-mocked
swift format lint -r --strict Sources Tests Package.swift
xcodebuild test -scheme AuthKit-Package -destination 'platform=iOS Simulator,name=iPhone 17 Pro'
scripts/integration.sh                        # against ghcr.io/geoctrl/auth-kit-server:0.1.4
scripts/integration.sh simulator              # same, on the simulator
```

The integration tests read emails from the server's fake-backend and cover email and password (sign-up, verify by link, unverified and wrong-password errors, change password ending other sessions, forgot/reset), magic link (sign-in, single use, sign-up gate) and the server config; they also sign in with an email code, fetch a JWT, check the server version, register and use a passkey through a software authenticator (iOS-style `https://<rpID>` origin), exercise the sign-up gate and deletion, check `Origin`/cookie handling (another host, a cookie-keeping session), and check redirect linking up to the provider (link-intent validation including the code challenge; the link URL holds no credentials and works once; the confirm step refuses a ticket the server didn't issue). The script turns Google on with placeholder client values for that; a real provider round trip needs real keys. They're skipped unless `AUTHKIT_INTEGRATION_URL` and `AUTHKIT_FAKE_BACKEND_URL` are set (see `.env.example`). The stack uses compose project `authkit-ios` on ports 3130/3230/5437.

The Keychain test skips in hostless simulator test runs (no Keychain entitlement there); the passkey spike app covers the Keychain on a device.

CI (`.github/workflows/ci.yml`): lint, build with warnings as errors, unit tests on macOS and the simulator, and a build of the spike app. GitHub's macOS runners have no Docker, so the integration job runs only on a self-hosted runner labelled `docker`, when the repo variable `AUTHKIT_INTEGRATION` is `true`. CI never publishes anything; releases are plain git tags.

## Passkey spike (`Examples/PasskeySpike`)

A small app for a real iPhone: set the server URL, sign in with an email code, register a passkey, sign out, sign in with the passkey, and show the JWT claims. Errors are shown raw. It's set up for rpID `fullplate.app`; for your own domain, change `SPIKE_RP_ID`, `SPIKE_BUNDLE_ID` and `DEVELOPMENT_TEAM` in `Examples/PasskeySpike/Config.xcconfig` and the rpID in `compose.spike.yaml`.

1. **Serve the AASA on the rpID domain itself.** `https://<rpID>/.well-known/apple-app-site-association` must answer 200 with `Content-Type: application/json` and no redirect (Apple doesn't follow redirects):
   ```json
   { "webcredentials": { "apps": ["<TEAMID>.<bundle id>"] } }
   ```
2. **Register the bundle id** with the Associated Domains capability in your Apple developer account.
3. **Start the server on your Mac** with that rpID (phone and Mac on the same Wi-Fi), from `Examples/PasskeySpike`:
   ```sh
   MAC_IP=$(ipconfig getifaddr en0) AUTH_PORT=3130 BACKEND_PORT=3230 PG_PORT=5437 \
     docker compose -f <server checkout>/compose.yaml -f compose.spike.yaml -p authkit-spike up -d --wait
   ```
4. **Run the app** on the phone from `PasskeySpike.xcodeproj`. If Apple's CDN hasn't picked up the AASA yet, turn on Settings → Developer → *Associated Domains Development* and temporarily use `webcredentials:<rpID>?mode=developer` in the entitlements.
5. **In the app:** Auth URL `http://<MAC_IP>:3130`, RP ID, Connect; send a code to any email and read it with `curl -s "http://localhost:3230/test/emails?to=<email>"`; verify; register a passkey; sign out; sign in with it; get a JWT (`sub` matches the user). "Not associated with domain" means the AASA isn't being served or picked up.
6. Clean up: `docker compose -p authkit-spike down -v`.

## License

MIT. See [LICENSE](LICENSE).
