# AuthKit (iOS)

Native sign-in for apps that run an auth-kit server (Better Auth). Email codes, Sign in with Apple, Google, passkeys, and browser sign-in for anything else. Session token in the Keychain, short-lived JWTs for your backend.

| Product | What | Dependencies |
|---|---|---|
| `AuthKitCore` | `AuthClient`: sign-in flows, session state, Keychain, backend JWTs, linked accounts, account deletion | none |
| `AuthKitGoogle` | `GoogleIDTokenProvider`: Google sign-in through the GoogleSignIn SDK | GoogleSignIn 9.x |
| `AuthKitUI` | `AuthSignInView`, `AuthAccountView`: SwiftUI screens; all copy and theme come from your app | none |

iOS 17+ (macOS 14+ also builds). Swift 6, strict concurrency.

**Supported server versions: `>=0.1.3 <0.2.0`** (`AuthKitVersion.supportedServer`). Tests pin `auth-kit-server:0.1.3`.

## Install

Swift Package Manager, from a plain tag:

```swift
.package(url: "https://github.com/<owner>/auth-kit-ios-client", from: "0.1.2")
```

Then add `AuthKitCore`, plus `AuthKitUI` and/or `AuthKitGoogle` if you want them. While changing the app and this package together, add the local checkout in Xcode instead (File → Add Package Dependencies → Add Local…), and switch back to a tag before shipping.

## Configure

```swift
import AuthKitCore

let auth = AuthClient(configuration: AuthConfiguration(
    baseURL: URL(string: "https://auth.fullplate.app")!,         // the auth service (AUTH_URL)
    store: KeychainCredentialStore(service: "app.fullplate.auth"), // optional; accessGroup for app extensions
    passkeyRelyingPartyID: "fullplate.app"                         // optional; defaults to the server's rpID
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
| `.reauthenticationRequired` | unlink/delete need a sign-in from the last day; sign in again, then retry |
| `.sessionExpired` | the session ended; the client is now signed out |
| `.rateLimited(retryAfter:)` | `429`; `retryAfter` is the server's `Retry-After` in seconds |
| `.server(status:code:message:)` | anything else, e.g. `INVALID_OTP`, `OTP_EXPIRED`, link errors such as `ACCOUNT_ALREADY_LINKED` |

## Use the screens (AuthKitUI)

```swift
import AuthKitUI

var strings = AuthUIStrings()
strings.signInTitle = "Welcome to Full Plate"
strings.signUpNotAllowed = "Full Plate is invite-only right now."
var theme = AuthUITheme()
theme.accent = .orange

let ui = AuthUIConfiguration(strings: strings, theme: theme, methods: .init(apple: true, emailCode: true, passkey: true))

AuthSignInView(client: auth, configuration: ui, google: google)   // google optional
NavigationStack { AuthAccountView(client: auth, configuration: ui, google: google) }
```

For providers without a native SDK, set `methods.redirectProviders` (e.g. `[.init(id: "microsoft", name: "Microsoft")]`) and `methods.redirectURL`; the account screen offers to connect them through the browser. Apple and Google always link natively.

The sign-in screen signs in through `auth`; watch `auth.state` to move on. The account screen lists linked methods and passkeys, offers to connect Apple, Google and a passkey, and has sign out and delete account (with a confirmation). Every string is in `AuthUIStrings`, with neutral English defaults. For a custom layout, use `SignInModel` and `AccountModel` directly.

App Store rules to keep in mind: offering Google means also offering Sign in with Apple, and account deletion must be reachable in the app (`AuthAccountView` has it).

## Develop

```sh
swift build -Xswiftc -warnings-as-errors
swift test                                    # unit tests, URLProtocol-mocked
swift format lint -r --strict Sources Tests Package.swift
xcodebuild test -scheme AuthKit-Package -destination 'platform=iOS Simulator,name=iPhone 17 Pro'
scripts/integration.sh                        # against auth-kit-server:0.1.3 via ../server/compose.yaml
scripts/integration.sh simulator              # same, on the simulator
```

The integration tests sign in with an email code read from the server's fake-backend, fetch a JWT, check the server version, register and use a passkey through a software authenticator (iOS-style `https://<rpID>` origin), exercise the sign-up gate and deletion, check `Origin`/cookie handling (another host, a cookie-keeping session), and check redirect linking up to the provider (link-intent validation including the code challenge; the link URL holds no credentials and works once; the confirm step refuses a ticket the server didn't issue). The script turns Google on with placeholder client values for that; a real provider round trip needs real keys. They're skipped unless `AUTHKIT_INTEGRATION_URL` and `AUTHKIT_FAKE_BACKEND_URL` are set (see `.env.example`). The stack uses compose project `authkit-ios` on ports 3130/3230/5437.

The Keychain test skips in hostless simulator test runs (no Keychain entitlement there); the passkey spike app covers the Keychain on a device.

CI (`.github/workflows/ci.yml`): lint, build with warnings as errors, unit tests on macOS and the simulator, and a build of the spike app.

## Passkey spike (`Examples/PasskeySpike`)

A small app for a real iPhone: set the server URL, sign in with an email code, register a passkey, sign out, sign in with the passkey, and show the JWT claims. Errors are shown raw. Steps to run it are in `~/.docs/auth-kit/needs-tony.md` under *ios-client*. In short: set your team in `Examples/PasskeySpike/Config.xcconfig`, serve the AASA on `fullplate.app`, start the stack with `compose.spike.yaml`, and run on the phone.
