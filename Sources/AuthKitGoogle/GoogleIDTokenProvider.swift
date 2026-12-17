import AuthKitCore
import AuthenticationServices
import Foundation
import GoogleSignIn

#if canImport(UIKit)
    import UIKit
#elseif canImport(AppKit)
    import AppKit
#endif

/// Google sign-in through the GoogleSignIn SDK. Hands the ID token to `AuthClient`:
///
/// ```swift
/// let google = GoogleIDTokenProvider(clientID: "<iOS client id>")
/// try await auth.signIn(with: google)
/// ```
///
/// The app also needs its reversed client ID as a URL scheme, and must pass opened URLs to
/// ``GoogleIDTokenProvider/handle(_:)`` (e.g. from SwiftUI's `onOpenURL`).
@MainActor
public final class GoogleIDTokenProvider: SocialIDTokenProvider {
    public let providerID = "google"
    private let signIn: GIDSignIn

    /// - Parameters:
    ///   - clientID: the iOS OAuth client ID.
    ///   - serverClientID: optional web client ID; when set, Google issues the ID token for it instead.
    ///     Either way the auth service must list the token's audience in `GOOGLE_CLIENT_IDS`.
    public init(clientID: String, serverClientID: String? = nil, signIn: GIDSignIn = .sharedInstance) {
        self.signIn = signIn
        signIn.configuration = GIDConfiguration(clientID: clientID, serverClientID: serverClientID)
    }

    /// Forward URLs the app opens. Returns true if Google handled it.
    @discardableResult
    public static func handle(_ url: URL) -> Bool {
        GIDSignIn.sharedInstance.handle(url)
    }

    public func idToken() async throws -> SocialIDToken {
        let result: GIDSignInResult
        do {
            #if canImport(UIKit)
                guard let presenter = Self.topViewController() else {
                    throw AuthError.credentialUnavailable("No view controller to present Google sign-in from")
                }
                result = try await signIn.signIn(withPresenting: presenter)
            #else
                guard let window = NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first else {
                    throw AuthError.credentialUnavailable("No window to present Google sign-in from")
                }
                result = try await signIn.signIn(withPresenting: window)
            #endif
        } catch let error as AuthError {
            throw error
        } catch {
            throw Self.map(error)
        }
        guard let token = result.user.idToken?.tokenString else {
            throw AuthError.credentialUnavailable("Google returned no ID token")
        }
        return Self.socialToken(idToken: token, accessToken: result.user.accessToken.tokenString)
    }

    /// Signs out of Google on this device (doesn't touch the AuthKit session).
    public func signOutOfGoogle() {
        signIn.signOut()
    }

    nonisolated static func socialToken(idToken: String, accessToken: String?) -> SocialIDToken {
        SocialIDToken(provider: "google", token: idToken, accessToken: accessToken)
    }

    nonisolated static func map(_ error: any Error) -> AuthError {
        let ns = error as NSError
        if ns.domain == kGIDSignInErrorDomain, ns.code == GIDSignInError.canceled.rawValue {
            return .canceled
        }
        return .credentialUnavailable(error.localizedDescription)
    }

    #if canImport(UIKit)
        static func topViewController() -> UIViewController? {
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            let window = scenes.flatMap(\.windows).first(where: \.isKeyWindow) ?? scenes.first?.windows.first
            var top = window?.rootViewController
            while let presented = top?.presentedViewController { top = presented }
            return top
        }
    #endif
}
