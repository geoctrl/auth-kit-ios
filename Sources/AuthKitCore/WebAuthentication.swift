import AuthenticationServices
import Foundation

/// Opens a URL in a browser sheet and returns the URL it ends at. Swappable for tests.
@MainActor
public protocol WebAuthenticationPresenting {
    func authenticate(url: URL, callback: URL) async throws -> URL
}

/// `ASWebAuthenticationSession`. A custom-scheme `callback` works everywhere; an `https` callback
/// (universal link) needs iOS 17.4 / macOS 14.4 and the app's associated domain.
///
/// Cookies persist for the whole browser session in both modes, which the redirect flows need (the provider's
/// OAuth state and the server's link-flow cookie). With `prefersEphemeralSession` off (the default) the sheet
/// also shares Safari's cookies, so a person already signed in to the provider isn't asked again; on, it starts
/// with an empty jar and keeps nothing afterwards.
@MainActor
public final class SystemWebAuthentication: NSObject, WebAuthenticationPresenting {
    public var prefersEphemeralSession: Bool
    private var session: ASWebAuthenticationSession?

    public init(prefersEphemeralSession: Bool = false) {
        self.prefersEphemeralSession = prefersEphemeralSession
    }

    public func authenticate(url: URL, callback: URL) async throws -> URL {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<URL, any Error>) in
            let handler: ASWebAuthenticationSession.CompletionHandler = { url, error in
                if let url {
                    continuation.resume(returning: url)
                } else if let error = error as? ASWebAuthenticationSessionError, error.code == .canceledLogin {
                    continuation.resume(throwing: AuthError.canceled)
                } else {
                    continuation.resume(
                        throwing: AuthError.credentialUnavailable(error?.localizedDescription ?? "No callback URL"))
                }
            }
            let session: ASWebAuthenticationSession
            let scheme = callback.scheme?.lowercased() ?? ""
            if scheme == "https", #available(iOS 17.4, macOS 14.4, *), let host = callback.host {
                session = ASWebAuthenticationSession(
                    url: url, callback: .https(host: host, path: callback.path), completionHandler: handler)
            } else {
                session = ASWebAuthenticationSession(
                    url: url, callbackURLScheme: scheme, completionHandler: handler)
            }
            session.prefersEphemeralWebBrowserSession = prefersEphemeralSession
            session.presentationContextProvider = self
            self.session = session
            if !session.start() {
                continuation.resume(throwing: AuthError.credentialUnavailable("Couldn't open the browser"))
            }
        }
    }
}

extension SystemWebAuthentication: ASWebAuthenticationPresentationContextProviding {
    nonisolated public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated { PresentationAnchor.current() }
    }
}
