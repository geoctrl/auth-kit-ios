import AuthKitCore
import Foundation
import GoogleSignIn
import Testing

@testable import AuthKitGoogle

@Suite struct GoogleTests {
    @Test func buildsGoogleSocialToken() {
        let t = GoogleIDTokenProvider.socialToken(idToken: "id", accessToken: "access")
        #expect(t == SocialIDToken(provider: "google", token: "id", accessToken: "access"))
    }

    @Test func cancelMapsToCanceled() {
        let canceled = NSError(domain: kGIDSignInErrorDomain, code: GIDSignInError.canceled.rawValue)
        #expect(GoogleIDTokenProvider.map(canceled) == .canceled)
        let other = NSError(domain: "x", code: 1)
        guard case .credentialUnavailable = GoogleIDTokenProvider.map(other) else {
            Issue.record("expected credentialUnavailable")
            return
        }
    }

    @MainActor @Test func configuresClientID() {
        let provider = GoogleIDTokenProvider(clientID: "ios-client.apps.googleusercontent.com", serverClientID: "web")
        #expect(provider.providerID == "google")
        #expect(GIDSignIn.sharedInstance.configuration?.clientID == "ios-client.apps.googleusercontent.com")
        #expect(GIDSignIn.sharedInstance.configuration?.serverClientID == "web")
    }
}
