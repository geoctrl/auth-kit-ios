import Testing

@testable import AuthKitCore

@Test func versionIsSet() {
    #expect(AuthKitVersion.current == "0.1.0")
}
