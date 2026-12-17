// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AuthKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "AuthKitCore", targets: ["AuthKitCore"]),
        .library(name: "AuthKitGoogle", targets: ["AuthKitGoogle"]),
    ],
    dependencies: [
        .package(url: "https://github.com/google/GoogleSignIn-iOS", "9.0.0"..<"10.0.0")
    ],
    targets: [
        .target(name: "AuthKitCore"),
        .target(
            name: "AuthKitGoogle",
            dependencies: ["AuthKitCore", .product(name: "GoogleSignIn", package: "GoogleSignIn-iOS")]
        ),
        .target(name: "AuthKitTestSupport", dependencies: ["AuthKitCore"], path: "Tests/AuthKitTestSupport"),
        .testTarget(name: "AuthKitCoreTests", dependencies: ["AuthKitCore", "AuthKitTestSupport"]),
        .testTarget(name: "AuthKitGoogleTests", dependencies: ["AuthKitGoogle"]),
        .testTarget(name: "AuthKitIntegrationTests", dependencies: ["AuthKitCore"]),
    ]
)
