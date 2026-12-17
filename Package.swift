// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AuthKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "AuthKitCore", targets: ["AuthKitCore"])
    ],
    targets: [
        .target(name: "AuthKitCore"),
        .testTarget(name: "AuthKitCoreTests", dependencies: ["AuthKitCore"]),
    ]
)
