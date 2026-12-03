// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "PQGuard",
    platforms: [.macOS("26.0")],
    products: [
        .executable(name: "pqguard", targets: ["pqguard"]),
        .executable(name: "PQGuardApp", targets: ["PQGuardApp"]),
    ],
    targets: [
        .target(name: "PQCore"),
        .executableTarget(name: "pqguard", dependencies: ["PQCore"]),
        .executableTarget(name: "PQGuardApp", dependencies: ["PQCore"]),
        .testTarget(name: "PQCoreTests", dependencies: ["PQCore"]),
    ],
    swiftLanguageModes: [.v5]
)
