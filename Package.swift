// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "PQGuard",
    platforms: [.macOS("26.0")],
    products: [
        .executable(name: "pqguard", targets: ["pqguard"]),
        .executable(name: "PQGuardApp", targets: ["PQGuardApp"]),
    ],
    dependencies: [
        .package(url: "https://github.com/sparkle-project/Sparkle", exact: "2.10.1"),
    ],
    targets: [
        .target(name: "PQCore"),
        .executableTarget(name: "pqguard", dependencies: ["PQCore"]),
        .executableTarget(
            name: "PQGuardApp",
            dependencies: ["PQCore", .product(name: "Sparkle", package: "Sparkle")],
            // build.sh copies Sparkle.framework into Contents/Frameworks.
            linkerSettings: [.unsafeFlags(["-Xlinker", "-rpath", "-Xlinker", "@executable_path/../Frameworks"])]
        ),
        .testTarget(name: "PQCoreTests", dependencies: ["PQCore"]),
    ],
    swiftLanguageModes: [.v5]
)
