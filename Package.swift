// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "PQTLSWatch",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(name: "PQTLSWatch", path: "Sources/PQTLSWatch")
    ]
)
