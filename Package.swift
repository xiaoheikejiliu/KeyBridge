// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "KeyBridge",
    platforms: [.macOS(.v13)],
    products: [.library(name: "KeyBridgeShared", targets: ["KeyBridgeShared"])],
    targets: [
        .target(name: "CLDAPShim", linkerSettings: [.linkedFramework("LDAP")]),
        .target(name: "KeyBridgeShared", dependencies: ["CLDAPShim"]),
        .testTarget(name: "KeyBridgeSharedTests", dependencies: ["KeyBridgeShared", "CLDAPShim"],
                    exclude: ["AuthPlugin/check-native.sh"]),
    ]
)
