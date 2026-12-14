import Darwin
import Foundation
import Security

public protocol PluginSignatureVerifier: Sendable {
    func verify() throws
}

public struct SystemPluginSignatureVerifier: PluginSignatureVerifier {
    enum Failure: Error { case unsafeBundle, invalidSignature }
    private static let bundle = URL(fileURLWithPath: "/Library/Security/SecurityAgentPlugins/KeyBridgeAuth.bundle",
                                    isDirectory: true)

    public init() {}

    public func verify() throws {
        let before = try Self.bundleIdentity(at: Self.bundle)
        try Self.checkSignature(at: Self.bundle)
        let after = try Self.bundleIdentity(at: Self.bundle)
        guard before == after else { throw Failure.unsafeBundle }
    }

    static func bundleIdentity(at url: URL) throws -> (dev_t, ino_t) {
        let fd = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard fd >= 0 else { throw Failure.unsafeBundle }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == 0, info.st_mode & 0o022 == 0 else {
            throw Failure.unsafeBundle
        }
        return (info.st_dev, info.st_ino)
    }

    static func requirement() throws -> SecRequirement {
        let text = try XPCCodeSigningRequirement.build(teamID: KeyBridgeIdentifiers.teamID,
                                                      identifiers: [KeyBridgeIdentifiers.authPluginBundleID])
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement else { throw Failure.invalidSignature }
        return requirement
    }

    static func checkSignature(at url: URL) throws {
        let requirement = try requirement()
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else {
            throw Failure.invalidSignature
        }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate)
        guard SecStaticCodeCheckValidityWithErrors(code, flags, requirement, nil) == errSecSuccess else {
            throw Failure.invalidSignature
        }
    }
}
