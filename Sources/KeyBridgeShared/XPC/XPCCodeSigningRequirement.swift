import Foundation

public enum XPCCodeSigningRequirement {
    public static let teamID = "HX9QCZ9RCK"

    // 仅信任实际发起 XPC 的可执行文件，不以插件的 bundle ID 推断宿主身份。
    public static var clients: String {
        get throws { try build(identifiers: ["com.keybridge.agent"]) }
    }

    public static var daemon: String {
        get throws { try build(identifiers: ["com.keybridge.daemon"]) }
    }

    static func build(teamID: String = teamID, identifiers: [String]) throws -> String {
        guard teamID.utf8.count == 10, teamID.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }),
              !identifiers.isEmpty, identifiers.allSatisfy(validIdentifier) else {
            throw KeyBridgeXPCError.invalidRequirement
        }
        let allowed = identifiers.map { "identifier \"\($0)\"" }.joined(separator: " or ")
        return "anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\" and (\(allowed))"
    }

    private static func validIdentifier(_ value: String) -> Bool {
        guard value.utf8.count <= 255, value.contains(".") else { return false }
        return value.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { part in
            !part.isEmpty && part.first != "-" && part.last != "-" && part.utf8.allSatisfy {
                (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45
            }
        }
    }
}
