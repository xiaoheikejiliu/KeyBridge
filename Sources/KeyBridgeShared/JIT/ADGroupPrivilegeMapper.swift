import Foundation

public enum JITRole: Sendable, Equatable { case standard, admin }

/// 仅由 Daemon 从受管策略构造，不信任登录窗传入的角色。
public struct ADGroupPrivilegeMapper: Sendable {
    private let admins: Set<Group>?
    private let blocked: Set<Group>?
    private let deniedNames: Set<String>

    public static let denyAll = Self(admins: nil, blocked: nil, deniedNames: [])

    private init(admins: Set<Group>?, blocked: Set<Group>?, deniedNames: Set<String>) {
        self.admins = admins
        self.blocked = blocked
        self.deniedNames = deniedNames
    }

    public init(adminGroups: [String] = [], blockedGroups: [String] = [], deniedNames: [String] = []) {
        guard Self.validDeniedNames(deniedNames), let blocked = Group.parse(blockedGroups, policy: true) else {
            self = .denyAll
            return
        }
        self.init(admins: Group.parse(adminGroups, policy: true), blocked: blocked,
                  deniedNames: Set(deniedNames.map { $0.lowercased() }))
    }

    static func validGroups(_ names: [String]) -> Bool { Group.parse(names, policy: true) != nil }

    static func validDeniedNames(_ names: [String]) -> Bool {
        names.count <= ManagedPolicyLimits.maxEntries && names.allSatisfy { name in
            do { try LocalAccountPolicy.validate(username: name); return true }
            catch KeyBridgeXPCError.accountNotAllowed { return true } // 保留短名也可显式拒绝
            catch { return false }
        }
    }

    public static func isValidShortName(_ name: String) -> Bool {
        do { try LocalAccountPolicy.validate(username: name) } catch { return false }
        return !["admin", "administrator", "ftp", "www", "sshd", "uucp", "bin", "sys", "wheel", "staff"]
            .contains(name.lowercased())
    }

    public func role(memberOf: [String]) -> JITRole {
        guard let admins, !admins.isEmpty, let members = Group.parse(memberOf, policy: false),
              let blocked, blocked.isDisjoint(with: members), !admins.isDisjoint(with: members) else { return .standard }
        return .admin
    }

    public func isBlocked(username: String, memberOf: [String]) -> Bool {
        guard !deniedNames.contains(username.lowercased()), let blocked else { return true }
        if blocked.isEmpty { return false }
        guard let members = Group.parse(memberOf, policy: false) else { return true }
        return !blocked.isDisjoint(with: members)
    }
}

/// 策略可写裸 CN、CN=... 或完整 DN。仅展开成员的首个 CN，绝不把 DN 策略降级为 CN。
private struct Group: Hashable, Sendable {
    struct Component: Hashable {
        let key: String
        let value: String
    }
    let parts: [Component]

    static func parse(_ values: [String], policy: Bool) -> Set<Group>? {
        guard !policy || values.count <= ManagedPolicyLimits.maxEntries else { return nil }
        var groups = Set<Group>()
        for value in values {
            guard let parts = components(value, policy: policy), let first = parts.first, first.key == "cn" else { return nil }
            groups.insert(Group(parts: parts))
            if !policy { groups.insert(Group(parts: [first])) }
        }
        return groups
    }

    // AD 单值 RDN 子集。先按字节划分转义边界，再解码 UTF-8；拒绝多值及不完整的 DN。
    private static func components(_ text: String, policy: Bool) -> [Component]? {
        guard (1...4096).contains(text.utf8.count), text.rangeOfCharacter(from: .controlCharacters) == nil else { return nil }
        var input = text.utf8[...]
        var result = [Component]()
        let bare = policy && !input.contains(61)
        repeat {
            var key = "cn"
            if !bare {
                guard let separator = input.firstIndex(of: 61) else { return nil }
                key = String(decoding: input[..<separator], as: UTF8.self).trimmingCharacters(in: .whitespaces).lowercased()
                guard ["cn", "ou", "dc", "o", "c"].contains(key) else { return nil }
                input = input[input.index(after: separator)...]
            }
            // 仅剥离语法空格。转义的边缘空格是名称的一部分，不能在解码后 trim。
            while input.first == 32 { input.removeFirst() }
            var bytes = [UInt8]()
            var contentEnd = 0
            while let byte = input.first, byte != 44 { // ,
                input.removeFirst()
                if byte == 92 { // backslash
                    guard let next = input.popFirst() else { return nil }
                    if " ,+\"\\<>;=#".utf8.contains(next) { bytes.append(next) }
                    else {
                        guard let last = input.popFirst(), let hi = hex(next), let lo = hex(last) else { return nil }
                        bytes.append(hi * 16 + lo)
                    }
                } else {
                    guard !"+\"<>;=".utf8.contains(byte) else { return nil }
                    bytes.append(byte)
                }
                if byte != 32 { contentEnd = bytes.count }
            }
            guard let decoded = String(bytes: bytes.prefix(contentEnd), encoding: .utf8),
                  decoded.rangeOfCharacter(from: .controlCharacters) == nil,
                  !decoded.trimmingCharacters(in: .whitespaces).isEmpty, !decoded.hasPrefix("#") else { return nil }
            let value = decoded.lowercased()
            result.append(Component(key: key, value: value))
            if input.isEmpty { break }
            input.removeFirst()
            guard !bare, !input.isEmpty else { return nil }
        } while true
        return result
    }

    private static func hex(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 48...57: return byte - 48
        case 65...70: return byte - 55
        case 97...102: return byte - 87
        default: return nil
        }
    }
}
