import Foundation

/// 已由 Daemon 完成 AD 认证的身份摘要；username 使用 sAMAccountName，不从 UPN 猜测。
public struct JITIdentity: Sendable {
    public let username: String
    public let displayName: String
    public let memberOf: [String]

    public init(username: String, displayName: String, memberOf: [String]) {
        self.username = username
        self.displayName = displayName
        self.memberOf = memberOf
    }
}

public struct JITLocalSnapshot: Sendable {
    let users: [String: uid_t]
    let usedUIDs: Set<uid_t>
    let homes: Set<String>

    /// users 包括别名；额外占用的 UID 和 Home（含孤立目录）也必须传入。
    public init(users: [String: uid_t], usedUIDs: Set<uid_t>, homes: Set<String>) {
        self.users = users
        self.usedUIDs = usedUIDs.union(users.values)
        self.homes = homes
    }
}

public struct JITAccountPlan: Equatable, Sendable {
    public let shortName: String
    public let displayName: String
    public let uid: uid_t
    public let role: JITRole
    public var home: String { "/Users/" + shortName }
}

public enum JITProvisionPlan: Equatable, Sendable {
    public enum Block: Equatable, Sendable { case invalidName, ambiguousName, denied, homeConflict, noUID }
    case blocked(Block)
    case alreadyExists(uid: uid_t)
    case create(JITAccountPlan)
}

public enum JITProvisionPlanner {
    static func conflicts(_ path: String, with name: String) -> Bool {
        var components: [Substring] = []
        for part in path.lowercased().split(separator: "/") where part != "." {
            if part == ".." { _ = components.popLast() } else { components.append(part) }
        }
        return components == ["users", Substring(name)]
    }

    public static func plan(identity: JITIdentity, snapshot: JITLocalSnapshot,
                            policy: ADGroupPrivilegeMapper) -> JITProvisionPlan {
        guard ADGroupPrivilegeMapper.isValidShortName(identity.username) else { return .blocked(.invalidName) }
        let name = identity.username.lowercased()
        let existing = Set(snapshot.users.compactMap { $0.key.lowercased() == name ? $0.value : nil })
        if let uid = existing.first {
            return existing.count == 1 ? .alreadyExists(uid: uid) : .blocked(.ambiguousName)
        }
        guard !policy.isBlocked(username: name, memberOf: identity.memberOf) else { return .blocked(.denied) }
        guard !snapshot.homes.contains(where: { conflicts($0, with: name) }) else { return .blocked(.homeConflict) }

        var uid: uid_t = 501
        while snapshot.usedUIDs.contains(uid) {
            guard uid < Int32.max else { return .blocked(.noUID) }
            uid += 1
        }
        let label = identity.displayName.trimmingCharacters(in: .whitespaces)
        let validLabel = (1...255).contains(label.utf8.count) && label.rangeOfCharacter(from: .controlCharacters) == nil
        return .create(JITAccountPlan(shortName: name, displayName: validLabel ? label : name, uid: uid,
                                      role: policy.role(memberOf: identity.memberOf)))
    }
}
