import Foundation

public struct AuthDBPolicy: Sendable {
    public enum Anchor: String, Sendable {
        case login = "loginwindow:login"
        case authenticate = "builtin:authenticate"
    }

    public let mechanism: String
    public let insertBefore: Anchor
    public static let standard = AuthDBPolicy(validated: "KeyBridgeAuth:login", before: .login)

    private init(validated: String, before: Anchor) {
        mechanism = validated
        insertBefore = before
    }

    /// 只允许本插件的单个机制名，配置不能改变插件或附加 privileged 等标志。
    public init(mechanism: String, insertBefore: Anchor = .login) throws {
        let name = mechanism.dropFirst("KeyBridgeAuth:".count)
        guard mechanism.hasPrefix("KeyBridgeAuth:"), (1...64).contains(name.count),
              name.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else {
            throw AuthDBRuleError.invalidPolicy
        }
        self.init(validated: mechanism, before: insertBefore)
    }

    fileprivate func insertionIndex(in chain: [String]) throws -> Int {
        let matches = chain.indices.filter {
            chain[$0] == insertBefore.rawValue || chain[$0] == insertBefore.rawValue + ",privileged"
        }
        guard matches.count == 1, let index = matches.first else { throw AuthDBRuleError.unsafeAnchor }
        return index
    }
}

public struct AuthDBRepairPlan: Sendable {
    public enum Drift: String, Codable, Sendable { case missing, misplaced, duplicate, residual }
    public let drift: Set<Drift>
    public let target: AuthDBRule
    public var isHealthy: Bool { drift.isEmpty }
}

public enum AuthDBPlanner {
    /// 只管理 KeyBridgeAuth 自身。缺少唯一锚点时不猜测位置，更不重建系统链。
    public static func planRepair(current: AuthDBRule, expected: AuthDBPolicy) throws -> AuthDBRepairPlan {
        var chain: [String] = []
        var positions: [Int] = []
        var drift: Set<AuthDBRepairPlan.Drift> = []
        for item in current.mechanisms {
            let plugin = item.prefix { $0 != ":" && $0 != "," }.trimmingCharacters(in: .whitespaces)
            if item == expected.mechanism {
                positions.append(chain.count)
            } else if plugin.lowercased() == "keybridgeauth" {
                drift.insert(.residual)
            } else {
                chain.append(item)
            }
        }
        let index = try expected.insertionIndex(in: chain)
        if positions.isEmpty { drift.insert(.missing) }
        if positions.count > 1 { drift.insert(.duplicate) }
        if positions.contains(where: { $0 != index }) { drift.insert(.misplaced) }
        chain.insert(expected.mechanism, at: index)
        let target = try current.replacingMechanisms(chain)
        if target.fingerprint == current.fingerprint {
            return AuthDBRepairPlan(drift: [], target: current)
        }
        return AuthDBRepairPlan(drift: drift, target: target)
    }
}
