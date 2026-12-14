import Foundation

public struct AuthDBPolicy: Sendable {
    public enum Anchor: String, Sendable {
        case login = "loginwindow:login"
        case authenticate = "builtin:authenticate"
    }

    public let mechanisms = ["KeyBridgeAuth:login", "KeyBridgeAuth:apply,privileged"]
    public let insertBefore: Anchor = .authenticate
    public static let standard = AuthDBPolicy()

    private init() {}

    /// 导入策略时只接受完整的有序列表，不能添加标志或重定位特权机制。
    public init(mechanisms: [String]) throws {
        self.init()
        guard mechanisms == self.mechanisms else { throw AuthDBRuleError.invalidPolicy }
    }

    fileprivate func insertionIndex(in chain: [String]) throws -> Int {
        func position(_ anchor: Anchor) throws -> Int {
            let matches = chain.indices.filter {
                chain[$0].prefix { $0 != "," }.trimmingCharacters(in: .whitespaces) == anchor.rawValue
            }
            guard matches.count == 1, let index = matches.first,
                  chain[index] == anchor.rawValue || chain[index] == anchor.rawValue + ",privileged" else {
                throw AuthDBRuleError.unsafeAnchor
            }
            return index
        }
        let login = try position(.login)
        let authenticate = try position(.authenticate)
        guard login < authenticate else { throw AuthDBRuleError.unsafeAnchor }
        return authenticate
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
        var observed: [(name: String, nativeIndex: Int)] = []
        var drift: Set<AuthDBRepairPlan.Drift> = []
        for item in current.mechanisms {
            let plugin = item.prefix { $0 != ":" && $0 != "," }.trimmingCharacters(in: .whitespaces)
            if expected.mechanisms.contains(item) {
                observed.append((item, chain.count))
            } else if plugin.lowercased() == "keybridgeauth" {
                drift.insert(.residual)
            } else {
                chain.append(item)
            }
        }
        let index = try expected.insertionIndex(in: chain)
        let names = observed.map(\.name)
        for name in expected.mechanisms {
            if !names.contains(name) { drift.insert(.missing) }
        }
        if Set(names).count != names.count { drift.insert(.duplicate) }
        var seen: Set<String> = []
        let order = names.filter { seen.insert($0).inserted }
        if observed.contains(where: { $0.nativeIndex != index }) || order != expected.mechanisms.filter(seen.contains) {
            drift.insert(.misplaced)
        }
        guard !drift.isEmpty else { return .init(drift: [], target: current) }
        chain.insert(contentsOf: expected.mechanisms, at: index)
        return .init(drift: drift, target: try current.replacingMechanisms(chain))
    }
}
