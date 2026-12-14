import Darwin
import Foundation

public enum EscapePolicyError: Error { case invalidManagedPolicy }

public struct EmergencyEscapePolicy: Equatable, Sendable {
    public let enabled: Bool
    public let adminAccounts: Set<String>
    public let trigger: String?

    public static let disabled = Self()
    private init() { enabled = false; adminAccounts = []; trigger = nil }

    public init(enabled: Bool, adminAccounts: [String], trigger: String? = nil) throws {
        guard adminAccounts.allSatisfy(Self.validToken), trigger.map(Self.validToken) != false else {
            throw EscapePolicyError.invalidManagedPolicy
        }
        self.enabled = enabled; self.adminAccounts = Set(adminAccounts); self.trigger = trigger
    }

    // 仅接受有界的 ASCII 标识符。禁止空白、路径、UPN、通配符及 Unicode 等价匹配。
    fileprivate static func validToken(_ name: String) -> Bool {
        let bytes = name.utf8
        func letter(_ c: UInt8) -> Bool { (65...90).contains(c) || (97...122).contains(c) }
        guard let first = bytes.first, letter(first) || first == 95, bytes.count <= 64 else { return false }
        return bytes.allSatisfy { letter($0) || (48...57).contains($0) || $0 == 95 || $0 == 45 || $0 == 46 }
    }

    /// 在配置刷新时加载并缓存，勿在登录关键路径同步访问偏好服务。未强制下发的值一律忽略。
    public static func loadManaged() throws -> Self {
        let domain = KeyBridgeIdentifiers.preferencesDomain as CFString
        guard CFPreferencesAppSynchronize(domain) else { throw EscapePolicyError.invalidManagedPolicy }
        var values: [String: Any] = [:]
        for key in ["emergencyEscapeEnabled", "emergencyEscapeAccounts", "emergencyEscapeTrigger"] {
            guard CFPreferencesAppValueIsForced(key as CFString, domain) else { continue }
            guard let value = CFPreferencesCopyAppValue(key as CFString, domain) else { throw EscapePolicyError.invalidManagedPolicy }
            values[key] = value
        }
        return try parseManaged(values)
    }

    static func parseManaged(_ values: [String: Any]) throws -> Self {
        let flag = values["emergencyEscapeEnabled"] as? NSNumber
        guard values["emergencyEscapeEnabled"] == nil || flag.map({ CFGetTypeID($0) == CFBooleanGetTypeID() }) == true,
              values["emergencyEscapeAccounts"] == nil || values["emergencyEscapeAccounts"] is [String],
              values["emergencyEscapeTrigger"] == nil || values["emergencyEscapeTrigger"] is String else {
            throw EscapePolicyError.invalidManagedPolicy
        }
        return try .init(enabled: flag?.boolValue ?? false, adminAccounts: values["emergencyEscapeAccounts"] as? [String] ?? [],
                         trigger: values["emergencyEscapeTrigger"] as? String)
    }
}

public protocol BootArgumentsReading: Sendable { func bootArguments() throws -> String }
public struct SystemBootArguments: BootArgumentsReading {
    public init() {}
    public func bootArguments() throws -> String {
        var size = 0
        guard sysctlbyname("kern.bootargs", nil, &size, nil, 0) == 0, (1...65536).contains(size) else {
            throw POSIXError(.EIO)
        }
        var bytes = [UInt8](repeating: 0, count: size)
        guard sysctlbyname("kern.bootargs", &bytes, &size, nil, 0) == 0 else { throw POSIXError(.EIO) }
        return String(decoding: bytes.prefix(size).prefix(while: { $0 != 0 }), as: UTF8.self)
    }
}

/// 由受信本地 UI/目录适配器构造；管理员属性不得取自表单、网络请求或用户名推断。
public struct EscapeRequest: Sendable {
    public let isLocalAdministrator: Bool
    public let localTrigger: String?
    public init(isLocalAdministrator: Bool = false, localTrigger: String? = nil) {
        self.isLocalAdministrator = isLocalAdministrator; self.localTrigger = localTrigger
    }
}
public enum EscapeReason: String, Sendable { case safeMode, adminBypassAccount, adminLocalTrigger }
public enum EscapeEvaluator {
    public static func isSafeMode(_ arguments: String) -> Bool {
        arguments.utf8.split { $0 == 0x20 || $0 == 0x09 || $0 == 0x0D || $0 == 0x0A }
            .contains { $0.elementsEqual("-x".utf8) }
    }
    public static func evaluate(username: String, policy: EmergencyEscapePolicy, request: EscapeRequest,
                                safeMode: Bool) -> EscapeReason? {
        if safeMode { return .safeMode }
        guard policy.enabled, request.isLocalAdministrator, EmergencyEscapePolicy.validToken(username),
              policy.adminAccounts.contains(username) else { return nil }
        if let marker = policy.trigger { return marker == request.localTrigger ? .adminLocalTrigger : nil }
        return .adminBypassAccount
    }
}
