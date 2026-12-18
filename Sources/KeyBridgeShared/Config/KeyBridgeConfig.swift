import Foundation

enum ManagedPolicyLimits {
    static let maxEntries = 256
}

public enum ConfigKey: String, CaseIterable, Sendable {
    case adDomain, kerberosRealm, kdcOverrides, ldapsHost, ldapsPort
    case passwordExpiryWarningDays, ticketRenewThreshold, networkTimeout, allowManualSync
    case allowJITAdminElevation, adminGroups, blockedGroups, deniedNames, authDBRepairEnabled
    case emergencyEscapeEnabled, emergencyEscapeAccounts, emergencyEscapeTrigger, allowKeychainReset

    /// 本地开发偏好仅对通用配置开放；新增策略键默认要求强制来源。
    var requiresManagement: Bool {
        switch self {
        case .adDomain, .kerberosRealm, .kdcOverrides, .ldapsHost, .ldapsPort,
             .passwordExpiryWarningDays, .ticketRenewThreshold, .networkTimeout, .allowManualSync: false
        default: true
        }
    }
}

public struct ConfigIssue: Equatable, Sendable {
    public let key: ConfigKey
    /// 只含固定的校验规则，不含偏好值、域名或用户名。
    public let reason: String
}

public struct KeyBridgeConfig: Equatable, Sendable {
    /// 不猜测缺失的目录地址；未配置的服务应保持停用。
    public private(set) var adDomain: String?
    public private(set) var kerberosRealm: String?
    public private(set) var ldapsHost: String?
    /// 空列表表示使用 SRV 自动发现。
    public private(set) var kdcOverrides: [String] = []
    // 无效的显式策略不能与未指定策略混淆，更不能回落到 DNS。
    private(set) var invalidKDCOverrides = false
    public private(set) var ldapsPort = 636
    public private(set) var passwordExpiryWarningDays = [14, 7, 3]
    /// 续期窗口与单次网络调用的最大等待时间，单位均为秒。
    public private(set) var ticketRenewThreshold: TimeInterval = 1_800
    public private(set) var networkTimeout: TimeInterval = 5
    public private(set) var allowManualSync = false

    public private(set) var allowJITAdminElevation = false
    public private(set) var adminGroups: [String] = []
    public private(set) var blockedGroups: [String] = []
    public private(set) var deniedNames: [String] = []
    public private(set) var authDBRepairEnabled = false
    public private(set) var emergencyEscapeEnabled = false
    public private(set) var emergencyEscapeAccounts: [String] = []
    public private(set) var emergencyEscapeTrigger: String?
    /// 员工忘了旧密码时，是否允许在登录窗口「归档旧钥匙串并新建」。归档后旧钥匙串里的内容在本机不可用。
    /// 还要用 keybridge-admin 保存有 SecureToken 的本机管理员才真正生效，见 LoginStageController.effectiveResetPolicy。
    public private(set) var allowKeychainReset = false
    private var invalidJITRestrictions = false
    private var invalidEscapePolicy = false

    public init() {}

    public var keychainResetPolicy: KeychainResetPolicy { allowKeychainReset ? .allowArchiveAndRebuild : .deny }

    public func makeJITPrivilegeMapper() -> ADGroupPrivilegeMapper {
        if invalidJITRestrictions { return .denyAll }
        return .init(adminGroups: allowJITAdminElevation ? adminGroups : [],
                     blockedGroups: blockedGroups, deniedNames: deniedNames)
    }

    public func makeEmergencyEscapePolicy() -> EmergencyEscapePolicy? {
        guard !invalidEscapePolicy else { return nil }
        return try? .init(enabled: emergencyEscapeEnabled, adminAccounts: emergencyEscapeAccounts,
                          trigger: emergencyEscapeTrigger)
    }

    public static func parse(_ values: [String: Any]) -> (config: Self, issues: [ConfigIssue]) {
        parse(values, failedKeys: [])
    }

    static func parse(_ values: [String: Any], failedKeys: Set<ConfigKey>) -> (config: Self, issues: [ConfigIssue]) {
        var config = Self()
        var issues = ConfigKey.allCases.filter(failedKeys.contains).map {
            ConfigIssue(key: $0, reason: "无法可靠读取强制策略")
        }
        func field<T>(_ key: ConfigKey, _ rule: String, _ parse: (Any) -> T?) -> T? {
            guard !failedKeys.contains(key), let raw = values[key.rawValue] else { return nil }
            guard let value = parse(raw) else {
                issues.append(.init(key: key, reason: rule))
                return nil
            }
            return value
        }
        let hostRule = "须为有效的 ASCII DNS 主机名"
        func hostname(_ value: Any) -> String? { (value as? String).flatMap(DNSName.normalized) }
        config.adDomain = field(.adDomain, hostRule, hostname)
        config.kerberosRealm = (field(.kerberosRealm, hostRule, hostname) ?? config.adDomain)?.uppercased()
        config.ldapsHost = field(.ldapsHost, hostRule, hostname)
        config.kdcOverrides = field(.kdcOverrides, "须为有效 KDC 端点组成的数组") { raw in
            guard let hosts = raw as? [String] else { return nil }
            let parsed = hosts.compactMap { KDCEndpoint($0)?.normalized }
            return parsed.count == hosts.count ? parsed : nil
        } ?? config.kdcOverrides
        config.invalidKDCOverrides = issues.contains { $0.key == .kdcOverrides }
        config.ldapsPort = field(.ldapsPort, "端口须在 1–65535 内，禁用 389") { raw in
            guard let n = integer(raw), (1...65_535).contains(n), n != 389 else { return nil }
            return n
        } ?? config.ldapsPort
        config.passwordExpiryWarningDays = field(.passwordExpiryWarningDays, "须为非空的 1–365 天整数数组") { raw in
            guard let items = raw as? [Any], !items.isEmpty else { return nil }
            let days = items.compactMap(integer)
            guard days.count == items.count, days.allSatisfy((1...365).contains) else { return nil }
            return Set(days).sorted(by: >)
        } ?? config.passwordExpiryWarningDays
        config.ticketRenewThreshold = field(.ticketRenewThreshold, "须为 1–86400 秒内的数字") { raw in
            number(raw).flatMap { (1...86_400).contains($0) ? $0 : nil }
        } ?? config.ticketRenewThreshold
        config.networkTimeout = field(.networkTimeout, "须大于零且不超过 5 秒") { raw in
            number(raw).flatMap { $0 > 0 && $0 <= 5 ? $0 : nil }
        } ?? config.networkTimeout
        func flag(_ key: ConfigKey) -> Bool {
            field(key, "须为布尔值") { raw in
                guard let n = raw as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return nil }
                return n.boolValue
            } ?? false
        }
        config.allowManualSync = flag(.allowManualSync)
        config.allowJITAdminElevation = flag(.allowJITAdminElevation)
        config.authDBRepairEnabled = flag(.authDBRepairEnabled)
        config.emergencyEscapeEnabled = flag(.emergencyEscapeEnabled)
        config.allowKeychainReset = flag(.allowKeychainReset)

        func list(_ key: ConfigKey, rule: String, validate: ([String]) -> Bool) -> [String] {
            field(key, rule) { raw in
                guard let items = raw as? [Any], items.count <= ManagedPolicyLimits.maxEntries,
                      let names = items as? [String], validate(names) else { return nil }
                return names
            } ?? []
        }
        let groupRule = "须为至多 256 个有效组名或组 DN 的数组"
        config.adminGroups = list(.adminGroups, rule: groupRule, validate: ADGroupPrivilegeMapper.validGroups)
        config.blockedGroups = list(.blockedGroups, rule: groupRule, validate: ADGroupPrivilegeMapper.validGroups)
        config.deniedNames = list(.deniedNames, rule: "须为至多 256 个有效本地短名的数组", validate: ADGroupPrivilegeMapper.validDeniedNames)
        config.emergencyEscapeAccounts = list(.emergencyEscapeAccounts, rule: "须为至多 256 个有效逃生账号标识的数组") {
            (try? EmergencyEscapePolicy(enabled: false, adminAccounts: $0)) != nil
        }
        config.emergencyEscapeTrigger = field(.emergencyEscapeTrigger, "须为有效逃生触发标识") { raw in
            guard let token = raw as? String,
                  (try? EmergencyEscapePolicy(enabled: false, adminAccounts: [], trigger: token)) != nil else { return nil }
            return token
        }
        config.invalidJITRestrictions = issues.contains { $0.key == .blockedGroups || $0.key == .deniedNames }
        config.invalidEscapePolicy = issues.contains {
            $0.key == .emergencyEscapeEnabled || $0.key == .emergencyEscapeAccounts || $0.key == .emergencyEscapeTrigger
        }
        if !failedKeys.isEmpty {
            // 策略快照不完整：即使其它强制键读取成功，也不能据此授权。
            config.allowManualSync = false
            config.invalidJITRestrictions = true
            config.invalidEscapePolicy = true
            config.allowJITAdminElevation = false
            config.authDBRepairEnabled = false
            config.allowKeychainReset = false
        }
        if config.invalidEscapePolicy { config.emergencyEscapeEnabled = false }
        return (config, issues)
    }

    private static func number(_ value: Any) -> Double? {
        guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue.isFinite else { return nil }
        return n.doubleValue
    }

    private static func integer(_ value: Any) -> Int? { number(value).flatMap(Int.init(exactly:)) }
}

enum DNSName {
    /// 去掉绝对名称的末尾句点；禁止 URL、端口、通配符、空标签或搜索路径注入。
    static func normalized(_ name: String) -> String? {
        let host = name.hasSuffix(".") ? name.dropLast() : name[...]
        guard !host.isEmpty, host.utf8.count <= 253 else { return nil }
        for label in host.split(separator: ".", omittingEmptySubsequences: false) {
            guard (1...63).contains(label.utf8.count), label.first != "-", label.last != "-",
                  label.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }) else { return nil }
        }
        return host.lowercased()
    }
}
