import Foundation

public enum ConfigKey: String, CaseIterable, Sendable {
    case adDomain, kerberosRealm, kdcOverrides, ldapsHost, ldapsPort
    case passwordExpiryWarningDays, ticketRenewThreshold, networkTimeout, allowManualSync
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

    public init() {}

    public static func parse(_ values: [String: Any]) -> (config: Self, issues: [ConfigIssue]) {
        var config = Self()
        var issues: [ConfigIssue] = []
        func field<T>(_ key: ConfigKey, _ rule: String, _ parse: (Any) -> T?) -> T? {
            guard let raw = values[key.rawValue] else { return nil }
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
        config.allowManualSync = field(.allowManualSync, "须为布尔值") { raw in
            guard let n = raw as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return nil }
            return n.boolValue
        } ?? config.allowManualSync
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
