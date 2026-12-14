import Foundation

/// Agent 只能上报这些设备指标；版本、AuthDB 和发布时间由 Daemon 决定。
public struct AgentHealthReport: Codable, Equatable, Sendable {
    public static let maximumBytes = 4096
    static let validDays = -3650...3650
    private static let allowedErrors: Set<AuditErrorCode> = [
        .networkUnavailable, .timedOut, .directoryUnavailable, .authenticationFailed, .syncFailed,
        .localAccountFailed, .invalidConfiguration, .keychainNotUpdated, .internalFailure, .policyRejected
    ]

    public let kerberosStatus: MDMHealthSnapshot.KerberosStatus
    public let passwordDaysRemaining: Int?
    public let lastSyncAt: Date?
    public let lastSyncOutcome: AuditOutcome?
    public let networkMode: MDMHealthSnapshot.NetworkMode
    public let recentErrorCode: AuditErrorCode?

    public init(kerberosStatus: MDMHealthSnapshot.KerberosStatus, passwordDaysRemaining: Int? = nil,
                lastSyncAt: Date? = nil, lastSyncOutcome: AuditOutcome? = nil,
                networkMode: MDMHealthSnapshot.NetworkMode, recentErrorCode: AuditErrorCode? = nil) throws {
        if let passwordDaysRemaining, !Self.validDays.contains(passwordDaysRemaining) {
            throw MDMHealthSnapshotError.invalidSnapshot
        }
        if let recentErrorCode, !Self.allowedErrors.contains(recentErrorCode) {
            throw MDMHealthSnapshotError.invalidSnapshot
        }
        self.kerberosStatus = kerberosStatus
        self.passwordDaysRemaining = passwordDaysRemaining
        self.lastSyncAt = try lastSyncAt.map(MDMHealthSnapshot.wholeSecond)
        self.lastSyncOutcome = lastSyncOutcome
        self.networkMode = networkMode
        self.recentErrorCode = recentErrorCode
    }

    // 用动态键检查未知字段；仅使用 CodingKeys 解码会静默忽略这些字段。
    private struct Field: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { nil }
    }

    public init(from decoder: any Decoder) throws {
        do {
            let keys = try decoder.container(keyedBy: Field.self).allKeys
            guard keys.allSatisfy({ CodingKeys(stringValue: $0.stringValue) != nil }) else {
                throw MDMHealthSnapshotError.invalidSnapshot
            }
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            try self.init(kerberosStatus: fields.decode(MDMHealthSnapshot.KerberosStatus.self, forKey: .kerberosStatus),
                          passwordDaysRemaining: fields.decodeIfPresent(Int.self, forKey: .passwordDaysRemaining),
                          lastSyncAt: fields.decodeIfPresent(Date.self, forKey: .lastSyncAt),
                          lastSyncOutcome: fields.decodeIfPresent(AuditOutcome.self, forKey: .lastSyncOutcome),
                          networkMode: fields.decode(MDMHealthSnapshot.NetworkMode.self, forKey: .networkMode),
                          recentErrorCode: fields.decodeIfPresent(AuditErrorCode.self, forKey: .recentErrorCode))
        } catch { throw MDMHealthSnapshotError.invalidSnapshot }
    }

    /// XPC 使用 JSONEncoder 默认的数值日期，不接受命令输出、日期文本等任意字符串。
    public func encoded() throws -> Data {
        let data = try JSONEncoder().encode(self)
        guard data.count <= Self.maximumBytes else { throw MDMHealthSnapshotError.invalidSnapshot }
        return data
    }

    public static func decode(_ data: Data) throws -> Self {
        guard data.count <= maximumBytes, let report = try? JSONDecoder().decode(Self.self, from: data) else {
            throw MDMHealthSnapshotError.invalidSnapshot
        }
        return report
    }
}
