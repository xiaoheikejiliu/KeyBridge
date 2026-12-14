import Foundation

/// 时间字段保留原始 FILETIME，以区分属性缺失和 AD 特殊值。
public struct ADPasswordAttributes: Equatable, Sendable {
    public let userAccountControl: UInt32
    public let computedAccountControl: UInt32?
    public let lockoutTime: Int64?
    public let pwdLastSet: Int64?
    public let passwordExpiryTime: Int64?
    /// M08 预留：仅记录服务器实际返回的直接组，不用于授权或日志。
    public let memberOf: [String]

    public init(userAccountControl: UInt32, computedAccountControl: UInt32? = nil,
                lockoutTime: Int64? = nil, pwdLastSet: Int64? = nil,
                passwordExpiryTime: Int64? = nil, memberOf: [String] = []) {
        self.userAccountControl = userAccountControl
        self.computedAccountControl = computedAccountControl
        self.lockoutTime = lockoutTime
        self.pwdLastSet = pwdLastSet
        self.passwordExpiryTime = passwordExpiryTime
        self.memberOf = memberOf
    }
}

public enum PasswordStatus: Equatable, Sendable {
    case unknown, disabled, locked, expired, neverExpires
    case valid(expiresAt: Date, daysRemaining: Int)
}

public enum PasswordPolicyEvaluator {
    private static let disabled: UInt32 = 0x0002
    private static let lockout: UInt32 = 0x0010
    private static let dontExpirePassword: UInt32 = 0x10000
    private static let passwordExpired: UInt32 = 0x800000

    public static func evaluate(_ attributes: ADPasswordAttributes, now: Date) -> PasswordStatus {
        let flags = attributes.userAccountControl | (attributes.computedAccountControl ?? 0)
        if flags & disabled != 0 { return .disabled }
        // 自动解锁后 lockoutTime 仍可能非零，优先使用域控的动态标志。
        if flags & lockout != 0 || (attributes.computedAccountControl == nil && (attributes.lockoutTime ?? 0) > 0) {
            return .locked
        }
        // pwdLastSet=0 明确要求改密。仅有计算到期值为零时，不能推断为永不过期。
        if flags & passwordExpired != 0 || attributes.pwdLastSet == 0 { return .expired }
        if attributes.passwordExpiryTime == 0 { return .unknown }
        if flags & dontExpirePassword != 0 { return .neverExpires }
        guard let raw = attributes.passwordExpiryTime else { return .unknown }
        if ADTime.isNeverExpires(raw) { return .neverExpires }
        guard let expiry = ADTime.date(from: raw) else { return .unknown }
        let remaining = expiry.timeIntervalSince(now)
        guard remaining.isFinite else { return .unknown }
        guard remaining > 0 else { return .expired }
        // 尚有不足 24 小时时显示 1 天，不提前宣告过期。
        guard let days = Int(exactly: ceil(remaining / 86_400)) else { return .unknown }
        return .valid(expiresAt: expiry, daysRemaining: days)
    }
}
