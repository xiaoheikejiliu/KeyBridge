import Darwin
import Foundation

public enum KerberosError: Error, Equatable, Sendable {
    case invalidPrincipal, invalidPassword, invalidThreshold, notConfigured, invalidKDCOverrides
    case kdcRouteMismatch(expected: [String], actual: [String])
    case auxiliaryRouteMismatch(service: String, expectedHosts: [String], actualHosts: [String])
    /// 配置不可读或存在不能安全解释的语法，实际路由未知（不同于空集合）。
    case unverifiableKDCRoute(expected: [String])
    case incorrectPassword, passwordExpired, ticketExpired, noTicket, kdcUnreachable, malformedSRV
    /// 域明确拒绝了新口令（长度、复杂度、历史等策略），域口令未改变。仅由改密路径产生。
    case passwordChangeRejected
    /// 改密一旦交给 GSS，超时或任务取消都不代表远端没有执行。禁止据此自动重试。
    case timedOut
    case busy
    case gss(major: UInt32, minor: Int32)

    /// minor 的有符号值来自 SDK 的 Kerberos/krb5.h（其模块不可在 Swift 中导入）。
    /// `changingPassword`：实测 AD/Samba 在改密时，旧口令错误在预认证阶段报 PREAUTH_FAILED，
    /// 而 kpasswd 以非 0 结果码拒绝新口令时 Heimdal 报 BAD_INTEGRITY。取票路径里 BAD_INTEGRITY 仍是口令错误。
    /// 例外：关闭了预认证的账号输错旧口令也会落到 BAD_INTEGRITY，界面文案因此同时提示核对当前密码。
    static func mapped(major: UInt32, minor: Int32, changingPassword: Bool = false) -> Self {
        switch minor {
        case -1765328353 where changingPassword: return .passwordChangeRejected
        case -1765328360, -1765328353: return .incorrectPassword // PREAUTH_FAILED、BAD_INTEGRITY
        case -1765328361: return .passwordExpired               // KEY_EXP
        case -1765328352: return .ticketExpired                 // TKT_EXPIRED
        case -1765328228, -1765328164, -1765328230, -1765328355,
             EHOSTUNREACH, ENETUNREACH, ECONNREFUSED: return .kdcUnreachable
        case ETIMEDOUT: return .timedOut
        case -1765328243, -1765328189, -1765328242: return .noTicket // CC_NOTFOUND、FCC_NOFILE、CC_END
        default:
            switch (major >> 16) & 0xff {
            case 7: return .noTicket              // GSS_S_NO_CRED
            case 11: return .ticketExpired        // GSS_S_CREDENTIALS_EXPIRED
            default: return .gss(major: major, minor: minor)
            }
        }
    }

    static func from(major: UInt32, detail: CFError?, changingPassword: Bool = false) -> Self {
        guard let detail else { return mapped(major: major, minor: 0, changingPassword: changingPassword) }
        let info = CFErrorCopyUserInfo(detail) as NSDictionary?
        // Apple 的 GSS CFError.code 是 major，不是 Kerberos 的 minor。
        let posix = CFEqual(CFErrorGetDomain(detail), kCFErrorDomainPOSIX)
        let minor = (info?["kGSSMinorErrorCode"] as? NSNumber)?.int32Value
            ?? (posix ? Int32(truncatingIfNeeded: CFErrorGetCode(detail)) : 0)
        return mapped(major: major, minor: minor, changingPassword: changingPassword)
    }
}

/// 对未经过 MDM 解析的 API 参数同样执行硬上限。
func networkBudget(_ seconds: TimeInterval) -> TimeInterval {
    seconds.isFinite && seconds > 0 ? min(5, seconds) : 5
}
