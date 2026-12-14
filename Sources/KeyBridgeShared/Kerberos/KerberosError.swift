import Darwin
import Foundation

public enum KerberosError: Error, Equatable, Sendable {
    case invalidPrincipal, invalidPassword, invalidThreshold, notConfigured, invalidKDCOverrides
    case kdcRouteMismatch(expected: [String], actual: [String])
    case auxiliaryRouteMismatch(service: String, expectedHosts: [String], actualHosts: [String])
    /// 配置不可读或存在不能安全解释的语法，实际路由未知（不同于空集合）。
    case unverifiableKDCRoute(expected: [String])
    case incorrectPassword, passwordExpired, ticketExpired, noTicket, kdcUnreachable, malformedSRV
    /// 改密一旦交给 GSS，超时或任务取消都不代表远端没有执行。禁止据此自动重试。
    case timedOut
    case busy
    case gss(major: UInt32, minor: Int32)

    /// minor 的有符号值来自 SDK 的 Kerberos/krb5.h（其模块不可在 Swift 中导入）。
    static func mapped(major: UInt32, minor: Int32) -> Self {
        switch minor {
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

    static func from(major: UInt32, detail: CFError?) -> Self {
        guard let detail else { return mapped(major: major, minor: 0) }
        let info = CFErrorCopyUserInfo(detail) as NSDictionary?
        // Apple 的 GSS CFError.code 是 major，不是 Kerberos 的 minor。
        let posix = CFEqual(CFErrorGetDomain(detail), kCFErrorDomainPOSIX)
        let minor = (info?["kGSSMinorErrorCode"] as? NSNumber)?.int32Value
            ?? (posix ? Int32(truncatingIfNeeded: CFErrorGetCode(detail)) : 0)
        return mapped(major: major, minor: minor)
    }
}

/// 对未经过 MDM 解析的 API 参数同样执行硬上限。
func networkBudget(_ seconds: TimeInterval) -> TimeInterval {
    seconds.isFinite && seconds > 0 ? min(5, seconds) : 5
}
