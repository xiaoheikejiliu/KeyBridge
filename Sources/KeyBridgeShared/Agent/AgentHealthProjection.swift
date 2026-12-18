import Foundation

extension AgentState {
    func healthReport(network: MDMHealthSnapshot.NetworkMode) throws -> AgentHealthReport {
        let kerberos: MDMHealthSnapshot.KerberosStatus = switch ticket {
        case .valid: .healthy
        case .missing: .unavailable
        case .expired: .expired
        case nil: .unknown
        }
        let outcome: AuditOutcome?, code: AuditErrorCode?
        switch lastSyncResult {
        case nil: (outcome, code) = (nil, nil)
        case .synced(true), .loggedIn: (outcome, code) = (.success, nil)
        case .keychainNotUpdated: (outcome, code) = (.degraded, .keychainNotUpdated)
        case .synced(false), .localSyncUnconfirmed, .indeterminate: (outcome, code) = (.degraded, .syncFailed)
        case .cancelled, .invalidInput, .manualSyncDisabled: (outcome, code) = (.blocked, .policyRejected)
        case .authenticationFailed, .incorrectOldPassword: (outcome, code) = (.failure, .authenticationFailed)
        case .newPasswordRejected: (outcome, code) = (.blocked, .policyRejected)
        case .unavailable, .changeFailed, .confirmedOldPassword: (outcome, code) = (.failure, .syncFailed)
        }
        // 目录的异常远期值不应阻止其他设备指标上报。
        let days = daysRemaining.flatMap { AgentHealthReport.validDays.contains($0) ? $0 : nil }
        return try AgentHealthReport(kerberosStatus: kerberos, passwordDaysRemaining: days,
                                     lastSyncAt: lastSyncAt, lastSyncOutcome: outcome,
                                     networkMode: network, recentErrorCode: code)
    }
}
