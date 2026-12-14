import Foundation

public enum AuditEventKind: String, Codable, CaseIterable, Sendable {
    case authentication, passwordChange, passwordSync, jitProvision, migration
    case authDBSelfHeal, offlineFallback, emergencyEscape, configReload, xpcRejected

    var logCategory: KeyBridgeLog.Category {
        switch self {
        case .authentication: .authPlugin
        case .passwordChange: .directory
        case .passwordSync: .sync
        case .jitProvision: .jit
        case .migration: .migration
        case .authDBSelfHeal: .authDB
        case .offlineFallback, .emergencyEscape: .network
        case .configReload: .config
        case .xpcRejected: .xpc
        }
    }
}

public enum AuditOutcome: String, Codable, CaseIterable, Sendable {
    case success, failure, degraded, blocked
}

/// Map local errors to these codes at the reporting boundary. Never pass error descriptions.
public enum AuditErrorCode: String, Codable, CaseIterable, Sendable {
    case invalidConfiguration, authenticationFailed, policyRejected, directoryUnavailable
    case networkUnavailable, timedOut, localAccountFailed, syncFailed, migrationFailed
    case authDBMismatch, selfHealFailed, unauthorizedCaller, rateLimited, internalFailure
    case fileVaultVerificationFailed, fileVaultRefreshFailed, keychainNotUpdated
}

/// An outbound-only model. The original metadata is not retained, even in memory by the collector.
public struct AuditEvent: Encodable, Equatable, Sendable {
    public let kind: AuditEventKind
    public let outcome: AuditOutcome
    public let errorCode: AuditErrorCode?
    public let timestamp: Date
    public let metadata: [String: String]

    public init(
        kind: AuditEventKind,
        outcome: AuditOutcome,
        errorCode: AuditErrorCode? = nil,
        timestamp: Date = Date(),
        metadata: [String: String] = [:]
    ) {
        self.kind = kind
        self.outcome = outcome
        self.errorCode = errorCode
        self.timestamp = timestamp
        self.metadata = AuditRedactor.redact(metadata)
    }
}
