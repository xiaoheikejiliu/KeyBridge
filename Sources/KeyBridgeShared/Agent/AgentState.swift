import Foundation

public protocol NotificationDispatcher: Sendable {
    func dispatch(_ reminder: ExpiryReminder) async
}

public enum AgentAction: Sendable, CaseIterable { case login, changePassword, manualSync }
public enum AgentIcon: Sendable { case normal, warning, expired, unknown }

/// 唯一对 UI 发布的快照，不包含主体、目录属性、底层错误或凭据。
public struct AgentState: Equatable, Sendable {
    public internal(set) var config = KeyBridgeConfig()
    public internal(set) var configurationWarning = false
    public internal(set) var daemonAvailable: Bool?
    public internal(set) var ticket: TicketStatus?
    public internal(set) var passwordStatus: PasswordStatus = .unknown
    public internal(set) var lastSyncAt: Date?
    public internal(set) var lastSyncResult: AgentPasswordResult?
    public internal(set) var lastResult: AgentPasswordResult?
    public internal(set) var isBusy = false

    public var daysRemaining: Int? {
        switch passwordStatus {
        case let .valid(_, days): days
        case .expired: 0
        default: nil
        }
    }

    public var icon: AgentIcon {
        switch passwordStatus {
        case .unknown, .locked, .disabled: .unknown
        case .expired: .expired
        case .neverExpires: .normal
        case let .valid(_, days): days <= (config.passwordExpiryWarningDays.max() ?? 0) ? .warning : .normal
        }
    }
}
