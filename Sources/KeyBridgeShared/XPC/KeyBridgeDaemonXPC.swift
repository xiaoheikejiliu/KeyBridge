import Foundation

/// ping 和 health 返回 DaemonHealth 的 JSON；改密仅在成功时返回 nil，
/// 失败返回 KeyBridgeXPCError 的 JSON，绝不跨进程转发系统 NSError。
@objc public protocol KeyBridgeDaemonXPC {
    func ping(withReply reply: @escaping (Data) -> Void)
    func health(withReply reply: @escaping (Data) -> Void)
    func reportAgentHealth(_ payload: Data, withReply reply: @escaping (Data?) -> Void)
    func syncLocalPassword(username: String, oldPassword: Data, newPassword: Data, transaction: UUID?,
                           withReply reply: @escaping (Data?) -> Void)
    func syncFileVault(username: String, oldPassword: Data, newPassword: Data, transaction: UUID,
                       withReply reply: @escaping (Data?) -> Void)
}

public struct DaemonHealth: Codable, Equatable, Sendable {
    public let version: String
    // v2 将 FileVault 从 OD 写入拆出；混用旧端时须在发送口令之前拒绝。
    public static let currentProtocolVersion = 2
    public let protocolVersion: Int
    public let isRoot: Bool

    public init(version: String, protocolVersion: Int = DaemonHealth.currentProtocolVersion, isRoot: Bool) {
        self.version = version
        self.protocolVersion = protocolVersion
        self.isRoot = isRoot
    }
}

public enum KeyBridgeXPCError: String, Error, Codable, CaseIterable, Sendable {
    case invalidRequirement, disconnected, timedOut, invalidReply
    case invalidUsername, invalidPassword, accountNotAllowed, permissionDenied
    case rateLimited, passwordChangeFailed, serviceUnavailable, invalidHealthReport
    /// OD 已改密，FileVault 成员身份未确认；不得据此重放改密。
    case fileVaultSyncFailed
}
