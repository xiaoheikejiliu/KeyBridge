import Foundation

/// ping 和 health 返回 DaemonHealth 的 JSON；改密仅在成功时返回 nil，
/// 失败返回 KeyBridgeXPCError 的 JSON，绝不跨进程转发系统 NSError。
@objc public protocol KeyBridgeDaemonXPC {
    func ping(withReply reply: @escaping (Data) -> Void)
    func health(withReply reply: @escaping (Data) -> Void)
    func syncLocalPassword(username: String, oldPassword: Data, newPassword: Data,
                           withReply reply: @escaping (Data?) -> Void)
}

public struct DaemonHealth: Codable, Equatable, Sendable {
    public let version: String
    public let protocolVersion: Int
    public let isRoot: Bool

    public init(version: String, protocolVersion: Int = 1, isRoot: Bool) {
        self.version = version
        self.protocolVersion = protocolVersion
        self.isRoot = isRoot
    }
}

public enum KeyBridgeXPCError: String, Error, Codable, CaseIterable, Sendable {
    case invalidRequirement, disconnected, timedOut, invalidReply
    case invalidUsername, invalidPassword, accountNotAllowed, permissionDenied
    case rateLimited, passwordChangeFailed, serviceUnavailable
}
