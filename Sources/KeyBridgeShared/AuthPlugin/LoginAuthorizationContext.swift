import Foundation

public enum LoginMechanism: String, Sendable {
    case login, apply

    public var policyName: String {
        "KeyBridgeAuth:" + rawValue + (self == .apply ? ",privileged" : "")
    }
}

/// allow 只结束本机制，不能替代后续的系统本地认证。
public enum LoginResult: Sendable, Equatable {
    case allow, deny, userCanceled
}

/// 单次调用的非阻塞接口。只传递已验证身份标记，不转交口令或读取系统授权上下文。
public protocol LoginAuthorizationContext: Sendable {
    var username: String? { get }
    func forwardVerifiedIdentity() throws
    func setResult(_ result: LoginResult)
}

public enum OldPasswordChoice: Sendable {
    case confirmed, archiveAndRebuild, cancelled
}

/// 只返回交互决定。不能把取消、输错旧口令或超时解释为同意重建。
public protocol OldPasswordPrompting: Sendable {
    func choose(allowArchive: Bool, deadline: DispatchTime) async throws -> OldPasswordChoice
}

/// 由持有凭证的受信会话实现。编排器不接触原文、不持有系统授权句柄。
/// 每次调用绑定一个身份，异步操作须响应取消，提交写入前必须复核 deadline。
public protocol LoginAccountSession: Sendable {
    var username: String { get }
    func authenticate(principal: String, remainingBudget: TimeInterval) async throws
    func detectDrift() throws -> PasswordDrift
    func localSnapshot() throws -> JITLocalSnapshot
    func provision(_ plan: JITAccountPlan, deadline: DispatchTime) async throws -> JITProvisionResult
    func synchronize(archive: Bool, deadline: DispatchTime) async throws -> CredentialSyncResult
    /// 取消/超时时可能与尚未返回的操作并发；必须撤销借用资格且不能等候后台 I/O。
    func invalidate()
}
