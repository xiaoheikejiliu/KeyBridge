import Foundation

/// 实现只在 M09 核发一次性授权之后调用。仅同步借用本次请求的锁页口令。
@_spi(Daemon) public protocol CredentialedFileVaultRefresher: Sendable {
    func refresh(authorization: consuming FileVaultWriteAuthorization, old: SecureBuffer, new: SecureBuffer) -> Bool
}

struct RequestRefresher: PrivilegedTokenRefresher {
    let odGUID: UUID?
    let backend: any CredentialedFileVaultRefresher
    let old: SecureBuffer
    let new: SecureBuffer

    func refresh(authorization: consuming FileVaultWriteAuthorization) -> Bool {
        // 不允许同名重建的账号接收原账号的口令。
        guard authorization.guid == odGUID else { return false }
        return backend.refresh(authorization: consume authorization, old: old, new: new)
    }
}

@_spi(Daemon) public final class DaemonEndpoint: NSObject, KeyBridgeDaemonXPC, Sendable {
    typealias Verifier = @Sendable (UUID?, SecureBuffer, SecureBuffer) -> any FileVaultTokenVerifier
    private let status: Data
    private let accounts: any LocalAccountService
    private let verifier: Verifier
    private let audit: AuditCollector
    private let aggregator: MDMHealthAggregator

    /// 系统刷新仍须通过 M09 的 root / 签名 / 显式写入门禁，并通过写后复核。
    public convenience init(version: String, refresher: any CredentialedFileVaultRefresher = PrivilegedFileVaultRefresher(),
                            aggregator: MDMHealthAggregator? = nil) throws {
        try self.init(health: DaemonHealth(version: version, isRoot: geteuid() == 0),
                      accounts: OpenDirectoryLocalAccountService(), aggregator: aggregator) { guid, old, new in
            SystemFileVaultVerifier(refresher: RequestRefresher(odGUID: guid, backend: refresher, old: old, new: new))
        }
    }

    init(health: DaemonHealth, accounts: any LocalAccountService, audit: AuditCollector = .shared,
         aggregator: MDMHealthAggregator? = nil, verifier: @escaping Verifier) throws {
        self.status = try JSONEncoder().encode(health)
        self.accounts = accounts
        self.verifier = verifier
        self.audit = audit
        self.aggregator = aggregator ?? MDMHealthAggregator(clientVersion: health.version)
    }

    public func ping(withReply reply: @escaping (Data) -> Void) { reply(status) }
    public func health(withReply reply: @escaping (Data) -> Void) { reply(status) }

    public func reportAgentHealth(_ payload: Data, withReply reply: @escaping (Data?) -> Void) {
        guard let report = try? AgentHealthReport.decode(payload) else {
            reply(Self.failure(.invalidHealthReport)); return
        }
        do { try aggregator.update(agent: report); reply(nil) }
        catch KeyBridgeXPCError.rateLimited { reply(Self.failure(.rateLimited)) }
        catch { reply(Self.failure(.serviceUnavailable)) }
    }

    private static func failure(_ code: KeyBridgeXPCError) -> Data {
        (try? JSONEncoder().encode(code)) ?? Data()
    }

    public func syncLocalPassword(username: String, oldPassword: consuming Data, newPassword: consuming Data,
                                  withReply reply: @escaping (Data?) -> Void) {
        do {
            try change(username: username, old: consume oldPassword, new: consume newPassword)
            audit.record(.init(kind: .passwordSync, outcome: .success))
            reply(nil)
        } catch let partial as VaultFailure {
            audit.record(.init(kind: .passwordSync, outcome: .degraded, errorCode: partial.code))
            reply(Self.failure(.fileVaultSyncFailed))
        } catch {
            let code = error as? KeyBridgeXPCError ?? .serviceUnavailable
            let reason: AuditErrorCode = switch code {
            case .rateLimited: .rateLimited
            case .permissionDenied: .unauthorizedCaller
            default: .localAccountFailed
            }
            audit.record(.init(kind: .passwordSync, outcome: .failure, errorCode: reason))
            reply(Self.failure(code))
        }
    }

    private struct VaultFailure: Error { let code: AuditErrorCode }

    private func change(username: String, old: consuming Data, new: consuming Data) throws {
        // 必须在当前 XPC 消息的同步调用栈中读取，不信任请求提供的身份。
        guard let uid = NSXPCConnection.current()?.effectiveUserIdentifier else { throw KeyBridgeXPCError.permissionDenied }
        let oldBuffer = try PasswordTransport(receiving: consume old).consumeBuffer()
        defer { oldBuffer.wipe() }
        let newBuffer = try PasswordTransport(receiving: consume new).consumeBuffer()
        defer { newBuffer.wipe() }
        // OD 会消费其输入；在任何不可逆写入前准备好刷新器专属副本。
        let previous = try oldBuffer.withUnsafeBytes(SecureBuffer.init(copying:))
        defer { previous.wipe() }
        let next = try newBuffer.withUnsafeBytes(SecureBuffer.init(copying:))
        defer { next.wipe() }
        try accounts.changePassword(username: username, callerUID: uid, oldPassword: oldBuffer, newPassword: newBuffer) { guid in
            // 保留 OD 的每 UID 占位直到写后核验结束，拒绝并发重放。
            switch verifier(guid, previous, next).verifyAndPlan(username: username) {
            case .disabled, .membershipVerified, .refreshedAndVerified: return
            case .refreshRequired: throw VaultFailure(code: .fileVaultRefreshFailed)
            default: throw VaultFailure(code: .fileVaultVerificationFailed)
            }
        }
    }
}
