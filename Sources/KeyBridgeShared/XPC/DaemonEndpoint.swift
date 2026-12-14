import Foundation
import os

/// 实现只在 M09 核发一次性授权之后调用。仅同步借用本次请求的锁页口令。
@_spi(Daemon) public protocol CredentialedFileVaultRefresher: Sendable {
    func refresh(authorization: consuming FileVaultWriteAuthorization, old: SecureBuffer, new: SecureBuffer) -> Bool
}

struct RequestRefresher: PrivilegedTokenRefresher {
    let odGUID: UUID
    let backend: any CredentialedFileVaultRefresher
    let old: SecureBuffer
    let new: SecureBuffer

    func refresh(authorization: consuming FileVaultWriteAuthorization) -> Bool {
        guard authorization.guid == odGUID else { return false }
        return backend.refresh(authorization: consume authorization, old: old, new: new)
    }
}

@_spi(Daemon) public final class DaemonEndpoint: NSObject, KeyBridgeDaemonXPC, Sendable {
    typealias Verifier = @Sendable (String, UUID, SecureBuffer, SecureBuffer) -> FileVaultStatus
    private struct Binding {
        let caller: uid_t
        let transaction: UUID
        let guid: UUID
        let expires: ContinuousClock.Instant
    }
    // 按已授权的本地短名保存最近一次 OD 提交，不保存口令；重启、超时或覆盖一律未确认。
    private let bindings = OSAllocatedUnfairLock(initialState: [String: Binding]())
    private let status: Data
    private let accounts: any LocalAccountService
    private let verifier: Verifier
    private let audit: AuditCollector
    private let aggregator: MDMHealthAggregator

    public convenience init(version: String, refresher: any CredentialedFileVaultRefresher = PrivilegedFileVaultRefresher(),
                            aggregator: MDMHealthAggregator? = nil) throws {
        try self.init(health: DaemonHealth(version: version, isRoot: geteuid() == 0),
                      accounts: OpenDirectoryLocalAccountService(), aggregator: aggregator) { name, guid, old, new in
            let backend = RequestRefresher(odGUID: guid, backend: refresher, old: old, new: new)
            return SystemFileVaultVerifier(refresher: backend).verifyAndPlan(username: name, expectedGUID: guid)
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
                                  transaction: UUID?, withReply reply: @escaping (Data?) -> Void) {
        handle(old: consume oldPassword, new: consume newPassword, reply: reply) { uid, old, new in
            try accounts.changePassword(username: username, callerUID: uid, oldPassword: old, newPassword: new) { guid in
                bindings.withLock { table in
                    let now = ContinuousClock.now
                    table = table.filter { $0.value.expires > now }
                    table[username] = nil
                    if let transaction, let guid, table.count < 1024 {
                        table[username] = Binding(caller: uid, transaction: transaction, guid: guid, expires: now + .seconds(60))
                    }
                }
            }
        }
    }

    public func syncFileVault(username: String, oldPassword: consuming Data, newPassword: consuming Data,
                              transaction: UUID, withReply reply: @escaping (Data?) -> Void) {
        handle(old: consume oldPassword, new: consume newPassword, reply: reply) { uid, old, new in
            // 与 OD 共用每目标 UID 占位，在独立请求中重新授权，并核对首次 OD 授权的 GUID。
            try accounts.withAuthorizedGUID(username: username, callerUID: uid) { current in
                let original = bindings.withLock { table -> UUID? in
                    guard let binding = table[username], binding.caller == uid, binding.transaction == transaction else { return nil }
                    table[username] = nil
                    return binding.expires > .now ? binding.guid : nil
                }
                guard let original, current == original else { throw VaultFailure(code: .fileVaultVerificationFailed) }
                switch verifier(username, original, old, new) {
                case .disabled, .membershipVerified, .refreshedAndVerified: break
                case .refreshRequired: throw VaultFailure(code: .fileVaultRefreshFailed)
                default: throw VaultFailure(code: .fileVaultVerificationFailed)
                }
            }
        }
    }

    private struct VaultFailure: Error { let code: AuditErrorCode }

    private func handle(old: consuming Data, new: consuming Data, reply: (Data?) -> Void,
                        operation: (uid_t, SecureBuffer, SecureBuffer) throws -> Void) {
        do {
            guard let uid = NSXPCConnection.current()?.effectiveUserIdentifier else { throw KeyBridgeXPCError.permissionDenied }
            let previous = try PasswordTransport(receiving: consume old).consumeBuffer()
            defer { previous.wipe() }
            let next = try PasswordTransport(receiving: consume new).consumeBuffer()
            defer { next.wipe() }
            try operation(uid, previous, next)
        } catch let partial as VaultFailure {
            audit.record(.init(kind: .passwordSync, outcome: .degraded, errorCode: partial.code))
            reply(Self.failure(.fileVaultSyncFailed)); return
        } catch {
            let code = error as? KeyBridgeXPCError ?? .serviceUnavailable
            let reason: AuditErrorCode = switch code {
            case .rateLimited: .rateLimited
            case .permissionDenied: .unauthorizedCaller
            default: .localAccountFailed
            }
            audit.record(.init(kind: .passwordSync, outcome: .failure, errorCode: reason))
            reply(Self.failure(code)); return
        }
        audit.record(.init(kind: .passwordSync, outcome: .success))
        reply(nil)
    }
}
