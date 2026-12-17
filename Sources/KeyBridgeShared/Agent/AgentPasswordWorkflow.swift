import Foundation

public protocol AgentDaemonService: Sendable {
    func health() async throws -> DaemonHealth
    func reportAgentHealth(_ report: AgentHealthReport) async throws
    func syncLocalPassword(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) async throws
    func syncLocalPassword(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer, transaction: UUID) async throws
    func syncFileVault(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer, transaction: UUID) async throws
}

public extension AgentDaemonService {
    func reportAgentHealth(_ report: AgentHealthReport) async throws {}
    func syncLocalPassword(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer, transaction: UUID) async throws {
        try await syncLocalPassword(username: username, oldPassword: oldPassword, newPassword: newPassword)
    }
    func syncFileVault(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer, transaction: UUID) async throws {}
}

extension DaemonClient: AgentDaemonService {}

/// 不携带账号、口令或系统错误文本。区分远端结果未知、本地未确认和钥匙串未完成。
public enum AgentPasswordResult: Equatable, Sendable {
    case loggedIn, cancelled, invalidInput, unavailable, manualSyncDisabled
    /// 本地账号与钥匙串均已更新。FileVault 未确认只需核实最后一步，勿重放本地改密。
    case synced(fileVaultConfirmed: Bool)
    public static var synced: Self { .synced(fileVaultConfirmed: true) }
    case authenticationFailed, changeFailed, confirmedOldPassword
    /// 域改密被明确拒绝，域口令未变：当前口令不正确，或新口令不符合域策略。
    case incorrectOldPassword, newPasswordRejected
    case indeterminate(PasswordChangeResolution.Reason)
    case localSyncUnconfirmed(domainChanged: Bool)
    case keychainNotUpdated
}

public struct AgentPasswordWorkflow: Sendable {
    private let config: KeyBridgeConfig
    private let kerberos: any KerberosClient
    private let daemon: any AgentDaemonService
    private let keychain: any LoginKeychainService
    private let localUsername: String
    private let beforeWrite: @MainActor @Sendable () throws -> Void

    public init(config: KeyBridgeConfig, kerberos: any KerberosClient, daemon: any AgentDaemonService,
                keychain: any LoginKeychainService, localUsername: String = NSUserName(),
                beforeWrite: @escaping @MainActor @Sendable () throws -> Void = {}) {
        self.beforeWrite = beforeWrite
        self.config = config
        self.kerberos = kerberos
        self.daemon = daemon
        self.keychain = keychain
        self.localUsername = localUsername
    }

    public func login(principal: String, password: SecureBuffer) async -> AgentPasswordResult {
        defer { password.wipe() }
        do {
            try Task.checkCancellation()
            try await kerberos.acquireTGT(principal: principal, password: password)
            return .loggedIn
        } catch is CancellationError { return .cancelled }
          catch { return .authenticationFailed }
    }

    /// 自助改密假设原域口令和原本地口令一致。对账器与 XPC 各消费自己的副本，
    /// 原件仅保留至最后一次同步，任何分支均不重新提交域改密。
    public func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async -> AgentPasswordResult {
        defer { old.wipe(); new.wipe() }
        guard old !== new else { return .invalidInput }
        let reconciler = PasswordChangeReconciler(client: kerberos, timeout: config.networkTimeout)
        do {
            let resolution = try await withCopies(old, new) { previous, next in
                // 保守地在移交改密请求前标记：此后取消不能视作回滚。
                try await beforeWrite()
                return try await reconciler.changeAndReconcile(principal: principal, old: previous, new: next)
            }
            guard resolution.allowsLocalSync else {
                if case let .indeterminate(reason) = resolution { return .indeterminate(reason) }
                return .confirmedOldPassword
            }
        } catch is CancellationError { return .cancelled }
          catch KerberosError.incorrectPassword { return .incorrectOldPassword }
          catch KerberosError.passwordChangeRejected { return .newPasswordRejected }
          catch { return .changeFailed }
        return await sync(old, new, domainChanged: true)
    }

    /// 不允许以提交时的静态快照代替写入前的实时授权。
    public func manualSync(principal: String, oldLocal: SecureBuffer, newDomain: SecureBuffer,
                           recheckPolicy: @Sendable () async -> Bool) async -> AgentPasswordResult {
        defer { oldLocal.wipe(); newDomain.wipe() }
        guard config.allowManualSync else { return .manualSyncDisabled }
        guard oldLocal !== newDomain else { return .invalidInput }
        do {
            let probe = try newDomain.withUnsafeBytes(SecureBuffer.init(copying:))
            defer { probe.wipe() }
            let result = await login(principal: principal, password: probe)
            guard result == .loggedIn else { return result }
        } catch { return .unavailable }
        guard await recheckPolicy() else { return .manualSyncDisabled }
        guard !Task.isCancelled else { return .cancelled }
        return await sync(oldLocal, newDomain, domainChanged: false)
    }

    private func sync(_ old: SecureBuffer, _ new: SecureBuffer, domainChanged: Bool) async -> AgentPasswordResult {
        let transaction = UUID()
        do {
            try await withCopies(old, new) { previous, next in
                try await beforeWrite()
                try Task.checkCancellation()
                try await daemon.syncLocalPassword(username: localUsername, oldPassword: previous, newPassword: next, transaction: transaction)
            }
        } catch {
            // 断连或取消也可能发生在 OD 写入之后，不声称已回滚。
            return .localSyncUnconfirmed(domainChanged: domainChanged)
        }
        do {
            try await withCopies(old, new) { try await keychain.changePassword(old: $0, new: $1) }
        } catch { return .keychainNotUpdated }
        do {
            try await daemon.syncFileVault(username: localUsername, oldPassword: old, newPassword: new, transaction: transaction)
            return .synced
        } catch { return .synced(fileVaultConfirmed: false) }
    }

    private func withCopies<T>(_ old: SecureBuffer, _ new: SecureBuffer,
                               perform: (SecureBuffer, SecureBuffer) async throws -> T) async throws -> T {
        try Task.checkCancellation()
        let previous = try old.withUnsafeBytes(SecureBuffer.init(copying:))
        defer { previous.wipe() }
        let next = try new.withUnsafeBytes(SecureBuffer.init(copying:))
        defer { next.wipe() }
        try Task.checkCancellation()
        return try await perform(previous, next)
    }
}
