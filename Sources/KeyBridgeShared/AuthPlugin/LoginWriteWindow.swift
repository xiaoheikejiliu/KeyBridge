import Foundation

/// 对外传绝对截止时间，只有不接受绝对时间的接口在调用前才换算为秒。
struct LoginWriteWindow: Sendable {
    let deadline: DispatchTime
    let buffers: LoginSessionBuffers

    func check() throws { _ = try remaining() }

    func remaining() throws -> TimeInterval {
        guard !Task.isCancelled, buffers.isActive else { throw CancellationError() }
        let now = DispatchTime.now()
        guard now < deadline else { throw KerberosError.timedOut }
        return Double(deadline.uptimeNanoseconds - now.uptimeNanoseconds) / 1e9
    }
}

/// 同一后端复用全局独占写通道；每次提交只改变剩余预算，不重置通道。
struct LoginJITBackend: Sendable {
    static let sharedLane = JITWriteLane()
    let runner: any JITCommandRunner
    let directory: any JITDirectory
    let effectiveUID: @Sendable () -> uid_t
    let lane: JITWriteLane

    init(runner: any JITCommandRunner, directory: any JITDirectory,
         effectiveUID: @escaping @Sendable () -> uid_t, lane: JITWriteLane = LoginJITBackend.sharedLane) {
        self.runner = runner
        self.directory = directory
        self.effectiveUID = effectiveUID
        self.lane = lane
    }

    func provision(_ plan: JITAccountPlan, password: SecureBuffer, token: JITWriteAuthorization?,
                   window: LoginWriteWindow) async throws -> JITProvisionResult {
        let budget = try window.remaining()
        let engine = JITProvisioner(runner: runner, directory: directory, effectiveUID: effectiveUID,
                                    lane: lane, budget: budget, stepLimit: min(2, budget))
        try window.check()
        let result = await engine.provision(plan, password: password, authorization: token)
        try window.check()
        return result
    }
}

/// 登录专用写端必须在实际提交点复查窗口，不接受不支持截止时间的普通写端。
protocol LoginLocalUpdater: Sendable {
    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer,
                window: LoginWriteWindow) async throws(LocalUpdateError) -> UUID?
}

struct LoginSyncBackend: Sendable {
    let verifier: any LocalPasswordVerifier
    let updater: any LoginLocalUpdater
    let keychain: any KeychainSyncAdapter
    let fileVault: any GUIDBoundFileVaultVerifier
    let resetPolicy: KeychainResetPolicy

    func coordinator(window: LoginWriteWindow) -> CredentialSyncCoordinator {
        let adapter = WindowedSync(base: self, window: window)
        return CredentialSyncCoordinator(detector: .init(verifier: adapter), updater: adapter,
                                         keychain: adapter, fileVault: adapter, resetPolicy: resetPolicy)
    }
}

/// 在 M09 内部每个提交边界复查。超时后的 OD 回复不能触发新的写操作，
/// 也不能把已发出的请求当作未提交而重放。
private struct WindowedSync: LocalPasswordVerifier, LocalPasswordUpdater, KeychainSyncAdapter, GUIDBoundFileVaultVerifier {
    let base: LoginSyncBackend
    let window: LoginWriteWindow

    func verify(username: String, password: SecureBuffer) throws -> PasswordDrift {
        try window.buffers.register(password)
        return try window.buffers.consume([password]) {
            try window.check()
            return try base.verifier.verify(username: username, password: password)
        }
    }

    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer) async throws(LocalUpdateError) -> UUID? {
        defer {
            window.buffers.release(newPassword)
            if let oldPassword { window.buffers.release(oldPassword) }
        }
        do {
            try window.buffers.register(newPassword)
            if let oldPassword { try window.buffers.register(oldPassword) }
            try window.check()
        } catch { throw .timedOut }
        let guid = try await base.updater.update(username: username, oldPassword: oldPassword,
                                                 newPassword: newPassword, window: window)
        guard (try? window.check()) != nil else { throw .outcomeUnknown }
        return guid
    }

    func reencrypt(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws(KeychainSyncError) {
        try perform([oldPassword, newPassword]) {
            try base.keychain.reencrypt(username: username, oldPassword: oldPassword, newPassword: newPassword)
        }
    }

    func archiveAndRebuild(username: String, newPassword: SecureBuffer) throws(KeychainSyncError) {
        try perform([newPassword]) {
            try base.keychain.archiveAndRebuild(username: username, newPassword: newPassword)
        }
    }

    private func perform(_ inputs: [SecureBuffer], _ operation: () throws -> Void) throws(KeychainSyncError) {
        do {
            try window.buffers.consume(inputs) {
                try window.check()
                try operation()
            }
        } catch let error as KeychainSyncError { throw error }
          catch { throw .unavailable }
    }

    func verifyBinding(username: String, originalGUID: UUID?) -> FileVaultStatus {
        guard (try? window.check()) != nil else { return .notAttempted }
        return base.fileVault.verifyBinding(username: username, originalGUID: originalGUID)
    }

    func verifyAndPlan(username: String) -> FileVaultStatus {
        guard (try? window.check()) != nil else { return .notAttempted }
        return base.fileVault.verifyAndPlan(username: username)
    }
}
