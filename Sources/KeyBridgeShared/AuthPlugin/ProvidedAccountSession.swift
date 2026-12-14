import Foundation
import os

/// 单次、进程内的受信会话。参数由调用者主动提供，不从系统登录窗口获取凭据。
/// 不提供默认后端、提权或跨进程转交；建号仍需由可信后端独立审核并签发一次性授权。
final class ProvidedAccountSession: LoginAccountSession {
    let username: String
    private let kerberos: @Sendable (TimeInterval) throws -> any KerberosClient
    private let detector: PasswordDriftDetector
    private let sync: CredentialSyncCoordinator
    private let jit: JITProvisioner
    private let snapshot: @Sendable () throws -> JITLocalSnapshot
    private let authorize: @Sendable (JITAccountPlan) -> JITWriteAuthorization?
    private let input: SecureBuffer
    private let previous: SecureBuffer?
    private let active = OSAllocatedUnfairLock<[SecureBuffer]?>(initialState: [])

    init(username: String, input: SecureBuffer, previous: SecureBuffer?,
         kerberos: @escaping @Sendable (TimeInterval) throws -> any KerberosClient,
         detector: PasswordDriftDetector, sync: CredentialSyncCoordinator, jit: JITProvisioner,
         snapshot: @escaping @Sendable () throws -> JITLocalSnapshot,
         authorize: @escaping @Sendable (JITAccountPlan) -> JITWriteAuthorization?) {
        self.username = username
        self.input = input
        self.previous = previous
        self.kerberos = kerberos
        self.detector = detector
        self.sync = sync
        self.jit = jit
        self.snapshot = snapshot
        self.authorize = authorize
    }

    deinit { invalidate() }

    func invalidate() {
        guard let copies = active.withLock({ values in
            defer { values = nil }
            return values
        }) else { return }
        input.wipe()
        previous?.wipe()
        // 不在发布结果的线程等待第三方 verifier 的同步借用。通常副本早已被消费，
        // 只给不合作的后台调用有限的清理时间；若仍在借用，归还后擦除。
        guard !copies.isEmpty else { return }
        let cleanup = DispatchGroup()
        for copy in copies {
            DispatchQueue.global(qos: .userInitiated).async(group: cleanup) { copy.wipe() }
        }
        _ = cleanup.wait(timeout: .now() + .milliseconds(2))
    }

    /// M03 与 M09 检测器都会消耗传入值。登记独立副本，迟到的异步返回不能延长其寿命。
    private func probe() throws -> SecureBuffer {
        try Task.checkCancellation()
        return try active.withLock { values in
            guard values != nil else { throw CancellationError() }
            let copy = try input.withUnsafeBytes(SecureBuffer.init(copying:))
            values?.append(copy)
            return copy
        }
    }

    private func finishProbe(_ copy: SecureBuffer) {
        copy.wipe()
        active.withLock { values in values?.removeAll { $0 === copy } }
    }

    func authenticate(principal: String, remainingBudget: TimeInterval) async throws {
        guard remainingBudget > 0, input.validSyncInput else { throw KerberosError.invalidPassword }
        let client = try kerberos(remainingBudget)
        let copy = try probe()
        defer { finishProbe(copy) }
        try await client.acquireTGT(principal: principal, password: copy)
    }

    func detectDrift() throws -> PasswordDrift {
        let copy = try probe()
        defer { finishProbe(copy) }
        return detector.detect(username: username, newPassword: copy)
    }

    func localSnapshot() throws -> JITLocalSnapshot { try snapshot() }

    func provision(_ plan: JITAccountPlan, deadline: DispatchTime) async throws -> JITProvisionResult {
        guard plan.shortName == username.lowercased(), plan.role == .standard else { return .denied }
        let token = authorize(plan)
        try check(deadline)
        let value = try input.withUnsafeBytes(SecureBuffer.init(copying:))
        defer { value.wipe() }
        try check(deadline)
        return await jit.provision(plan, password: value, authorization: token)
    }

    func synchronize(archive: Bool, deadline: DispatchTime) async throws -> CredentialSyncResult {
        try check(deadline)
        // OD 提交后 M09 即使被取消也必须完成钥匙串步骤。移交独立副本，避免超时
        // 擦除与系统钥匙串借用互相阻塞，或把全零缓冲区交给已提交的事务。
        let next = try input.withUnsafeBytes(SecureBuffer.init(copying:))
        defer { next.wipe() }
        let old = try previous?.withUnsafeBytes(SecureBuffer.init(copying:))
        defer { old?.wipe() }
        try check(deadline)
        return await sync.synchronize(username: username, newPassword: next, oldPassword: old,
                                      forgottenKeychainPassword: archive)
    }

    private func check(_ deadline: DispatchTime) throws {
        guard !Task.isCancelled, DispatchTime.now() < deadline, active.withLock({ $0 != nil }) else {
            throw CancellationError()
        }
    }
}
