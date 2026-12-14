import Foundation

/// 仅处理主动提供的单次输入；无系统上下文、默认后端或提权路径。
final class ProvidedAccountSession: LoginAccountSession {
    let username: String
    private let kerberos: @Sendable (TimeInterval) throws -> any KerberosClient
    private let detector: PasswordDriftDetector
    private let sync: LoginSyncBackend
    private let jit: LoginJITBackend
    private let snapshot: @Sendable () throws -> JITLocalSnapshot
    private let authorize: @Sendable (JITAccountPlan) -> JITWriteAuthorization?
    private let input: SecureBuffer
    private let previous: SecureBuffer?
    private let buffers = LoginSessionBuffers()

    init(username: String, input: SecureBuffer, previous: SecureBuffer?,
         kerberos: @escaping @Sendable (TimeInterval) throws -> any KerberosClient,
         detector: PasswordDriftDetector, sync: LoginSyncBackend,
         jit: LoginJITBackend,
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
        buffers.invalidate()
        input.wipe()
        previous?.wipe()
    }

    func authenticate(principal: String, remainingBudget: TimeInterval) async throws {
        guard remainingBudget > 0, input.validSyncInput else { throw KerberosError.invalidPassword }
        let client = try kerberos(remainingBudget)
        let copy = try buffers.copy(input)
        defer { buffers.release(copy) }
        try await client.acquireTGT(principal: principal, password: copy)
    }

    func detectDrift() throws -> PasswordDrift {
        let copy = try buffers.copy(input)
        return try buffers.consume([copy]) {
            detector.detect(username: username, newPassword: copy)
        }
    }

    func localSnapshot() throws -> JITLocalSnapshot { try snapshot() }

    func provision(_ plan: JITAccountPlan, deadline: DispatchTime) async throws -> JITProvisionResult {
        guard plan.shortName == username.lowercased(), plan.role == .standard else { return .denied }
        let window = LoginWriteWindow(deadline: deadline, buffers: buffers)
        try window.check()
        let token = authorize(plan)
        let value = try buffers.copy(input)
        defer { buffers.release(value) }
        return try await jit.provision(plan, password: value, token: token, window: window)
    }

    func synchronize(archive: Bool, deadline: DispatchTime) async throws -> CredentialSyncResult {
        let window = LoginWriteWindow(deadline: deadline, buffers: buffers)
        try window.check()
        let next = try buffers.copy(input)
        defer { buffers.release(next) }
        let old = try previous.map(buffers.copy)
        defer { if let old { buffers.release(old) } }
        let engine = sync.coordinator(window: window)
        try window.check()
        let outcome = await engine.synchronize(username: username, newPassword: next, oldPassword: old,
                                               forgottenKeychainPassword: archive)
        try window.check()
        return outcome
    }
}
