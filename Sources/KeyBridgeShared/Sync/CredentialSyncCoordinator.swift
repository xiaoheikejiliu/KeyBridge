import Foundation

/// 改密后的核验必须以提交记录为基准，不能使用按用户名自举身份的单阶段入口。
public protocol GUIDBoundFileVaultVerifier: FileVaultTokenVerifier {
    func verifyBinding(username: String, originalGUID: UUID?) -> FileVaultStatus
}

extension SystemFileVaultVerifier: GUIDBoundFileVaultVerifier {
    public func verifyBinding(username: String, originalGUID: UUID?) -> FileVaultStatus {
        verifyAndPlan(username: username, expectedGUID: originalGUID)
    }
}

public enum CredentialSyncMode: Sendable {
    case normal, repairKeychainAndFileVault, repairFileVaultOnly
}

public enum ODStatus: Sendable, Equatable {
    case notAttempted, inSync, localAccountMissing, indeterminate, oldPasswordRequired
    case busy, cancelled, invalidInput, bufferUnavailable, rejected, updated, repairRequiresInSync
    /// 只允许后续独立核对，不得据此重放写请求。
    case outcomeUnknown(LocalUpdateError)
}

public enum KeychainStatus: Sendable, Equatable {
    case notAttempted, resetDenied, reencrypted, archivedAndRebuilt, failed(KeychainSyncError)
}

public enum PrebootConsistencyNote: Sendable, Equatable {
    case notChecked, fileVaultDisabled
    /// SecureToken 和 APFS 身份一致，不等于验证过 EFI 解锁口令。
    case membershipOnly
    /// 冷启动可能仍需上次成功同步的旧口令；预启动阶段不能联系 AD。
    case lastSyncedPasswordMayBeRequired
}

public struct CredentialSyncResult: Sendable, Equatable {
    public let odStatus: ODStatus
    public let keychainStatus: KeychainStatus
    public let fileVaultStatus: FileVaultStatus

    public var prebootConsistencyNote: PrebootConsistencyNote {
        switch fileVaultStatus {
        case .disabled: return .fileVaultDisabled
        case .membershipVerified, .refreshedAndVerified: return .membershipOnly
        default:
            switch odStatus {
            case .inSync where keychainStatus != .notAttempted || fileVaultStatus != .notAttempted:
                return .lastSyncedPasswordMayBeRequired
            case .updated, .outcomeUnknown: return .lastSyncedPasswordMayBeRequired
            default: return .notChecked
            }
        }
    }

    public var shouldPromptOnNextColdBoot: Bool {
        prebootConsistencyNote == .lastSyncedPasswordMayBeRequired || prebootConsistencyNote == .membershipOnly
    }

    fileprivate init(_ od: ODStatus, _ keychain: KeychainStatus = .notAttempted, _ vault: FileVaultStatus = .notAttempted) {
        odStatus = od
        keychainStatus = keychain
        fileVaultStatus = vault
    }

    fileprivate var event: KeyBridgeLog.Event {
        switch odStatus {
        case .inSync where keychainStatus == .notAttempted && fileVaultStatus == .notAttempted: return .succeeded
        case .outcomeUnknown(.timedOut): return .timedOut
        case .updated, .inSync:
            switch fileVaultStatus {
            case .disabled, .membershipVerified, .refreshedAndVerified: return .updated
            default: return .failed
            }
        default: return .failed
        }
    }
}

/// 一个实例由同一客户端复用。跨 await 显式保留账号占位，拒绝并发重入而不是排队重放。
public actor CredentialSyncCoordinator {
    private let detector: PasswordDriftDetector
    private let updater: any LocalPasswordUpdater
    private let keychain: any KeychainSyncAdapter
    private let fileVault: any FileVaultTokenVerifier
    private let resetPolicy: KeychainResetPolicy
    private var active = Set<String>()

    public init(detector: PasswordDriftDetector = PasswordDriftDetector(),
                updater: any LocalPasswordUpdater = DaemonClient(),
                keychain: any KeychainSyncAdapter = LoginKeychainAdapter(),
                fileVault: any FileVaultTokenVerifier = SystemFileVaultVerifier(),
                resetPolicy: KeychainResetPolicy = .deny) {
        self.detector = detector
        self.updater = updater
        self.keychain = keychain
        self.fileVault = fileVault
        self.resetPolicy = resetPolicy
    }

    /// 仅在 AD 验证通过后调用；消耗所有输入。nil 表示待询问旧口令，不等于用户同意归档。
    /// forgottenKeychainPassword 需用户明确选择，并受独立策略约束；这不授予 OD 重置权。
    /// 显式续补仅在新口令已通过本地验证时继续，绝不提交 OD 写入，且必须携带原 OD 改密记录的 expectedGUID。
    public func synchronize(username: String, newPassword: SecureBuffer, oldPassword: SecureBuffer? = nil,
                            forgottenKeychainPassword: Bool = false, mode: CredentialSyncMode = .normal,
                            expectedGUID: UUID? = nil) async -> CredentialSyncResult {
        defer { newPassword.wipe(); oldPassword?.wipe() }
        KeyBridgeLog.record(.started, category: .sync)
        let result = await perform(username: username, new: newPassword, old: oldPassword,
                                   reset: forgottenKeychainPassword, mode: mode, expectedGUID: expectedGUID)
        KeyBridgeLog.record(result.event, category: .sync)
        return result
    }

    private func perform(username: String, new: SecureBuffer, old: SecureBuffer?, reset: Bool,
                         mode: CredentialSyncMode, expectedGUID: UUID?) async -> CredentialSyncResult {
        guard !Task.isCancelled else { return .init(.cancelled) }
        guard new !== old, new.validSyncInput, old?.validSyncInput != false else { return .init(.invalidInput) }
        guard active.insert(username).inserted else { return .init(.busy) }
        defer { active.remove(username) }
        guard let probe = try? new.syncCopy() else { return .init(.bufferUnavailable) }
        switch detector.detect(username: username, newPassword: probe) {
        case .inSync:
            switch mode {
            case .normal: return .init(.inSync)
            case .repairFileVaultOnly:
                new.wipe(); old?.wipe()
                guard !Task.isCancelled else { return .init(.cancelled) }
                return .init(.inSync, .notAttempted, verifyFileVault(username: username, originalGUID: expectedGUID))
            case .repairKeychainAndFileVault: break
            }
        case .localAccountMissing: return .init(.localAccountMissing) // M08 JIT
        case .indeterminate: return .init(.indeterminate)
        case .drifted:
            guard mode == .normal else { return .init(.repairRequiresInSync) }
        }
        // 在任何不可逆写入前处理策略拒绝和等待用户输入的分支。
        if reset && resetPolicy == .deny { return .init(.notAttempted, .resetDenied) }
        guard old != nil || reset else { return .init(.oldPasswordRequired) }
        guard !Task.isCancelled else { return .init(.cancelled) }
        let od: ODStatus
        let originalGUID: UUID?
        if mode == .normal {
            (od, originalGUID) = await updateOnce(username: username, new: new, old: old)
            guard od == .updated else { return .init(od) }
        } else {
            od = .inSync
            originalGUID = expectedGUID
        }

        // OD 已提交，不能反向改密。即使任务在成功回复后被取消，也先完成钥匙串步骤。
        let status: KeychainStatus
        do {
            defer { new.wipe(); old?.wipe() }
            if reset {
                old?.wipe()
                try keychain.archiveAndRebuild(username: username, newPassword: new)
                status = .archivedAndRebuilt
            } else if let old {
                try keychain.reencrypt(username: username, oldPassword: old, newPassword: new)
                status = .reencrypted
            } else { return .init(od, .failed(.invalidInput)) }
        } catch { return .init(od, .failed(error)) }
        return .init(od, status, verifyFileVault(username: username, originalGUID: originalGUID))
    }

    private func verifyFileVault(username: String, originalGUID: UUID?) -> FileVaultStatus {
        guard let verifier = fileVault as? any GUIDBoundFileVaultVerifier else {
            return .identityUnknown
        }
        let vault = verifier.verifyBinding(username: username, originalGUID: originalGUID)
        if originalGUID == nil && (vault == .membershipVerified || vault == .refreshedAndVerified) {
            return .identityUnknown
        }
        return vault
    }

    private func updateOnce(username: String, new: SecureBuffer, old: SecureBuffer?) async -> (ODStatus, UUID?) {
        // XPC 会消耗两份口令；适配器即便抛错或没有履行清零契约，也不能泄漏副本。
        do {
            let next = try new.syncCopy()
            defer { next.wipe() }
            let previous = try old?.syncCopy()
            defer { previous?.wipe() }
            do {
                let guid = try await updater.update(username: username, oldPassword: previous, newPassword: next)
                return (.updated, guid)
            } catch {
                switch error {
                case .oldPasswordRequired: return (.oldPasswordRequired, nil)
                case .rejected: return (.rejected, nil)
                case .timedOut, .disconnected, .outcomeUnknown: return (.outcomeUnknown(error), nil)
                }
            }
        } catch { return (.bufferUnavailable, nil) }
    }
}

extension SecureBuffer {
    var validSyncInput: Bool {
        withUnsafeBytes { bytes in
            !bytes.contains(0) && !transcode(bytes.makeIterator(), from: UTF8.self, to: UTF16.self,
                                             stoppingOnError: true, into: { _ in })
        }
    }

    fileprivate func syncCopy() throws -> SecureBuffer {
        try withUnsafeBytes { try SecureBuffer(copying: $0) }
    }
}
