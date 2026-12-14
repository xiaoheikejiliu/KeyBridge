import Darwin
import Foundation
import Security

public enum KeychainResetPolicy: Sendable {
    case deny, allowArchiveAndRebuild
}

public enum KeychainSyncError: Error, Equatable {
    case wrongUserContext, unsafePath, invalidInput, unavailable, changeFailed
    case archiveFailed, rebuildFailedOriginalRestored, rebuildFailedArchiveRetained
}

/// 两种动作不能互相降级。尤其是旧口令错误不能触发归档。
public protocol KeychainSyncAdapter: Sendable {
    func reencrypt(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws(KeychainSyncError)
    func archiveAndRebuild(username: String, newPassword: SecureBuffer) throws(KeychainSyncError)
}

/// 仅在目标用户上下文操作；登录窗特权进程需注入转交用户会话的适配器。
public struct LoginKeychainAdapter: KeychainSyncAdapter {
    public init() {}

    private func login(_ username: String) throws(KeychainSyncError) -> (KeychainDirectory, String, stat) {
        guard let account = try? SyncAccount.lookup(username), account.uid == geteuid(), getuid() == account.uid else {
            throw .wrongUserContext
        }
        let directory = try KeychainDirectory.openHome(account.home, owner: account.uid)
        let parent = account.home + "/Library/Keychains"
        guard directory.matches(parent), let info = directory.file(KeychainDirectory.login) else { throw .unsafePath }
        return (directory, parent, info)
    }

    public func reencrypt(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws(KeychainSyncError) {
        defer { oldPassword.wipe(); newPassword.wipe() }
        guard oldPassword !== newPassword, oldPassword.validSyncInput, newPassword.validSyncInput else { throw .invalidInput }
        let (directory, parent, original) = try login(username)
        try Self.reencryptOpened(directory: directory, parent: parent, original: original,
                                 oldPassword: oldPassword, newPassword: newPassword)
    }

    public func archiveAndRebuild(username: String, newPassword: SecureBuffer) throws(KeychainSyncError) {
        defer { newPassword.wipe() }
        guard newPassword.validSyncInput else { throw .invalidInput }
        let (directory, parent, original) = try login(username)
        try Self.archiveAndRebuildOpened(directory: directory, parent: parent, original: original, newPassword: newPassword)
    }

    fileprivate static func reencryptOpened(directory: KeychainDirectory, parent: String, original: stat,
                                            oldPassword: SecureBuffer, newPassword: SecureBuffer,
                                            beforeCommit: @Sendable () -> Bool = { true }) throws(KeychainSyncError) {
        let path = parent + "/" + KeychainDirectory.login
        // 此符号在 Security.framework 导出但部分 SDK 不声明；缺失时明确失败，不用命令行替代。
        typealias Change = @convention(c) (SecKeychain, UInt32, UnsafeRawPointer?, UInt32, UnsafeRawPointer?) -> OSStatus
        guard let framework = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW | RTLD_LOCAL) else {
            throw .unavailable
        }
        defer { dlclose(framework) }
        guard let symbol = dlsym(framework, "SecKeychainChangePassword") else { throw .unavailable }
        let change = unsafeBitCast(symbol, to: Change.self)
        var keychain: SecKeychain?
        guard SecKeychainOpen(path, &keychain) == errSecSuccess, let keychain else { throw .unavailable }
        guard directory.matches(parent), let current = directory.file(KeychainDirectory.login),
              KeychainDirectory.same(original, current) else { throw .unsafePath }
        guard beforeCommit() else { throw .unavailable }
        let status = oldPassword.withUnsafeBytes { old in
            newPassword.withUnsafeBytes { new in
                change(keychain, UInt32(old.count), old.baseAddress, UInt32(new.count), new.baseAddress)
            }
        }
        guard status == errSecSuccess else { throw .changeFailed }
    }

    fileprivate static func archiveAndRebuildOpened(directory: KeychainDirectory, parent: String, original: stat,
                                                    newPassword: SecureBuffer,
                                                    beforeCommit: @Sendable () -> Bool = { true }) throws(KeychainSyncError) {
        let name = KeychainDirectory.login
        let path = parent + "/" + name
        guard beforeCommit() else { throw .unavailable }
        try Self.archive(path: name, moveExclusive: { directory.move($0, $1, original: original) }) {
            guard directory.matches(parent), beforeCommit() else { return false }
            var keychain: SecKeychain?
            let status = newPassword.withUnsafeBytes { bytes in
                SecKeychainCreate(path, UInt32(bytes.count), bytes.baseAddress, false, nil, &keychain)
            }
            guard status == errSecSuccess, keychain != nil, directory.matches(parent),
                  let replacement = directory.file(name) else { return false }
            return !KeychainDirectory.same(original, replacement)
        }
    }

    // 同目录独占改名，不覆盖已有备份。若创建留下了文件，也绝不删除或覆盖它。
    static func archive(path: String, moveExclusive: (String, String) -> Bool,
                        create: () -> Bool) throws(KeychainSyncError) {
        let archive = path + ".archived-" + UUID().uuidString
        guard moveExclusive(path, archive) else { throw .archiveFailed }
        guard create() else {
            if moveExclusive(archive, path) { throw .rebuildFailedOriginalRestored }
            throw .rebuildFailedArchiveRetained
        }
    }
}

/// 供 root authorizationhost 使用：在独立短寿命线程上临时切换至目标用户 (uid, gid) 后操作其登录钥匙串，
/// 完成后显式校验恢复结果并立即销毁该线程，绝不污染调用方共享线程身份，也不创建 root 属主钥匙串。
public struct PrivilegedUserKeychainAdapter: KeychainSyncAdapter {
    private let effectiveUID: @Sendable () -> uid_t
    private let switchIdentity: @Sendable (uid_t, gid_t) -> Int32
    private let restoreIdentity: @Sendable () -> Int32
    private let beforeCommit: @Sendable () -> Bool
    private let lookupAccount: @Sendable (String) -> (uid: uid_t, gid: gid_t, home: String)?
    private let executeInContext: @Sendable (String, uid_t, String, @Sendable (KeychainDirectory, String, stat) throws(KeychainSyncError) -> Void) throws(KeychainSyncError) -> Void

    // Darwin <sys/kauth.h>: KAUTH_UID_NONE / KAUTH_GID_NONE = (~0 - 100)，用于恢复线程默认凭据。
    private static let kauthUIDNone: uid_t = ~uid_t(0) - 100
    private static let kauthGIDNone: gid_t = ~gid_t(0) - 100

    public init(beforeCommit: @escaping @Sendable () -> Bool = { true }) {
        self.init(
            effectiveUID: { geteuid() },
            switchIdentity: { pthread_setugid_np($0, $1) },
            restoreIdentity: { pthread_setugid_np(Self.kauthUIDNone, Self.kauthGIDNone) },
            beforeCommit: beforeCommit,
            lookupAccount: { username in
                guard let account = try? SyncAccount.lookup(username) else { return nil }
                return (account.uid, account.gid, account.home)
            },
            executeInContext: { _, uid, home, body throws(KeychainSyncError) in
                let directory = try KeychainDirectory.openHome(home, owner: uid)
                let parent = home + "/Library/Keychains"
                guard directory.matches(parent), let info = directory.file(KeychainDirectory.login) else {
                    throw .unsafePath
                }
                try body(directory, parent, info)
            }
        )
    }

    init(effectiveUID: @escaping @Sendable () -> uid_t,
         switchIdentity: @escaping @Sendable (uid_t, gid_t) -> Int32,
         restoreIdentity: @escaping @Sendable () -> Int32,
         beforeCommit: @escaping @Sendable () -> Bool = { true },
         lookupAccount: @escaping @Sendable (String) -> (uid: uid_t, gid: gid_t, home: String)? = { username in
             guard let account = try? SyncAccount.lookup(username) else { return nil }
             return (account.uid, account.gid, account.home)
         },
         executeInContext: @escaping @Sendable (String, uid_t, String, @Sendable (KeychainDirectory, String, stat) throws(KeychainSyncError) -> Void) throws(KeychainSyncError) -> Void = { _, uid, home, body throws(KeychainSyncError) in
             let directory = try KeychainDirectory.openHome(home, owner: uid)
             let parent = home + "/Library/Keychains"
             guard directory.matches(parent), let info = directory.file(KeychainDirectory.login) else {
                 throw .unsafePath
             }
             try body(directory, parent, info)
         }) {
        self.effectiveUID = effectiveUID
        self.switchIdentity = switchIdentity
        self.restoreIdentity = restoreIdentity
        self.beforeCommit = beforeCommit
        self.lookupAccount = lookupAccount
        self.executeInContext = executeInContext
    }

    public func reencrypt(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws(KeychainSyncError) {
        defer { oldPassword.wipe(); newPassword.wipe() }
        guard oldPassword !== newPassword, oldPassword.validSyncInput, newPassword.validSyncInput else { throw .invalidInput }
        let check = beforeCommit
        try withTargetUser(username) { (directory, parent, original) throws(KeychainSyncError) in
            try LoginKeychainAdapter.reencryptOpened(directory: directory, parent: parent, original: original,
                                                     oldPassword: oldPassword, newPassword: newPassword,
                                                     beforeCommit: check)
        }
    }

    public func archiveAndRebuild(username: String, newPassword: SecureBuffer) throws(KeychainSyncError) {
        defer { newPassword.wipe() }
        guard newPassword.validSyncInput else { throw .invalidInput }
        let check = beforeCommit
        try withTargetUser(username) { (directory, parent, original) throws(KeychainSyncError) in
            try LoginKeychainAdapter.archiveAndRebuildOpened(directory: directory, parent: parent, original: original,
                                                             newPassword: newPassword, beforeCommit: check)
        }
    }

    private final class ThreadJob: @unchecked Sendable {
        let run: () -> Result<Void, KeychainSyncError>
        var result: Result<Void, KeychainSyncError> = .failure(.unavailable)
        init(_ run: @escaping () -> Result<Void, KeychainSyncError>) { self.run = run }
    }

    private func withTargetUser(_ username: String,
                                body: @escaping @Sendable (KeychainDirectory, String, stat) throws(KeychainSyncError) -> Void) throws(KeychainSyncError) {
        guard beforeCommit() else { throw .unavailable }
        guard effectiveUID() == 0, let account = lookupAccount(username), account.uid >= 501, account.gid > 0 else {
            throw .wrongUserContext
        }
        // 在独立一次性 POSIX 线程中切换凭据并退出销毁，彻底避免污染 authorizationhost 共享线程池。
        let job = ThreadJob { [effectiveUID, switchIdentity, restoreIdentity, beforeCommit, executeInContext] in
            guard beforeCommit() else { return .failure(.unavailable) }
            guard switchIdentity(account.uid, account.gid) == 0 else { return .failure(.wrongUserContext) }
            let outcome: Result<Void, KeychainSyncError>
            do {
                guard beforeCommit() else { throw KeychainSyncError.unavailable }
                try executeInContext(username, account.uid, account.home, body)
                outcome = .success(())
            } catch let error as KeychainSyncError {
                outcome = .failure(error)
            } catch {
                outcome = .failure(.unavailable)
            }
            let restored = restoreIdentity() == 0 && effectiveUID() == 0
            if !restored {
                KeyBridgeLog.record(.failed, category: .sync)
                return .failure(.wrongUserContext)
            }
            return outcome
        }
        let opaque = Unmanaged.passRetained(job).toOpaque()
        var thread: pthread_t?
        let created = pthread_create(&thread, nil, { raw in
            let box = Unmanaged<ThreadJob>.fromOpaque(raw).takeRetainedValue()
            box.result = box.run()
            return nil
        }, opaque)
        guard created == 0, let thread else {
            Unmanaged<ThreadJob>.fromOpaque(opaque).release()
            throw .unavailable
        }
        guard pthread_join(thread, nil) == 0 else { throw .unavailable }
        switch job.result {
        case .success: return
        case .failure(let error): throw error
        }
    }
}
