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

    static func reencryptOpened(directory: KeychainDirectory, parent: String, original: stat,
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

    static func archiveAndRebuildOpened(directory: KeychainDirectory, parent: String, original: stat,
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

/// 供 root authorizationhost 使用：把改口令交给独立的工作进程（见 `KeychainWorker`）。
/// 不能在本进程里切线程身份去做：securityd 按进程的审计会话选 AKS 钥匙包，登录窗口的会话不属于目标用户。
public struct PrivilegedUserKeychainAdapter: KeychainSyncAdapter {
    private let effectiveUID: @Sendable () -> uid_t
    private let beforeCommit: @Sendable () -> Bool
    private let runWorker: @Sendable (SecureBuffer) -> Int32?

    public init(beforeCommit: @escaping @Sendable () -> Bool = { true }) {
        let worker = KeychainWorkerCommandRunner.installed
        self.init(effectiveUID: { geteuid() }, beforeCommit: beforeCommit, runWorker: { worker.run(input: $0) })
    }

    init(effectiveUID: @escaping @Sendable () -> uid_t,
         beforeCommit: @escaping @Sendable () -> Bool = { true },
         runWorker: @escaping @Sendable (SecureBuffer) -> Int32?) {
        self.effectiveUID = effectiveUID
        self.beforeCommit = beforeCommit
        self.runWorker = runWorker
    }

    public func reencrypt(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws(KeychainSyncError) {
        defer { oldPassword.wipe(); newPassword.wipe() }
        guard oldPassword !== newPassword, oldPassword.validSyncInput, newPassword.validSyncInput else { throw .invalidInput }
        try perform(.reencrypt, username: username, oldPassword: oldPassword, newPassword: newPassword)
    }

    public func archiveAndRebuild(username: String, newPassword: SecureBuffer) throws(KeychainSyncError) {
        defer { newPassword.wipe() }
        guard newPassword.validSyncInput else { throw .invalidInput }
        try perform(.archive, username: username, oldPassword: nil, newPassword: newPassword)
    }

    private func perform(_ action: KeychainWorker.Action, username: String, oldPassword: SecureBuffer?,
                         newPassword: SecureBuffer) throws(KeychainSyncError) {
        guard beforeCommit() else { throw .unavailable }
        guard effectiveUID() == 0 else { throw .wrongUserContext }
        let request = try KeychainWorker.encode(action: action, username: username,
                                                oldPassword: oldPassword, newPassword: newPassword)
        defer { request.wipe() }
        guard beforeCommit() else { throw .unavailable }
        if let error = KeychainWorker.outcome(runWorker(request)) { throw error }
    }
}
