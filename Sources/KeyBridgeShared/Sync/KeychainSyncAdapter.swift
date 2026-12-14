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

    private func loginPath(_ username: String) throws(KeychainSyncError) -> String {
        guard let account = try? SyncAccount.lookup(username), account.uid == geteuid(), getuid() == account.uid else {
            throw .wrongUserContext
        }
        let path = account.home + "/Library/Keychains/login.keychain-db"
        guard let canonical = realpath(path, nil) else { throw .unsafePath }
        defer { free(canonical) }
        var info = stat()
        guard String(cString: canonical) == path, lstat(path, &info) == 0,
              info.st_mode & S_IFMT == S_IFREG, info.st_uid == account.uid,
              info.st_nlink == 1, info.st_mode & 0o022 == 0 else { throw .unsafePath }
        return path
    }

    public func reencrypt(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws(KeychainSyncError) {
        defer { oldPassword.wipe(); newPassword.wipe() }
        guard oldPassword !== newPassword, oldPassword.validSyncInput, newPassword.validSyncInput else { throw .invalidInput }
        let path = try loginPath(username)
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
        let status = oldPassword.withUnsafeBytes { old in
            newPassword.withUnsafeBytes { new in
                change(keychain, UInt32(old.count), old.baseAddress, UInt32(new.count), new.baseAddress)
            }
        }
        guard status == errSecSuccess else { throw .changeFailed }
    }

    public func archiveAndRebuild(username: String, newPassword: SecureBuffer) throws(KeychainSyncError) {
        defer { newPassword.wipe() }
        guard newPassword.validSyncInput else { throw .invalidInput }
        let path = try loginPath(username)
        try Self.archive(path: path, moveExclusive: { renamex_np($0, $1, UInt32(RENAME_EXCL)) == 0 }) {
            var keychain: SecKeychain?
            let status = newPassword.withUnsafeBytes { bytes in
                SecKeychainCreate(path, UInt32(bytes.count), bytes.baseAddress, false, nil, &keychain)
            }
            return status == errSecSuccess && keychain != nil && (try? loginPath(username)) == path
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
