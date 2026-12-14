import Foundation

public protocol LoginKeychainService: Sendable {
    /// 在当前用户会话内消费两个独立缓冲区，不使用管理员重置。
    func changePassword(old: SecureBuffer, new: SecureBuffer) async throws
}

public struct SystemLoginKeychainService: LoginKeychainService {
    public init() {}

    private enum Failure: Error { case unavailable, rejected }

    // Security 导出了这两个 C 符号，但公开 SDK 头文件未声明它们。只解析系统框架，
    // 缺失时安全失败；不能用可能被用户改指其他文件的默认钥匙串代替登录钥匙串。
    private typealias CopyLogin = @convention(c) (UnsafeMutablePointer<Unmanaged<CFTypeRef>?>) -> OSStatus
    private typealias Change = @convention(c) (CFTypeRef, UInt32, UnsafeRawPointer?, UInt32, UnsafeRawPointer?) -> OSStatus

    public func changePassword(old: SecureBuffer, new: SecureBuffer) async throws {
        defer { old.wipe(); new.wipe() }
        try Task.checkCancellation()
        guard old !== new, geteuid() != 0,
              let handle = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY | RTLD_LOCAL | RTLD_FIRST)
        else { throw Failure.unavailable }
        defer { dlclose(handle) }
        guard let copySymbol = dlsym(handle, "SecKeychainCopyLogin"),
              let changeSymbol = dlsym(handle, "SecKeychainChangePassword") else { throw Failure.unavailable }
        let copyLogin = unsafeBitCast(copySymbol, to: CopyLogin.self)
        let change = unsafeBitCast(changeSymbol, to: Change.self)
        var reference: Unmanaged<CFTypeRef>?
        guard copyLogin(&reference) == 0, let login = reference?.takeRetainedValue() else { throw Failure.unavailable }
        try Task.checkCancellation()
        let status = old.consume { previous in
            new.consume { next in
                change(login, UInt32(previous.count), previous.baseAddress, UInt32(next.count), next.baseAddress)
            }
        }
        guard status == 0 else { throw Failure.rejected }
    }
}
