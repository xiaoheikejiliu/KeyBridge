import Foundation
import os

@_spi(Daemon) public final class DaemonEndpoint: NSObject, KeyBridgeDaemonXPC, Sendable {
    private let status: Data
    private let accounts: any LocalAccountService
    private static let audit = Logger(subsystem: "com.keybridge.daemon", category: "xpc")

    public convenience init(version: String) throws {
        try self.init(health: DaemonHealth(version: version, isRoot: geteuid() == 0),
                      accounts: OpenDirectoryLocalAccountService())
    }

    init(health: DaemonHealth, accounts: any LocalAccountService) throws {
        self.status = try JSONEncoder().encode(health)
        self.accounts = accounts
    }

    public func ping(withReply reply: @escaping (Data) -> Void) { reply(status) }
    public func health(withReply reply: @escaping (Data) -> Void) { reply(status) }

    public func syncLocalPassword(username: String, oldPassword: consuming Data, newPassword: consuming Data,
                           withReply reply: @escaping (Data?) -> Void) {
        do {
            try change(username: username, old: consume oldPassword, new: consume newPassword)
            Self.audit.notice("本地改密成功")
            reply(nil)
        } catch {
            let code = error as? KeyBridgeXPCError ?? .serviceUnavailable
            Self.audit.error("本地改密失败，原因=\(code.rawValue, privacy: .public)")
            // nil 仅表示成功，编码异常也必须 fail closed。
            reply((try? JSONEncoder().encode(code)) ?? Data())
        }
    }

    private func change(username: String, old: consuming Data, new: consuming Data) throws {
        let oldBuffer: SecureBuffer
        do { oldBuffer = try old.consumePassword() }
        catch { new.wipePassword(); throw error }
        defer { oldBuffer.wipe() }
        let newBuffer = try new.consumePassword()
        defer { newBuffer.wipe() }
        // 必须在当前 XPC 消息的同步调用栈中读取；不使用请求字段或 PID 推导调用者。
        guard let uid = NSXPCConnection.current()?.effectiveUserIdentifier else {
            throw KeyBridgeXPCError.permissionDenied
        }
        try accounts.changePassword(username: username, callerUID: uid, oldPassword: oldBuffer, newPassword: newBuffer)
    }
}
