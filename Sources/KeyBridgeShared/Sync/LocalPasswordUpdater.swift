import Foundation

public protocol LocalPasswordUpdater: Sendable {
    /// 只在确定 OD 已提交后返回，GUID 必须来自被修改的同一条 OD 记录。
    /// nil 表示已提交但原身份不可证，不得重放写入或按短名补查原身份。
    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer) async throws(LocalUpdateError) -> UUID?
}

public enum LocalUpdateError: Error, Equatable {
    case oldPasswordRequired, rejected, timedOut, disconnected, outcomeUnknown
}

extension DaemonClient: LocalPasswordUpdater {
    public func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer) async throws(LocalUpdateError) -> UUID? {
        defer { oldPassword?.wipe(); newPassword.wipe() }
        guard let oldPassword else { throw .oldPasswordRequired }
        do {
            try await syncLocalPassword(username: username, oldPassword: oldPassword, newPassword: newPassword)
            // v2 的成功回复不携带 GUID。不能拿客户端按短名读取的记录冒充服务端提交记录。
            return nil
        } catch KeyBridgeXPCError.timedOut { throw .timedOut }
        catch KeyBridgeXPCError.disconnected { throw .disconnected }
        catch KeyBridgeXPCError.invalidReply { throw .outcomeUnknown }
        catch is KeyBridgeXPCError { throw .rejected }
        catch { throw .outcomeUnknown } // 包括发出请求后取消
    }
}
