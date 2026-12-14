public protocol LocalPasswordUpdater: Sendable {
    /// 仅在确定 OD 写入成功后返回。无旧密码的恢复必须由另行授权的特权服务实现。
    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer) async throws(LocalUpdateError)
}

public enum LocalUpdateError: Error, Equatable {
    case oldPasswordRequired, rejected, timedOut, disconnected, outcomeUnknown
}

extension DaemonClient: LocalPasswordUpdater {
    public func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer) async throws(LocalUpdateError) {
        defer { oldPassword?.wipe(); newPassword.wipe() }
        guard let oldPassword else { throw .oldPasswordRequired }
        do {
            try await syncLocalPassword(username: username, oldPassword: oldPassword, newPassword: newPassword)
        } catch KeyBridgeXPCError.timedOut { throw .timedOut }
        catch KeyBridgeXPCError.disconnected { throw .disconnected }
        // FileVault 核验位于 OD 提交之后，不能当成改密被拒而重放。
        catch KeyBridgeXPCError.invalidReply, KeyBridgeXPCError.fileVaultSyncFailed { throw .outcomeUnknown }
        catch is KeyBridgeXPCError { throw .rejected }
        catch { throw .outcomeUnknown } // 包括发出请求后取消
    }
}
