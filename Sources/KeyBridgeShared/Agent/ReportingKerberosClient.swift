import Foundation

/// 复用调度器的查询，避免菜单额外轮询与进程独占的 GSS 调用通道竞争。
struct ReportingKerberosClient: KerberosClient {
    let base: any KerberosClient
    let report: @MainActor @Sendable (TicketStatus) -> Void

    func ticketStatus() async throws -> TicketStatus {
        let status = try await base.ticketStatus()
        try Task.checkCancellation()
        await report(status)
        return status
    }

    func renewIfNeeded(threshold: TimeInterval) async throws -> Bool {
        let renewed = try await base.renewIfNeeded(threshold: threshold)
        if renewed { _ = try await ticketStatus() }
        return renewed
    }

    func acquireTGT(principal: String, password: SecureBuffer) async throws {
        try await base.acquireTGT(principal: principal, password: password)
    }

    func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws {
        try await base.changePassword(principal: principal, old: old, new: new)
    }
}
