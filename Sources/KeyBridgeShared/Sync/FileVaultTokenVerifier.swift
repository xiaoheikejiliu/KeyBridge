import Foundation

public enum TokenRefreshPlan: Sendable, Equatable {
    case secureTokenAndCryptoUser, secureToken, cryptoUser
}

public enum RefreshDisposition: Sendable, Equatable {
    case rootRequired, authorizationRequired, privilegedServiceRequired, failed, postcheckFailed
}

public enum FileVaultStatus: Sendable, Equatable {
    case notAttempted, disabled, membershipVerified, refreshedAndVerified
    case statusUnknown, identityUnknown, tokenUnknown, cryptoUsersUnknown
    case refreshRequired(TokenRefreshPlan, RefreshDisposition)
}

public protocol FileVaultTokenVerifier: Sendable {
    func verifyAndPlan(username: String) -> FileVaultStatus
}

/// 仅向已授权的特权实现交付目标和计划，不向子进程传递凭据。
public protocol PrivilegedTokenRefresher: Sendable {
    func refresh(username: String, guid: UUID, plan: TokenRefreshPlan) -> Bool
}

struct TokenWriteGate: Sendable {
    let uid: uid_t
    let authorized: Bool

    static func current() -> Self {
        Self(uid: geteuid(), authorized: ProcessInfo.processInfo.environment["KEYBRIDGE_ALLOW_SYSTEM_WRITE"] == "1")
    }

    func refusal() -> RefreshDisposition? {
        guard uid == 0 else { return .rootRequired }
        guard authorized else { return .authorizationRequired }
        return nil
    }
}

public struct SystemFileVaultVerifier: FileVaultTokenVerifier {
    private let runner: any FileVaultReading
    private let guid: @Sendable (String) -> UUID?
    private let gate: @Sendable () -> TokenWriteGate
    private let refresher: (any PrivilegedTokenRefresher)?

    /// 默认只读。特权服务还必须独立验证目标授权；环境开关仅为额外物理防呆。
    public init(refresher: (any PrivilegedTokenRefresher)? = nil) {
        self.init(runner: FileVaultCommandRunner(), guid: { try? SyncAccount.lookup($0)?.guid },
                  gate: TokenWriteGate.current, refresher: refresher)
    }

    init(runner: any FileVaultReading, guid: @escaping @Sendable (String) -> UUID?,
         gate: @escaping @Sendable () -> TokenWriteGate, refresher: (any PrivilegedTokenRefresher)?) {
        self.runner = runner
        self.guid = guid
        self.gate = gate
        self.refresher = refresher
    }

    public func verifyAndPlan(username: String) -> FileVaultStatus {
        do { try LocalAccountPolicy.validate(username: username) } catch { return .identityUnknown }
        switch runner.read(.status)?.trimmingCharacters(in: .whitespacesAndNewlines) {
        case "FileVault is Off.": return .disabled
        case "FileVault is On.": break
        default: return .statusUnknown
        }
        guard let id = guid(username) else { return .identityUnknown }
        guard let token = tokenEnabled(username) else { return .tokenUnknown }
        guard let member = isCryptoUser(id) else { return .cryptoUsersUnknown }
        if token && member { return .membershipVerified }
        let plan: TokenRefreshPlan = token ? .cryptoUser : (member ? .secureToken : .secureTokenAndCryptoUser)
        if let refusal = gate().refusal() { return .refreshRequired(plan, refusal) }
        guard let refresher else { return .refreshRequired(plan, .privilegedServiceRequired) }
        guard !Task.isCancelled, guid(username) == id else { return .identityUnknown }
        if let refusal = gate().refusal() { return .refreshRequired(plan, refusal) }
        guard refresher.refresh(username: username, guid: id, plan: plan) else { return .refreshRequired(plan, .failed) }
        guard guid(username) == id, tokenEnabled(username) == true, isCryptoUser(id) == true else {
            return .refreshRequired(plan, .postcheckFailed)
        }
        return .refreshedAndVerified
    }

    private func tokenEnabled(_ username: String) -> Bool? {
        guard let text = runner.read(.token(username)) else { return nil }
        let lines = text.split(whereSeparator: \.isNewline)
        guard lines.count == 1, let start = lines[0].range(of: "Secure token is ") else { return nil }
        let prefix = lines[0][..<start.lowerBound].trimmingCharacters(in: .whitespaces)
        guard prefix.isEmpty || (prefix.contains("sysadminctl[") && prefix.hasSuffix("]")) else { return nil }
        let suffix = lines[0][start.upperBound...].trimmingCharacters(in: .whitespaces)
        for state in ["ENABLED", "DISABLED"] {
            let expected = "\(state) for user \(username)"
            if suffix == expected || suffix == expected + "." { return state == "ENABLED" }
        }
        return nil
    }

    /// 逐项绑定 UUID 和 Type，校验总数，避免把截断输出或恢复密钥误判成可刷新用户。
    private func isCryptoUser(_ id: UUID) -> Bool? {
        guard let text = runner.read(.cryptoUsers) else { return nil }
        let lines = text.split(whereSeparator: \.isNewline)
        guard let header = lines.first, header.hasPrefix("Cryptographic users for "),
              let count = header.split(separator: "(").last?.split(separator: " ").first.flatMap({ Int($0) }),
              header.hasSuffix("(\(count) found)") else { return nil }
        var users: [UUID: String] = [:]
        var pending: UUID?
        for line in lines.dropFirst() {
            let row = line.trimmingCharacters(in: CharacterSet(charactersIn: " |\t"))
            if row.hasPrefix("+-- ") {
                guard pending == nil, let uuid = UUID(uuidString: String(row.dropFirst(4))),
                      users[uuid] == nil else { return nil }
                pending = uuid
            } else if row.hasPrefix("Type: ") {
                guard let uuid = pending else { return nil }
                users[uuid] = String(row.dropFirst(6))
                pending = nil
            } else if !row.isEmpty && !row.hasPrefix("Volume Owner:") && !row.hasPrefix("Name:") {
                return nil
            }
        }
        guard pending == nil, users.count == count else { return nil }
        guard let type = users[id] else { return false }
        return type == "Local Open Directory User" ? true : nil
    }
}
