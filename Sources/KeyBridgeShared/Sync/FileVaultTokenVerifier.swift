import Foundation
import Security

public enum TokenRefreshPlan: Sendable, Equatable {
    case secureTokenAndCryptoUser, secureToken, cryptoUser
}

public enum RefreshDisposition: Sendable, Equatable {
    case rootRequired, authorizationRequired, untrustedProcess, privilegedServiceRequired, failed, postcheckFailed
}

public enum FileVaultStatus: Sendable, Equatable {
    case notAttempted, disabled, membershipVerified, refreshedAndVerified
    case statusUnknown, identityUnknown, tokenUnknown, cryptoUsersUnknown
    case refreshRequired(TokenRefreshPlan, RefreshDisposition)
}

public protocol FileVaultTokenVerifier: Sendable {
    func verifyAndPlan(username: String) -> FileVaultStatus
}

/// 目标和计划只从一次性授权中读取，不能另传参数替换，也不能复制授权重放。
public protocol PrivilegedTokenRefresher: Sendable {
    func refresh(authorization: consuming FileVaultWriteAuthorization) -> Bool
}

public struct FileVaultWriteAuthorization: ~Copyable, Sendable {
    public let username: String
    public let guid: UUID
    public let plan: TokenRefreshPlan

    private init(username: String, guid: UUID, plan: TokenRefreshPlan) {
        self.username = username
        self.guid = guid
        self.plan = plan
    }

    fileprivate static func execute(username: String, guid: UUID, plan: TokenRefreshPlan,
                                    gate: TokenWriteGate, refresher: any PrivilegedTokenRefresher) -> RefreshDisposition? {
        if let refusal = gate.refusal() { return refusal }
        let permit = Self(username: username, guid: guid, plan: plan)
        return refresher.refresh(authorization: permit) ? nil : .failed
    }
}

struct TokenWriteGate: Sendable {
    let uid: uid_t
    let authorized: Bool
    let trustedDaemon: Bool

    static func current() -> Self {
        let uid = geteuid()
        let enabled = ProcessInfo.processInfo.environment["KEYBRIDGE_ALLOW_SYSTEM_WRITE"] == "1"
        return Self(uid: uid, authorized: enabled, trustedDaemon: uid == 0 && enabled && signedDaemon())
    }

    private static func signedDaemon() -> Bool {
        var code: SecCode?
        var requirement: SecRequirement?
        guard let rule = try? XPCCodeSigningRequirement.daemon,
              SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    func refusal() -> RefreshDisposition? {
        guard uid == 0 else { return .rootRequired }
        guard authorized else { return .authorizationRequired }
        guard trustedDaemon else { return .untrustedProcess }
        return nil
    }
}

public struct SystemFileVaultVerifier: FileVaultTokenVerifier {
    private let runner: any FileVaultReading
    private let guid: @Sendable (String) -> UUID?
    private let fullName: @Sendable (String) -> String?
    private let gate: @Sendable () -> TokenWriteGate
    private let refresher: (any PrivilegedTokenRefresher)?

    /// 默认只读。仅签名守护进程在 root 且显式启用写操作时可取得授权。
    public init(refresher: (any PrivilegedTokenRefresher)? = nil) {
        self.init(runner: FileVaultCommandRunner(), guid: { try? SyncAccount.lookup($0)?.guid },
                  fullName: { (try? SyncAccount.lookup($0))?.fullName },
                  gate: TokenWriteGate.current, refresher: refresher)
    }

    init(runner: any FileVaultReading, guid: @escaping @Sendable (String) -> UUID?,
         fullName: @escaping @Sendable (String) -> String? = { _ in nil },
         gate: @escaping @Sendable () -> TokenWriteGate, refresher: (any PrivilegedTokenRefresher)?) {
        self.runner = runner
        self.guid = guid
        self.fullName = fullName
        self.gate = gate
        self.refresher = refresher
    }

    /// `fdesetup status` 首行是开关状态。刚开启 FileVault、加密还没做完时多一行进度
    /// （没有硬件加密的机器和虚拟机上会持续很久），这种情况仍算开启；解密中、延后启用等其他附加行一律按未知处理。
    static func fileVaultOn(_ output: String?) -> Bool? {
        guard let output else { return nil }
        let lines = output.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        switch lines.first {
        case "FileVault is Off.": return lines.count == 1 ? false : nil
        case "FileVault is On.":
            if lines.count == 1 { return true }
            let progress = "Encryption in progress: Percent completed = "
            guard lines.count == 2, lines[1].hasPrefix(progress),
                  let percent = Int(lines[1].dropFirst(progress.count)), (0...100).contains(percent) else { return nil }
            return true
        default: return nil
        }
    }

    public func verifyAndPlan(username: String) -> FileVaultStatus {
        do { try LocalAccountPolicy.validate(username: username) } catch { return .identityUnknown }
        return verifyAndPlan(username: username, expectedGUID: guid(username))
    }

    func verifyAndPlan(username: String, expectedGUID: UUID?) -> FileVaultStatus {
        do { try LocalAccountPolicy.validate(username: username) } catch { return .identityUnknown }
        switch Self.fileVaultOn(runner.read(.status)) {
        case false: return .disabled
        case true: break
        case nil: return .statusUnknown
        }
        guard let id = expectedGUID, guid(username) == id else { return .identityUnknown }
        guard let token = tokenEnabled(username) else { return .tokenUnknown }
        guard let member = isCryptoUser(id) else { return .cryptoUsersUnknown }
        if token && member { return guid(username) == id ? .membershipVerified : .identityUnknown }
        let plan: TokenRefreshPlan = token ? .cryptoUser : (member ? .secureToken : .secureTokenAndCryptoUser)
        guard let refresher else { return .refreshRequired(plan, gate().refusal() ?? .privilegedServiceRequired) }
        guard !Task.isCancelled, guid(username) == id else { return .identityUnknown }
        if let refusal = FileVaultWriteAuthorization.execute(username: username, guid: id, plan: plan,
                                                             gate: gate(), refresher: refresher) {
            return .refreshRequired(plan, refusal)
        }
        guard tokenEnabled(username) == true, isCryptoUser(id) == true, guid(username) == id else {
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
        // sysadminctl 按全名报告（「for user Alice Lab」），全名为空时才是短名；两者都只认本账号自己的。
        let labels = [username, fullName(username)].compactMap { $0 }
        for state in ["ENABLED", "DISABLED"] {
            for label in labels {
                let expected = "\(state) for user \(label)"
                if suffix == expected || suffix == expected + "." { return state == "ENABLED" }
            }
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
