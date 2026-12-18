import Darwin
import Foundation
import OpenDirectory

/// 两段式 AuthorizationPlugin（login → apply,privileged）仅在当次授权引擎内存中使用的 volatile 键名。
/// 绝不落盘、绝不进日志、绝不经 XPC 发送；apply 结束或机制销毁时必须立即覆盖清空。
public enum LoginEngineHintKey {
    public static let stageIntent = "com.keybridge.auth.stage-intent"
    public static let oldCredential = "com.keybridge.auth.old-credential"
    /// 登录阶段已向 AD 验证过的新密码。开了 FileVault 时，开机解锁后第一次登录，系统会在登录阶段之后把上下文里的
    /// password 换成解锁磁盘用的密码（2026-12-17 虚拟机实测），特权阶段不能再从上下文取新密码。
    public static let newCredential = "com.keybridge.auth.new-credential"
    public static let environmentUsername = "username"
    public static let environmentPassword = "password"
    /// SecurityAgent 写入的授权权限名。它据此决定插件界面由谁承载：system.login.console 交给登录窗口，其余是认证对话框。
    public static let authorizeRight = "authorize-right"
    /// 登录窗口用它决定插件界面上方显示哪个用户（智能卡登录走的也是这条路）；不写就显示上一个登录的人。
    public static let suggestedUser = "suggested-user"
    public static let maxIntentBytes = 1024
}

/// 旧密码输入界面的承载方，决定界面配色。
public enum LoginPromptHost: Equatable, Sendable {
    /// 真实登录窗口：插件界面直接画在桌面图片上，文字要用浅色。
    case loginWindow
    /// 普通认证对话框（含实验室的 security authorize 测试入口）。
    case dialog

    static let loginWindowRight = "system.login.console"

    /// 与 SecurityAgentHelper 的判断一致：只看 authorize-right 是否为 system.login.console。
    public init(authorizeRight: Data?) {
        let name = authorizeRight.map { String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self) }
        self = name == Self.loginWindowRight ? .loginWindow : .dialog
    }
}

/// 抽象 Apple AuthorizationCallbacks 的最小 I/O 边界，便于脱离 SecurityAgent/authorizationhost 做完整隔离测试。
public protocol LoginEngineIO: Sendable {
    func readContextString(key: String) -> String?
    func readContextSecret(key: String) throws -> SecureBuffer?
    func readHintData(key: String) -> Data?
    func writeHintData(key: String, data: Data) throws
    func readHintSecret(key: String) throws -> SecureBuffer?
    func writeHintSecret(key: String, secret: SecureBuffer) throws
    /// 只在特权阶段本地密码已改成新密码后调用，让后面的 builtin:authenticate 和钥匙串解锁用同一个密码。
    func writeContextSecret(key: String, secret: SecureBuffer) throws
    @discardableResult func clearHint(key: String) -> Bool
    /// 在单一原子边界内写入全部交接 Hint 并提交 SetResult(.allow)；任一步骤或截止失败立即清零 Hint 并返回 false。
    func commitHandoffAndAllow(intentData: Data, oldSecret: SecureBuffer?, newSecret: SecureBuffer?,
                               deadline: DispatchTime) -> Bool
    func setResult(_ result: LoginResult)
}

public extension LoginEngineIO {
    func commitHandoffAndAllow(intentData: Data, oldSecret: SecureBuffer?, newSecret: SecureBuffer?,
                               deadline: DispatchTime) -> Bool {
        guard DispatchTime.now() < deadline, !Task.isCancelled else { return false }
        do {
            if let oldSecret {
                guard oldSecret.validSyncInput else { return false }
                try writeHintSecret(key: LoginEngineHintKey.oldCredential, secret: oldSecret)
            }
            if let newSecret {
                guard newSecret.validSyncInput else {
                    _ = clearHint(key: LoginEngineHintKey.oldCredential)
                    return false
                }
                try writeHintSecret(key: LoginEngineHintKey.newCredential, secret: newSecret)
            }
            guard DispatchTime.now() < deadline, !Task.isCancelled else {
                _ = clearHint(key: LoginEngineHintKey.oldCredential)
                _ = clearHint(key: LoginEngineHintKey.newCredential)
                return false
            }
            try writeHintData(key: LoginEngineHintKey.stageIntent, data: intentData)
            guard DispatchTime.now() < deadline, !Task.isCancelled else {
                _ = clearHint(key: LoginEngineHintKey.oldCredential)
                _ = clearHint(key: LoginEngineHintKey.newCredential)
                _ = clearHint(key: LoginEngineHintKey.stageIntent)
                return false
            }
            setResult(.allow)
            return true
        } catch {
            _ = clearHint(key: LoginEngineHintKey.oldCredential)
            _ = clearHint(key: LoginEngineHintKey.newCredential)
            _ = clearHint(key: LoginEngineHintKey.stageIntent)
            return false
        }
    }
}

public enum LoginOldPasswordChoice: Sendable {
    case confirmed(SecureBuffer)
    case archiveAndRebuild
    /// 用户主动点击取消。
    case cancelled
    /// 输入为空、内存锁页失败、超时或内部异常，必须 fail-open 降级为原生登录，绝不能冒充用户取消。
    case failed
}

public protocol LoginOldPasswordPrompting: Sendable {
    /// 用户每次按确定，先用 `isCorrect` 核对输入的旧密码（不消耗传入的缓冲）；返回 false 时必须在提示框里
    /// 说明并让用户重输，不能返回 `.confirmed`。
    func prompt(username: String, allowArchive: Bool, host: LoginPromptHost, deadline: DispatchTime,
                isCorrect: @escaping @Sendable (SecureBuffer) -> Bool) async -> LoginOldPasswordChoice
}

/// 仅记录最小操作提示（不包含口令，也不包含组成员或授权声明——特权 apply 必须独立向 AD 复验身份与组成员）。
struct LoginStageIntent: Codable, Equatable, Sendable {
    enum Action: String, Codable, Sendable {
        case syncReencrypt
        case syncArchive
        case jitProvision
    }

    static let maxEncodedBytes = 1024

    let version: Int
    let action: Action
    let username: String
    let deadlineUptimeNanoseconds: UInt64

    init(action: Action, username: String, deadline: DispatchTime) {
        self.version = 1
        self.action = action
        self.username = username
        self.deadlineUptimeNanoseconds = deadline.uptimeNanoseconds
    }

    func encode() throws -> Data {
        let data = try JSONEncoder().encode(self)
        guard data.count <= Self.maxEncodedBytes else { throw KeyBridgeXPCError.invalidReply }
        return data
    }

    static func decode(_ data: Data) -> Self? {
        guard !data.isEmpty, data.count <= maxEncodedBytes,
              let intent = try? JSONDecoder().decode(Self.self, from: data),
              intent.version == 1,
              (try? LocalAccountPolicy.validate(username: intent.username)) != nil else { return nil }
        return intent
    }
}

/// 只读查询本机 /Local/Default 账号与 /Users 主目录，供 JIT 建号规划与本地管理员逃生判定使用。
public enum LocalDirectoryInspector {
    public static func isLocalAdministrator(username: String) -> Bool {
        guard (try? LocalAccountPolicy.validate(username: username)) != nil else { return false }
        let path = LocalAccountPolicy.localNode
        guard let session = ODSessionCreate(nil, nil, nil)?.takeRetainedValue(),
              let node = ODNodeCreateWithName(nil, session, path as CFString, nil)?.takeRetainedValue(),
              ODNodeGetName(node)?.takeUnretainedValue() as String? == path else { return false }
        let keys = [kODAttributeTypeGroupMembership, kODAttributeTypePrimaryGroupID] as CFArray
        guard let group = ODNodeCopyRecord(node, kODRecordTypeGroups, "admin" as CFString, keys, nil)?.takeRetainedValue(),
              ODRecordGetRecordName(group)?.takeUnretainedValue() as String? == "admin",
              let details = ODRecordCopyDetails(group, keys, nil)?.takeRetainedValue() as NSDictionary?,
              details[kODAttributeTypePrimaryGroupID] as? [String] == ["80"],
              let members = details[kODAttributeTypeGroupMembership] as? [String] else { return false }
        return members.contains(username)
    }

    public static func localSnapshot() throws -> JITLocalSnapshot {
        let keys = [kODAttributeTypeRecordName, kODAttributeTypeUniqueID, kODAttributeTypeNFSHomeDirectory]
        let local = try ODNode(session: ODSession.default(), name: LocalAccountPolicy.localNode)
        let query = try ODQuery(node: local, forRecordTypes: kODRecordTypeUsers, attribute: nil,
                                matchType: ODMatchType(kODMatchAny), queryValues: nil,
                                returnAttributes: keys, maximumResults: 0)
        guard let records = try query.resultsAllowingPartial(false) as? [ODRecord], !records.isEmpty else {
            throw KeyBridgeXPCError.serviceUnavailable
        }
        var users: [String: uid_t] = [:]
        var usedUIDs = Set<uid_t>()
        var homes = Set<String>()
        for record in records {
            let details = try record.recordDetails(forAttributes: keys)
            let names = (details[keys[0]] as? [String]) ?? []
            if let ids = details[keys[1]] as? [String], ids.count == 1, let uid = uid_t(ids[0]) {
                usedUIDs.insert(uid)
                for name in names { users[name.lowercased()] = uid }
            }
            if let paths = details[keys[2]] as? [String] {
                for home in paths { homes.insert(home) }
            }
        }
        if let entries = try? FileManager.default.contentsOfDirectory(atPath: "/Users") {
            for entry in entries where !entry.hasPrefix(".") {
                homes.insert("/Users/" + entry)
            }
        }
        return JITLocalSnapshot(users: users, usedUIDs: usedUIDs, homes: homes)
    }
}

/// 编排原生两段式登录插件：
/// - `runLogin`（SecurityAgent 非特权）：仅评估前置路由、AD 认证与漂移 UI，后台任务不直接写引擎 Hint；
///   仅由主协程在未超时、未取消的单一提交边界上原子写入 Hint。
/// - `runApply`（authorizationhost root）：绝不信任非特权 Hint 里的权限或认证声明，在独立硬截止看门狗内
///   亲自向受管 AD 复验 Kerberos（及 JIT 的权威 LDAPS 组成员），完成后立刻清空全部私有 Hint 与内存缓冲区。
public struct LoginStageController: Sendable {
    private let loadSnapshot: @Sendable () -> ConfigSnapshot
    private let makeRouting: @Sendable () -> AuthRoutingDecisionEngine
    private let kerberos: @Sendable (String, KeyBridgeConfig, TimeInterval) throws -> any KerberosClient
    private let directory: @Sendable (KeyBridgeConfig) throws -> any LDAPClient
    private let driftDetector: PasswordDriftDetector
    private let isLocalAdmin: @Sendable (String) -> Bool
    private let localSnapshot: @Sendable () throws -> JITLocalSnapshot
    private let jitBackend: LoginJITBackend
    private let makeSyncBackend: @Sendable (LoginWriteWindow, KeychainResetPolicy) -> LoginSyncBackend
    private let authorizeJIT: @Sendable (JITAccountPlan) -> JITWriteAuthorization?
    private let resetPolicy: @Sendable (ConfigSnapshot) -> KeychainResetPolicy
    private let effectiveUID: @Sendable () -> uid_t
    private let audit: AuditCollector

    private struct PendingHandoff: Sendable {
        let intent: LoginStageIntent
        let oldSecret: SecureBuffer?

        func wipe() { oldSecret?.wipe() }
    }

    private struct LoginEvaluation: Sendable {
        let result: LoginResult
        let event: AuditEvent
        let handoff: PendingHandoff?
        /// AD 已在网络预算内确认新密码且本地仍是旧密码：需在预算之外向用户询问旧密码。
        var needsOldPassword = false
    }

    /// 旧密码提示框的交互时限。用户输入不占网络预算（预算只有几秒），超时按 fail-open 放行。
    static let defaultOldPasswordPromptTimeout: TimeInterval = 120
    /// 用户确认后提交 handoff 与特权 apply 复验所用的时间窗。
    static let handoffWindow: TimeInterval = 5
    private let oldPasswordPromptTimeout: TimeInterval

    /// 「忘了旧密码」能不能用：受管策略打开了 allowKeychainReset，并且已用 keybridge-admin 保存了管理员凭据
    /// （没有旧密码时只有带 SecureToken 的管理员能重置本地密码）。两个阶段各自从当时的快照判断。
    public static func effectiveResetPolicy(config: KeyBridgeConfig, adminConfigured: Bool) -> KeychainResetPolicy {
        config.keychainResetPolicy == .allowArchiveAndRebuild && adminConfigured ? .allowArchiveAndRebuild : .deny
    }

    public init(audit: AuditCollector = .shared) {
        self.init(
            loadSnapshot: { AuthDBRepairGate.liveManagedSnapshot() },
            makeRouting: { AuthRoutingDecisionEngine() },
            kerberos: { principal, config, remaining in
                let effectiveTimeout = max(0.05, min(config.networkTimeout, remaining))
                var dict: [String: Any] = [
                    "kdcOverrides": config.kdcOverrides,
                    "ldapsPort": config.ldapsPort,
                    "networkTimeout": effectiveTimeout,
                ]
                if let adDomain = config.adDomain { dict["adDomain"] = adDomain }
                if let kerberosRealm = config.kerberosRealm { dict["kerberosRealm"] = kerberosRealm }
                if let ldapsHost = config.ldapsHost { dict["ldapsHost"] = ldapsHost }
                let parsed = KeyBridgeConfig.parse(dict).config
                return try GSSKerberosClient(principal: principal, config: parsed)
            },
            directory: { try SystemLDAPClient(config: $0) },
            driftDetector: PasswordDriftDetector(),
            isLocalAdmin: { LocalDirectoryInspector.isLocalAdministrator(username: $0) },
            localSnapshot: { try LocalDirectoryInspector.localSnapshot() },
            jitBackend: LoginJITBackend(runner: SystemJITCommandRunner(), directory: JITOpenDirectory(),
                                        effectiveUID: { geteuid() }, lane: LoginJITBackend.sharedLane),
            makeSyncBackend: { window, resetPolicy in
                LoginSyncBackend(verifier: OpenDirectoryPasswordVerifier(),
                                 updater: RootWindowedLocalUpdater(adminCredential: { try LocalAdminCredentialStore.system.load() }),
                                 keychain: PrivilegedUserKeychainAdapter(beforeCommit: { (try? window.check()) != nil }),
                                 fileVault: SystemFileVaultVerifier(refresher: nil),
                                 resetPolicy: resetPolicy)
            },
            authorizeJIT: { JITWriteAuthorization.acquireForAuthPlugin(for: $0) },
            resetPolicy: { snapshot in
                Self.effectiveResetPolicy(config: snapshot.config,
                                          adminConfigured: LocalAdminCredentialStore.system.isConfigured())
            },
            effectiveUID: { geteuid() },
            audit: audit
        )
    }

    init(loadSnapshot: @escaping @Sendable () -> ConfigSnapshot,
         makeRouting: @escaping @Sendable () -> AuthRoutingDecisionEngine,
         kerberos: @escaping @Sendable (String, KeyBridgeConfig, TimeInterval) throws -> any KerberosClient,
         directory: @escaping @Sendable (KeyBridgeConfig) throws -> any LDAPClient,
         driftDetector: PasswordDriftDetector,
         isLocalAdmin: @escaping @Sendable (String) -> Bool,
         localSnapshot: @escaping @Sendable () throws -> JITLocalSnapshot,
         jitBackend: LoginJITBackend,
         makeSyncBackend: @escaping @Sendable (LoginWriteWindow, KeychainResetPolicy) -> LoginSyncBackend,
         authorizeJIT: @escaping @Sendable (JITAccountPlan) -> JITWriteAuthorization?,
         resetPolicy: @escaping @Sendable (ConfigSnapshot) -> KeychainResetPolicy = { _ in .deny },
         effectiveUID: @escaping @Sendable () -> uid_t = { geteuid() },
         audit: AuditCollector = .shared,
         oldPasswordPromptTimeout: TimeInterval = LoginStageController.defaultOldPasswordPromptTimeout) {
        self.oldPasswordPromptTimeout = oldPasswordPromptTimeout
        self.loadSnapshot = loadSnapshot
        self.makeRouting = makeRouting
        self.kerberos = kerberos
        self.directory = directory
        self.driftDetector = driftDetector
        self.isLocalAdmin = isLocalAdmin
        self.localSnapshot = localSnapshot
        self.jitBackend = jitBackend
        self.makeSyncBackend = makeSyncBackend
        self.authorizeJIT = authorizeJIT
        self.resetPolicy = resetPolicy
        self.effectiveUID = effectiveUID
        self.audit = audit
    }

    public func runLogin(io: any LoginEngineIO, prompt: any LoginOldPasswordPrompting) async {
        // 先清空陈旧私有键，防止上一次中断登录的上下文被误复用。
        _ = io.clearHint(key: LoginEngineHintKey.stageIntent)
        _ = io.clearHint(key: LoginEngineHintKey.oldCredential)
        _ = io.clearHint(key: LoginEngineHintKey.newCredential)

        var result: LoginResult = .allow
        var event = AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .internalFailure)
        var handoffCommitted = false
        var secret: SecureBuffer?
        defer {
            secret?.wipe()
            if !handoffCommitted {
                if Task.isCancelled {
                    result = .allow
                    event = AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .timedOut)
                }
                _ = io.clearHint(key: LoginEngineHintKey.stageIntent)
                _ = io.clearHint(key: LoginEngineHintKey.oldCredential)
                _ = io.clearHint(key: LoginEngineHintKey.newCredential)
                io.setResult(result)
            }
            audit.record(event)
        }

        guard let username = io.readContextString(key: LoginEngineHintKey.environmentUsername),
              (try? LocalAccountPolicy.validate(username: username)) != nil else {
            return
        }
        let snapshot = loadSnapshot()
        let escapePolicy = snapshot.config.makeEmergencyEscapePolicy()
        let escapeRequest = EscapeRequest(isLocalAdministrator: isLocalAdmin(username))
        let routing = makeRouting()
        let route = await routing.route(username: username, snapshot: snapshot,
                                        policy: escapePolicy, request: escapeRequest)
        switch route {
        case .localEscape:
            result = .allow
            event = AuditEvent(kind: .emergencyEscape, outcome: .degraded)
            return
        case .fallbackToLocal(let reason):
            result = .allow
            event = AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: Self.auditCode(for: reason))
            return
        case let .authenticateWithAD(_, budget):
            guard let realm = snapshot.config.kerberosRealm,
                  let loaded = try? io.readContextSecret(key: LoginEngineHintKey.environmentPassword),
                  loaded.validSyncInput else {
                return
            }
            secret = loaded
            // 后台工作任务不持有 LoginEngineIO，杜绝超时后迟到写 Hint。
            let outcome = await AuthRoutingDecisionEngine.executeWithFallback(budget: budget) { remaining in
                await self.evaluateLogin(username: username, realm: realm, secret: loaded, snapshot: snapshot,
                                         budget: budget, remaining: remaining)
            }
            switch outcome {
            case .fallbackToLocal:
                result = .allow
                event = AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .timedOut)
            case let .completed(networkEvaluation):
                var evaluation = networkEvaluation
                var commitBudget = budget
                if networkEvaluation.needsOldPassword {
                    // 等用户输入旧密码不能算进几秒的网络预算，否则提示框刚弹出就被超时关掉。
                    evaluation = await evaluateDrift(username: username, resetPolicy: resetPolicy(snapshot),
                                                     prompt: prompt, io: io)
                    commitBudget = LoginBudget(Self.handoffWindow)
                }
                defer { evaluation.handoff?.wipe() }
                guard !commitBudget.expired, !Task.isCancelled else {
                    result = .allow
                    event = AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .timedOut)
                    return
                }
                if let pending = evaluation.handoff {
                    if commitHandoff(pending, newSecret: loaded, to: io, budget: commitBudget) {
                        handoffCommitted = true
                        result = evaluation.result
                        event = evaluation.event
                    } else {
                        result = .allow
                        event = AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .internalFailure)
                    }
                } else {
                    result = evaluation.result
                    event = evaluation.event
                }
            }
        }
    }

    public func runApply(io: any LoginEngineIO) async {
        let buffers = LoginSessionBuffers()
        var event: AuditEvent?
        defer {
            buffers.invalidate()
            _ = io.clearHint(key: LoginEngineHintKey.oldCredential)
            _ = io.clearHint(key: LoginEngineHintKey.newCredential)
            _ = io.clearHint(key: LoginEngineHintKey.stageIntent)
            io.setResult(.allow)
            if let event { audit.record(event) }
        }

        // 无意图时零副作用、不初始化网络观察器、立即同步安全放行。
        guard let rawIntent = io.readHintData(key: LoginEngineHintKey.stageIntent),
              let intent = LoginStageIntent.decode(rawIntent) else {
            return
        }
        guard effectiveUID() == 0 else {
            event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .unauthorizedCaller)
            return
        }
        guard let contextUser = io.readContextString(key: LoginEngineHintKey.environmentUsername),
              contextUser == intent.username else {
            event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .policyRejected)
            return
        }
        let now = DispatchTime.now()
        guard intent.deadlineUptimeNanoseconds > now.uptimeNanoseconds else {
            event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .timedOut)
            return
        }
        let maxDeadline = now + .seconds(5)
        let clampedUptime = min(intent.deadlineUptimeNanoseconds, maxDeadline.uptimeNanoseconds)
        let remainingSeconds = Double(clampedUptime - now.uptimeNanoseconds) / 1e9
        guard remainingSeconds > 0.05 else {
            event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .timedOut)
            return
        }
        let budget = LoginBudget(remainingSeconds)
        let window = LoginWriteWindow(deadline: budget.deadline, buffers: buffers)

        let snapshot = loadSnapshot()
        guard snapshot.issues.isEmpty, let realm = snapshot.config.kerberosRealm else {
            event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .invalidConfiguration)
            return
        }

        // 在进入后台工作前由当前协程一次性取出输入并立即清空引擎 Hint，避免任何后台访问或残留。
        guard let newSecret = Self.applyPassword(io: io), newSecret.validSyncInput else {
            event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .internalFailure)
            return
        }
        do { try buffers.register(newSecret) } catch {
            newSecret.wipe()
            event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .internalFailure)
            return
        }
        defer { buffers.release(newSecret) }

        var oldSecret: SecureBuffer?
        if intent.action == .syncReencrypt {
            guard let loaded = try? io.readHintSecret(key: LoginEngineHintKey.oldCredential),
                  loaded.validSyncInput else {
                event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .syncFailed)
                return
            }
            do { try buffers.register(loaded) } catch {
                loaded.wipe()
                event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .internalFailure)
                return
            }
            oldSecret = loaded
        }
        defer { if let oldSecret { buffers.release(oldSecret) } }

        // 取出凭据后第一时间清除引擎内的旧口令与意图 Hint。
        _ = io.clearHint(key: LoginEngineHintKey.oldCredential)
        _ = io.clearHint(key: LoginEngineHintKey.newCredential)
        _ = io.clearHint(key: LoginEngineHintKey.stageIntent)

        let capturedOldSecret = oldSecret
        // 外层独立硬截止保护：即使底层同步原生调用卡住，也能按预算返回 fail-open .allow 并撤销缓冲区资格。
        let outcome = await AuthRoutingDecisionEngine.executeWithFallback(budget: budget) { remaining in
            await self.executeApply(intent: intent, realm: realm, snapshot: snapshot,
                                    newSecret: newSecret, oldSecret: capturedOldSecret,
                                    window: window, buffers: buffers, remaining: remaining)
        }
        switch outcome {
        case .fallbackToLocal:
            buffers.invalidate()
            let kind: AuditEventKind = intent.action == .jitProvision ? .jitProvision : .passwordSync
            event = AuditEvent(kind: kind, outcome: .degraded, errorCode: .timedOut)
        case let .completed(applied):
            event = applied.event
            // 本地密码已经是新密码：把新密码写回上下文，否则开机解锁后首次登录时，后面的本地认证会拿系统换进来的旧密码去比。
            if applied.localPasswordIsNew {
                do { try io.writeContextSecret(key: LoginEngineHintKey.environmentPassword, secret: newSecret) } catch {
                    KeyBridgeLog.logger(.sync).error("apply: 新密码未能写回登录上下文")
                }
            }
        }
    }

    /// 优先用登录阶段交接过来的新密码（下面仍会亲自向 AD 复验），没有时才回落到上下文。两者不同时只记一条固定日志。
    private static func applyPassword(io: any LoginEngineIO) -> SecureBuffer? {
        let handed = try? io.readHintSecret(key: LoginEngineHintKey.newCredential)
        _ = io.clearHint(key: LoginEngineHintKey.newCredential)
        let context = try? io.readContextSecret(key: LoginEngineHintKey.environmentPassword)
        guard let handed else { return context }
        defer { context?.wipe() }
        if let context, !handed.sameBytes(as: context) {
            KeyBridgeLog.logger(.sync).notice("apply: 登录上下文里的密码已被系统替换（如开机解锁后首次登录），改用登录阶段已验证的新密码")
        }
        return handed
    }

    private func commitHandoff(_ pending: PendingHandoff, newSecret: SecureBuffer, to io: any LoginEngineIO,
                               budget: LoginBudget) -> Bool {
        guard !budget.expired, !Task.isCancelled else { return false }
        guard let encoded = try? pending.intent.encode() else { return false }
        return io.commitHandoffAndAllow(intentData: encoded, oldSecret: pending.oldSecret, newSecret: newSecret,
                                        deadline: budget.deadline)
    }

    private func evaluateLogin(username: String, realm: String, secret: SecureBuffer,
                               snapshot: ConfigSnapshot, budget: LoginBudget, remaining: TimeInterval) async -> LoginEvaluation {
        let principal = username + "@" + realm
        do {
            let client = try kerberos(principal, snapshot.config, remaining)
            let authCopy = try secret.withUnsafeBytes(SecureBuffer.init(copying:))
            defer { authCopy.wipe() }
            try await client.acquireTGT(principal: principal, password: authCopy)
        } catch KerberosError.incorrectPassword, KerberosError.passwordExpired {
            return .init(result: .deny, event: AuditEvent(kind: .authentication, outcome: .blocked,
                                                          errorCode: .authenticationFailed), handoff: nil)
        } catch KerberosError.timedOut {
            return .init(result: .allow, event: AuditEvent(kind: .offlineFallback, outcome: .degraded,
                                                           errorCode: .timedOut), handoff: nil)
        } catch KerberosError.kdcUnreachable {
            return .init(result: .allow, event: AuditEvent(kind: .offlineFallback, outcome: .degraded,
                                                           errorCode: .networkUnavailable), handoff: nil)
        } catch {
            return .init(result: .allow, event: AuditEvent(kind: .offlineFallback, outcome: .degraded,
                                                           errorCode: .internalFailure), handoff: nil)
        }

        guard !budget.expired else {
            return .init(result: .allow, event: AuditEvent(kind: .offlineFallback, outcome: .degraded,
                                                           errorCode: .timedOut), handoff: nil)
        }
        let drift: PasswordDrift
        do {
            let driftCopy = try secret.withUnsafeBytes(SecureBuffer.init(copying:))
            drift = driftDetector.detect(username: username, newPassword: driftCopy)
        } catch {
            return .init(result: .allow, event: AuditEvent(kind: .offlineFallback, outcome: .degraded,
                                                           errorCode: .internalFailure), handoff: nil)
        }
        guard !budget.expired else {
            return .init(result: .allow, event: AuditEvent(kind: .offlineFallback, outcome: .degraded,
                                                           errorCode: .timedOut), handoff: nil)
        }

        switch drift {
        case .inSync:
            return .init(result: .allow, event: AuditEvent(kind: .authentication, outcome: .success), handoff: nil)
        case .indeterminate:
            return .init(result: .allow, event: AuditEvent(kind: .offlineFallback, outcome: .degraded,
                                                           errorCode: .localAccountFailed), handoff: nil)
        case .localAccountMissing:
            return await evaluateJIT(username: username, snapshot: snapshot, budget: budget)
        case .drifted:
            return .init(result: .allow, event: AuditEvent(kind: .passwordSync, outcome: .degraded,
                                                           errorCode: .internalFailure),
                         handoff: nil, needsOldPassword: true)
        }
    }

    private func evaluateJIT(username: String, snapshot: ConfigSnapshot, budget: LoginBudget) async -> LoginEvaluation {
        do {
            let ldap = try directory(snapshot.config)
            let attributes = try await ldap.fetchPasswordAttributes(for: username)
            guard !budget.expired else {
                return .init(result: .allow, event: AuditEvent(kind: .jitProvision, outcome: .degraded,
                                                               errorCode: .timedOut), handoff: nil)
            }
            switch PasswordPolicyEvaluator.evaluate(attributes, now: Date()) {
            case .neverExpires, .valid: break
            case .unknown:
                return .init(result: .allow, event: AuditEvent(kind: .jitProvision, outcome: .degraded,
                                                               errorCode: .directoryUnavailable), handoff: nil)
            case .disabled, .locked, .expired:
                return .init(result: .deny, event: AuditEvent(kind: .jitProvision, outcome: .blocked,
                                                              errorCode: .policyRejected), handoff: nil)
            }
            let mapper = snapshot.config.makeJITPrivilegeMapper()
            let identity = JITIdentity(username: username, displayName: username, memberOf: attributes.memberOf)
            let plan = JITProvisionPlanner.plan(identity: identity, snapshot: try localSnapshot(), policy: mapper)
            guard case let .create(account) = plan, Self.permitsRole(account.role, snapshot: snapshot) else {
                return .init(result: .allow, event: AuditEvent(kind: .jitProvision, outcome: .degraded,
                                                               errorCode: .policyRejected), handoff: nil)
            }
            // 不经 Hint 传递 memberOf；特权 apply 会亲自向受管 AD 重新核验认证与组成员。
            let intent = LoginStageIntent(action: .jitProvision, username: username, deadline: budget.deadline)
            return .init(result: .allow, event: AuditEvent(kind: .authentication, outcome: .success),
                         handoff: PendingHandoff(intent: intent, oldSecret: nil))
        } catch LDAPClientError.timedOut {
            return .init(result: .allow, event: AuditEvent(kind: .jitProvision, outcome: .degraded,
                                                           errorCode: .timedOut), handoff: nil)
        } catch is LDAPClientError {
            return .init(result: .allow, event: AuditEvent(kind: .jitProvision, outcome: .degraded,
                                                           errorCode: .directoryUnavailable), handoff: nil)
        } catch {
            return .init(result: .allow, event: AuditEvent(kind: .jitProvision, outcome: .degraded,
                                                           errorCode: .internalFailure), handoff: nil)
        }
    }

    private func evaluateDrift(username: String, resetPolicy: KeychainResetPolicy, prompt: any LoginOldPasswordPrompting,
                               io: any LoginEngineIO) async -> LoginEvaluation {
        let canArchive = resetPolicy == .allowArchiveAndRebuild
        let host = LoginPromptHost(authorizeRight: io.readHintData(key: LoginEngineHintKey.authorizeRight))
        // 不告诉登录窗口是谁，它会在提示框上方显示上一个登录的用户（实验室实测）。提示框结束就清掉，
        // 否则同一次求值里重试登录时，登录窗口的用户列表只剩这一个人。
        try? io.writeHintData(key: LoginEngineHintKey.suggestedUser, data: Data(username.utf8) + [0])
        let promptDeadline = DispatchTime.now() + oldPasswordPromptTimeout
        // 旧密码先在本机核对：输错了照样交给特权阶段，改本地密码必然失败，登录会卡在提示框上（2026-12-18 实测）。
        // 只有本机明确答「密码不对」才要求重输；查不到账号或出错时放行，由特权阶段处理。
        let detector = driftDetector
        let isCorrect: @Sendable (SecureBuffer) -> Bool = { candidate in
            guard let copy = try? candidate.withUnsafeBytes(SecureBuffer.init(copying:)) else { return true }
            return detector.detect(username: username, newPassword: copy) != .drifted
        }
        let choice = await prompt.prompt(username: username, allowArchive: canArchive, host: host,
                                         deadline: promptDeadline, isCorrect: isCorrect)
        _ = io.clearHint(key: LoginEngineHintKey.suggestedUser)
        guard DispatchTime.now() < promptDeadline, !Task.isCancelled else {
            if case let .confirmed(oldBuffer) = choice { oldBuffer.wipe() }
            return .init(result: .allow, event: AuditEvent(kind: .passwordSync, outcome: .degraded,
                                                           errorCode: .timedOut), handoff: nil)
        }
        // 特权 apply 从用户确认这一刻起另有独立时间窗，不沿用已耗尽的网络预算。
        let handoffDeadline = LoginBudget(Self.handoffWindow).deadline
        switch choice {
        case .cancelled:
            return .init(result: .userCanceled, event: AuditEvent(kind: .passwordSync, outcome: .blocked), handoff: nil)
        case .failed:
            return .init(result: .allow, event: AuditEvent(kind: .passwordSync, outcome: .degraded,
                                                           errorCode: .internalFailure), handoff: nil)
        case .archiveAndRebuild:
            guard canArchive else {
                return .init(result: .allow, event: AuditEvent(kind: .passwordSync, outcome: .degraded,
                                                               errorCode: .policyRejected), handoff: nil)
            }
            let intent = LoginStageIntent(action: .syncArchive, username: username, deadline: handoffDeadline)
            return .init(result: .allow, event: AuditEvent(kind: .authentication, outcome: .success),
                         handoff: PendingHandoff(intent: intent, oldSecret: nil))
        case let .confirmed(oldBuffer):
            guard oldBuffer.validSyncInput else {
                oldBuffer.wipe()
                return .init(result: .allow, event: AuditEvent(kind: .passwordSync, outcome: .degraded,
                                                               errorCode: .syncFailed), handoff: nil)
            }
            let intent = LoginStageIntent(action: .syncReencrypt, username: username, deadline: handoffDeadline)
            return .init(result: .allow, event: AuditEvent(kind: .authentication, outcome: .success),
                         handoff: PendingHandoff(intent: intent, oldSecret: oldBuffer))
        }
    }

    private struct ApplyResult: Sendable {
        let event: AuditEvent
        /// 本地 OpenDirectory 密码此刻已等于新密码（刚改成功，或本来就一致）。
        var localPasswordIsNew = false
    }

    private func executeApply(intent: LoginStageIntent, realm: String, snapshot: ConfigSnapshot,
                              newSecret: SecureBuffer, oldSecret: SecureBuffer?,
                              window: LoginWriteWindow, buffers: LoginSessionBuffers,
                              remaining: TimeInterval) async -> ApplyResult {
        let kind: AuditEventKind = intent.action == .jitProvision ? .jitProvision : .passwordSync
        // 特权阶段绝不轻信非特权 SecurityAgent 传入的认证断言，必须在 root 进程内亲自向受管 AD 复验 Kerberos。
        do {
            try window.check()
            let principal = intent.username + "@" + realm
            let authBudget = try window.remaining()
            let client = try kerberos(principal, snapshot.config, min(remaining, authBudget))
            let verifyCopy = try buffers.copy(newSecret)
            defer { buffers.release(verifyCopy) }
            try await client.acquireTGT(principal: principal, password: verifyCopy)
        } catch KerberosError.timedOut, is CancellationError {
            return .init(event: AuditEvent(kind: kind, outcome: .degraded, errorCode: .timedOut))
        } catch KerberosError.kdcUnreachable {
            return .init(event: AuditEvent(kind: kind, outcome: .degraded, errorCode: .networkUnavailable))
        } catch {
            return .init(event: AuditEvent(kind: kind, outcome: .blocked, errorCode: .authenticationFailed))
        }

        switch intent.action {
        case .jitProvision:
            return .init(event: await applyJIT(username: intent.username, snapshot: snapshot,
                                               newSecret: newSecret, window: window, buffers: buffers))
        case .syncReencrypt:
            return await applySync(username: intent.username, archive: false, resetPolicy: resetPolicy(snapshot),
                                   newSecret: newSecret, oldSecret: oldSecret, window: window, buffers: buffers)
        case .syncArchive:
            guard resetPolicy(snapshot) == .allowArchiveAndRebuild else {
                return .init(event: AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .policyRejected))
            }
            return await applySync(username: intent.username, archive: true, resetPolicy: resetPolicy(snapshot),
                                   newSecret: newSecret, oldSecret: nil, window: window, buffers: buffers)
        }
    }

    private func applyJIT(username: String, snapshot: ConfigSnapshot, newSecret: SecureBuffer,
                          window: LoginWriteWindow, buffers: LoginSessionBuffers) async -> AuditEvent {
        do {
            try window.check()
            // 由特权进程亲自经 LDAPS 拉取权威密码状态与直接组成员，绝不采信非特权 Hint。
            let ldap = try directory(snapshot.config)
            let attributes = try await ldap.fetchPasswordAttributes(for: username)
            try window.check()
            switch PasswordPolicyEvaluator.evaluate(attributes, now: Date()) {
            case .neverExpires, .valid: break
            case .unknown:
                return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .directoryUnavailable)
            case .disabled, .locked, .expired:
                return AuditEvent(kind: .jitProvision, outcome: .blocked, errorCode: .policyRejected)
            }
            let mapper = snapshot.config.makeJITPrivilegeMapper()
            let identity = JITIdentity(username: username, displayName: username, memberOf: attributes.memberOf)
            let plan = JITProvisionPlanner.plan(identity: identity, snapshot: try localSnapshot(), policy: mapper)
            guard case let .create(account) = plan, Self.permitsRole(account.role, snapshot: snapshot) else {
                return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .policyRejected)
            }
            try window.check()
            let token = authorizeJIT(account)
            let copy = try buffers.copy(newSecret)
            defer { buffers.release(copy) }
            let result = try await jitBackend.provision(account, password: copy, token: token, window: window)
            switch result {
            case .created:
                return AuditEvent(kind: .jitProvision, outcome: .success)
            case .timedOut:
                return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .timedOut)
            default:
                return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .localAccountFailed)
            }
        } catch LDAPClientError.timedOut, KerberosError.timedOut, is CancellationError {
            return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .timedOut)
        } catch is LDAPClientError {
            return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .directoryUnavailable)
        } catch {
            return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .localAccountFailed)
        }
    }

    private func applySync(username: String, archive: Bool, resetPolicy: KeychainResetPolicy,
                           newSecret: SecureBuffer, oldSecret: SecureBuffer?,
                           window: LoginWriteWindow, buffers: LoginSessionBuffers) async -> ApplyResult {
        do {
            try window.check()
            let nextCopy = try buffers.copy(newSecret)
            defer { buffers.release(nextCopy) }
            let oldCopy = try oldSecret.map(buffers.copy)
            defer { if let oldCopy { buffers.release(oldCopy) } }

            let coordinator = makeSyncBackend(window, resetPolicy).coordinator(window: window)
            let outcome = await coordinator.synchronize(username: username, newPassword: nextCopy,
                                                        oldPassword: oldCopy, forgottenKeychainPassword: archive)
            if outcome.odStatus == .inSync {
                return .init(event: AuditEvent(kind: .authentication, outcome: .success), localPasswordIsNew: true)
            }
            let localIsNew = outcome.odStatus == .updated
            let vaultOK = [.disabled, .membershipVerified, .refreshedAndVerified].contains(outcome.fileVaultStatus)
            if localIsNew && outcome.keychainStatus == (archive ? .archivedAndRebuilt : .reencrypted) && vaultOK {
                return .init(event: AuditEvent(kind: .passwordSync, outcome: .success), localPasswordIsNew: true)
            }
            return .init(event: AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .syncFailed),
                         localPasswordIsNew: localIsNew)
        } catch KerberosError.timedOut, is CancellationError {
            return .init(event: AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .timedOut))
        } catch {
            return .init(event: AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .syncFailed))
        }
    }

    /// 双保险约束：默认仅允许标准用户；管理员提权必须同时满足强制开关 allowJITAdminElevation == true。
    static func permitsRole(_ role: JITRole, snapshot: ConfigSnapshot) -> Bool {
        switch role {
        case .standard:
            return true
        case .admin:
            return snapshot.issues.isEmpty
                && snapshot.forcedKeys.contains(.allowJITAdminElevation)
                && snapshot.config.allowJITAdminElevation
        }
    }

    private static func auditCode(for reason: LocalFallbackReason) -> AuditErrorCode {
        switch reason {
        case .timedOut: .timedOut
        case .notConfigured, .invalidConfiguration: .invalidConfiguration
        case .offline, .dnsUnavailable, .kdcUnreachable: .networkUnavailable
        case .bootStateUnknown, .invalidIdentity: .internalFailure
        }
    }
}

extension SecureBuffer {
    /// 只用于判断两份口令是否一致并记一条固定日志；不输出任何内容。
    func sameBytes(as other: SecureBuffer) -> Bool {
        withUnsafeBytes { a in other.withUnsafeBytes { b in a.count == b.count && zip(a, b).allSatisfy { $0 == $1 } } }
    }
}

/// 供 root authorizationhost 使用的本地 OpenDirectory 更新器：单次查询锁定同一 ODRecordRef 与非空原始 GUID，
/// 在 ODRecordChangePassword 真实提交点前再次复核写入窗口，杜绝二次查询漂移与超时写入。
private struct RootWindowedLocalUpdater: LoginLocalUpdater {
    /// 「忘了旧密码」时用的管理员凭据（keybridge-admin 保存）；有旧密码时不读。
    let adminCredential: @Sendable () throws -> LocalAdminCredential

    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer,
                window: LoginWriteWindow) async throws(LocalUpdateError) -> UUID? {
        defer { oldPassword?.wipe(); newPassword.wipe() }
        guard (try? window.check()) != nil else { throw .timedOut }
        guard geteuid() == 0 else { throw .rejected }
        let account: SyncAccount
        do {
            guard let found = try SyncAccount.lookup(username), found.guid != nil else { throw LocalUpdateError.rejected }
            account = found
        } catch let error as LocalUpdateError {
            throw error
        } catch {
            throw .rejected
        }
        guard (try? window.check()) != nil else { throw .timedOut }
        guard let oldPassword else { return try resetWithAdmin(account: account, newPassword: newPassword, window: window) }
        do {
            try oldPassword.withConsumedPassword { oldValue in
                try newPassword.withConsumedPassword { newValue in
                    guard (try? window.check()) != nil else { throw LocalUpdateError.timedOut }
                    var failure: Unmanaged<CFError>?
                    let ok = ODRecordChangePassword(account.record, oldValue, newValue, &failure)
                    if let failure { failure.release() }
                    guard ok else { throw LocalUpdateError.rejected }
                }
            }
            return account.guid
        } catch let error as LocalUpdateError {
            throw error
        } catch {
            throw .rejected
        }
    }

    /// 没有旧密码：以有 SecureToken 的本机管理员身份重置（OpenDirectory 会一并更新 SecureToken 和 FileVault 解锁）。
    private func resetWithAdmin(account: SyncAccount, newPassword: SecureBuffer,
                                window: LoginWriteWindow) throws(LocalUpdateError) -> UUID? {
        guard let admin = try? adminCredential() else {
            KeyBridgeLog.logger(.sync).error("reset: 没有可用的管理员凭据")
            throw .oldPasswordRequired
        }
        defer { admin.password.wipe() }
        do {
            try admin.password.withConsumedPassword { adminValue in
                try newPassword.withConsumedPassword { newValue in
                    guard (try? window.check()) != nil else { throw LocalUpdateError.timedOut }
                    var failure: Unmanaged<CFError>?
                    guard ODRecordSetNodeCredentials(account.record, admin.username as CFString, adminValue, &failure) else {
                        if let failure { failure.release() }
                        KeyBridgeLog.logger(.sync).error("reset: 管理员凭据被拒绝")
                        throw LocalUpdateError.rejected
                    }
                    let ok = ODRecordChangePassword(account.record, nil, newValue, &failure)
                    if let failure { failure.release() }
                    guard ok else {
                        KeyBridgeLog.logger(.sync).error("reset: 用管理员凭据重置本地密码失败")
                        throw LocalUpdateError.rejected
                    }
                }
            }
            return account.guid
        } catch let error as LocalUpdateError {
            throw error
        } catch {
            throw .rejected
        }
    }
}
