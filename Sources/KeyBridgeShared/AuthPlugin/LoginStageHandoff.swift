import Darwin
import Foundation
import OpenDirectory

/// 两段式 AuthorizationPlugin（login → apply,privileged）仅在当次授权引擎内存中使用的 volatile 键名。
/// 绝不落盘、绝不进日志、绝不经 XPC 发送；apply 结束或机制销毁时必须立即覆盖清空。
public enum LoginEngineHintKey {
    public static let stageIntent = "com.keybridge.auth.stage-intent"
    public static let oldCredential = "com.keybridge.auth.old-credential"
    public static let environmentUsername = "username"
    public static let environmentPassword = "password"
}

/// 抽象 Apple AuthorizationCallbacks 的最小 I/O 边界，便于脱离 SecurityAgent/authorizationhost 做完整隔离测试。
public protocol LoginEngineIO: Sendable {
    func readContextString(key: String) -> String?
    func readContextSecret(key: String) throws -> SecureBuffer?
    func readHintData(key: String) -> Data?
    func writeHintData(key: String, data: Data) throws
    func readHintSecret(key: String) throws -> SecureBuffer?
    func writeHintSecret(key: String, secret: SecureBuffer) throws
    func clearHint(key: String)
    func setResult(_ result: LoginResult)
}

public enum LoginOldPasswordChoice: Sendable {
    case confirmed(SecureBuffer)
    case archiveAndRebuild
    case cancelled
}

public protocol LoginOldPasswordPrompting: Sendable {
    func prompt(username: String, allowArchive: Bool, deadline: DispatchTime) async -> LoginOldPasswordChoice
}

struct LoginStageIntent: Codable, Equatable, Sendable {
    enum Action: String, Codable, Sendable {
        case syncReencrypt
        case syncArchive
        case jitProvision
    }

    static let maxEncodedBytes = 16 * 1024
    static let maxGroupCount = 256

    let version: Int
    let action: Action
    let username: String
    let deadlineUptimeNanoseconds: UInt64
    let memberOf: [String]

    init(action: Action, username: String, deadline: DispatchTime, memberOf: [String] = []) {
        self.version = 1
        self.action = action
        self.username = username
        self.deadlineUptimeNanoseconds = deadline.uptimeNanoseconds
        self.memberOf = Array(memberOf.prefix(Self.maxGroupCount))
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
              intent.memberOf.count <= maxGroupCount,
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
/// - `runLogin` 运行于 SecurityAgent（非特权），完成 M11/M03/漂移探测与必要时的旧口令弹窗，仅在需要特权落地时写入 volatile 意图；
/// - `runApply` 运行于 authorizationhost（root），读取 volatile 意图后执行 M08 JIT 或 M09 三端同步，并立即覆写清零所有私有键与内存缓冲区。
public struct LoginStageController: Sendable {
    private let loadSnapshot: @Sendable () -> ConfigSnapshot
    private let routing: AuthRoutingDecisionEngine
    private let kerberos: @Sendable (String, KeyBridgeConfig, TimeInterval) throws -> any KerberosClient
    private let directory: @Sendable (KeyBridgeConfig) throws -> any LDAPClient
    private let driftDetector: PasswordDriftDetector
    private let isLocalAdmin: @Sendable (String) -> Bool
    private let localSnapshot: @Sendable () throws -> JITLocalSnapshot
    private let jitBackend: LoginJITBackend
    private let syncBackend: LoginSyncBackend
    private let authorizeJIT: @Sendable (JITAccountPlan) -> JITWriteAuthorization?
    private let resetPolicy: KeychainResetPolicy
    private let effectiveUID: @Sendable () -> uid_t
    private let audit: AuditCollector

    public init(resetPolicy: KeychainResetPolicy = .deny, audit: AuditCollector = .shared) {
        self.init(
            loadSnapshot: {
                let raw = SystemPreferencesReader().read()
                let values = raw.values.filter { name, _ in
                    guard let key = ConfigKey(rawValue: name) else { return false }
                    return raw.forcedKeys.contains(key)
                }
                let missing = raw.forcedKeys.filter { raw.values[$0.rawValue] == nil }
                let parsed = KeyBridgeConfig.parse(values, failedKeys: raw.failedKeys.union(missing))
                return ConfigSnapshot(config: parsed.config, forcedKeys: raw.forcedKeys, issues: parsed.issues)
            },
            routing: AuthRoutingDecisionEngine(),
            kerberos: { principal, config, remaining in
                // 保持共享截止预算不超出本次剩余窗口。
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
                                        effectiveUID: { geteuid() }),
            syncBackend: LoginSyncBackend(verifier: OpenDirectoryPasswordVerifier(),
                                          updater: RootWindowedLocalUpdater(),
                                          keychain: PrivilegedUserKeychainAdapter(),
                                          fileVault: SystemFileVaultVerifier(refresher: nil),
                                          resetPolicy: resetPolicy),
            authorizeJIT: { JITWriteAuthorization.acquireForAuthPlugin(for: $0) },
            resetPolicy: resetPolicy,
            effectiveUID: { geteuid() },
            audit: audit
        )
    }

    init(loadSnapshot: @escaping @Sendable () -> ConfigSnapshot,
         routing: AuthRoutingDecisionEngine,
         kerberos: @escaping @Sendable (String, KeyBridgeConfig, TimeInterval) throws -> any KerberosClient,
         directory: @escaping @Sendable (KeyBridgeConfig) throws -> any LDAPClient,
         driftDetector: PasswordDriftDetector,
         isLocalAdmin: @escaping @Sendable (String) -> Bool,
         localSnapshot: @escaping @Sendable () throws -> JITLocalSnapshot,
         jitBackend: LoginJITBackend,
         syncBackend: LoginSyncBackend,
         authorizeJIT: @escaping @Sendable (JITAccountPlan) -> JITWriteAuthorization?,
         resetPolicy: KeychainResetPolicy = .deny,
         effectiveUID: @escaping @Sendable () -> uid_t = { geteuid() },
         audit: AuditCollector = .shared) {
        self.loadSnapshot = loadSnapshot
        self.routing = routing
        self.kerberos = kerberos
        self.directory = directory
        self.driftDetector = driftDetector
        self.isLocalAdmin = isLocalAdmin
        self.localSnapshot = localSnapshot
        self.jitBackend = jitBackend
        self.syncBackend = syncBackend
        self.authorizeJIT = authorizeJIT
        self.resetPolicy = resetPolicy
        self.effectiveUID = effectiveUID
        self.audit = audit
    }

    public func runLogin(io: any LoginEngineIO, prompt: any LoginOldPasswordPrompting) async {
        // 先清空陈旧私有键，防止上一次中断登录的上下文被误复用。
        io.clearHint(key: LoginEngineHintKey.stageIntent)
        io.clearHint(key: LoginEngineHintKey.oldCredential)

        var result: LoginResult = .allow
        var event = AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .internalFailure)
        var keepIntent = false
        var secret: SecureBuffer?
        defer {
            secret?.wipe()
            if !keepIntent {
                io.clearHint(key: LoginEngineHintKey.stageIntent)
                io.clearHint(key: LoginEngineHintKey.oldCredential)
            }
            if Task.isCancelled {
                result = .allow
                event = AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .timedOut)
            }
            io.setResult(result)
            audit.record(event)
        }

        guard let username = io.readContextString(key: LoginEngineHintKey.environmentUsername),
              (try? LocalAccountPolicy.validate(username: username)) != nil else {
            return
        }
        let snapshot = loadSnapshot()
        let escapePolicy = snapshot.config.makeEmergencyEscapePolicy()
        let escapeRequest = EscapeRequest(isLocalAdministrator: isLocalAdmin(username))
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
            let outcome = await AuthRoutingDecisionEngine.executeWithFallback(budget: budget) { remaining in
                await self.evaluateLogin(username: username, realm: realm, secret: loaded, snapshot: snapshot,
                                         budget: budget, remaining: remaining, io: io, prompt: prompt)
            }
            switch outcome {
            case .fallbackToLocal:
                result = .allow
                event = AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .timedOut)
            case let .completed((evaluatedResult, evaluatedEvent, handoffPrepared)):
                if budget.expired {
                    result = .allow
                    event = AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .timedOut)
                } else {
                    result = evaluatedResult
                    event = evaluatedEvent
                    keepIntent = handoffPrepared
                }
            }
        }
    }

    public func runApply(io: any LoginEngineIO) async {
        let buffers = LoginSessionBuffers()
        var event: AuditEvent?
        defer {
            buffers.invalidate()
            // 无论成功、失败还是取消，都立即覆盖清空全部私有上下文键，绝不遗留旧口令或意图。
            io.clearHint(key: LoginEngineHintKey.oldCredential)
            io.clearHint(key: LoginEngineHintKey.stageIntent)
            io.setResult(.allow)
            if let event { audit.record(event) }
        }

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
        let maxDeadline = now + .seconds(5)
        guard intent.deadlineUptimeNanoseconds > now.uptimeNanoseconds else {
            event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .timedOut)
            return
        }
        let clampedUptime = min(intent.deadlineUptimeNanoseconds, maxDeadline.uptimeNanoseconds)
        let deadline = DispatchTime(uptimeNanoseconds: clampedUptime)
        let window = LoginWriteWindow(deadline: deadline, buffers: buffers)

        let snapshot = loadSnapshot()
        guard snapshot.issues.isEmpty else {
            event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .invalidConfiguration)
            return
        }

        switch intent.action {
        case .jitProvision:
            event = await applyJIT(intent: intent, snapshot: snapshot, io: io, window: window, buffers: buffers)
        case .syncReencrypt:
            event = await applySync(intent: intent, archive: false, io: io, window: window, buffers: buffers)
        case .syncArchive:
            guard resetPolicy == .allowArchiveAndRebuild else {
                event = AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .policyRejected)
                return
            }
            event = await applySync(intent: intent, archive: true, io: io, window: window, buffers: buffers)
        }
    }

    private func evaluateLogin(username: String, realm: String, secret: SecureBuffer,
                               snapshot: ConfigSnapshot, budget: LoginBudget, remaining: TimeInterval,
                               io: any LoginEngineIO, prompt: any LoginOldPasswordPrompting) async -> (LoginResult, AuditEvent, Bool) {
        let principal = username + "@" + realm
        do {
            let client = try kerberos(principal, snapshot.config, remaining)
            let authCopy = try secret.withUnsafeBytes(SecureBuffer.init(copying:))
            defer { authCopy.wipe() }
            try await client.acquireTGT(principal: principal, password: authCopy)
        } catch KerberosError.incorrectPassword, KerberosError.passwordExpired {
            return (.deny, AuditEvent(kind: .authentication, outcome: .blocked, errorCode: .authenticationFailed), false)
        } catch KerberosError.timedOut {
            return (.allow, AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .timedOut), false)
        } catch KerberosError.kdcUnreachable {
            return (.allow, AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .networkUnavailable), false)
        } catch {
            return (.allow, AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .internalFailure), false)
        }

        guard !budget.expired else {
            return (.allow, AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .timedOut), false)
        }
        let drift: PasswordDrift
        do {
            let driftCopy = try secret.withUnsafeBytes(SecureBuffer.init(copying:))
            drift = driftDetector.detect(username: username, newPassword: driftCopy)
        } catch {
            return (.allow, AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .internalFailure), false)
        }

        guard !budget.expired else {
            return (.allow, AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .timedOut), false)
        }

        switch drift {
        case .inSync:
            return (.allow, AuditEvent(kind: .authentication, outcome: .success), false)
        case .indeterminate:
            return (.allow, AuditEvent(kind: .offlineFallback, outcome: .degraded, errorCode: .localAccountFailed), false)
        case .localAccountMissing:
            return await prepareJITHandoff(username: username, snapshot: snapshot, budget: budget, io: io)
        case .drifted:
            return await prepareSyncHandoff(username: username, budget: budget, io: io, prompt: prompt)
        }
    }

    private func prepareJITHandoff(username: String, snapshot: ConfigSnapshot,
                                   budget: LoginBudget, io: any LoginEngineIO) async -> (LoginResult, AuditEvent, Bool) {
        do {
            let ldap = try directory(snapshot.config)
            let attributes = try await ldap.fetchPasswordAttributes(for: username)
            guard !budget.expired else {
                return (.allow, AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .timedOut), false)
            }
            switch PasswordPolicyEvaluator.evaluate(attributes, now: Date()) {
            case .neverExpires, .valid: break
            case .unknown:
                return (.allow, AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .directoryUnavailable), false)
            case .disabled, .locked, .expired:
                return (.deny, AuditEvent(kind: .jitProvision, outcome: .blocked, errorCode: .policyRejected), false)
            }
            let mapper = snapshot.config.makeJITPrivilegeMapper()
            let identity = JITIdentity(username: username, displayName: username, memberOf: attributes.memberOf)
            let plan = JITProvisionPlanner.plan(identity: identity, snapshot: try localSnapshot(), policy: mapper)
            guard case let .create(account) = plan, Self.permitsRole(account.role, snapshot: snapshot) else {
                return (.allow, AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .policyRejected), false)
            }
            let intent = LoginStageIntent(action: .jitProvision, username: username,
                                          deadline: budget.deadline, memberOf: attributes.memberOf)
            try io.writeHintData(key: LoginEngineHintKey.stageIntent, data: try intent.encode())
            return (.allow, AuditEvent(kind: .authentication, outcome: .success), true)
        } catch LDAPClientError.timedOut {
            return (.allow, AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .timedOut), false)
        } catch is LDAPClientError {
            return (.allow, AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .directoryUnavailable), false)
        } catch {
            return (.allow, AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .internalFailure), false)
        }
    }

    private func prepareSyncHandoff(username: String, budget: LoginBudget,
                                    io: any LoginEngineIO, prompt: any LoginOldPasswordPrompting) async -> (LoginResult, AuditEvent, Bool) {
        let canArchive = resetPolicy == .allowArchiveAndRebuild
        let choice = await prompt.prompt(username: username, allowArchive: canArchive, deadline: budget.deadline)
        guard !budget.expired else {
            if case let .confirmed(oldBuffer) = choice { oldBuffer.wipe() }
            return (.allow, AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .timedOut), false)
        }
        switch choice {
        case .cancelled:
            return (.userCanceled, AuditEvent(kind: .passwordSync, outcome: .blocked), false)
        case .archiveAndRebuild:
            guard canArchive else {
                return (.allow, AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .policyRejected), false)
            }
            do {
                let intent = LoginStageIntent(action: .syncArchive, username: username, deadline: budget.deadline)
                try io.writeHintData(key: LoginEngineHintKey.stageIntent, data: try intent.encode())
                return (.allow, AuditEvent(kind: .authentication, outcome: .success), true)
            } catch {
                return (.allow, AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .internalFailure), false)
            }
        case let .confirmed(oldBuffer):
            defer { oldBuffer.wipe() }
            guard oldBuffer.validSyncInput else {
                return (.allow, AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .syncFailed), false)
            }
            do {
                try io.writeHintSecret(key: LoginEngineHintKey.oldCredential, secret: oldBuffer)
                let intent = LoginStageIntent(action: .syncReencrypt, username: username, deadline: budget.deadline)
                try io.writeHintData(key: LoginEngineHintKey.stageIntent, data: try intent.encode())
                return (.allow, AuditEvent(kind: .authentication, outcome: .success), true)
            } catch {
                io.clearHint(key: LoginEngineHintKey.oldCredential)
                return (.allow, AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .internalFailure), false)
            }
        }
    }

    private func applyJIT(intent: LoginStageIntent, snapshot: ConfigSnapshot, io: any LoginEngineIO,
                          window: LoginWriteWindow, buffers: LoginSessionBuffers) async -> AuditEvent {
        do {
            try window.check()
            guard let secret = try io.readContextSecret(key: LoginEngineHintKey.environmentPassword) else {
                return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .internalFailure)
            }
            try buffers.register(secret)
            defer { buffers.release(secret) }
            let mapper = snapshot.config.makeJITPrivilegeMapper()
            let identity = JITIdentity(username: intent.username, displayName: intent.username, memberOf: intent.memberOf)
            let plan = JITProvisionPlanner.plan(identity: identity, snapshot: try localSnapshot(), policy: mapper)
            guard case let .create(account) = plan, Self.permitsRole(account.role, snapshot: snapshot) else {
                return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .policyRejected)
            }
            let token = authorizeJIT(account)
            let copy = try buffers.copy(secret)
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
        } catch KerberosError.timedOut, is CancellationError {
            return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .timedOut)
        } catch {
            return AuditEvent(kind: .jitProvision, outcome: .degraded, errorCode: .localAccountFailed)
        }
    }

    private func applySync(intent: LoginStageIntent, archive: Bool, io: any LoginEngineIO,
                           window: LoginWriteWindow, buffers: LoginSessionBuffers) async -> AuditEvent {
        do {
            try window.check()
            guard let newSecret = try io.readContextSecret(key: LoginEngineHintKey.environmentPassword) else {
                return AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .internalFailure)
            }
            try buffers.register(newSecret)
            defer { buffers.release(newSecret) }

            let oldSecret: SecureBuffer?
            if archive {
                oldSecret = nil
            } else {
                guard let loaded = try io.readHintSecret(key: LoginEngineHintKey.oldCredential) else {
                    return AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .syncFailed)
                }
                try buffers.register(loaded)
                oldSecret = loaded
            }
            defer { if let oldSecret { buffers.release(oldSecret) } }

            let nextCopy = try buffers.copy(newSecret)
            defer { buffers.release(nextCopy) }
            let oldCopy = try oldSecret.map(buffers.copy)
            defer { if let oldCopy { buffers.release(oldCopy) } }

            let coordinator = syncBackend.coordinator(window: window)
            let outcome = await coordinator.synchronize(username: intent.username, newPassword: nextCopy,
                                                        oldPassword: oldCopy, forgottenKeychainPassword: archive)
            if outcome.odStatus == .inSync {
                return AuditEvent(kind: .authentication, outcome: .success)
            }
            let vaultOK = [.disabled, .membershipVerified, .refreshedAndVerified].contains(outcome.fileVaultStatus)
            if outcome.odStatus == .updated && outcome.keychainStatus == (archive ? .archivedAndRebuilt : .reencrypted) && vaultOK {
                return AuditEvent(kind: .passwordSync, outcome: .success)
            }
            return AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .syncFailed)
        } catch KerberosError.timedOut, is CancellationError {
            return AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .timedOut)
        } catch {
            return AuditEvent(kind: .passwordSync, outcome: .degraded, errorCode: .syncFailed)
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

/// 供 root authorizationhost 使用的本地 OpenDirectory 更新器：窗口复核后直接返回被修改记录的真实原始 GUID。
private struct RootWindowedLocalUpdater: LoginLocalUpdater {
    private let base = LocalAccountPasswordUpdater()

    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer,
                window: LoginWriteWindow) async throws(LocalUpdateError) -> UUID? {
        guard (try? window.check()) != nil else {
            oldPassword?.wipe()
            newPassword.wipe()
            throw .timedOut
        }
        return try await base.update(username: username, oldPassword: oldPassword, newPassword: newPassword)
    }
}
