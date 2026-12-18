import Combine
import Foundation

@MainActor
public final class AgentViewModel: ObservableObject {
    @Published public private(set) var state = AgentState() {
        didSet { scheduleHealthReport() }
    }
    private let network: any NetworkPathObserver
    private var networkMode: MDMHealthSnapshot.NetworkMode = .unknown
    private var networkTask: Task<Void, Never>?
    private var reportTask: Task<Void, Never>?
    private var delivered: AgentHealthReport?

    private let store: ConfigStore
    private let notifications: any NotificationDispatcher
    private let clock: any RenewalClock
    private let kerberos: (String, KeyBridgeConfig) throws -> any KerberosClient
    private let directory: (KeyBridgeConfig) throws -> any LDAPClient
    private let daemon: (KeyBridgeConfig) -> any AgentDaemonService
    private let keychain: any LoginKeychainService
    private var username: String
    private var stopped = false
    private var subscriptions: [Task<Void, Never>] = []
    private var operation: Task<Void, Never>?
    private var generation: UInt64 = 0
    // 一次只允许一笔未核实的写入；新账号登录不会接管或清除此记录。
    private var writeToken: UInt64?
    private var expiryTask: Task<Void, Never>?
    private var expiryClock: ExpiryRefreshClock?
    private var expiryScope: ExpiryScope?
    private var expiryDirectory: ExpiryDirectory?

    /// 更换下一次查询的网络预算，不打断在途查询或重置监视器的提醒历史。
    @MainActor
    private final class ExpiryDirectory: LDAPClient {
        var client: (any LDAPClient)?
        var timeout: TimeInterval?

        func fetchPasswordAttributes(for username: String) async throws -> ADPasswordAttributes {
            guard let client else { throw LDAPClientError.notConfigured }
            return try await client.fetchPasswordAttributes(for: username)
        }
    }

    private struct ExpiryScope: Equatable {
        let username: String
        let domain: String?
        let realm: String?
        let host: String?
        let port: Int
        let thresholds: [Int]
    }

    public init(store: ConfigStore, notifications: any NotificationDispatcher,
                username: String = NSUserName(), clock: any RenewalClock = SystemRenewalClock(),
                kerberos: @escaping (String, KeyBridgeConfig) throws -> any KerberosClient = {
                    try GSSKerberosClient(principal: $0, config: $1)
                }, directory: @escaping (KeyBridgeConfig) throws -> any LDAPClient = { try SystemLDAPClient(config: $0) },
                daemon: @escaping (KeyBridgeConfig) -> any AgentDaemonService = { DaemonClient(timeout: $0.networkTimeout) },
                keychain: any LoginKeychainService = SystemLoginKeychainService(),
                network: any NetworkPathObserver = SystemNetworkPathObserver()) {
        self.network = network
        self.store = store
        self.notifications = notifications
        self.username = username
        self.clock = clock
        self.kerberos = kerberos
        self.directory = directory
        self.daemon = daemon
        self.keychain = keychain
        store.start { [weak self] snapshot in self?.apply(snapshot) }
        networkTask = Task { [weak self] in
            for await path in network.updates() {
                guard !Task.isCancelled, let self else { return }
                networkMode = path.isSatisfied ? .online : .offline
                scheduleHealthReport()
            }
        }
    }

    /// 单个在途上报。窗口结束时读取最新快照，期间的变化合并；旧回复不能晚于新回复覆盖文件。
    private func scheduleHealthReport() {
        guard !stopped, reportTask == nil else { return }
        reportTask = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(120)) } catch { return }
            guard let request = self?.nextHealthRequest() else { self?.reportTask = nil; return }
            // 等待 XPC 时不持有模型；窗口/会话销毁可立即取消挂起的请求。
            do { try await request.service.reportAgentHealth(request.report); self?.delivered = request.report }
            catch { self?.delivered = nil } // 回复失败时，磁盘可能已不再是上一次确认的快照。
            guard let self else { return }
            reportTask = nil
            if !stopped, (try? state.healthReport(network: networkMode)) != request.report { scheduleHealthReport() }
        }
    }

    private func nextHealthRequest() -> (report: AgentHealthReport, service: any AgentDaemonService)? {
        guard !stopped, let report = try? state.healthReport(network: networkMode), report != delivered else { return nil }
        return (report, daemon(state.config))
    }

    deinit {
        networkTask?.cancel()
        reportTask?.cancel()
        network.cancel()
        subscriptions.forEach { $0.cancel() }
        expiryTask?.cancel()
        operation?.cancel()
    }

    public func stop() {
        stopped = true
        networkTask?.cancel()
        reportTask?.cancel()
        network.cancel()
        store.stop()
        cancelSubscriptions()
        expiryTask?.cancel()
        invalidateOperation()
    }

    public func refresh() {
        let previous = store.current
        store.reload()
        if previous == store.current { monitor(refreshExpiry: true) }
    }

    private func invalidateOperation() {
        guard let operation else { return }
        let submitted = writeToken == generation
        generation += 1
        operation.cancel()
        self.operation = nil
        if submitted { state.writeReview = .pending }
        else { state.lastResult = .cancelled }
        state.isBusy = false
    }

    private func apply(_ snapshot: ConfigSnapshot) {
        let previous = state.config
        if previous.kerberosRealm != snapshot.config.kerberosRealm || previous.adDomain != snapshot.config.adDomain {
            resetSyncHistory()
        }
        if previous != snapshot.config { invalidateOperation() }
        state.config = snapshot.config
        monitor()
    }

    private func resetSyncHistory() {
        state.lastSyncAt = nil
        state.lastSyncResult = nil
        state.lastResult = nil
    }

    private func cancelSubscriptions() {
        subscriptions.forEach { $0.cancel() }
        subscriptions.removeAll()
    }

    private func monitor(refreshExpiry: Bool = false) {
        guard !stopped, !state.isBusy else { return }
        cancelSubscriptions()
        state.ticket = nil
        state.daemonAvailable = nil
        state.configurationWarning = !store.current.issues.isEmpty
        let config = state.config
        monitorExpiry(config, refresh: refreshExpiry)
        let service = daemon(config)
        subscriptions.append(Task { [weak self] in
            let health = try? await service.health()
            guard !Task.isCancelled else { return }
            self?.state.daemonAvailable = health?.isRoot == true && health?.protocolVersion == DaemonHealth.currentProtocolVersion
        })
        guard let realm = config.kerberosRealm else { return }
        let principal = "\(username)@\(realm)"
        guard let client = try? kerberos(principal, config) else {
            state.configurationWarning = true
            return
        }
        let reporting = ReportingKerberosClient(base: client) { [weak self] status in
            if !Task.isCancelled { self?.state.ticket = status }
        }
        let scheduler = TicketRenewalScheduler(client: reporting, clock: clock)
        subscriptions.append(Task { [weak self, clock] in
            while !Task.isCancelled {
                do { try await scheduler.run(threshold: config.ticketRenewThreshold) }
                catch {
                    guard !Task.isCancelled else { return }
                    self?.state.ticket = nil
                    // 只恢复巡检，不以保存的凭据重新登录或改密。
                    do { try await clock.sleep(for: .seconds(60)) } catch { return }
                }
            }
        })
    }

    private func monitorExpiry(_ config: KeyBridgeConfig, refresh: Bool) {
        let scope = ExpiryScope(username: username, domain: config.adDomain, realm: config.kerberosRealm,
                                host: config.ldapsHost, port: config.ldapsPort, thresholds: config.passwordExpiryWarningDays)
        if scope == expiryScope, let expiryClock, let expiryDirectory {
            configure(expiryDirectory, config: config)
            if refresh { expiryClock.refresh() }
            return
        }
        expiryTask?.cancel()
        expiryTask = nil
        expiryClock = nil
        expiryDirectory = nil
        expiryScope = scope
        state.passwordStatus = .unknown
        guard scope.realm != nil else { return }
        let ldap = ExpiryDirectory()
        configure(ldap, config: config)
        guard ldap.client != nil else { return }
        expiryDirectory = ldap
        let wake = ExpiryRefreshClock(clock)
        expiryClock = wake
        let expiry = PasswordExpiryMonitor(username: username, config: config, client: ldap, clock: wake)
        expiryTask = Task { [weak self, notifications] in
            for await update in expiry.updates() {
                guard !Task.isCancelled, let self else { return }
                state.passwordStatus = update.status
                if let reminder = update.reminder, !(await notifications.dispatch(reminder)) {
                    await expiry.deliveryFailed(reminder)
                }
            }
        }
    }

    private func configure(_ ldap: ExpiryDirectory, config: KeyBridgeConfig) {
        guard ldap.timeout != config.networkTimeout || ldap.client == nil else { return }
        ldap.client = try? directory(config)
        ldap.timeout = config.networkTimeout
        if ldap.client == nil { state.configurationWarning = true }
    }

    /// 窗口提交时移交缓冲区所有权。重新读取策略，不把已输入的凭据发往变更后的域。
    public func submit(_ action: AgentAction, username: String, config: KeyBridgeConfig,
                       password: SecureBuffer, old: SecureBuffer? = nil) {
        store.reload()
        guard action == .login || state.writeReview == nil else {
            password.wipe(); old?.wipe()
            return
        }
        guard !stopped, !state.isBusy, config == state.config, let realm = config.kerberosRealm else {
            password.wipe(); old?.wipe()
            if !state.isBusy { state.lastResult = .unavailable }
            return
        }
        let principal = "\(username)@\(realm)"
        guard !username.isEmpty, !username.contains("@"), let client = try? kerberos(principal, config) else {
            password.wipe(); old?.wipe()
            state.lastResult = .invalidInput
            return
        }
        cancelSubscriptions()
        generation += 1
        let token = generation
        state.isBusy = true
        state.lastResult = nil
        let workflow = AgentPasswordWorkflow(config: config, kerberos: client, daemon: daemon(config), keychain: keychain) { [weak self] in
            // 与配置回调在同一执行器上确定提交顺序，失效请求不得越过写入边界。
            guard let self, token == generation, !Task.isCancelled else { throw CancellationError() }
            writeToken = token
        }
        operation = Task { [weak self] in
            let result: AgentPasswordResult
            switch (action, old) {
            case (.login, nil): result = await workflow.login(principal: principal, password: password)
            case (.changePassword, let old?): result = await workflow.changePassword(principal: principal, old: old, new: password)
            case (.manualSync, let old?):
                result = await workflow.manualSync(principal: principal, oldLocal: old, newDomain: password) { [weak self] in
                    await self?.recheckManualPolicy() == true
                }
            default:
                password.wipe(); old?.wipe()
                result = .invalidInput
            }
            // 原生操作可能忽略取消并迟到；不能清除新任务、覆盖结果或切换监视账号。
            guard let self else { return }
            if writeToken == token {
                writeToken = nil
                if token != generation {
                    state.writeReview = .completed(result)
                    return
                }
                switch result {
                case .synced(false), .indeterminate, .localSyncUnconfirmed, .keychainNotUpdated:
                    state.writeReview = .completed(result)
                default: break
                }
            }
            guard token == generation else { return }
            finish(action, result: result, username: username)
        }
    }

    /// 仅在用户核实结果后解除写入限制，在途操作不可跳过。
    public func acknowledgeWriteReview() {
        guard case .completed = state.writeReview else { return }
        state.writeReview = nil
    }

    private func recheckManualPolicy() -> Bool {
        guard !stopped, !Task.isCancelled else { return false }
        store.reload()
        return store.current.config.allowManualSync
    }

    private func finish(_ action: AgentAction, result: AgentPasswordResult, username: String) {
        operation = nil
        state.isBusy = false
        KeyBridgeLog.record(result == .synced || result == .loggedIn ? .succeeded : .failed,
                            category: action == .login ? .agent : .sync)
        switch result {
        case .loggedIn, .synced, .keychainNotUpdated, .localSyncUnconfirmed:
            if self.username != username {
                self.username = username
                resetSyncHistory()
            }
        default: break
        }
        state.lastResult = result
        if action != .login && self.username == username { state.lastSyncResult = result }
        if result == .synced { state.lastSyncAt = clock.now() }
        monitor(refreshExpiry: true)
    }
}
