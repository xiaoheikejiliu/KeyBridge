import Combine
import Foundation

@MainActor
public final class AgentViewModel: ObservableObject {
    @Published public private(set) var state = AgentState()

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
    private var reminderHistory = ExpiryNotificationPlanner(thresholds: [])

    public init(store: ConfigStore, notifications: any NotificationDispatcher,
                username: String = NSUserName(), clock: any RenewalClock = SystemRenewalClock(),
                kerberos: @escaping (String, KeyBridgeConfig) throws -> any KerberosClient = {
                    try GSSKerberosClient(principal: $0, config: $1)
                }, directory: @escaping (KeyBridgeConfig) throws -> any LDAPClient = { try SystemLDAPClient(config: $0) },
                daemon: @escaping (KeyBridgeConfig) -> any AgentDaemonService = { DaemonClient(timeout: $0.networkTimeout) },
                keychain: any LoginKeychainService = SystemLoginKeychainService()) {
        self.store = store
        self.notifications = notifications
        self.username = username
        self.clock = clock
        self.kerberos = kerberos
        self.directory = directory
        self.daemon = daemon
        self.keychain = keychain
        store.start { [weak self] snapshot in self?.apply(snapshot) }
    }

    deinit {
        subscriptions.forEach { $0.cancel() }
        operation?.cancel()
    }

    public func stop() {
        stopped = true
        store.stop()
        cancelSubscriptions()
        operation?.cancel()
    }

    public func refresh() {
        let previous = store.current
        store.reload()
        if previous == store.current { monitor() }
    }

    private func apply(_ snapshot: ConfigSnapshot) {
        if state.config.kerberosRealm != snapshot.config.kerberosRealm {
            resetSyncHistory()
        }
        if state.config != snapshot.config { operation?.cancel() }
        state.config = snapshot.config
        state.configurationWarning = !snapshot.issues.isEmpty
        reminderHistory = .init(thresholds: snapshot.config.passwordExpiryWarningDays)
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

    private func monitor() {
        cancelSubscriptions()
        state.ticket = nil
        state.passwordStatus = .unknown
        state.daemonAvailable = nil
        guard !stopped, !state.isBusy else { return }
        state.configurationWarning = !store.current.issues.isEmpty
        let config = state.config
        let service = daemon(config)
        subscriptions.append(Task { [weak self] in
            let health = try? await service.health()
            guard !Task.isCancelled else { return }
            self?.state.daemonAvailable = health?.isRoot == true && health?.protocolVersion == 1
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
        guard let ldap = try? directory(config) else {
            state.configurationWarning = true
            return
        }
        let expiry = PasswordExpiryMonitor(username: username, config: config, client: ldap, clock: clock)
        subscriptions.append(Task { [weak self, notifications] in
            for await update in expiry.updates() {
                guard !Task.isCancelled, let self else { return }
                state.passwordStatus = update.status
                // 主动刷新会新建监视器；同账号的提醒历史跨刷新保留，避免重复通知。
                if let reminder = update.reminder,
                   reminderHistory.reminder(for: update.status, now: update.checkedAt) != nil {
                    await notifications.dispatch(reminder)
                }
            }
        })
    }

    /// 窗口提交时移交缓冲区所有权。重新读取策略，不把已输入的凭据发往变更后的域。
    public func submit(_ action: AgentAction, username: String, config: KeyBridgeConfig,
                       password: SecureBuffer, old: SecureBuffer? = nil) {
        store.reload()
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
        state.isBusy = true
        state.lastResult = nil
        let workflow = AgentPasswordWorkflow(config: config, kerberos: client, daemon: daemon(config), keychain: keychain)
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
            self?.finish(action, result: result, username: username, realm: realm)
        }
    }

    private func recheckManualPolicy() -> Bool {
        guard !stopped, !Task.isCancelled else { return false }
        store.reload()
        return store.current.config.allowManualSync
    }

    private func finish(_ action: AgentAction, result: AgentPasswordResult, username: String, realm: String) {
        operation = nil
        state.isBusy = false
        state.lastResult = result
        KeyBridgeLog.record(result == .synced || result == .loggedIn ? .succeeded : .failed,
                            category: action == .login ? .agent : .sync)
        if realm == state.config.kerberosRealm {
            switch result {
            case .loggedIn, .synced, .keychainNotUpdated, .localSyncUnconfirmed:
                if self.username != username {
                    self.username = username
                    resetSyncHistory()
                    state.lastResult = result
                    reminderHistory = .init(thresholds: state.config.passwordExpiryWarningDays)
                }
            default: break
            }
            if action != .login && self.username == username { state.lastSyncResult = result }
            if result == .synced { state.lastSyncAt = clock.now() }
        }
        monitor()
    }
}
