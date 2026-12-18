import KeyBridgeShared
import XCTest
import os

private final class Policy: PreferencesReading {
    var days = [3, 1]
    var manual = true
    var host = "dc.example.test"
    var timeout = 5.0
    func read() -> PreferenceValues {
        PreferenceValues(values: ["adDomain": "example.test", "passwordExpiryWarningDays": days,
                                  "allowManualSync": manual, "ldapsHost": host, "networkTimeout": timeout])
    }
}

private struct OnlinePath: NetworkPathObserver {
    var snapshot: NetworkSnapshot? { .init(isSatisfied: true) }
    func updates() -> AsyncStream<NetworkSnapshot> {
        AsyncStream { $0.yield(.init(isSatisfied: true)); $0.finish() }
    }
    func cancel() {}
}

private final class SessionClock: RenewalClock {
    private let cancelled = OSAllocatedUnfairLock(initialState: [Duration]())
    var cancellations: [Duration] { cancelled.withLock { $0 } }
    func now() -> Date { Date(timeIntervalSince1970: 1_700_000_000) }
    func sleep(for delay: Duration) async throws {
        do { try await Task.sleep(for: delay) }
        catch { cancelled.withLock { $0.append(delay) }; throw error }
    }
}

private actor Session: KerberosClient, LDAPClient, AgentDaemonService, LoginKeychainService, NotificationDispatcher {
    private(set) var reminders: [ExpiryReminder] = []
    private(set) var accounts: [String] = []
    private(set) var ticketChecks = 0
    private(set) var reports: [AgentHealthReport] = []
    private var rejectReport = false
    func failNextReport() { rejectReport = true }
    func reportAgentHealth(_ report: AgentHealthReport) async throws {
        reports.append(report)
        if rejectReport { rejectReport = false; throw KeyBridgeXPCError.disconnected }
    }
    private let clock: SessionClock
    private var record: ADPasswordAttributes?
    private var reject = false
    private var blocked: CheckedContinuation<Void, Never>?
    private(set) var writes: [String] = []
    private var delayWrite = false
    private var delayedReply: CheckedContinuation<Void, Error>?
    var writing: Bool { delayedReply != nil }
    func delayDaemon() { delayWrite = true }
    func finishWrite(success: Bool) {
        if success { delayedReply?.resume() }
        else { delayedReply?.resume(throwing: KeyBridgeXPCError.timedOut) }
        delayedReply = nil
    }
    var loginBlocked: Bool { blocked != nil }
    func releaseLogin() {
        blocked?.resume()
        blocked = nil
    }

    init(clock: SessionClock) {
        self.clock = clock
        record = .init(userAccountControl: 512, passwordExpiryTime: ADTime.fileTime(from: clock.now().addingTimeInterval(5 * 86400)))
    }

    func update(_ attributes: ADPasswordAttributes?) { record = attributes }
    func rejectLogin() { reject = true }
    private var refuseNotifications = 0
    private(set) var refused: [ExpiryReminder] = []
    /// 模拟用户还没允许通知：系统拒收，提醒没送达。
    func refuseNextNotification() { refuseNotifications += 1 }
    func dispatch(_ reminder: ExpiryReminder) async -> Bool {
        if refuseNotifications > 0 {
            refuseNotifications -= 1
            refused.append(reminder)
            return false
        }
        reminders.append(reminder)
        return true
    }
    func fetchPasswordAttributes(for username: String) async throws -> ADPasswordAttributes {
        accounts.append(username)
        guard let record else { throw LDAPClientError.timedOut }
        return record
    }
    func ticketStatus() async throws -> TicketStatus {
        ticketChecks += 1
        return .valid(expiresAt: clock.now().addingTimeInterval(7200))
    }
    func acquireTGT(principal: String, password: SecureBuffer) async throws {
        if principal.hasPrefix("blocked@") {
            // 模拟已提交、忽略取消且最终成功的原生请求。
            await withCheckedContinuation { blocked = $0 }
            return
        }
        if reject { throw NSError(domain: "hidden-user hidden-credential", code: 1) }
    }
    func renewIfNeeded(threshold: TimeInterval) async throws -> Bool { false }
    func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws {
        writes.append("AD")
    }
    func health() async throws -> DaemonHealth { .init(version: "hidden-user", isRoot: true) }
    func syncLocalPassword(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) async throws {
        writes.append("daemon")
        if delayWrite { try await withCheckedThrowingContinuation { delayedReply = $0 } }
    }
    func changePassword(old: SecureBuffer, new: SecureBuffer) async throws { writes.append("keychain") }
}

private struct BudgetDirectory: LDAPClient {
    let timeout: TimeInterval
    let queries: OSAllocatedUnfairLock<[TimeInterval]>
    let session: Session

    func fetchPasswordAttributes(for username: String) async throws -> ADPasswordAttributes {
        queries.withLock { $0.append(timeout) }
        return try await session.fetchPasswordAttributes(for: username)
    }
}

@MainActor
final class AgentViewModelTests: XCTestCase {
    private func model(_ session: Session, _ clock: SessionClock, _ policy: Policy) -> (AgentViewModel, ConfigStore) {
        let store = ConfigStore(source: policy, managedOnly: false)
        let viewModel = AgentViewModel(store: store, notifications: session, username: "hidden-user", clock: clock,
                                       kerberos: { _, _ in session }, directory: { _ in session },
                                       daemon: { _ in session }, keychain: session, network: OnlinePath())
        return (viewModel, store)
    }

    private func eventually(_ condition: () async -> Bool, line: UInt = #line) async throws {
        for _ in 0..<200 {
            if await condition() { return }
            try await Task.sleep(for: .milliseconds(5))
        }
        XCTFail("等待状态流超时", line: line)
    }

    func testHealthCoalescesDuplicatesAndContinuesAfterReportFailure() async throws {
        let clock = SessionClock(), session = Session(clock: clock), policy = Policy()
        let (vm, _) = model(session, clock, policy)
        defer { vm.stop() }
        try await eventually { await session.reports.last?.kerberosStatus == .healthy && vm.state.daysRemaining == 5 }
        let initial = await session.reports
        XCTAssertEqual(initial.last?.passwordDaysRemaining, 5)
        XCTAssertEqual(initial.last?.networkMode, .online)
        vm.refresh()
        try await Task.sleep(for: .milliseconds(300))
        let afterRefresh = await session.reports
        XCTAssertEqual(initial, afterRefresh)
        await session.failNextReport()
        await session.update(.init(userAccountControl: 512, pwdLastSet: 0))
        vm.refresh()
        try await eventually { await session.reports.last?.passwordDaysRemaining == 0 }
        XCTAssertEqual(vm.state.icon, .expired)
        // B 已被服务端接收但回复断连；恢复 A 不能命中上次成功的去重缓存。
        await session.update(.init(userAccountControl: 512, passwordExpiryTime: ADTime.fileTime(from: clock.now().addingTimeInterval(5 * 86400))))
        vm.refresh()
        try await eventually { await session.reports.last == initial.last }
        vm.submit(.manualSync, username: "hidden-user", config: vm.state.config, password: try input(), old: try input())
        try await eventually { await session.reports.last?.lastSyncOutcome == .success }
        let reports = await session.reports
        XCTAssertEqual(reports.last?.lastSyncAt, clock.now())
        XCTAssertEqual(vm.state.lastSyncResult, .synced)
        for report in reports {
            let json = String(decoding: try report.encoded(), as: UTF8.self)
            XCTAssertFalse(json.contains("hidden-")); XCTAssertFalse(json.contains("example.test"))
        }
    }

    func testHotPolicyReplacesBothSubscriptionsAndForwardsReminders() async throws {
        let policy = Policy(), clock = SessionClock(), session = Session(clock: clock)
        let (vm, store) = model(session, clock, policy)
        defer { vm.stop() }
        try await eventually { vm.state.icon == .normal && vm.state.ticket != nil && vm.state.daemonAvailable == true }
        XCTAssertEqual(vm.state.daysRemaining, 5)
        policy.days = [7, 3]
        store.reload()
        try await eventually {
            let reminders = await session.reminders
            let checks = await session.ticketChecks
            return vm.state.icon == .warning && reminders == [.threshold(days: 7)] && checks == 2 && clock.cancellations.count == 2
        }
        XCTAssertTrue(clock.cancellations.contains(.seconds(300)))
        XCTAssertTrue(clock.cancellations.contains(.seconds(3600)))
        vm.refresh()
        try await eventually { vm.state.icon == .warning && vm.state.ticket != nil }
        await session.update(.init(userAccountControl: 512, pwdLastSet: 0))
        vm.refresh()
        try await eventually { await session.reminders == [.threshold(days: 7), .expired] && vm.state.ticket != nil }
        XCTAssertEqual(vm.state.icon, .expired)
        XCTAssertEqual(vm.state.daysRemaining, 0)
        await session.update(nil)
        vm.refresh()
        try await eventually { await session.accounts.count == 5 && clock.cancellations.count >= 8 }
        XCTAssertEqual(vm.state.icon, .unknown)
        XCTAssertNil(vm.state.daysRemaining)
        XCTAssertFalse(String(reflecting: vm.state).contains("hidden-user"))
    }

    private func input() throws -> SecureBuffer {
        var bytes = Array("hidden-credential".utf8)
        return try SecureBuffer(consuming: &bytes)
    }

    func testManualRevocationDuringLoginWithoutPollingStopsBothWrites() async throws {
        let clock = SessionClock(), session = Session(clock: clock), policy = Policy()
        let (vm, _) = model(session, clock, policy)
        defer { vm.stop() }
        let next = try input(), old = try input()
        vm.submit(.manualSync, username: "blocked", config: vm.state.config, password: next, old: old)
        try await eventually { await session.loginBlocked }
        policy.manual = false // 不主动 reload，必须由写入前的实时探针发现。
        await session.releaseLogin()
        try await eventually { !vm.state.isBusy && old.withUnsafeBytes { $0.allSatisfy { $0 == 0 } } }
        XCTAssertTrue(next.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        XCTAssertFalse(vm.state.config.allowManualSync)
        XCTAssertNil(vm.state.writeReview)
        let writes = await session.writes
        XCTAssertEqual(writes, [])
        XCTAssertNil(vm.state.lastSyncAt)
    }

    func testSubmittedChangeSurvivesPolicyChangeAndNewLoginWithoutResubmission() async throws {
        for success in [true, false] {
            let clock = SessionClock(), session = Session(clock: clock), policy = Policy()
            let (vm, store) = model(session, clock, policy)
            defer { vm.stop() }
            await session.delayDaemon()
            let next = try input(), old = try input()
            vm.submit(.changePassword, username: "first", config: vm.state.config, password: next, old: old)
            try await eventually { await session.writing }
            policy.manual = false
            store.reload()
            XCTAssertNil(vm.state.lastResult)
            XCTAssertEqual(vm.state.writeReview, .pending)
            vm.acknowledgeWriteReview()
            XCTAssertEqual(vm.state.writeReview, .pending)
            vm.submit(.login, username: "second", config: vm.state.config, password: try input())
            try await eventually { await session.accounts.last == "second" && vm.state.lastResult == .loggedIn }
            await session.finishWrite(success: success)
            let partial: AgentPasswordResult = success ? .keychainNotUpdated : .localSyncUnconfirmed(domainChanged: true)
            try await eventually { vm.state.writeReview == .completed(partial) }
            let retry = try input(), previous = try input()
            vm.submit(.changePassword, username: "first", config: vm.state.config, password: retry, old: previous)
            XCTAssertFalse(vm.state.isBusy)
            XCTAssertEqual(vm.state.lastResult, .loggedIn)
            XCTAssertNil(vm.state.lastSyncResult)
            XCTAssertNil(vm.state.lastSyncAt)
            let writes = await session.writes, accounts = await session.accounts
            XCTAssertEqual(writes, ["AD", "daemon"])
            XCTAssertEqual(accounts.last, "second")
            for buffer in [old, next, retry, previous] {
                XCTAssertTrue(buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
            }
            vm.acknowledgeWriteReview()
            XCTAssertNil(vm.state.writeReview)
        }
    }

    func testLateLoginCannotReplaceNewResultOrMonitoredAccount() async throws {
        let clock = SessionClock(), session = Session(clock: clock), policy = Policy()
        let (vm, store) = model(session, clock, policy)
        defer { vm.stop() }
        try await eventually { vm.state.icon == .normal }
        let stale = try input()
        vm.submit(.login, username: "blocked", config: vm.state.config, password: stale)
        try await eventually { await session.loginBlocked }
        policy.manual = false
        store.reload()
        XCTAssertFalse(vm.state.isBusy)
        await session.rejectLogin()
        vm.submit(.login, username: "second", config: vm.state.config, password: try input())
        try await eventually { await session.accounts.count == 2 && vm.state.lastResult == .authenticationFailed }
        await session.releaseLogin()
        try await eventually { stale.withUnsafeBytes { $0.allSatisfy { $0 == 0 } } }
        vm.refresh()
        try await eventually { await session.accounts.count >= 3 && vm.state.ticket != nil }
        let accounts = await session.accounts
        XCTAssertEqual(accounts, Array(repeating: "hidden-user", count: 3))
        XCTAssertEqual(vm.state.lastResult, .authenticationFailed)
    }

    func testTimeoutAppliesToNextQueryWithoutResettingReminderHistory() async throws {
        let clock = SessionClock(), session = Session(clock: clock), policy = Policy()
        policy.days = [7, 3]
        let queries = OSAllocatedUnfairLock(initialState: [TimeInterval]())
        let store = ConfigStore(source: policy, managedOnly: false)
        let vm = AgentViewModel(store: store, notifications: session, username: "fixture", clock: clock,
            kerberos: { _, _ in session }, directory: {
                BudgetDirectory(timeout: $0.networkTimeout, queries: queries, session: session)
            }, daemon: { _ in session }, keychain: session)
        defer { vm.stop() }
        try await eventually { await session.reminders == [.threshold(days: 7)] }
        policy.timeout = 1.5
        store.reload()
        XCTAssertEqual(vm.state.icon, .warning)
        vm.refresh()
        try await eventually { await session.accounts.count == 2 && vm.state.ticket != nil }
        XCTAssertEqual(queries.withLock { $0 }, [5, 1.5])
        let reminders = await session.reminders
        XCTAssertEqual(reminders, [.threshold(days: 7)])
    }

    func testReminderTheSystemRefusedIsOfferedAgainOnNextCheck() async throws {
        let clock = SessionClock(), session = Session(clock: clock), policy = Policy()
        policy.days = [7, 3]
        // 首次提醒时用户还没允许通知（实验室实测：系统弹权限请求，提醒本身被拒收）。
        await session.refuseNextNotification()
        let (vm, _) = model(session, clock, policy)
        defer { vm.stop() }
        try await eventually { await session.refused == [.threshold(days: 7)] && vm.state.ticket != nil }
        let none = await session.reminders
        XCTAssertEqual(none, [])
        // 允许通知后点「立即刷新」，同一级提醒要重新发出，不能等到重启 Agent。
        vm.refresh()
        try await eventually { await session.reminders == [.threshold(days: 7)] }
        // 送达以后照旧去重。
        vm.refresh()
        try await eventually { await session.accounts.count == 3 && vm.state.ticket != nil }
        let reminders = await session.reminders
        XCTAssertEqual(reminders, [.threshold(days: 7)])
    }

    func testUnrelatedPolicyKeepsMonitorAndHistoryButNewEndpointRebuilds() async throws {
        let clock = SessionClock(), session = Session(clock: clock), policy = Policy()
        policy.days = [7, 3]
        let (vm, store) = model(session, clock, policy)
        defer { vm.stop() }
        try await eventually { await session.reminders == [.threshold(days: 7)] }
        policy.manual = false
        store.reload()
        XCTAssertEqual(vm.state.icon, .warning)
        try await eventually { vm.state.ticket != nil }
        let accounts = await session.accounts
        XCTAssertEqual(accounts.count, 1)
        XCTAssertFalse(clock.cancellations.contains(.seconds(3600)))
        vm.refresh()
        try await eventually { await session.accounts.count == 2 && vm.state.ticket != nil }
        let reminders = await session.reminders
        XCTAssertEqual(reminders, [.threshold(days: 7)])
        policy.host = "other.example.test"
        store.reload()
        XCTAssertEqual(vm.state.icon, .unknown)
        try await eventually { await session.reminders == [.threshold(days: 7), .threshold(days: 7)] }
    }

    func testAccountChangeSyncTimestampPolicyRaceAndSanitizedErrors() async throws {
        let clock = SessionClock(), session = Session(clock: clock), policy = Policy()
        let (vm, _) = model(session, clock, policy)
        defer { vm.stop() }
        try await eventually { vm.state.icon == .normal }
        let config = vm.state.config
        vm.submit(.manualSync, username: "second", config: config, password: try input(), old: try input())
        try await eventually { await session.accounts == ["hidden-user", "second"] }
        XCTAssertEqual(vm.state.lastSyncResult, .synced)
        XCTAssertEqual(vm.state.lastSyncAt, clock.now())
        vm.submit(.login, username: "hidden-user", config: config, password: try input())
        try await eventually { await session.accounts.last == "hidden-user" }
        XCTAssertNil(vm.state.lastSyncAt)
        await session.rejectLogin()
        let rejected = try input()
        vm.submit(.login, username: "hidden-user", config: config, password: rejected)
        try await eventually { vm.state.lastResult == .authenticationFailed }
        XCTAssertTrue(rejected.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        XCTAssertFalse(String(reflecting: vm.state).contains("hidden-"))
        policy.manual = false
        let next = try input(), old = try input()
        vm.submit(.manualSync, username: "hidden-user", config: config, password: next, old: old)
        XCTAssertFalse(vm.state.config.allowManualSync)
        XCTAssertEqual(vm.state.lastResult, .unavailable)
        for buffer in [old, next] { XCTAssertTrue(buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }) }
    }
}
