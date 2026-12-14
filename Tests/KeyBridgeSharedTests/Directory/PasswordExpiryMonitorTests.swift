import Foundation
import os
import XCTest
import KeyBridgeShared

private final class MonitorClock: RenewalClock {
    private let instant = OSAllocatedUnfairLock(initialState: Date(timeIntervalSince1970: 1_700_000_000))
    let sleeps = OSAllocatedUnfairLock(initialState: [Duration]())
    func now() -> Date { instant.withLock { $0 } }
    func sleep(for delay: Duration) async throws {
        try Task.checkCancellation()
        sleeps.withLock { $0.append(delay) }
        instant.withLock { $0.addTimeInterval(Double(delay.components.seconds)) }
    }
}

private actor ScriptedDirectory: LDAPClient {
    private var responses: [ADPasswordAttributes?]
    init(_ responses: [ADPasswordAttributes?]) { self.responses = responses }
    func fetchPasswordAttributes(for username: String) async throws -> ADPasswordAttributes {
        guard !responses.isEmpty else { throw CancellationError() }
        guard let attributes = responses.removeFirst() else { throw LDAPClientError.timedOut }
        return attributes
    }
}

private actor InFlightDirectory: LDAPClient {
    let started = XCTestExpectation(description: "已进入首次目录查询")
    private var calls = 0

    func fetchPasswordAttributes(for username: String) async throws -> ADPasswordAttributes {
        calls += 1
        if calls == 1 {
            started.fulfill()
            try await Task.sleep(for: .seconds(3))
            XCTFail("在途查询未收到取消")
        }
        return .init(userAccountControl: 0x10000)
    }
}

final class PasswordExpiryMonitorTests: XCTestCase {
    func testTaskCancellationDuringFetchAllowsResubscription() async {
        let client = InFlightDirectory()
        let monitor = PasswordExpiryMonitor(username: "fixture", config: .init(), client: client, clock: MonitorClock())
        let task = Task {
            var iterator = monitor.updates().makeAsyncIterator()
            return await iterator.next()
        }
        await fulfillment(of: [client.started], timeout: 1)
        task.cancel()
        let cancelled = await task.value
        let current = await monitor.current
        XCTAssertNil(cancelled)
        XCTAssertNil(current)
        var iterator = monitor.updates().makeAsyncIterator()
        let resumed = await iterator.next()
        XCTAssertEqual(resumed?.status, .neverExpires)
    }

    func testSubscriptionFailureRecoveryAndReminderDeduplication() async {
        let clock = MonitorClock()
        let expiry = clock.now().addingTimeInterval(5 * 86_400)
        let record = ADPasswordAttributes(userAccountControl: 512, passwordExpiryTime: ADTime.fileTime(from: expiry))
        let client = ScriptedDirectory([record, nil, nil, record, .init(userAccountControl: 512), record])
        let config = KeyBridgeConfig.parse(["passwordExpiryWarningDays": [10, 5, 2]]).config
        let monitor = PasswordExpiryMonitor(username: "fixture", config: config, client: client, clock: clock)
        var events: [PasswordExpiryMonitor.Update] = []
        for await update in monitor.updates() { events.append(update) }
        let valid = PasswordStatus.valid(expiresAt: expiry, daysRemaining: 5)
        XCTAssertEqual(events.map(\.status), [valid, .unknown, .unknown, valid, .unknown, valid])
        XCTAssertEqual(events.map(\.reminder), [.threshold(days: 5), nil, nil, nil, nil, nil])
        let delays = events.map { $0.nextCheckAt.timeIntervalSince($0.checkedAt) }
        XCTAssertEqual(delays, [3600, 30, 60, 3600, 30, 3600])
        XCTAssertEqual(clock.sleeps.withLock { $0 }, delays.map { .seconds($0) })
        let current = await monitor.current
        XCTAssertEqual(current, events.last)
    }

    func testBackoffIsCappedAndStopsOnCancellation() async {
        let monitor = PasswordExpiryMonitor(username: "fixture", config: .init(),
            client: ScriptedDirectory(Array(repeating: nil, count: 9)), clock: MonitorClock())
        var delays: [TimeInterval] = []
        for await event in monitor.updates() {
            XCTAssertEqual(event.status, .unknown)
            XCTAssertNil(event.reminder)
            delays.append(event.nextCheckAt.timeIntervalSince(event.checkedAt))
        }
        XCTAssertEqual(delays, [30, 60, 120, 240, 480, 960, 1800, 1800, 1800])
    }
}
