import Foundation
import os
import XCTest
@testable import KeyBridgeShared

final class RenewalSchedulerTests: XCTestCase {
    func testRenewalDecisionAtBothBoundaries() throws {
        let start = Date(timeIntervalSince1970: 2_000)
        let ticket = TicketStatus.valid(expiresAt: start.addingTimeInterval(90))
        func action(_ offset: Double) throws -> TicketRenewalScheduler.Action {
            try TicketRenewalScheduler.action(for: ticket, now: start.addingTimeInterval(offset), threshold: 60)
        }
        XCTAssertEqual(try action(0), .wait(30))
        XCTAssertEqual(try action(30), .renew)
        XCTAssertEqual(try action(89), .renew)
        XCTAssertEqual(try action(90), .awaitLogin)
        XCTAssertEqual(try TicketRenewalScheduler.action(for: .missing, now: start, threshold: 60), .awaitLogin)
        XCTAssertThrowsError(try TicketRenewalScheduler.action(for: ticket, now: start, threshold: 0))
    }

    private final class StepClock: RenewalClock {
        private let instant = OSAllocatedUnfairLock(initialState: Date(timeIntervalSince1970: 2_000))
        let sleeps = OSAllocatedUnfairLock(initialState: [Duration]())
        func now() -> Date { instant.withLock { $0 } }
        func sleep(for delay: Duration) async throws {
            let n = sleeps.withLock { $0.append(delay); return $0.count }
            if n == 2 { throw CancellationError() }
            instant.withLock { $0.addTimeInterval(Double(delay.components.seconds)) }
        }
    }
    private final class FakeClient: KerberosClient {
        let renewals = OSAllocatedUnfairLock(initialState: 0)
        func ticketStatus() async throws -> TicketStatus { .valid(expiresAt: Date(timeIntervalSince1970: 2_090)) }
        func renewIfNeeded(threshold: TimeInterval) async throws -> Bool { renewals.withLock { $0 += 1 }; return true }
        func acquireTGT(principal: String, password: SecureBuffer) async throws { XCTFail() }
        func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws { XCTFail() }
    }
    func testSchedulerSleepsUntilWindowAndDoesNotSpinOnShortTicket() async throws {
        let clock = StepClock(), api = FakeClient()
        do { try await TicketRenewalScheduler(client: api, clock: clock).run(threshold: 60); XCTFail() }
        catch is CancellationError {}
        XCTAssertEqual(clock.sleeps.withLock { $0 }, [.seconds(30), .seconds(60)])
        XCTAssertEqual(api.renewals.withLock { $0 }, 1)
    }
}
