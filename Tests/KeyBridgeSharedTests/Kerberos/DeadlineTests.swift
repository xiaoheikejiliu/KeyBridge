import Foundation
import os
import XCTest
@testable import KeyBridgeShared

final class DeadlineTests: XCTestCase {
    func testNetworkBudgetIsAlwaysPositiveAndBounded() {
        for t in [TimeInterval.nan, .infinity, -.infinity, -1, 0, 5.01, 100] { XCTAssertEqual(networkBudget(t), 5) }
        XCTAssertEqual(networkBudget(0.05), 0.05)
    }

    func testExpiredCallIsNotDispatched() async {
        do { try await GSSCallLane().run(until: .now()) { _ in XCTFail("已过期，不能调用 GSS") }; XCTFail() }
        catch { XCTAssertEqual(error as? KerberosError, .timedOut) }
    }

    func testHungCallTimesOutWhileNativeWorkIsFenced() async throws {
        let lane = GSSCallLane(), gate = DispatchSemaphore(value: 0)
        let started = OSAllocatedUnfairLock(initialState: false)
        defer { gate.signal() }
        do {
            try await lane.run(until: .now() + 0.2) { check in
                started.withLock { $0 = true }
                // 不访问网络。即使测试失败也不永久阻塞线程。
                _ = gate.wait(timeout: .now() + 3)
                try check()
                XCTFail("超时后不应进入第二步")
            }
            XCTFail("应当超时")
        } catch { XCTAssertEqual(error as? KerberosError, .timedOut) }
        XCTAssertTrue(started.withLock { $0 })
        do { try await lane.run(until: .now() + 1) { _ in XCTFail("底层调用未返回，不应放行") }; XCTFail() }
        catch { XCTAssertEqual(error as? KerberosError, .busy) }
        gate.signal()
        let limit = ContinuousClock.now + .seconds(1)
        while true {
            do { let result = try await lane.run(until: .now() + 1) { _ in 42 }; XCTAssertEqual(result, 42); break }
            catch KerberosError.busy where ContinuousClock.now < limit { try await Task.sleep(for: .milliseconds(2)) }
        }
    }

    func testCancellationBeforeContinuationAndLateCompletionReturnOnlyOnce() async {
        let pending = DeadlineReply<Int>(deadline: .now() + 1)
        pending.finish(.failure(CancellationError()))
        do {
            let _: Int = try await withCheckedThrowingContinuation { reply in
                XCTAssertFalse(pending.install(reply)); pending.finish(.success(7))
            }
            XCTFail("先到的取消不应丢失")
        } catch { XCTAssertTrue(error is CancellationError) }
    }
}
