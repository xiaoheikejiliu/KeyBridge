import XCTest
import os
@testable import KeyBridgeShared

private final class Trace: Sendable {
    private let events = OSAllocatedUnfairLock(initialState: [JITStep]())
    let failures: Set<JITStep>
    let pause: JITStep?
    let failOnce: JITStep?
    let resume = DispatchSemaphore(value: 0)
    let cleanupLimits = OSAllocatedUnfairLock(initialState: [DispatchTime]())
    let captured = OSAllocatedUnfairLock<UUID?>(initialState: nil)
    var steps: [JITStep] { events.withLock { $0 } }

    init(failures: Set<JITStep> = [], pause: JITStep? = nil, failOnce: JITStep? = nil) {
        self.failOnce = failOnce
        self.failures = failures
        self.pause = pause
    }

    func visit(_ step: JITStep) throws {
        events.withLock { $0.append(step) }
        if pause == step { _ = resume.wait(timeout: .now() + 3) }
        if failures.contains(step) || (failOnce == step && steps.filter({ $0 == step }).count == 1) {
            throw JITWriteError.failed
        }
    }
}

private struct MockOD: JITDirectory {
    let trace: Trace
    func preflight(_ auth: JITWriteAuthorization) throws { try trace.visit(.preflight) }
    func create(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws { try trace.visit(.createAccount) }
    func prepareHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {}
    func captureHome(_ auth: JITWriteAuthorization) throws { trace.captured.withLock { $0 = auth.guid } }
    func setAdmin(_ enabled: Bool, auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        XCTAssertEqual(auth.plan.role, .admin)
        if !enabled { trace.cleanupLimits.withLock { $0.append(deadline) } }
        try trace.visit(enabled ? .addAdmin : .removeAdmin)
    }
    func publishHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws { try trace.visit(.publishHome) }
    func setPassword(_ value: CFString, auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        XCTAssertEqual(CFStringGetLength(value), 7)
        try trace.visit(.setPassword)
    }
    func removeHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        XCTAssertEqual(trace.captured.withLock { $0 }, auth.guid)
        trace.cleanupLimits.withLock { $0.append(deadline) }
        try trace.visit(.removeHome)
    }
    func deleteAccount(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        trace.cleanupLimits.withLock { $0.append(deadline) }
        try trace.visit(.deleteAccount)
    }
}

private struct FakeRunner: JITCommandRunner {
    let trace: Trace
    func run(_ command: JITCommand, authorization: JITWriteAuthorization, until deadline: DispatchTime) throws {
        let argv = command.argv(for: authorization.plan)
        XCTAssertFalse(argv.joined().contains("Mock!42"))
        XCTAssertLessThanOrEqual(deadline, DispatchTime.now() + 2)
        XCTAssertEqual(argv, ["/usr/sbin/createhomedir", "-c", "-u", "amy", "-n", "/Local/Default"])
        try trace.visit(.initializeHome)
    }
}

@MainActor
final class JITProvisionerTests: XCTestCase {
    private let standard = JITAccountPlan(shortName: "amy", displayName: "Amy", uid: 501, role: .standard)
    private let admin = JITAccountPlan(shortName: "amy", displayName: "Amy", uid: 501, role: .admin)

    private func engine(_ trace: Trace, uid: uid_t = 0, budget: TimeInterval = 10, step: TimeInterval = 2) -> JITProvisioner {
        JITProvisioner(runner: FakeRunner(trace: trace), directory: MockOD(trace: trace), effectiveUID: { uid },
                       budget: budget, stepLimit: step)
    }

    private func run(_ engine: JITProvisioner, plan: JITAccountPlan, auth: JITWriteAuthorization?,
                     input: [UInt8] = Array("Mock!42".utf8)) async throws -> JITProvisionResult {
        var bytes = input
        let buffer = try SecureBuffer(consuming: &bytes)
        let result = await engine.provision(plan, password: buffer, authorization: auth)
        XCTAssertTrue(buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        XCTAssertFalse(String(describing: result).contains("Mock!42"))
        return result
    }

    func testStandardAndAdminUseOnlyWhitelistedCommands() async throws {
        for plan in [standard, admin] {
            let trace = Trace()
            let result = try await run(engine(trace), plan: plan, auth: .simulated(for: plan))
            XCTAssertEqual(result, .created(uid: 501))
            var steps: [JITStep] = [.preflight, .createAccount, .initializeHome]
            if plan.role == .admin { steps.append(.addAdmin) }
            XCTAssertEqual(trace.steps, steps + [.publishHome, .setPassword])
        }
    }

    func testAdminMembershipRejectsSameNameWithForeignGUID() async throws {
        let auth = JITWriteAuthorization.simulated(for: admin)
        let foreign = UUID().uuidString
        XCTAssertThrowsError(try JITOpenDirectory.matchesMembership(auth, names: ["Amy"], ids: [foreign]))
        XCTAssertThrowsError(try JITOpenDirectory.matchesMembership(auth, names: [], ids: [auth.guid.uuidString]))
        XCTAssertTrue(try JITOpenDirectory.matchesMembership(auth, names: ["amy"], ids: [auth.guid.uuidString]))
        XCTAssertFalse(try JITOpenDirectory.matchesMembership(auth, names: ["other"], ids: [foreign]))
    }

    func testRootTokenBindingAndReplay() async throws {
        let trace = Trace()
        let token = JITWriteAuthorization.simulated(for: standard)
        let nonRoot = try await run(engine(trace, uid: 501), plan: standard, auth: token)
        let missing = try await run(engine(trace), plan: standard, auth: nil)
        let mismatch = try await run(engine(trace), plan: admin, auth: token)
        XCTAssertEqual([nonRoot, missing, mismatch], [.denied, .denied, .denied])
        XCTAssertTrue(trace.steps.isEmpty)
        let success = try await run(engine(trace), plan: standard, auth: token)
        XCTAssertEqual(success, .created(uid: 501))
        let replay = try await run(engine(trace), plan: standard, auth: token)
        XCTAssertEqual(replay, .denied)
        XCTAssertThrowsError(try token.requireSystemWrite())
        XCTAssertNil(JITWriteAuthorization.acquire(for: standard))
    }

    func testMalformedPasswordDoesNotStartCreation() async throws {
        let trace = Trace()
        for input: [UInt8] in [[0], [0xff]] {
            let result = try await run(engine(trace), plan: admin, auth: .simulated(for: admin), input: input)
            XCTAssertEqual(result, .invalidPassword)
        }
        XCTAssertTrue(trace.steps.isEmpty)
    }

    func testPartialFailuresCompensateIncludingFailingStep() async throws {
        let forward: [JITStep] = [.preflight, .createAccount, .initializeHome, .addAdmin, .publishHome, .setPassword]
        for (i, step) in forward.enumerated() {
            let trace = Trace(failures: [step])
            let result = try await run(engine(trace), plan: admin, auth: .simulated(for: admin))
            let rollback: [JITStep] = Array([JITStep.removeAdmin, .removeHome, .deleteAccount].suffix(min(3, i)))
            XCTAssertEqual(result, .failed(step: step, timedOut: false, rollback: rollback.map { .init(step: $0, succeeded: true) }))
            XCTAssertEqual(trace.steps, Array(forward.prefix(i + 1)) + rollback)
        }
    }

    func testCleanupFailureIsReportedAndDoesNotSkipAccountDeletion() async throws {
        let trace = Trace(failures: [.setPassword, .removeHome])
        let result = try await run(engine(trace), plan: standard, auth: .simulated(for: standard))
        XCTAssertEqual(result, .failed(step: .setPassword, timedOut: false, rollback: [
            .init(step: .removeHome, succeeded: false), .init(step: .deleteAccount, succeeded: true)]))
        XCTAssertEqual(trace.steps.last, .deleteAccount)
    }

    func testTransientDirectoryDeleteFailureIsRetried() async throws {
        let trace = Trace(failures: [.initializeHome], failOnce: .deleteAccount)
        let result = try await run(engine(trace), plan: standard, auth: .simulated(for: standard))
        XCTAssertEqual(result, .failed(step: .initializeHome, timedOut: false, rollback: [
            .init(step: .removeHome, succeeded: true), .init(step: .deleteAccount, succeeded: true)]))
        XCTAssertEqual(trace.steps.suffix(2), [.deleteAccount, .deleteAccount])
    }

    func testSingleStepTimeoutStopsForwardWrites() async throws {
        let trace = Trace(pause: .initializeHome)
        let worker = engine(trace, step: 0.1)
        let outcome = Task { try await run(worker, plan: standard, auth: .simulated(for: standard)) }
        try await wait(for: .initializeHome, trace: trace)
        try await Task.sleep(for: .milliseconds(150))
        trace.resume.signal()
        let result = try await outcome.value
        XCTAssertEqual(result, .failed(step: .initializeHome, timedOut: true, rollback: [
            .init(step: .removeHome, succeeded: true), .init(step: .deleteAccount, succeeded: true)]))
    }

    func testBlockedODReturnsOnBudgetAndCompensatesAfterReturn() async throws {
        let trace = Trace(pause: .createAccount)
        let worker = engine(trace, budget: 0.3)
        let start = ContinuousClock.now
        let result = try await run(worker, plan: standard, auth: .simulated(for: standard))
        XCTAssertEqual(result, .timedOut)
        XCTAssertLessThan(start.duration(to: .now), .seconds(2))
        let busy = try await run(worker, plan: standard, auth: .simulated(for: standard))
        XCTAssertEqual(busy, .busy)
        trace.resume.signal()
        try await wait(for: .deleteAccount, trace: trace)
        XCTAssertEqual(trace.steps, [.preflight, .createAccount, .deleteAccount])
    }

    func testCancellationWinsPasswordCommitAndRollbackHasFreshBudget() async throws {
        let trace = Trace(pause: .setPassword)
        let worker = engine(trace, budget: 1)
        let work = Task { try await run(worker, plan: admin, auth: .simulated(for: admin)) }
        try await wait(for: .setPassword, trace: trace)
        work.cancel()
        let result = try await work.value
        XCTAssertEqual(result, .cancelled)
        // 模拟 OD 已成功设密，但取消先获得提交回执。此处没有下一次正向检查。
        let start = DispatchTime.now()
        trace.resume.signal()
        try await wait(for: .deleteAccount, trace: trace)
        XCTAssertEqual(trace.steps.suffix(4), [.setPassword, .removeAdmin, .removeHome, .deleteAccount])
        let limits = trace.cleanupLimits.withLock { $0 }
        XCTAssertEqual(limits.count, 3)
        for limit in limits {
            XCTAssertGreaterThan(limit, start + 1.5)
            XCTAssertLessThanOrEqual(limit, start + 5)
        }
    }

    func testCommitReceiptIsSingleWinnerEvenBeforeContinuationInstall() async {
        let accepted = JITWriteReply(deadline: .now() + 1)
        XCTAssertTrue(accepted.finish(.created(uid: 501)))
        XCTAssertFalse(accepted.finish(.cancelled))
        let expired = JITWriteReply(deadline: .now())
        XCTAssertFalse(expired.finish(.created(uid: 501)))
        let result = await withCheckedContinuation { _ = expired.install($0) }
        XCTAssertEqual(result, .timedOut)
    }

    func testCancelledRequestWipesAndRollsBack() async throws {
        let trace = Trace(pause: .publishHome)
        let work = Task { try await run(engine(trace), plan: admin, auth: .simulated(for: admin)) }
        try await wait(for: .publishHome, trace: trace)
        work.cancel()
        let result = try await work.value
        XCTAssertEqual(result, .cancelled)
        trace.resume.signal()
        try await wait(for: .deleteAccount, trace: trace)
        XCTAssertEqual(trace.steps.suffix(3), [.removeAdmin, .removeHome, .deleteAccount])
        XCTAssertFalse(trace.steps.contains(.setPassword))
    }

    private func wait(for step: JITStep, trace: Trace) async throws {
        let deadline = ContinuousClock.now + .seconds(1)
        while !trace.steps.contains(step), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
        XCTAssertTrue(trace.steps.contains(step))
    }
}
