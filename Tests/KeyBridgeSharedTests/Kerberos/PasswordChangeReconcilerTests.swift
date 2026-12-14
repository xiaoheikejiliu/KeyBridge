import XCTest
@testable import KeyBridgeShared

private actor ProbeClient: KerberosClient {
    enum Change { case ok, timeout, cancelled, rejected, inFlight(XCTestExpectation) }
    enum Probe { case accepted, failed(KerberosError), lateSuccess }
    let change: Change
    var script: [Probe]
    var calls: [String] = []
    var buffers: [SecureBuffer] = []

    init(_ change: Change, _ script: [Probe]) { self.change = change; self.script = script }
    func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws {
        calls.append("change"); buffers += [old, new]
        old.wipe(); new.wipe() // 模拟生产客户端消费掉两个缓冲区。
        switch change {
        case .ok: return
        case .timeout: throw KerberosError.timedOut
        case .cancelled: throw CancellationError()
        case .rejected: throw KerberosError.incorrectPassword
        case let .inFlight(entered):
            entered.fulfill()
            try await Task.sleep(for: .seconds(5))
            XCTFail("应由真实任务取消中断")
        }
    }
    func acquireTGT(principal: String, password: SecureBuffer) async throws {
        XCTAssertEqual(principal, "u@EXAMPLE.TEST")
        calls.append(password.withUnsafeBytes { $0.first == 2 ? "new" : ($0.first == 1 ? "old" : "invalid") })
        buffers.append(password)
        guard !script.isEmpty else { XCTFail("重复探测"); throw KerberosError.invalidPassword }
        switch script.removeFirst() {
        case .accepted: return
        case let .failed(error): throw error
        case .lateSuccess:
            // 不响应取消；持有缓冲区但不持有借用锁。迟到成功不能改变结果或触发旧口令探测。
            await withCheckedContinuation { continuation in
                DispatchQueue.global().asyncAfter(deadline: .now() + 1) { continuation.resume() }
            }
        }
    }
    func ticketStatus() throws -> TicketStatus { XCTFail(); throw KerberosError.noTicket }
    func renewIfNeeded(threshold: TimeInterval) throws -> Bool { XCTFail(); return false }
}

final class PasswordChangeReconcilerTests: XCTestCase {
    private func buffer(_ byte: UInt8) throws -> SecureBuffer { try [byte].withUnsafeBytes(SecureBuffer.init(copying:)) }
    private func verify(_ change: ProbeClient.Change, _ script: [ProbeClient.Probe], _ result: PasswordChangeResolution,
                        _ calls: [String], timeout: TimeInterval = 2) async throws {
        let client = ProbeClient(change, script), old = try buffer(1), new = try buffer(2)
        let api = PasswordChangeReconciler(client: client, timeout: timeout)
        let actual = try await api.changeAndReconcile(principal: "u@EXAMPLE.TEST", old: old, new: new)
        XCTAssertEqual(actual, result)
        XCTAssertEqual(actual.allowsLocalSync, result == .confirmedNewPassword)
        let trace = await client.calls
        XCTAssertEqual(trace, ["change"] + calls)
        for b in await client.buffers + [old, new] { XCTAssertTrue(b.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }) }
    }

    func testConfirmedChangeAndConfirmedNewAfterTimeoutOrCancellation() async throws {
        try await verify(.ok, [], .confirmedNewPassword, [])
        try await verify(.timeout, [.accepted], .confirmedNewPassword, ["new"])
        try await verify(.cancelled, [.accepted], .confirmedNewPassword, ["new"])
    }

    @MainActor func testPreSubmissionTaskCancellationNeverCallsClient() async throws {
        let client = ProbeClient(.ok, []), old = try buffer(1), new = try buffer(2)
        let api = PasswordChangeReconciler(client: client, timeout: 1)
        let task = Task { @MainActor in try await api.changeAndReconcile(principal: "u@EXAMPLE.TEST", old: old, new: new) }
        task.cancel() // 同一 actor 还未让出执行权，任务尚未进入 API。
        do { _ = try await task.value; XCTFail() } catch { XCTAssertTrue(error is CancellationError) }
        let calls = await client.calls
        XCTAssertEqual(calls, [])
        for b in [old, new] { XCTAssertTrue(b.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }) }
    }

    func testInFlightTaskCancellationStartsOnlyBoundedProbe() async throws {
        let entered = expectation(description: "已进入改密客户端")
        let client = ProbeClient(.inFlight(entered), [.lateSuccess]), old = try buffer(1), new = try buffer(2)
        let api = PasswordChangeReconciler(client: client, timeout: 0.12)
        let task = Task { try await api.changeAndReconcile(principal: "u@EXAMPLE.TEST", old: old, new: new) }
        await fulfillment(of: [entered], timeout: 2)
        task.cancel()
        let result = try await task.value, calls = await client.calls
        XCTAssertEqual(result, .indeterminate(.timedOut))
        XCTAssertEqual(calls, ["change", "new"])
        for b in await client.buffers + [old, new] { XCTAssertTrue(b.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }) }
    }

    func testAliasedBuffersFailBeforeChangeOrProbe() async throws {
        let client = ProbeClient(.ok, []), shared = try buffer(1)
        do {
            _ = try await PasswordChangeReconciler(client: client, timeout: 1)
                .changeAndReconcile(principal: "u@EXAMPLE.TEST", old: shared, new: shared)
            XCTFail()
        } catch { XCTAssertEqual(error as? KerberosError, .invalidPassword) }
        let calls = await client.calls
        XCTAssertEqual(calls, [])
        XCTAssertTrue(shared.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
    }

    func testOldProbeOnlyAfterDefinitiveNewRejection() async throws {
        try await verify(.timeout, [.failed(.incorrectPassword), .accepted], .confirmedOldPassword, ["new", "old"])
        try await verify(.timeout, [.failed(.incorrectPassword), .failed(.incorrectPassword)],
                         .indeterminate(.bothRejected), ["new", "old"])
    }

    func testTransientProbeFailureNeverConfirmsEitherPassword() async throws {
        for (error, reason): (KerberosError, PasswordChangeResolution.Reason) in [
            (.kdcUnreachable, .unreachable), (.busy, .busy), (.timedOut, .timedOut), (.noTicket, .probeFailed)
        ] {
            try await verify(.timeout, [.failed(error)], .indeterminate(reason), ["new"])
            try await verify(.timeout, [.failed(.incorrectPassword), .failed(error)], .indeterminate(reason), ["new", "old"])
        }
    }

    func testWatchdogWipesBeforeNonCooperativeProbeReturns() async throws {
        let start = ContinuousClock.now
        try await verify(.timeout, [.lateSuccess], .indeterminate(.timedOut), ["new"], timeout: 0.12)
        XCTAssertLessThan(start.duration(to: .now), .milliseconds(800))
    }

    func testDefinitiveChangeFailurePropagatesWithoutProbeAndWipes() async throws {
        let client = ProbeClient(.rejected, []), old = try buffer(1), new = try buffer(2)
        do {
            _ = try await PasswordChangeReconciler(client: client, timeout: 1)
                .changeAndReconcile(principal: "u@EXAMPLE.TEST", old: old, new: new)
            XCTFail()
        } catch { XCTAssertEqual(error as? KerberosError, .incorrectPassword) }
        let calls = await client.calls
        XCTAssertEqual(calls, ["change"])
        for b in await client.buffers + [old, new] { XCTAssertTrue(b.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }) }
    }
}
