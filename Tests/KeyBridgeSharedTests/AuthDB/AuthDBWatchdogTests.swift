import Foundation
import os
import XCTest
@_spi(Daemon) @testable import KeyBridgeShared

private enum FixtureError: Error { case failed }

private final class FakeConsole: AuthDBRunning, PluginSignatureVerifier {
    enum Fault { case read, denied, write, failedAfterCommit, signatureChanged, concurrentChange, ignored, lostMetadata, stampsModified }
    private let gate: AuthDBRepairGate?
    private let failure: SystemPluginSignatureVerifier.Failure?
    var verifier: any PluginSignatureVerifier { self }
    let steps = OSAllocatedUnfairLock(initialState: [String]())
    private let fault: Fault?
    private let xml: OSAllocatedUnfairLock<Data>
    let reads = OSAllocatedUnfairLock(initialState: 0)
    let writes = OSAllocatedUnfairLock(initialState: 0)

    init(_ data: Data = ConsoleFixture.xml(), fault: Fault? = nil,
         failure: SystemPluginSignatureVerifier.Failure? = nil, gate: AuthDBRepairGate? = nil) {
        self.gate = gate
        self.failure = failure
        self.fault = fault
        xml = OSAllocatedUnfairLock(initialState: data)
    }

    func simulateOTA() { xml.withLock { $0 = ConsoleFixture.xml() } }

    func verify() throws {
        let count = steps.withLock { $0.append("verify"); return $0.filter { $0 == "verify" }.count }
        if let failure { throw failure }
        if fault == .signatureChanged && count == 2 { throw FixtureError.failed }
    }

    func read() throws -> Data {
        steps.withLock { $0.append("read") }
        let count = reads.withLock { $0 += 1; return $0 }
        if fault == .read { throw FixtureError.failed }
        if fault == .concurrentChange && count == 2 { return ConsoleFixture.xml(["loginwindow:login"]) }
        return xml.withLock { $0 }
    }

    func requireWriteAccess() throws {
        try gate?.withAuthorization {}
        if fault == .denied { throw AuthDBCommandRunner.Failure.unauthorized }
    }

    func commit(_ request: AuthDBVerifiedWrite<FakeConsole>) throws {
        let rule = request.target
        let performWrite: @Sendable () throws -> Void = {
            self.steps.withLock { $0.append("write") }
            self.writes.withLock { $0 += 1 }
            switch self.fault {
            case .write: throw FixtureError.failed
            case .failedAfterCommit:
                self.xml.withLock { $0 = rule.xml }
                throw AuthDBCommandRunner.Failure.commandFailed
            case .ignored: break
            case .lostMetadata:
                let changed = String(decoding: rule.xml, as: UTF8.self).replacingOccurrences(of: "future", with: "lost")
                self.xml.withLock { $0 = Data(changed.utf8) }
            case .stampsModified:
                // 真实 `security authorizationdb write` 会把 modified 改为写入时刻。
                var fields = try XCTUnwrap(PropertyListSerialization.propertyList(from: rule.xml, format: nil) as? [String: Any])
                fields["modified"] = 819_147_055.441_252_95
                let stamped = try PropertyListSerialization.data(fromPropertyList: fields, format: .xml, options: 0)
                self.xml.withLock { $0 = stamped }
            default: self.xml.withLock { $0 = rule.xml }
            }
        }
        if let gate {
            try gate.withAuthorization(performWrite)
        } else {
            try performWrite()
        }
    }
}

/// 前 N 个间隔推进虚拟时间，随后进入可取消的真实睡眠。
private final class InspectionClock: RenewalClock {
    let sleeps = OSAllocatedUnfairLock(initialState: [Duration]())
    let sleeping = XCTestExpectation(description: "等待取消")
    let ticks: Int
    init(ticks: Int) { self.ticks = ticks }
    func now() -> Date {
        Date(timeIntervalSince1970: sleeps.withLock { Double($0.reduce(Duration.zero, +).components.seconds) })
    }
    func sleep(for delay: Duration) async throws {
        let count = sleeps.withLock { $0.append(delay); return $0.count }
        if count > ticks {
            if count == ticks + 1 { sleeping.fulfill() }
            try await Task.sleep(for: .seconds(5))
            XCTFail("巡检未及时取消")
            throw FixtureError.failed
        }
    }
}

final class AuthDBWatchdogTests: XCTestCase {
    private typealias F = ConsoleFixture

    func testManagedGateChangesWithoutRestartAndRevokesOnInvalidSnapshot() async throws {
        let credential = OSAllocatedUnfairLock(initialState: true)
        let gate = AuthDBRepairGate { credential.withLock { $0 } }
        let runner = FakeConsole(gate: gate)
        let watchdog = AuthDBWatchdog(runner: runner, directory: try temporaryRoot(self).appendingPathComponent("backup"))
        func snapshot(_ values: [String: Any], forced: Bool = true) -> ConfigSnapshot {
            let parsed = KeyBridgeConfig.parse(values)
            return .init(config: parsed.config, forcedKeys: forced ? [.authDBRepairEnabled] : [], issues: parsed.issues)
        }
        let enabled = snapshot(["authDBRepairEnabled": true])
        let disabled = snapshot(["authDBRepairEnabled": false])
        let failed = snapshot(["authDBRepairEnabled": true, "ldapsPort": -1])
        let local = snapshot(["authDBRepairEnabled": true], forced: false)
        for (input, uid, status): (ConfigSnapshot, uid_t, AuthDBHealthSnapshot.Status) in [
            (enabled, 0, .healed), (disabled, 0, .writeDenied), (enabled, 0, .healed),
            (failed, 0, .writeDenied), (local, 0, .writeDenied), (enabled, 501, .writeDenied)
        ] {
            runner.simulateOTA()
            gate.update(input, euid: uid)
            let event = await watchdog.checkNow()
            XCTAssertEqual(event.status, status)
            if status == .writeDenied { XCTAssertNil(event.snapshotPath) }
        }
        gate.update(enabled, euid: 0)
        credential.withLock { $0 = false }
        let revoked = await watchdog.checkNow()
        XCTAssertEqual(revoked.status, .writeDenied)
        XCTAssertEqual(runner.writes.withLock { $0 }, 2)
    }

    func testRepairGateReverifiesFullManagedSnapshotAtWriteTime() async throws {
        let goodSnapshot: ConfigSnapshot = {
            let parsed = KeyBridgeConfig.parse(["authDBRepairEnabled": true])
            return .init(config: parsed.config, forcedKeys: [.authDBRepairEnabled], issues: parsed.issues)
        }()
        let brokenSnapshot: ConfigSnapshot = {
            let parsed = KeyBridgeConfig.parse([:], failedKeys: [.kdcOverrides])
            return .init(config: parsed.config, forcedKeys: [.authDBRepairEnabled], issues: parsed.issues)
        }()
        // 前两次（requireWriteAccess）放行，第三次正好在最终 commit 启动闭包边界失效；随后恢复正常可自愈。
        let readCount = OSAllocatedUnfairLock(initialState: 0)
        let gate = AuthDBRepairGate(
            authorized: { true },
            readManagedSnapshot: {
                let n = readCount.withLock { $0 += 1; return $0 }
                return n == 3 ? brokenSnapshot : goodSnapshot
            },
            effectiveUID: { 0 }
        )
        let runner = FakeConsole(gate: gate)
        let watchdog = AuthDBWatchdog(runner: runner, directory: try temporaryRoot(self).appendingPathComponent("fresh"))
        gate.update(goodSnapshot, euid: 0)
        runner.simulateOTA()
        let denied = await watchdog.checkNow()
        XCTAssertEqual(denied.status, .writeDenied)
        XCTAssertEqual(runner.writes.withLock { $0 }, 0)
        // 瞬时读取故障恢复后，下一次巡检无需重复回调也能正常自愈。
        let healed = await watchdog.checkNow()
        XCTAssertEqual(healed.status, .healed)
        XCTAssertEqual(runner.writes.withLock { $0 }, 1)
    }

    func testBadSignatureOrPathBlocksBeforeAnyWriteEvenWhenChainHealthy() async throws {
        let root = try temporaryRoot(self)
        for fault in [SystemPluginSignatureVerifier.Failure.invalidSignature, .unsafeBundle] {
            for chain in [F.native, F.healthy] {
                let runner = FakeConsole(F.xml(chain), failure: fault)
                let watchdog = AuthDBWatchdog(runner: runner,
                                              directory: root.appendingPathComponent("never"))
                let event = await watchdog.checkNow()
                XCTAssertEqual(event.status, .signatureBlocked)
                XCTAssertNil(event.snapshotPath)
                XCTAssertEqual(runner.writes.withLock { $0 }, 0)
            }
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path), [])
    }

    func testInvalidClassBlocksBeforeBackupOrWrite() async throws {
        let root = try temporaryRoot(self)
        for field in F.invalidClasses {
            let runner = FakeConsole(F.xml(classField: field))
            let watchdog = AuthDBWatchdog(runner: runner, directory: root.appendingPathComponent("never"))
            let event = await watchdog.checkNow()
            XCTAssertEqual(event.status, .invalidRule)
            XCTAssertEqual(runner.writes.withLock { $0 }, 0)
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path), [])
    }

    func testInvalidInputAccessOrBackupPreventsWrite() async throws {
        let root = try temporaryRoot(self)
        let directory = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: directory, withDestinationURL: root)
        let cases: [(FakeConsole, AuthDBHealthSnapshot.Status)] = [
            (FakeConsole(fault: .read), .readFailed),
            (FakeConsole(Data("not xml".utf8)), .invalidRule),
            (FakeConsole(F.xml([F.plugin])), .invalidRule),
            (FakeConsole(fault: .denied), .writeDenied),
            (FakeConsole(), .backupFailed)
        ]
        for (runner, status) in cases {
            let watchdog = AuthDBWatchdog(runner: runner, directory: directory)
            let event = await watchdog.checkNow()
            XCTAssertEqual(event.status, status)
            XCTAssertNil(event.snapshotPath)
            XCTAssertEqual(runner.writes.withLock { $0 }, 0)
        }
    }

    func testReverifyBeforeLastReadAndReconcileAmbiguousExitWithoutRetry() async throws {
        let directory = try temporaryRoot(self).appendingPathComponent("backups")
        for fault in [FakeConsole.Fault.write, .failedAfterCommit] {
            let runner = FakeConsole(fault: fault)
            let watchdog = AuthDBWatchdog(runner: runner, directory: directory)
            let event = await watchdog.checkNow()
            XCTAssertEqual(event.status, fault == .write ? .writeFailed : .healed)
            XCTAssertEqual(runner.steps.withLock { $0 }, ["read", "verify", "verify", "read", "write", "read"])
            XCTAssertEqual(runner.writes.withLock { $0 }, 1)
            XCTAssertNotNil(event.snapshotPath)
        }
    }

    func testSystemModifiedStampOnWriteCountsAsHealedAndStaysHealthy() async throws {
        let directory = try temporaryRoot(self).appendingPathComponent("backups")
        let runner = FakeConsole(fault: .stampsModified)
        let watchdog = AuthDBWatchdog(runner: runner, directory: directory)
        let event = await watchdog.checkNow()
        XCTAssertEqual(event.status, .healed)
        XCTAssertEqual(runner.steps.withLock { $0 }, ["read", "verify", "verify", "read", "write", "read"])
        let next = await watchdog.checkNow()
        XCTAssertEqual(next.status, .healthy)
        XCTAssertEqual(runner.writes.withLock { $0 }, 1)
        XCTAssertEqual(try AuthDBRuleParser.parse(runner.read()).mechanisms, F.healthy)
    }

    func testWriteFailureAndFullReadbackMismatchKeepExactSnapshot() async throws {
        let directory = try temporaryRoot(self).appendingPathComponent("backups")
        for fault in [FakeConsole.Fault.write, .ignored, .lostMetadata, .concurrentChange, .signatureChanged] {
            let runner = FakeConsole(fault: fault)
            let watchdog = AuthDBWatchdog(runner: runner, directory: directory)
            let event = await watchdog.checkNow()
            XCTAssertEqual(event.status, fault == .signatureChanged ? .signatureBlocked : .writeFailed)
            if fault == .signatureChanged { XCTAssertEqual(runner.reads.withLock { $0 }, 1) }
            XCTAssertEqual(event.drift, [.missing])
            let file = URL(fileURLWithPath: try XCTUnwrap(event.snapshotPath))
            XCTAssertEqual(try Data(contentsOf: file), F.xml())
            let blocked = fault == .concurrentChange || fault == .signatureChanged
            XCTAssertEqual(runner.writes.withLock { $0 }, blocked ? 0 : 1)
        }
    }

    func testImmediateInspectionPeriodicOTAAndCancellation() async throws {
        let directory = try temporaryRoot(self).appendingPathComponent("backups")
        let runner = FakeConsole(F.xml(F.healthy))
        let clock = InspectionClock(ticks: 3)
        let watchdog = AuthDBWatchdog(runner: runner, directory: directory, clock: clock)
        let events = OSAllocatedUnfairLock(initialState: [AuthDBHealthSnapshot]())
        let task = Task {
            await watchdog.run { event in
                let count = events.withLock { $0.append(event); return $0.count }
                if count == 2 { runner.simulateOTA() }
            }
        }
        await fulfillment(of: [clock.sleeping], timeout: 2)
        task.cancel()
        await task.value
        let results = events.withLock { $0 }
        XCTAssertEqual(results.map(\.status), [.healthy, .healthy, .healed, .healthy])
        XCTAssertEqual(results.map(\.timestamp.timeIntervalSince1970), [0, 60, 120, 180])
        XCTAssertEqual(clock.sleeps.withLock { $0 }, Array(repeating: .seconds(60), count: 4))
        XCTAssertEqual(runner.writes.withLock { $0 }, 1)
        XCTAssertEqual(runner.reads.withLock { $0 }, 6)
        let saved = try XCTUnwrap(results.compactMap(\.snapshotPath).first)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: saved)), F.xml())
        XCTAssertEqual(try AuthDBRuleParser.parse(runner.read()).mechanisms, F.healthy)
        XCTAssertEqual(try JSONDecoder().decode([AuthDBHealthSnapshot].self, from: JSONEncoder().encode(results)), results)

        let resumed = XCTestExpectation(description: "取消后可重启")
        let restart = Task { await watchdog.run { _ in resumed.fulfill() } }
        await fulfillment(of: [resumed], timeout: 2)
        restart.cancel()
        await restart.value
        XCTAssertEqual(runner.writes.withLock { $0 }, 1)
    }

    func testReadOnlyWatchdogAndAgentXPCShareHealthWithoutLosingFields() async throws {
        let root = try temporaryRoot(self)
        let file = root.appendingPathComponent("health.json")
        let aggregator = MDMHealthAggregator(clientVersion: "0.1.0", reporter: .init(destination: file))
        let server = AnonymousServer(aggregator: aggregator)
        defer { server.listener.invalidate() }
        let runner = FakeConsole(fault: .denied)
        let watchdog = AuthDBWatchdog(runner: runner, directory: root.appendingPathComponent("never"))
        let client = server.client()
        let report = try AgentHealthReport(kerberosStatus: .expired, passwordDaysRemaining: 0,
                                           networkMode: .offline, recentErrorCode: .syncFailed)
        async let agent: Void = client.reportAgentHealth(report)
        let event = await watchdog.checkNow()
        XCTAssertEqual(event.status, .writeDenied)
        try aggregator.update(authDB: event)
        try await agent
        let snapshot = try MDMExtensionAttribute.read(from: file)
        XCTAssertEqual(snapshot.kerberosStatus, .expired)
        XCTAssertEqual(snapshot.passwordDaysRemaining, 0)
        XCTAssertEqual(snapshot.networkMode, .offline)
        XCTAssertEqual(snapshot.authDBStatus, .drifted)
        XCTAssertEqual(Set(snapshot.recentErrorCodes), [.authDBMismatch, .syncFailed])
        XCTAssertEqual(runner.writes.withLock { $0 }, 0)

        // 读失败不能被当成首次发布，也不能覆盖损坏文件。
        let invalid = Data("invalid".utf8)
        try invalid.write(to: file)
        XCTAssertThrowsError(try aggregator.update(authDB: event))
        XCTAssertEqual(try Data(contentsOf: file), invalid)
    }

    func testDelayedStartCanCancelWithoutReading() async throws {
        let directory = try temporaryRoot(self).appendingPathComponent("backups")
        let runner = FakeConsole()
        let clock = InspectionClock(ticks: 0)
        let watchdog = AuthDBWatchdog(runner: runner, directory: directory,
                                      clock: clock, interval: .seconds(13))
        let task = Task { await watchdog.run(checkImmediately: false) { _ in XCTFail("不应产生事件") } }
        await fulfillment(of: [clock.sleeping], timeout: 2)
        task.cancel()
        await task.value
        XCTAssertEqual(clock.sleeps.withLock { $0 }, [.seconds(13)])
        XCTAssertEqual(runner.reads.withLock { $0 }, 0)
        XCTAssertEqual(runner.writes.withLock { $0 }, 0)
    }
}
