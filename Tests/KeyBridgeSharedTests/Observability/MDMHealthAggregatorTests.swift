import XCTest
import os
@_spi(Daemon) @testable import KeyBridgeShared

final class MDMHealthAggregatorTests: XCTestCase {
    func testReportWireSchemaAndRejection() throws {
        let report = try AgentHealthReport(kerberosStatus: .healthy, passwordDaysRemaining: 0,
            lastSyncAt: Date(timeIntervalSince1970: 100), lastSyncOutcome: .degraded, networkMode: .online,
            recentErrorCode: .syncFailed)
        let data = try report.encoded()
        XCTAssertEqual(try AgentHealthReport.decode(data), report)
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Set(fields.keys), ["kerberosStatus", "passwordDaysRemaining", "lastSyncAt", "lastSyncOutcome", "networkMode", "recentErrorCode"])
        for (key, value): (String, Any) in [("username", "sensitive"), ("recentErrorCode", "unknown text"),
            ("passwordDaysRemaining", 3651), ("passwordDaysRemaining", -3651), ("lastSyncAt", 1e15)] {
            var bad = fields
            bad[key] = value
            XCTAssertThrowsError(try AgentHealthReport.decode(JSONSerialization.data(withJSONObject: bad))) {
                XCTAssertEqual($0 as? MDMHealthSnapshotError, .invalidSnapshot)
            }
        }
    }

    func testAgentCanOnlyConstructAndDecodeProjectedErrorCodes() throws {
        let projected: Set<AuditErrorCode> = [.authenticationFailed, .policyRejected, .syncFailed, .keychainNotUpdated]
        for code in AuditErrorCode.allCases {
            let fields = ["kerberosStatus": "healthy", "networkMode": "online", "recentErrorCode": code.rawValue]
            let wire = try JSONEncoder().encode(fields)
            if projected.contains(code) {
                let report = try AgentHealthReport(kerberosStatus: .healthy, networkMode: .online, recentErrorCode: code)
                XCTAssertEqual(try AgentHealthReport.decode(wire), report)
                continue
            }
            XCTAssertThrowsError(try AgentHealthReport(kerberosStatus: .healthy, networkMode: .online, recentErrorCode: code))
            XCTAssertThrowsError(try AgentHealthReport.decode(wire)) {
                XCTAssertEqual($0 as? MDMHealthSnapshotError, .invalidSnapshot)
            }
        }
    }

    func testDuplicateSkipsWritesAndBurstReturnsRateLimitedUntilNextWindow() throws {
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: destination) }
        let syncs = OSAllocatedUnfairLock(initialState: 0)
        let clock = OSAllocatedUnfairLock(initialState: ContinuousClock.now)
        let reporter = MDMHealthReporter(destination: destination, synchronizeDirectory: { _ in syncs.withLock { $0 += 1 } })
        let aggregator = MDMHealthAggregator(clientVersion: "1.0.0", reporter: reporter, now: { clock.withLock { $0 } })
        func update(_ days: Int, _ error: AuditErrorCode? = nil) throws {
            try aggregator.update(agent: .init(kerberosStatus: .healthy, passwordDaysRemaining: days,
                                               networkMode: .online, recentErrorCode: error))
        }
        try update(0, .syncFailed)
        try aggregator.update(authDB: .init(status: .backupFailed, timestamp: Date(), snapshotPath: "", drift: []))
        for _ in 0..<10 { try update(0, .syncFailed); try update(0) }
        XCTAssertEqual(syncs.withLock { $0 }, 2)
        for days in 1...3 { try update(days) }
        XCTAssertThrowsError(try update(4)) { XCTAssertEqual($0 as? KeyBridgeXPCError, .rateLimited) }
        try update(3) // 达到写入上限后仍可确认已发布的状态。
        XCTAssertEqual(syncs.withLock { $0 }, 5)
        clock.withLock { $0 += .seconds(1) }
        try update(4)
        XCTAssertEqual(try MDMExtensionAttribute.read(from: destination).passwordDaysRemaining, 4)
    }

    func testVisibleButUnconfirmedSnapshotDoesNotSuppressRetry() throws {
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: destination) }
        let syncs = OSAllocatedUnfairLock(initialState: 0)
        let reporter = MDMHealthReporter(destination: destination, synchronizeDirectory: { _ in
            if syncs.withLock({ $0 += 1; return $0 }) == 1 { throw MDMHealthFileError.ioFailure(.synchronizeDirectory) }
        })
        let aggregator = MDMHealthAggregator(clientVersion: "1.0.0", reporter: reporter)
        let report = try AgentHealthReport(kerberosStatus: .healthy, networkMode: .online)
        XCTAssertThrowsError(try aggregator.update(agent: report))
        try aggregator.update(agent: report)
        try aggregator.update(agent: report)
        XCTAssertEqual(syncs.withLock { $0 }, 2)
    }

    func testInterleavedWritersKeepOwnedFieldsAndNewestUniqueCodes() throws {
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: destination) }
        let aggregator = MDMHealthAggregator(clientVersion: "1.2.3", reporter: .init(destination: destination))
        let date = Date(timeIntervalSince1970: 123456)
        func update(_ code: AuditErrorCode) throws {
            try aggregator.update(agent: .init(kerberosStatus: .expired, passwordDaysRemaining: 3,
                lastSyncAt: date, lastSyncOutcome: .failure, networkMode: .offline, recentErrorCode: code))
        }
        try aggregator.update(authDB: .init(status: .healed, timestamp: date, snapshotPath: "private-path", drift: []))
        let agentCodes: [AuditErrorCode] = [.syncFailed, .keychainNotUpdated, .policyRejected]
        for code in agentCodes { try update(code) }
        var snapshot = try MDMExtensionAttribute.read(from: destination)
        XCTAssertEqual(snapshot.authDBStatus, .healthy)
        XCTAssertEqual(snapshot.lastSelfHealAt, date)
        XCTAssertEqual(snapshot.recentErrorCodes, Array(agentCodes.reversed()))
        try aggregator.update(authDB: .init(status: .backupFailed, timestamp: date, snapshotPath: "private-path", drift: []))
        snapshot = try MDMExtensionAttribute.read(from: destination)
        XCTAssertEqual(snapshot.recentErrorCodes.first, .selfHealFailed)
        XCTAssertEqual(snapshot.recentErrorCodes.count, Set(snapshot.recentErrorCodes).count)
        XCTAssertEqual(snapshot.authDBStatus, .drifted)
        XCTAssertEqual(snapshot.lastSelfHealAt, date)
        XCTAssertEqual(snapshot.kerberosStatus, .expired)
        XCTAssertEqual(snapshot.passwordDaysRemaining, 3)
        XCTAssertEqual(snapshot.lastSyncAt, date)
        XCTAssertEqual(snapshot.lastSyncOutcome, .failure)
        XCTAssertEqual(snapshot.networkMode, .offline)
        XCTAssertFalse(String(decoding: try Data(contentsOf: destination), as: UTF8.self).contains("private-path"))
    }
}
