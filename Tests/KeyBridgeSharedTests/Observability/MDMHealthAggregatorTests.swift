import XCTest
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
        for code in AuditErrorCode.allCases { try update(code) }
        var snapshot = try MDMExtensionAttribute.read(from: destination)
        XCTAssertEqual(snapshot.authDBStatus, .healthy)
        XCTAssertEqual(snapshot.lastSelfHealAt, date)
        XCTAssertEqual(snapshot.recentErrorCodes, Array(AuditErrorCode.allCases.reversed().prefix(MDMHealthSnapshot.maximumRecentErrorCodes)))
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
