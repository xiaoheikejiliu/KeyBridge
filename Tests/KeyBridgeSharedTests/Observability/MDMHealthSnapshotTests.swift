import Foundation
import XCTest
import KeyBridgeShared

final class MDMHealthSnapshotTests: XCTestCase {
    func testJSONAndPlistRoundTripsAndStableSchemaFields() throws {
        let snapshot = try healthySnapshot()
        let json = try snapshot.encoded()
        let plist = try snapshot.encoded(as: .propertyList)
        XCTAssertEqual(try MDMHealthSnapshot.decode(json), snapshot)
        XCTAssertEqual(try MDMHealthSnapshot.decode(plist, as: .propertyList), snapshot)

        let jsonFields = try XCTUnwrap(JSONSerialization.jsonObject(with: json) as? [String: Any])
        let plistFields = try XCTUnwrap(PropertyListSerialization.propertyList(from: plist, format: nil) as? [String: Any])
        let stableKeys: Set<String> = [
            "schemaVersion", "clientVersion", "updatedAt", "kerberosStatus", "passwordDaysRemaining", "lastSyncAt",
            "lastSyncOutcome", "authDBStatus", "lastSelfHealAt", "networkMode", "recentErrorCodes",
        ]
        for fields in [jsonFields, plistFields] {
            XCTAssertEqual(Set(fields.keys), stableKeys)
            XCTAssertEqual(fields["schemaVersion"] as? Int, 1)
            XCTAssertEqual(fields["clientVersion"] as? String, "1.2.3")
            XCTAssertEqual(fields["kerberosStatus"] as? String, "healthy")
            XCTAssertEqual(fields["passwordDaysRemaining"] as? Int, 12)
            XCTAssertEqual(fields["lastSyncOutcome"] as? String, "success")
            XCTAssertEqual(fields["authDBStatus"] as? String, "healthy")
            XCTAssertEqual(fields["networkMode"] as? String, "online")
            XCTAssertEqual(fields["recentErrorCodes"] as? [String], ["timedOut", "directoryUnavailable"])
        }
        XCTAssertEqual(jsonFields["lastSyncAt"] as? String, "2026-12-14T08:30:00Z")
        XCTAssertEqual(plistFields["lastSyncAt"] as? Date, snapshot.lastSyncAt)
    }

    func testExpiryDayBoundaryInExtensionAttribute() throws {
        for (days, status) in [(0, "DEGRADED"), (1, "OK")] {
            let summary = MDMExtensionAttribute.summary(for: try healthySnapshot(passwordDaysRemaining: days))
            XCTAssertEqual(summary, "\(status)|days=\(days)|authdb=healthy|sync=2026-12-14T08:30:00Z")
        }
    }

    func testUnknownFieldsAreNotRetainedAndInvalidFieldsFailClosed() throws {
        let json = try healthySnapshot().encoded()
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: json) as? [String: Any])
        fields["unexpected"] = "CN=Demo User,DC=example,DC=invalid"
        let decoded = try MDMHealthSnapshot.decode(JSONSerialization.data(withJSONObject: fields))
        XCTAssertEqual(decoded, try healthySnapshot())
        XCTAssertEqual(try decoded.encoded(), json)

        fields["schemaVersion"] = 2
        XCTAssertThrowsError(try MDMHealthSnapshot.decode(JSONSerialization.data(withJSONObject: fields))) {
            XCTAssertEqual($0 as? MDMHealthSnapshotError, .unsupportedSchemaVersion)
        }
        fields["schemaVersion"] = 1
        fields["recentErrorCodes"] = ["untrusted original stderr text"]
        XCTAssertThrowsError(try MDMHealthSnapshot.decode(JSONSerialization.data(withJSONObject: fields))) {
            XCTAssertEqual($0 as? MDMHealthSnapshotError, .invalidSnapshot)
        }
        fields["recentErrorCodes"] = Array(repeating: "timedOut", count: MDMHealthSnapshot.maximumRecentErrorCodes + 1)
        XCTAssertThrowsError(try MDMHealthSnapshot.decode(JSONSerialization.data(withJSONObject: fields))) {
            XCTAssertEqual($0 as? MDMHealthSnapshotError, .invalidSnapshot)
        }
    }

    func testVersionValidationAndBoundedTypedErrorCodes() throws {
        for invalid in ["1.2.3-secret", "1.2.3\n", "demo.user", "1..3", "1234567890", "1.2.1234567"] {
            XCTAssertThrowsError(try MDMHealthSnapshot(clientVersion: invalid)) {
                XCTAssertEqual($0 as? MDMHealthSnapshotError, .invalidClientVersion)
            }
        }
        let codes = [.timedOut] as [AuditErrorCode] + Array(repeating: .internalFailure, count: 24)
        let snapshot = try MDMHealthSnapshot(clientVersion: "1.0.0", recentErrorCodes: codes)
        XCTAssertEqual(snapshot.recentErrorCodes, Array(codes.prefix(MDMHealthSnapshot.maximumRecentErrorCodes)))
        XCTAssertEqual(try MDMHealthSnapshot.decode(snapshot.encoded()), snapshot)
        XCTAssertEqual(try MDMHealthSnapshot.decode(snapshot.encoded(as: .propertyList), as: .propertyList), snapshot)
    }
}

func healthySnapshot(passwordDaysRemaining: Int = 12) throws -> MDMHealthSnapshot {
    let clock = ISO8601DateFormatter()
    return try MDMHealthSnapshot(
        clientVersion: "1.2.3",
        updatedAt: XCTUnwrap(clock.date(from: "2026-12-14T09:00:00Z")),
        kerberosStatus: .healthy,
        passwordDaysRemaining: passwordDaysRemaining,
        lastSyncAt: XCTUnwrap(clock.date(from: "2026-12-14T08:30:00Z")),
        lastSyncOutcome: .success,
        authDBStatus: .healthy,
        lastSelfHealAt: XCTUnwrap(clock.date(from: "2026-12-14T08:00:00Z")),
        networkMode: .online,
        recentErrorCodes: [.timedOut, .directoryUnavailable]
    )
}
