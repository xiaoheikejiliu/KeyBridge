import Foundation
import XCTest
@testable import KeyBridgeShared

final class AuditTests: XCTestCase {
    func testUntrustedMetadataNeverReachesDiagnosticJSONOrSink() throws {
        let pass = "synthetic-P@ss!42"
        let shadow = "synthetic-shadow-data-43881"
        let bearer = "Bearer mock.jwt.payload"
        let username = "demo.user@example.invalid"
        let largeBase64 = String(repeating: "QUJD", count: 200)
        let controls = "online\r\nINJECTED\u{0000}"
        let dn = "CN=Example User,OU=Staff,DC=example,DC=invalid"
        let stderr = "mock tool: user not found"
        let secretKey = "private-person@example.invalid"

        let sink = RecordingAuditSink()
        let collector = AuditCollector(sink: sink)
        collector.record(AuditEvent(kind: .authentication, outcome: .blocked, errorCode: .policyRejected, metadata: [
            "newPASSWORD": pass, "ShadowHash": shadow, "AccessToken": bearer, "userName": username,
            "method": pass, "source": largeBase64, "networkMode": controls, "stage": dn, "trigger": stderr,
            secretKey: "agent",
        ]))

        let diagnostics = try collector.diagnosticJSON()
        let diagnosticText = try XCTUnwrap(String(data: diagnostics, encoding: .utf8))
        let sentEvent = try XCTUnwrap(sink.events.first)
        let marker = AuditRedactor.replacement
        XCTAssertEqual(sentEvent.metadata, [
            "username": marker, "redacted": marker, "method": marker, "source": marker,
            "networkMode": marker, "stage": marker, "trigger": marker,
        ])
        XCTAssertEqual(collector.recentEvents(), [sentEvent])
        XCTAssertEqual(sentEvent.errorCode, .policyRejected)
        let sinkText = try XCTUnwrap(String(data: JSONEncoder().encode(sentEvent), encoding: .utf8))
        for text in [diagnosticText, sinkText] {
            for forbidden in [pass, shadow, bearer, "mock.jwt.payload", username, "QUJDQUJD", "INJECTED",
                              dn, stderr, secretKey, "newPASSWORD", "ShadowHash", "AccessToken"] {
                XCTAssertFalse(text.contains(forbidden))
            }
            XCTAssertFalse(text.contains { $0.isNewline || $0 == "\u{0000}" })
        }
        for forbidden in [bearer, username, shadow] {
            XCTAssertEqual(AuditRedactor.redact(["method": forbidden]), ["method": marker])
        }
    }

    func testMetadataUsesFiniteFieldSpecificVocabulary() {
        XCTAssertEqual(AuditRedactor.redact([
            "method": "local", "source": "agent", "stage": "apply", "networkMode": "online", "trigger": "manual",
        ]), ["method": "local", "source": "agent", "stage": "apply", "networkMode": "online", "trigger": "manual"])
        let unknownFields = Dictionary(uniqueKeysWithValues: (0..<200).map { ("unknown\($0)", "local") })
        XCTAssertEqual(AuditRedactor.redact(unknownFields), ["redacted": AuditRedactor.replacement])
        XCTAssertEqual(AuditRedactor.redact([
            "PASSWORD": "local", "upn": "agent", "source": "local", "method": "LOCAL", "username": "agent",
        ]), ["redacted": AuditRedactor.replacement, "username": AuditRedactor.replacement,
             "source": AuditRedactor.replacement, "method": AuditRedactor.replacement])
    }

    func testRingEvictsOldestAndSinkReceivesAllEvents() {
        let sink = RecordingAuditSink()
        let collector = AuditCollector(capacity: 3, sink: sink)
        let events = AuditEventKind.allCases.enumerated().map { index, kind in
            // Intentionally reversed time: retention follows insertion order.
            AuditEvent(kind: kind, outcome: .success, timestamp: Date(timeIntervalSince1970: Double(100 - index)))
        }
        XCTAssertTrue(collector.recentEvents().isEmpty)
        for (index, event) in events.enumerated() {
            collector.record(event)
            XCTAssertEqual(collector.recentEvents(), Array(events.prefix(index + 1).suffix(3)))
        }
        XCTAssertEqual(sink.events, events)
    }

    func testConcurrentRecordingAndSnapshotsAreBoundedAndComplete() {
        let capacity = 17
        let count = 512
        let sink = RecordingAuditSink()
        let collector = AuditCollector(capacity: capacity, sink: sink)
        DispatchQueue.concurrentPerform(iterations: count) { index in
            collector.record(AuditEvent(kind: .passwordSync, outcome: .success, timestamp: Date(timeIntervalSince1970: Double(index))))
            let snapshot = collector.recentEvents()
            XCTAssertLessThanOrEqual(snapshot.count, capacity)
            XCTAssertEqual(Set(snapshot.map(\.timestamp)).count, snapshot.count)
        }
        let snapshot = collector.recentEvents()
        let delivered = sink.events
        XCTAssertEqual(snapshot.count, capacity)
        XCTAssertEqual(delivered.count, count)
        XCTAssertEqual(Set(delivered.map(\.timestamp.timeIntervalSince1970)), Set((0..<count).map(Double.init)))
        XCTAssertTrue(Set(snapshot.map(\.timestamp)).isSubset(of: Set(delivered.map(\.timestamp))))
    }
}

private final class RecordingAuditSink: AuditSink, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [AuditEvent] = []

    var events: [AuditEvent] { lock.withLock { storage } }

    func record(_ event: AuditEvent) {
        lock.withLock { storage.append(event) }
    }
}
