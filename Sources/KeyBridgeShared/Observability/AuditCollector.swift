import Foundation
import os

public protocol AuditSink: Sendable {
    /// Only receives sanitized, immutable events. Implementations must support concurrent calls.
    func record(_ event: AuditEvent)
}

public struct UnifiedLogAuditSink: AuditSink {
    public init() {}

    public func record(_ event: AuditEvent) {
        let logger = KeyBridgeLog.logger(event.kind.logCategory)
        let code = event.errorCode?.rawValue ?? "none"
        let time = event.timestamp.timeIntervalSince1970
        let metadata = event.metadata.sorted { $0.key < $1.key }
            .map { "\($0.key)=\($0.value)" }.joined(separator: ",")
        logger.notice("event=\(event.kind.rawValue, privacy: .public) outcome=\(event.outcome.rawValue, privacy: .public) errorCode=\(code, privacy: .public) unixTime=\(time, privacy: .public) metadata=\(metadata, privacy: .public)")
    }
}

/// In-process ring; each executable can use `shared` or inject its own sink and capacity.
public final class AuditCollector: @unchecked Sendable {
    public static let shared = AuditCollector()

    private let capacity: Int
    private let sink: any AuditSink
    private let lock = NSLock()
    // Both ring and nextWrite are accessed only while holding lock.
    private var ring: [AuditEvent] = []
    private var nextWrite = 0

    /// A nonpositive capacity disables buffering but keeps the sink enabled.
    public init(capacity: Int = 200, sink: any AuditSink = UnifiedLogAuditSink()) {
        self.capacity = max(0, capacity)
        self.sink = sink
    }

    public func record(_ event: AuditEvent) {
        if capacity > 0 {
            lock.withLock {
                if ring.count < capacity {
                    ring.append(event)
                } else {
                    ring[nextWrite] = event
                    nextWrite = (nextWrite + 1) % capacity
                }
            }
        }
        // Never call a sink while holding the ring lock. Concurrent sink calls need not
        // follow the same order as ring insertion.
        sink.record(event)
    }

    /// Oldest to newest in insertion order, not in timestamp order.
    public func recentEvents() -> [AuditEvent] {
        lock.withLock {
            guard nextWrite != 0 else { return ring }
            return Array(ring[nextWrite...] + ring[..<nextWrite])
        }
    }

    public func diagnosticJSON() throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(recentEvents())
    }
}
