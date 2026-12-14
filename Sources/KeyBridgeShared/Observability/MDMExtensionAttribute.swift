import Foundation

/// Read-only helper for MDM tooling. JSON and Plist are decoded explicitly, never echoed.
public enum MDMExtensionAttribute {
    public static func read(
        from url: URL = MDMHealthReporter.defaultURL,
        as format: MDMHealthFormat = .json
    ) throws -> MDMHealthSnapshot {
        try MDMHealthSnapshot.decode(MDMHealthFile.readSnapshot(from: url), as: format)
    }

    public static func summary(
        from url: URL = MDMHealthReporter.defaultURL,
        as format: MDMHealthFormat = .json
    ) throws -> String {
        summary(for: try read(from: url, as: format))
    }

    /// Nil fields are rendered as `unknown`. Staleness can be assessed separately via `updatedAt`.
    public static func summary(for snapshot: MDMHealthSnapshot) -> String {
        let status: String
        if snapshot.kerberosStatus == .expired || snapshot.kerberosStatus == .unavailable
            || snapshot.authDBStatus == .drifted || snapshot.networkMode == .offline
            || snapshot.lastSyncOutcome.map({ $0 != .success }) == true
            || snapshot.passwordDaysRemaining.map({ $0 <= 0 }) == true {
            status = "DEGRADED"
        } else if snapshot.kerberosStatus == .healthy && snapshot.authDBStatus == .healthy
            && snapshot.networkMode == .online && snapshot.lastSyncOutcome == .success
            && snapshot.lastSyncAt != nil {
            status = "OK"
        } else {
            status = "UNKNOWN"
        }
        let days = snapshot.passwordDaysRemaining.map(String.init) ?? "unknown"
        let sync = snapshot.lastSyncAt.map { ISO8601DateFormatter().string(from: $0) } ?? "unknown"
        return "\(status)|days=\(days)|authdb=\(snapshot.authDBStatus.rawValue)|sync=\(sync)"
    }
}
