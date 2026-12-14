import Foundation

public enum MDMHealthFormat: Sendable {
    case json, propertyList
}

public enum MDMHealthSnapshotError: Error, Equatable, Sendable {
    case unsupportedSchemaVersion, invalidClientVersion, invalidTimestamp, invalidSnapshot
}

/// Device health only. No user identifiers, free-form diagnostics or credential fields.
public struct MDMHealthSnapshot: Codable, Equatable, Sendable {
    public enum KerberosStatus: String, Codable, Sendable { case healthy, expired, unavailable, unknown }
    public enum AuthDBStatus: String, Codable, Sendable { case healthy, drifted, unknown }
    public enum NetworkMode: String, Codable, Sendable { case online, offline, unknown }

    public static let currentSchemaVersion = 1
    public static let maximumRecentErrorCodes = 16

    public let schemaVersion: Int
    public let clientVersion: String
    public let updatedAt: Date
    public let kerberosStatus: KerberosStatus
    public let passwordDaysRemaining: Int?
    public let lastSyncAt: Date?
    public let lastSyncOutcome: AuditOutcome?
    public let authDBStatus: AuthDBStatus
    public let lastSelfHealAt: Date?
    public let networkMode: NetworkMode
    /// Newest first. Only codes in the shared audit vocabulary are representable.
    public let recentErrorCodes: [AuditErrorCode]

    /// `clientVersion` is the build's CFBundleShortVersionString: three numeric components
    /// of up to six digits each. Never source it from a user, directory or command output.
    public init(
        clientVersion: String,
        updatedAt: Date = Date(),
        kerberosStatus: KerberosStatus = .unknown,
        passwordDaysRemaining: Int? = nil,
        lastSyncAt: Date? = nil,
        lastSyncOutcome: AuditOutcome? = nil,
        authDBStatus: AuthDBStatus = .unknown,
        lastSelfHealAt: Date? = nil,
        networkMode: NetworkMode = .unknown,
        recentErrorCodes: [AuditErrorCode] = []
    ) throws {
        let bytes = Array(clientVersion.utf8.prefix(21))
        let components = bytes.split(separator: 46, omittingEmptySubsequences: false)
        guard bytes.count <= 20, components.count == 3,
              components.allSatisfy({ (1...6).contains($0.count) && $0.allSatisfy { (48...57).contains($0) } }) else {
            throw MDMHealthSnapshotError.invalidClientVersion
        }
        self.schemaVersion = Self.currentSchemaVersion
        self.clientVersion = clientVersion
        self.updatedAt = try Self.wholeSecond(updatedAt)
        self.kerberosStatus = kerberosStatus
        self.passwordDaysRemaining = passwordDaysRemaining
        self.lastSyncAt = try lastSyncAt.map(Self.wholeSecond)
        self.lastSyncOutcome = lastSyncOutcome
        self.authDBStatus = authDBStatus
        self.lastSelfHealAt = try lastSelfHealAt.map(Self.wholeSecond)
        self.networkMode = networkMode
        self.recentErrorCodes = Array(recentErrorCodes.prefix(Self.maximumRecentErrorCodes))
    }

    public init(from decoder: any Decoder) throws {
        do {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            guard try fields.decode(Int.self, forKey: .schemaVersion) == Self.currentSchemaVersion else {
                throw MDMHealthSnapshotError.unsupportedSchemaVersion
            }
            let codes = try fields.decode([AuditErrorCode].self, forKey: .recentErrorCodes)
            guard codes.count <= Self.maximumRecentErrorCodes else { throw MDMHealthSnapshotError.invalidSnapshot }
            try self.init(
                clientVersion: fields.decode(String.self, forKey: .clientVersion),
                updatedAt: fields.decode(Date.self, forKey: .updatedAt),
                kerberosStatus: fields.decode(KerberosStatus.self, forKey: .kerberosStatus),
                passwordDaysRemaining: fields.decodeIfPresent(Int.self, forKey: .passwordDaysRemaining),
                lastSyncAt: fields.decodeIfPresent(Date.self, forKey: .lastSyncAt),
                lastSyncOutcome: fields.decodeIfPresent(AuditOutcome.self, forKey: .lastSyncOutcome),
                authDBStatus: fields.decode(AuthDBStatus.self, forKey: .authDBStatus),
                lastSelfHealAt: fields.decodeIfPresent(Date.self, forKey: .lastSelfHealAt),
                networkMode: fields.decode(NetworkMode.self, forKey: .networkMode),
                recentErrorCodes: codes
            )
        } catch let error as MDMHealthSnapshotError {
            throw error
        } catch {
            // DecodingError can echo the original value of an invalid enum.
            throw MDMHealthSnapshotError.invalidSnapshot
        }
    }

    public func encoded(as format: MDMHealthFormat = .json) throws -> Data {
        switch format {
        case .json:
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            encoder.outputFormatting = .sortedKeys
            return try encoder.encode(self)
        case .propertyList:
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .xml
            return try encoder.encode(self)
        }
    }

    public static func decode(_ data: Data, as format: MDMHealthFormat = .json) throws -> Self {
        do {
            switch format {
            case .json:
                let decoder = JSONDecoder()
                decoder.dateDecodingStrategy = .iso8601
                return try decoder.decode(Self.self, from: data)
            case .propertyList:
                return try PropertyListDecoder().decode(Self.self, from: data)
            }
        } catch let error as MDMHealthSnapshotError {
            throw error
        } catch {
            throw MDMHealthSnapshotError.invalidSnapshot
        }
    }

    private static func wholeSecond(_ date: Date) throws -> Date {
        let seconds = date.timeIntervalSince1970.rounded(.down)
        // Bound the date to the four-digit ISO 8601 year range used by the wire formats.
        guard (0..<253_402_300_800).contains(seconds) else { throw MDMHealthSnapshotError.invalidTimestamp }
        return Date(timeIntervalSince1970: seconds)
    }
}
