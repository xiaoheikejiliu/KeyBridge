import Foundation

// Only this profile can reach the record writer. Absence is represented by a
// missing dictionary entry, never by an empty array or an empty string.
enum Attribute: String, Codable, CaseIterable {
    case group = "dsAttrTypeStandard:PrimaryGroupID"
    case authority = "dsAttrTypeStandard:AuthenticationAuthority"
    case node = "dsAttrTypeStandard:OriginalNodeName"
    case original = "dsAttrTypeStandard:OriginalAuthenticationAuthority"
    case groups = "dsAttrTypeNative:cached_groups"
    case policy = "dsAttrTypeNative:cached_auth_policy"
    case timestamp = "dsAttrTypeStandard:CopyTimestamp"
    case sid = "dsAttrTypeStandard:SMBSID"
    case groupSID = "dsAttrTypeStandard:SMBPrimaryGroupSID"
    case script = "dsAttrTypeStandard:SMBScriptPath"
    case lastSet = "dsAttrTypeStandard:SMBPasswordLastSet"
    case rid = "dsAttrTypeStandard:SMBGroupRID"
    case domain = "dsAttrTypeStandard:PrimaryNTDomain"
    case alternate = "dsAttrTypeStandard:AltSecurityIdentities"
}

enum Field: Codable, Equatable {
    case string(String), data(Data)

    static func == (lhs: Self, rhs: Self) -> Bool {
        switch (lhs, rhs) {
        case let (.string(a), .string(b)): a.utf8.elementsEqual(b.utf8)
        case let (.data(a), .data(b)): a == b
        default: false
        }
    }

    var text: String? {
        if case .string(let s) = self { return s }
        return nil
    }
}

typealias Attributes = [Attribute: [Field]]

extension Dictionary where Key == Attribute, Value == [Field] {
    func strings(_ key: Attribute) throws -> [String] {
        try (self[key] ?? []).map {
            guard let value = $0.text, !value.isEmpty else { throw Block.invalidRecord }
            return value
        }
    }
}

struct BindingIdentity: Codable, Equatable {
    let domain: String
    let computer: String
    let forest: String?
}

enum Binding: Equatable {
    case bound(BindingIdentity), unbound, unknown
    var label: String {
        switch self {
        case .bound: "bound"
        case .unbound: "unbound"
        case .unknown: "unknown"
        }
    }
}

struct Identity: Equatable, Codable {
    let names: [String]
    let uid: UInt32
    let guid: UUID
    let home: String
    var user: String { names[0] }

    static func valid(_ name: String) -> Bool {
        name.range(of: #"\A[a-zA-Z][a-zA-Z0-9_-]{0,63}\z"#, options: .regularExpression) != nil
    }
}

struct Home: Codable, Equatable {
    let device: Int32
    let inode: UInt64
    let owner: UInt32
    let group: UInt32
    let mode: UInt16
    let acl: Data
}

struct AdminMembers: Codable, Equatable {
    var names: [String]?
    var ids: [String]?

    func contains(_ id: Identity) throws -> Bool {
        let byName = (names ?? []).filter { id.names.map { $0.lowercased() }.contains($0.lowercased()) }
        let byID = (ids ?? []).filter { UUID(uuidString: $0) == id.guid }
        guard byName.count == byID.count, byName.count <= 1 else { throw Block.admin }
        return !byName.isEmpty
    }
}

enum Volume: String, Codable { case off, member, nonMember }

// Digests are preservation witnesses, not authentication material. They
// never appear in the report; only the journal needs them for crash recovery.
struct GroupEvidence: Codable, Equatable {
    let staff: UUID
    let admin: UUID
    var primary: UUID?
}

struct Evidence: Codable, Equatable {
    var groups: GroupEvidence
    var home: Home
    var shadowDigest: Data
    var token: Bool
    var volume: Volume
    var effectiveAdmin: Bool
    var localPrimary: Bool { groups.primary != nil }
    var gui: Bool
    var otherDependentAccount: Bool
}

struct UserRecordSnapshot: Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let id: Identity
    var attributes: Attributes
    var admin: AdminMembers
    var evidence: Evidence
    var binding: Binding
    var description: String { "<private migration snapshot>" }
    var debugDescription: String { description }
}

enum Block: String, Error, Codable {
    case binding, invalidRecord, ambiguous, notMobile, otherAccount, shadowHash, authority
    case shadowUnavailable, shadowReadFailed, shadowInvalidReply, shadowMalformed
    case shadowTextRecord, shadowTextFallback
    case secureToken, fileVault, guiSession, home, primaryGroup, admin, drift
}

enum MigrationFailure: Error { case read, authorization, storage, command, conflict }

enum Change: Equatable, Codable {
    case addAdmin, set(Attribute)
    var label: String {
        switch self {
        case .addAdmin: "preserveAdmin"
        case .set(let key): "update:" + key.rawValue
        }
    }
}

struct Plan {
    let steps: [Change]
    // State 0 is the backup; state i is the only allowed result of step i-1.
    let states: [UserRecordSnapshot]
    var before: UserRecordSnapshot { states[0] }
    var converted: UserRecordSnapshot { states[steps.count] }
    var final: UserRecordSnapshot {
        var result = converted
        result.binding = .unbound
        return result
    }
}

enum PlanDecision { case ready(Plan), blocked(Block) }
