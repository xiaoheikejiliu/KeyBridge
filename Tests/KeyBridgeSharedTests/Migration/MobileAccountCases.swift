import CryptoKit
import Foundation
@testable import KeyBridgeShared

// Shared by XCTest and the offline CLT check. No directory calls or writes.
enum MobileAccountCases {
    enum Failure: Error { case unexpectedResult(String) }

    static func check(_ value: Bool, _ name: String) throws {
        if !value { throw Failure.unexpectedResult(name) }
    }

    static func representation() throws {
        let sample = Data([0, 1, 175, 254, 255])
        try check(Record.matchesPresentation("0001affe ff", of: sample), "canonical")
        for text in ["0001affe fe", "0001affe", "0001affeff", "0001affe  ff", "0001affe ff ",
                     "0001affe FF", "0001affe gg", "0001affe ff\n", "0001affe\tff", "0001affe f"] {
            try check(!Record.matchesPresentation(text, of: sample), "noncanonical")
        }
        try check(!Record.matchesPresentation("", of: Data()), "empty")
        var fields = Fixture.entries
        let key = Record.proofKey
        let native = try Record(Fixture.plist(fields))
        let id = try native.identity(Fixture.user)
        let expected = try native.shadow()
        let value = (fields[key] as! [Data])[0]
        let text = value.enumerated().map { index, byte in
            (index > 0 && index.isMultiple(of: 4) ? " " : "") + String(format: "%02x", byte)
        }.joined()
        fields[key] = [text]
        let presented = try Record(Fixture.plist(fields))
        let match = try presented.checkedRepresentation(for: id) { _ in Fixture.entries }
        try check(try match.shadow() == expected && expected != nil, "verified")
        for kind in ["missing", "duplicate", "changed", "text", "foreign", "home", "uid", "alias"] {
            var peer = Fixture.entries
            switch kind {
            case "missing": peer[key] = nil
            case "duplicate": peer[key] = [value, value]
            case "changed": peer[key] = [value + Data([0])]
            case "text": peer[key] = [text]
            case "foreign": peer["dsAttrTypeStandard:GeneratedUID"] = [Fixture.other]
            case "home": peer["dsAttrTypeStandard:NFSHomeDirectory"] = ["/Users/other"]
            case "uid": peer["dsAttrTypeStandard:UniqueID"] = ["736"]
            default: peer["dsAttrTypeStandard:RecordName"] = ["other"]
            }
            do {
                _ = try presented.checkedRepresentation(for: id) { _ in peer }
                throw Failure.unexpectedResult(kind)
            } catch is Block {}
        }
        fields[key] = ["0001affe ff"]
        let invalid = try Record(Fixture.plist(fields))
        var invalidPeer = Fixture.entries
        invalidPeer[key] = [sample]
        let equalInvalid = try invalid.checkedRepresentation(for: id) { _ in invalidPeer }
        do {
            _ = try equalInvalid.shadow()
            throw Failure.unexpectedResult("malformed structure")
        } catch Block.shadowMalformed {}
    }

    static func tokenIdentity() throws {
        let id = try Fixture.snapshot().id
        let label = "Sample Person"
        let own = DirectoryEntry(names: id.names, uid: id.uid, guid: id.guid, dependent: true, displayNames: [label])
        let matched = DirectoryEntry.tokenLabel([own], id: id, observed: [label])
        try check(matched == label, "unique display")
        let status = Fixture.result(err: "Secure token is DISABLED for user " + label)
        try check(try !SecurityInspector.token(status, user: id.user, displayName: matched), "disabled")
        for other in [DirectoryEntry(names: ["other"], uid: 999, guid: UUID(), dependent: false, displayNames: [label]),
                      DirectoryEntry(names: [label.lowercased()], uid: 999, guid: UUID(), dependent: false)] {
            try check(DirectoryEntry.tokenLabel([own,other], id: id, observed: [label]) == nil, "collision")
            try check(DirectoryEntry.tokenLabel([other], id: id, observed: [label]) == nil, "foreign")
        }
        for malformed in [[label, label], [label + "\n"], ["other"], [""]] {
            try check(DirectoryEntry.tokenLabel([own], id: id, observed: malformed) == nil, "unexpected display")
        }
        do {
            _ = try SecurityInspector.token(status, user: id.user)
            throw Failure.unexpectedResult("unverified display")
        } catch Block.secureToken {}
    }

    static func accountAndHome() throws {
        var sample = try Fixture.snapshot(switchGroup: true)
        let user = sample.id.user
        let suffix = ":" + user + ":" + sample.id.guid.uuidString
        sample.attributes[.authority]?[1] = .string(Fixture.cached + suffix)
        sample.attributes[.original]?.append(.string(";NetLogon;" + user + ";LAB"))
        sample.attributes[.domain] = [.string("LAB")]
        sample.attributes[.sid] = [.string("S-1-5-21-1-2-3-701")]
        sample.attributes[.rid] = [.string("600")]
        let acl = Data(SHA256.hash(data: Data("!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny:delete\n".utf8)))
        func home(_ group: UInt32, _ acl: Data, _ mode: UInt16 = 0o750) -> Home {
            Home(device: 1, inode: 2, owner: 701, group: group, mode: mode, acl: acl)
        }
        sample.evidence.home = home(600,acl)
        let plan = try Fixture.plan(sample)
        try check(plan.states.allSatisfy { $0.evidence.home == sample.evidence.home }, "home unchanged")
        try check(plan.final.attributes[.group] == [.string("20")], "local primary")
        try check(try plan.final.attributes.strings(.authority) == [Fixture.local,Fixture.hash,Fixture.token], "local only")
        try check(plan.final.id == sample.id, "identity")
        let mutations: [(inout UserRecordSnapshot) -> Void] = [
            { $0.attributes[.authority]?[1] = .string(Fixture.cached + ":wrong:" + Fixture.guid.uuidString) },
            { $0.attributes[.authority]?[1] = .string(Fixture.cached + ":" + user + ":" + Fixture.other) },
            { $0.attributes[.authority]?[1] = .string(Fixture.cached + suffix + ":extra") },
            { $0.attributes[.original] = [.string(";NetLogon;" + user + ";LAB")] },
            { $0.attributes[.original]?.append(.string(";NetLogon;" + user + ";LAB")) },
            { $0.attributes[.original]?[1] = .string(";NetLogon;other;LAB") },
            { $0.attributes[.original]?[1] = .string(";NetLogon;" + user + ";OTHER") },
            { $0.attributes[.domain] = [.string("OTHER")] },
            { $0.attributes[.groupSID] = [.string("S-1-5-21-1-2-8-600")] },
            { $0.attributes[.rid] = [.string("601")] },
            { $0.evidence.home = home(602,acl) },
            { $0.evidence.home = home(600,Data([1])) },
            { $0.evidence.home = home(600,acl,0o770) }
        ]
        for (index, mutate) in mutations.enumerated() {
            var changed = sample
            mutate(&changed)
            if case .ready = MigrationPlanner.plan(snapshot: changed, policy: MigrationPolicy()) {
                throw Failure.unexpectedResult("mutation " + String(index))
            }
        }
    }
}
