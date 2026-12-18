import OpenDirectory
import XCTest
@testable import KeyBridgeShared

final class MigrationInspectionTests: XCTestCase {
    func testTypedDirectoryPresentation() throws { try MobileAccountCases.representation() }
    func testUniqueTokenDisplayName() throws { try MobileAccountCases.tokenIdentity() }
    func testQualifiedMobileHomePreservation() throws { try MobileAccountCases.accountAndHome() }

    func testLocalEnumerationUsesSDKMatchAny() {
        XCTAssertEqual(SystemProbe.matchAny, ODMatchType(kODMatchAny))
        XCTAssertEqual(SystemProbe.matchAny, 1)
    }

    func testBindingRequiresEvidence() {
        XCTAssertEqual(BindingInspector.inspect(Fixture.result(Fixture.show)).label, "bound")
        XCTAssertEqual(BindingInspector.inspect(Fixture.result("Not bound to Active Directory")), .unbound)
        XCTAssertEqual(BindingInspector.inspect(Fixture.result(), noADNodes: true), .unbound)
        for sample in [Fixture.result(), Fixture.result("unrecognized"), Fixture.result(Fixture.show, status: .exit(1)),
                       Fixture.result(status: .timeout), Fixture.result(Fixture.show + "\n" + Fixture.show)] {
            XCTAssertEqual(BindingInspector.inspect(sample), .unknown)
        }
    }

    func testRecordProjectionAndPrivateBackup() throws {
        let s = try Fixture.snapshot()
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .xml
        let bytes = try encoder.encode(UserBackup(id: s.id, attributes: s.attributes))
        let text = String(decoding: bytes, as: UTF8.self)
        for forbidden in ["not-for-backup", "ShadowHashData", "entropy"] { XCTAssertFalse(text.contains(forbidden)) }
        let backup = try PropertyListDecoder().decode(UserBackup.self, from: bytes)
        XCTAssertEqual(s.attributes, backup.attributes)
        XCTAssertEqual(backup.attributes[.groups], [.data(Data([0,1,8]))])
        XCTAssertNil(backup.attributes[.policy])
        XCTAssertFalse(String(reflecting: s).contains(Fixture.hash))
        var entries = Fixture.entries
        entries["dsAttrTypeNative:OriginalNodeName"] = ["duplicate"]
        XCTAssertThrowsError(try Record(Fixture.plist(entries)).projection())
        entries = Fixture.entries
        entries[Attribute.authority.rawValue] = [42]
        XCTAssertThrowsError(try Record(Fixture.plist(entries)).projection())
        entries["dsAttrTypeStandard:UniqueID"] = [701]
        XCTAssertThrowsError(try Record(Fixture.plist(entries)).identity(Fixture.user))
        entries["dsAttrTypeNative:ShadowHashData"] = nil
        XCTAssertNil(try Record(Fixture.plist(entries)).shadow())
        entries["dsAttrTypeNative:ShadowHashData"] = [Data([5])]
        XCTAssertThrowsError(try Record(Fixture.plist(entries)).shadow())
    }

    func testConflictsAndOtherUsers() throws {
        let id = try Fixture.snapshot().id
        let target = DirectoryEntry(names: id.names, uid: id.uid, guid: id.guid, dependent: true)
        for other in [DirectoryEntry(names: ["test"], uid: id.uid, guid: UUID(), dependent: false),
                      DirectoryEntry(names: ["test", id.user.uppercased()], uid: 703, guid: UUID(), dependent: false),
                      DirectoryEntry(names: ["test"], uid: 703, guid: id.guid, dependent: false)] {
            XCTAssertThrowsError(try DirectoryEntry.validate([target, other], id))
        }
        let other = DirectoryEntry(names: ["test"], uid: 702, guid: UUID(), dependent: true)
        XCTAssertTrue(try DirectoryEntry.validate([target, other], id))
    }

    func testAuthorityExactFilteringAndLocalDetection() throws {
        let plan = try Fixture.plan()
        XCTAssertEqual(MobileAccountDetector.detect(plan.before.attributes, binding: plan.before.binding), .mobile)
        XCTAssertEqual(MobileAccountDetector.detect(plan.before.attributes, binding: .unbound), .ambiguous)
        XCTAssertEqual(MobileAccountDetector.detect(plan.final.attributes, binding: .unbound), .local)
        XCTAssertEqual(try plan.final.attributes.strings(.authority), [Fixture.local, Fixture.hash, Fixture.token])
        XCTAssertEqual(plan.final.attributes[.alternate], [.string("X509:synthetic")])
        XCTAssertFalse(plan.steps.contains(.addAdmin))
        XCTAssertFalse(plan.steps.contains(.set(.group)))
        for bad in [";DisabledUser;;ShadowHash;", ";NotLocalCachedUser;", ";Kerberosv5;;foo@OTHER;OTHER;",
                    ";Kerberosv5;;fixtureuser@LAB.EXAMPLE;OTHER;", ";Unknown;ShadowHash;"] {
            var s = plan.before
            s.attributes[.authority]?.append(.string(bad))
            XCTAssertThrowsError(try Fixture.plan(s))
        }
    }

    func testRejectsMalformedRetentionTagsAndLKDC() throws {
        let malformed = [(Fixture.hash, Fixture.hash + ";extra"), (Fixture.hash, ";ShadowHash;unknown"),
                         (Fixture.token, Fixture.token + ";"), (Fixture.token, Fixture.token + "unknown")]
        for (original, replacement) in malformed {
            var s = try Fixture.snapshot()
            s.attributes[.authority] = s.attributes[.authority]?.map { $0.text == original ? .string(replacement) : $0 }
            XCTAssertThrowsError(try Fixture.plan(s))
        }
        for suffix in ["0123", String(repeating: "0", count: 39), String(repeating: "0", count: 41), String(repeating: "G", count: 40)] {
            var s = try Fixture.snapshot()
            let bad = Fixture.local.replacingOccurrences(of: Fixture.lkdc, with: "LKDC:SHA1." + suffix)
            s.attributes[.authority]?[0] = .string(bad)
            XCTAssertThrowsError(try Fixture.plan(s))
        }
    }

    func testCachedAuthorityRequiresCompleteMatchingForestAndDomain() throws {
        for path in ["/Active Directory/OTHER/lab.example", "/Active Directory/LAB/other.example",
                     "/Active Directory/lab.example/All Domains", "/Active Directory/LAB/lab.example/extra"] {
            var s = try Fixture.snapshot()
            s.attributes[.node] = [.string(path)]
            s.attributes[.authority]?[1] = .string(";LocalCachedUser;" + path)
            XCTAssertEqual(MobileAccountDetector.detect(s.attributes, binding: s.binding), .ambiguous)
        }
        var s = try Fixture.snapshot()
        s.binding = .bound(BindingIdentity(domain: Fixture.domain, computer: "mac$", forest: nil))
        XCTAssertThrowsError(try Fixture.plan(s))
        for bad in [";LocalCachedUser;", Fixture.cached + ";extra", ";LocalCachedUser;/Active Directory/OTHER/lab.example"] {
            var changed = try Fixture.snapshot()
            changed.attributes[.authority]?[1] = .string(bad)
            XCTAssertThrowsError(try Fixture.plan(changed))
        }
    }

    func testMissingEvidenceBlocks() throws {
        let original = try Fixture.snapshot()
        let changes: [(inout UserRecordSnapshot) -> Void] = [
            { $0.attributes[.authority]?.removeAll { $0.text == Fixture.hash } },
            { $0.evidence.shadowDigest = Data() }, { $0.evidence.token = false }, { $0.evidence.gui = true },
            { $0.evidence.otherDependentAccount = true }, { $0.attributes[.node] = [.string("/other")] },
            { $0.attributes[.original] = nil }, { $0.attributes[.alternate] = [.string("Kerberos:unknown")] }
        ]
        for change in changes {
            var s = original
            change(&s)
            XCTAssertThrowsError(try Fixture.plan(s))
        }
    }

    func testPrimaryAndAdmin() throws {
        var s = try Fixture.snapshot(admin: true, switchGroup: true)
        XCTAssertThrowsError(try Fixture.plan(s, preserve: false))
        let plan = try Fixture.plan(s)
        XCTAssertEqual(Array(plan.steps.prefix(2)), [.addAdmin, .set(.group)])
        XCTAssertEqual(plan.final.evidence.home, s.evidence.home)
        s.admin = plan.final.admin
        XCTAssertFalse(try Fixture.plan(s, preserve: false).steps.contains(.addAdmin))
        s.evidence.home = Home(device: 1, inode: 2, owner: 701, group: 20, mode: 0o700, acl: Data([1]))
        XCTAssertThrowsError(try Fixture.plan(s))
    }

    func testSessionAndToken() throws {
        let absent = Fixture.result(err: "Could not find domain for user gui: 701\n", status: .exit(113))
        XCTAssertFalse(try SecurityInspector.session(absent, uid: 701, console: 501))
        XCTAssertTrue(try SecurityInspector.session(absent, uid: 701, console: 701))
        XCTAssertTrue(try SecurityInspector.session(Fixture.result(), uid: 701, console: 501))
        XCTAssertThrowsError(try SecurityInspector.session(Fixture.result(status: .timeout), uid: 701, console: nil))
        let enabled = Fixture.tokenStatus
        XCTAssertTrue(try SecurityInspector.token(Fixture.result(err: enabled), user: Fixture.user))
        XCTAssertFalse(try SecurityInspector.token(Fixture.result(enabled.replacingOccurrences(of: "ENABLED", with: "DISABLED")), user: Fixture.user))
        XCTAssertThrowsError(try SecurityInspector.token(Fixture.result(enabled), user: "other"))
        XCTAssertThrowsError(try SecurityInspector.token(Fixture.result(), user: Fixture.user))
    }

    func testVolumeCrossChecks() throws {
        let runner = FixtureRunner(), id = try Fixture.snapshot().id
        XCTAssertEqual(try SecurityInspector.volume(runner, id: id), .member)
        runner.apfs = "+-- " + Fixture.other
        XCTAssertThrowsError(try SecurityInspector.volume(runner, id: id))
        runner.list = "backup," + Fixture.other
        XCTAssertEqual(try SecurityInspector.volume(runner, id: id), .nonMember)
        runner.list = Fixture.user + "," + Fixture.other
        XCTAssertThrowsError(try SecurityInspector.volume(runner, id: id))
        runner.status = "Encryption in progress"
        XCTAssertThrowsError(try SecurityInspector.volume(runner, id: id))
        runner.status = "FileVault is Off."
        runner.commands = []
        XCTAssertEqual(try SecurityInspector.volume(runner, id: id), .off)
        XCTAssertEqual(runner.commands, [.volume])
    }
}
