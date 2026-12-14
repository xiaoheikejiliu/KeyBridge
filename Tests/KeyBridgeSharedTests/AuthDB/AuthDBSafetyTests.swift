import Darwin
import Foundation
import Security
import XCTest
@testable import KeyBridgeShared

func temporaryRoot(_ test: XCTestCase) throws -> URL {
    // Foundation 会把 /private/var 显示成 /var；测试也要给 O_NOFOLLOW_ANY 真实物理路径。
    let path = try XCTUnwrap(realpath(FileManager.default.temporaryDirectory.path, nil))
    defer { free(path) }
    let root = URL(fileURLWithPath: String(cString: path), isDirectory: true)
        .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                            attributes: [.posixPermissions: 0o700])
    test.addTeardownBlock { try FileManager.default.removeItem(at: root) }
    return root
}

final class AuthDBSafetyTests: XCTestCase {
    func testRunnerRejectsMissingTokenAndNonRootBeforeLaunchingProcess() throws {
        let rule = try AuthDBRuleParser.parse(ConsoleFixture.xml())
        let runner = AuthDBCommandRunner(authorization: nil)
        XCTAssertThrowsError(try runner.write(rule, replacing: rule)) {
            XCTAssertEqual($0 as? AuthDBCommandRunner.Failure, .unauthorized)
        }
        if geteuid() != 0 { XCTAssertNil(AuthDBWriteAuthorization.fromManagedPolicy()) }
    }

    func testOnlyRootAndForcedBooleanTrueSatisfyWritePolicy() {
        typealias Gate = AuthDBWriteAuthorization
        XCTAssertFalse(Gate.permits(euid: 501, forced: true, value: kCFBooleanTrue))
        XCTAssertFalse(Gate.permits(euid: 0, forced: false, value: kCFBooleanTrue))
        let rejected: [CFPropertyList?] = [nil, kCFBooleanFalse, NSNumber(value: 1), "true" as CFString]
        for value in rejected { XCTAssertFalse(Gate.permits(euid: 0, forced: true, value: value)) }
        XCTAssertTrue(Gate.permits(euid: 0, forced: true, value: kCFBooleanTrue))
    }

    func testSystemRequirementAndUnsafeBundlePaths() throws {
        typealias Verifier = SystemPluginSignatureVerifier
        let requirement = try Verifier.requirement()
        var text: CFString?
        XCTAssertEqual(SecRequirementCopyString(requirement, [], &text), errSecSuccess)
        let string = try XCTUnwrap(text) as String
        for fragment in ["anchor apple generic", "HX9QCZ9RCK", "com.keybridge.authplugin"] {
            XCTAssertTrue(string.contains(fragment))
        }
        let root = try temporaryRoot(self)
        let bundle = root.appendingPathComponent("Unsigned.bundle", isDirectory: true)
        XCTAssertThrowsError(try Verifier.bundleIdentity(at: bundle))
        try FileManager.default.createDirectory(at: bundle, withIntermediateDirectories: false)
        if geteuid() != 0 { XCTAssertThrowsError(try Verifier.bundleIdentity(at: bundle)) }
        XCTAssertThrowsError(try Verifier.checkSignature(at: bundle))
        let link = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: bundle)
        XCTAssertThrowsError(try Verifier.bundleIdentity(at: link))
    }

    func testPrivateAtomicSnapshotsNeverOverwrite() throws {
        let root = try temporaryRoot(self)
        let store = AuthDBSnapshotStore(directory: root.appendingPathComponent("snapshots", isDirectory: true))
        let first = try store.save(ConsoleFixture.xml())
        let second = try store.save(ConsoleFixture.xml(ConsoleFixture.healthy))
        XCTAssertNotEqual(first, second)
        XCTAssertEqual(try Data(contentsOf: first), ConsoleFixture.xml())
        XCTAssertEqual(try Data(contentsOf: second), ConsoleFixture.xml(ConsoleFixture.healthy))
        let files = try FileManager.default.contentsOfDirectory(atPath: store.directory.path)
        XCTAssertEqual(Set(files), [first.lastPathComponent, second.lastPathComponent])
        func mode(_ url: URL) throws -> Int? {
            try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int
        }
        XCTAssertEqual(try mode(store.directory), 0o700)
        XCTAssertEqual(try mode(first), 0o600)
    }

    func testDirectorySyncFailureAfterRenameBlocksSnapshotSuccess() throws {
        let directory = try temporaryRoot(self).appendingPathComponent("snapshots")
        let store = AuthDBSnapshotStore(directory: directory) { fd in
            var actual = stat(), expected = stat()
            XCTAssertEqual(fstat(fd, &actual), 0)
            XCTAssertEqual(lstat(directory.path, &expected), 0)
            XCTAssertEqual(actual.st_ino, expected.st_ino)
            let files = try? FileManager.default.contentsOfDirectory(atPath: directory.path)
            XCTAssertEqual(files?.count, 1)
            XCTAssertEqual(files?.first?.hasSuffix(".plist"), true)
            return -1
        }
        XCTAssertThrowsError(try store.save(ConsoleFixture.xml())) {
            XCTAssertEqual($0 as? AuthDBSnapshotStore.Failure, .cannotSave)
        }
    }

    func testSnapshotRejectsSymlinksInAnyComponentAndLooseMode() throws {
        let root = try temporaryRoot(self)
        let target = root.appendingPathComponent("target", isDirectory: true)
        let link = root.appendingPathComponent("link", isDirectory: true)
        let fm = FileManager.default
        try fm.createDirectory(at: target, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try fm.createSymbolicLink(at: link, withDestinationURL: target)
        for url in [link, link.appendingPathComponent("child")] {
            XCTAssertThrowsError(try AuthDBSnapshotStore(directory: url).save(ConsoleFixture.xml()))
        }
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: target.path)
        XCTAssertThrowsError(try AuthDBSnapshotStore(directory: target).save(ConsoleFixture.xml()))
        XCTAssertEqual(try fm.contentsOfDirectory(atPath: target.path), [])
    }
}
