import XCTest
@testable import KeyBridgeShared

final class KeychainArchiveTests: XCTestCase {
    private let login = "login.keychain-db"

    func testPinnedDirectoryRejectsSymlinksAndSurvivesParentSwap() throws {
        // 只用空白测试文件，不调用 Security.framework。
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: base, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: base) }
        let parent = open(base.path, O_RDONLY | O_DIRECTORY)
        XCTAssertGreaterThanOrEqual(parent, 0)
        defer { close(parent) }
        let folder = base.appendingPathComponent("fixture")
        let moved = base.appendingPathComponent("moved")
        try fm.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let directory = try KeychainDirectory.child(of: parent, name: "fixture", owner: geteuid())
        XCTAssertThrowsError(try KeychainDirectory.child(of: parent, name: "..", owner: geteuid()))
        XCTAssertThrowsError(try KeychainDirectory.child(of: parent, name: "fixture", owner: geteuid() + 1))
        let item = folder.appendingPathComponent("item")
        try Data().write(to: item)
        let original = try XCTUnwrap(directory.file("item"))
        try fm.createSymbolicLink(at: folder.appendingPathComponent("link"), withDestinationURL: item)
        XCTAssertNil(directory.file("link"))
        try fm.moveItem(at: folder, to: moved)
        try fm.createSymbolicLink(at: folder, withDestinationURL: base)
        XCTAssertThrowsError(try KeychainDirectory.child(of: parent, name: "fixture", owner: geteuid()))
        XCTAssertFalse(directory.matches(folder.path))
        XCTAssertTrue(directory.move("item", "backup", original: original))
        XCTAssertTrue(fm.fileExists(atPath: moved.appendingPathComponent("backup").path))
        try Data().write(to: moved.appendingPathComponent("item"))
        XCTAssertFalse(directory.move("backup", "item", original: original))
        XCTAssertFalse(directory.move("item", "other", original: original))
        XCTAssertNotNil(directory.file("backup"))
    }

    func testLocalItemsFolderIsArchivedOnlyWhenItIsARealOwnedFolder() throws {
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: base, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: base) }
        let parent = open(fm.temporaryDirectory.path, O_RDONLY | O_DIRECTORY)
        defer { close(parent) }
        let directory = try KeychainDirectory.child(of: parent, name: base.lastPathComponent, owner: geteuid())
        let uuid = UUID().uuidString
        XCTAssertNil(try LoginKeychainAdapter.archiveLocalItems(uuid, in: directory))
        XCTAssertNil(try LoginKeychainAdapter.archiveLocalItems(nil, in: directory))

        let other = base.appendingPathComponent("elsewhere")
        try fm.createDirectory(at: other, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try fm.createSymbolicLink(at: base.appendingPathComponent(uuid), withDestinationURL: other)
        XCTAssertNil(try LoginKeychainAdapter.archiveLocalItems(uuid, in: directory))
        try fm.removeItem(at: base.appendingPathComponent(uuid))

        try fm.createDirectory(at: base.appendingPathComponent(uuid), withIntermediateDirectories: false,
                               attributes: [.posixPermissions: 0o700])
        try Data([1]).write(to: base.appendingPathComponent(uuid + "/user.kb"))
        let moved = try XCTUnwrap(try LoginKeychainAdapter.archiveLocalItems(uuid, in: directory))
        XCTAssertTrue(moved.archived.hasPrefix(uuid + ".archived-"))
        XCTAssertFalse(fm.fileExists(atPath: base.appendingPathComponent(uuid).path))
        XCTAssertTrue(fm.fileExists(atPath: base.appendingPathComponent(moved.archived + "/user.kb").path))
        XCTAssertTrue(directory.moveSubdirectory(moved.archived, uuid, original: moved.info))
        XCTAssertTrue(fm.fileExists(atPath: base.appendingPathComponent(uuid + "/user.kb").path))
    }

    func testArchiveMustExistBeforeCreate() {
        XCTAssertThrowsError(try LoginKeychainAdapter.archive(path: login, moveExclusive: { _, _ in false }) {
            XCTFail("归档失败时不得重建")
            return true
        }) { XCTAssertEqual($0 as? KeychainSyncError, .archiveFailed) }
    }

    func testRestoreNeverOverwritesPartiallyCreatedFile() {
        for partial in [false, true] {
            var files = [login: 1]
            var backup = ""
            XCTAssertThrowsError(try LoginKeychainAdapter.archive(path: login, moveExclusive: { from, to in
                guard files[to] == nil, let original = files.removeValue(forKey: from) else { return false }
                files[to] = original
                return true
            }) {
                XCTAssertNil(files[self.login])
                backup = files.keys.first ?? ""
                XCTAssertTrue(backup.hasPrefix(self.login + ".archived-"))
                if partial { files[self.login] = 2 }
                return false
            }) {
                XCTAssertEqual($0 as? KeychainSyncError, partial ? .rebuildFailedArchiveRetained : .rebuildFailedOriginalRestored)
            }
            XCTAssertEqual(files, partial ? [backup: 1, login: 2] : [login: 1])
        }
    }
}
