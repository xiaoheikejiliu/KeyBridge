import Darwin
import Foundation
import XCTest
@testable import KeyBridgeShared

final class MDMHealthReporterTests: XCTestCase {
    func testWritesAndAtomicallyReplacesSnapshotWith0644Permissions() throws {
        try withTemporaryDirectory { directory in
            let destination = directory.appendingPathComponent("health.json")
            let reporter = MDMHealthReporter(destination: destination)
            let original = try healthySnapshot()
            try reporter.write(original)
            XCTAssertEqual(try MDMExtensionAttribute.read(from: destination), original)

            // An open descriptor continues to see the previous complete snapshot after
            // replacement. An in-place rewrite would alter the contents observed here.
            let previous = try FileHandle(forReadingFrom: destination)
            defer { try? previous.close() }
            let updated = try healthySnapshot(passwordDaysRemaining: 11)
            try reporter.write(updated)
            let previousData = try XCTUnwrap(previous.readToEnd())
            XCTAssertEqual(try MDMHealthSnapshot.decode(previousData), original)
            XCTAssertEqual(try MDMExtensionAttribute.read(from: destination), updated)
            let attrs = try FileManager.default.attributesOfItem(atPath: destination.path)
            XCTAssertEqual(attrs[.posixPermissions] as? Int, 0o644)
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["health.json"])
        }
    }

    func testRejectsLiveAndDanglingDestinationSymlinks() throws {
        try withTemporaryDirectory { directory in
            let destination = directory.appendingPathComponent("health.json")
            let target = directory.appendingPathComponent("target.json")
            let original = try healthySnapshot()
            let update = try healthySnapshot(passwordDaysRemaining: 11)
            try MDMHealthReporter(destination: target).write(original)
            let fm = FileManager.default
            try fm.createSymbolicLink(at: destination, withDestinationURL: target)
            let reporter = MDMHealthReporter(destination: destination)
            for targetExists in [true, false] {
                XCTAssertThrowsError(try reporter.write(update)) {
                    XCTAssertEqual($0 as? MDMHealthFileError, .symbolicLink)
                }
                XCTAssertThrowsError(try MDMExtensionAttribute.read(from: destination)) {
                    XCTAssertEqual($0 as? MDMHealthFileError, .symbolicLink)
                }
                XCTAssertEqual(try fm.destinationOfSymbolicLink(atPath: destination.path), target.path)
                if targetExists {
                    XCTAssertEqual(try MDMExtensionAttribute.read(from: target), original)
                    try fm.removeItem(at: target)
                } else {
                    XCTAssertFalse(fm.fileExists(atPath: target.path))
                }
            }
            XCTAssertEqual(try fm.contentsOfDirectory(atPath: directory.path), ["health.json"])
        }
    }

    func testRejectsSymlinkInParentPathAndNonRegularDestination() throws {
        try withTemporaryDirectory { directory in
            let actual = directory.appendingPathComponent("actual", isDirectory: true)
            let alias = directory.appendingPathComponent("alias", isDirectory: true)
            let fm = FileManager.default
            try fm.createDirectory(at: actual, withIntermediateDirectories: false)
            try fm.createSymbolicLink(at: alias, withDestinationURL: actual)
            let snapshot = try healthySnapshot()
            let redirectedDestination = alias.appendingPathComponent("health.json")
            XCTAssertThrowsError(try MDMHealthReporter(destination: redirectedDestination).write(snapshot)) {
                XCTAssertEqual($0 as? MDMHealthFileError, .symbolicLink)
            }
            XCTAssertThrowsError(try MDMExtensionAttribute.read(from: redirectedDestination)) {
                XCTAssertEqual($0 as? MDMHealthFileError, .symbolicLink)
            }
            XCTAssertThrowsError(try MDMHealthReporter(destination: URL(fileURLWithPath: actual.path, isDirectory: false)).write(snapshot)) {
                XCTAssertEqual($0 as? MDMHealthFileError, .notRegularFile)
            }
            XCTAssertTrue(try fm.contentsOfDirectory(atPath: actual.path).isEmpty)
        }
    }

    func testCombiningMarkAfterSeparatorDoesNotHideSymlinkComponent() throws {
        try withTemporaryDirectory { directory in
            let fm = FileManager.default
            let actual = directory.appendingPathComponent("actual", isDirectory: true)
            let alias = directory.appendingPathComponent("alias", isDirectory: true)
            let component = "\u{0301}child"
            let realParent = actual.appendingPathComponent(component, isDirectory: true)
            try fm.createDirectory(at: realParent, withIntermediateDirectories: true)
            try fm.createSymbolicLink(at: alias, withDestinationURL: actual)

            let target = realParent.appendingPathComponent("health.json")
            let redirected = alias.appendingPathComponent(component, isDirectory: true).appendingPathComponent("health.json")
            XCTAssertTrue(redirected.path.hasSuffix("alias/\u{0301}child/health.json"))
            let original = try healthySnapshot()
            try MDMHealthReporter(destination: target).write(original)
            let update = try healthySnapshot(passwordDaysRemaining: 11)
            XCTAssertThrowsError(try MDMHealthReporter(destination: redirected).write(update)) {
                XCTAssertEqual($0 as? MDMHealthFileError, .symbolicLink)
            }
            XCTAssertThrowsError(try MDMExtensionAttribute.read(from: redirected)) {
                XCTAssertEqual($0 as? MDMHealthFileError, .symbolicLink)
            }
            XCTAssertEqual(try MDMExtensionAttribute.read(from: target), original)
            XCTAssertEqual(try fm.contentsOfDirectory(atPath: realParent.path), ["health.json"])
        }
    }

    func testRenameFailureCleansStagedFileAndPreservesPreviousSnapshot() throws {
        try withTemporaryDirectory { directory in
            let destination = directory.appendingPathComponent("health.json")
            let original = try healthySnapshot()
            let update = try healthySnapshot(passwordDaysRemaining: 11)
            try MDMHealthReporter(destination: destination).write(original)
            let reporter = MDMHealthReporter(destination: destination, synchronizeDirectory: { _ in
                XCTFail("Directory sync must not run after a failed rename")
            }) { dir, staged, _ in
                var info = stat()
                XCTAssertEqual(fstatat(dir, staged, &info, AT_SYMLINK_NOFOLLOW), 0)
                XCTAssertGreaterThan(info.st_size, 0)
                throw MDMHealthFileError.ioFailure(.replace)
            }
            XCTAssertThrowsError(try reporter.write(update)) {
                XCTAssertEqual($0 as? MDMHealthFileError, .ioFailure(.replace))
            }
            XCTAssertEqual(try MDMExtensionAttribute.read(from: destination), original)
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["health.json"])
        }
    }

    func testDirectorySyncRunsAfterRenameAndReportsDurabilityFailure() throws {
        try withTemporaryDirectory { directory in
            let destination = directory.appendingPathComponent("health.json")
            let original = try healthySnapshot()
            let update = try healthySnapshot(passwordDaysRemaining: 11)
            try MDMHealthReporter(destination: destination).write(original)
            let reporter = MDMHealthReporter(destination: destination, synchronizeDirectory: { dir in
                var info = stat()
                XCTAssertEqual(fstat(dir, &info), 0)
                XCTAssertEqual(info.st_mode & S_IFMT, S_IFDIR)
                XCTAssertEqual(fstatat(dir, "health.json", &info, AT_SYMLINK_NOFOLLOW), 0)
                let visible = try MDMExtensionAttribute.read(from: destination)
                XCTAssertEqual(visible, update)
                XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["health.json"])
                throw MDMHealthFileError.ioFailure(.synchronizeDirectory)
            })
            XCTAssertThrowsError(try reporter.write(update)) {
                XCTAssertEqual($0 as? MDMHealthFileError, .ioFailure(.synchronizeDirectory))
            }
            XCTAssertEqual(try MDMExtensionAttribute.read(from: destination), update)
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["health.json"])
        }
    }

    func testExtensionAttributeEmitsOnlySingleLineSafeValues() throws {
        try withTemporaryDirectory { directory in
            let destination = directory.appendingPathComponent("health.plist")
            try MDMHealthReporter(destination: destination).write(healthySnapshot(), as: .propertyList)
            let summary = try MDMExtensionAttribute.summary(from: destination, as: .propertyList)
            XCTAssertEqual(summary, "OK|days=12|authdb=healthy|sync=2026-12-14T08:30:00Z")
            XCTAssertFalse(summary.contains(where: \.isNewline))
            let unknown = try MDMHealthSnapshot(clientVersion: "1.0.0")
            XCTAssertEqual(MDMExtensionAttribute.summary(for: unknown), "UNKNOWN|days=unknown|authdb=unknown|sync=unknown")
            let offline = try MDMHealthSnapshot(clientVersion: "1.0.0", authDBStatus: .drifted, networkMode: .offline)
            XCTAssertEqual(MDMExtensionAttribute.summary(for: offline), "DEGRADED|days=unknown|authdb=drifted|sync=unknown")
        }
    }

    func testExtensionAttributeRejectsOversizedAndMalformedFilesWithoutEcho() throws {
        try withTemporaryDirectory { directory in
            let destination = directory.appendingPathComponent("health.json")
            try Data(repeating: 0, count: MDMHealthFile.maximumBytes + 1).write(to: destination)
            XCTAssertThrowsError(try MDMExtensionAttribute.summary(from: destination)) {
                XCTAssertEqual($0 as? MDMHealthFileError, .tooLarge)
            }
            try Data("not a snapshot\r\nFORGED".utf8).write(to: destination)
            XCTAssertThrowsError(try MDMExtensionAttribute.summary(from: destination)) {
                XCTAssertEqual($0 as? MDMHealthSnapshotError, .invalidSnapshot)
            }
        }
    }

    private func withTemporaryDirectory(_ body: (URL) throws -> Void) throws {
        let fm = FileManager.default
        let directory = fm.temporaryDirectory.appendingPathComponent("kb-health-tests-\(UUID())", isDirectory: true)
        try fm.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: directory) }
        try body(directory)
    }
}
