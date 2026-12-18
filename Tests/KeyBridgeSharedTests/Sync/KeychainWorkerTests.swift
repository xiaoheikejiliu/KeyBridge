import Darwin
import Foundation
import os
import XCTest
@_spi(Daemon) @testable import KeyBridgeShared

final class KeychainWorkerTests: XCTestCase {
    private func secret(_ text: String) throws -> SecureBuffer {
        var bytes = Array(text.utf8)
        return try SecureBuffer(consuming: &bytes)
    }

    private static func text(_ buffer: SecureBuffer?) -> String? {
        buffer?.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
    }

    private func string(_ buffer: SecureBuffer?) -> String? {
        buffer?.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
    }

    private func wiped(_ buffer: SecureBuffer) -> Bool {
        buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }
    }

    private func bytes(_ buffer: SecureBuffer) -> [UInt8] {
        buffer.withUnsafeBytes { Array($0) }
    }

    // MARK: 请求格式

    func testRequestRoundTripsThroughTheStdinFormat() throws {
        let request = try KeychainWorker.encode(action: .reencrypt, username: "alice",
                                                oldPassword: try secret("old pw ✓"), newPassword: try secret("new\"pw"))
        let decoded = try bytes(request).withUnsafeBytes { try KeychainWorker.decode($0) }
        XCTAssertEqual(decoded.action, .reencrypt)
        XCTAssertEqual(decoded.username, "alice")
        XCTAssertEqual(string(decoded.oldPassword), "old pw ✓")
        XCTAssertEqual(string(decoded.newPassword), "new\"pw")

        let archive = try KeychainWorker.encode(action: .archive, username: "bob", oldPassword: nil, newPassword: try secret("n"))
        let decodedArchive = try bytes(archive).withUnsafeBytes { try KeychainWorker.decode($0) }
        XCTAssertEqual(decodedArchive.action, .archive)
        XCTAssertNil(decodedArchive.oldPassword)
        XCTAssertEqual(string(decodedArchive.newPassword), "n")
    }

    func testEncodeRejectsMismatchedActionAndUnsafeUsername() throws {
        XCTAssertThrowsError(try KeychainWorker.encode(action: .reencrypt, username: "alice", oldPassword: nil,
                                                       newPassword: try secret("n"))) {
            XCTAssertEqual($0 as? KeychainSyncError, .invalidInput)
        }
        XCTAssertThrowsError(try KeychainWorker.encode(action: .archive, username: "alice", oldPassword: try secret("o"),
                                                       newPassword: try secret("n"))) {
            XCTAssertEqual($0 as? KeychainSyncError, .invalidInput)
        }
        for name in ["", "../alice", "al/ice", "root"] {
            XCTAssertThrowsError(try KeychainWorker.encode(action: .reencrypt, username: name, oldPassword: try secret("o"),
                                                           newPassword: try secret("n")), name)
        }
    }

    func testDecodeRejectsMalformedRequests() throws {
        let valid = bytes(try KeychainWorker.encode(action: .reencrypt, username: "alice",
                                                    oldPassword: try secret("old"), newPassword: try secret("new")))
        var wrongMagic = valid; wrongMagic[0] ^= 0xFF
        var unknownAction = valid; unknownAction[4] = 9
        var archiveWithOld = valid; archiveWithOld[4] = KeychainWorker.Action.archive.rawValue
        let cases: [String: [UInt8]] = [
            "空": [],
            "截断": Array(valid.dropLast()),
            "多余字节": valid + [0],
            "魔数错": wrongMagic,
            "未知动作": unknownAction,
            "归档却带旧口令": archiveWithOld,
            "超长": [UInt8](repeating: 0x41, count: KeychainWorker.maxRequest + 1),
        ]
        for (name, input) in cases {
            XCTAssertThrowsError(try input.withUnsafeBytes { try KeychainWorker.decode($0) }, name) {
                XCTAssertEqual($0 as? KeychainSyncError, .invalidInput, name)
            }
        }
    }

    func testExitCodesMapBackToTheSameError() {
        let all: [KeychainSyncError] = [.wrongUserContext, .unsafePath, .invalidInput, .unavailable, .changeFailed,
                                        .archiveFailed, .rebuildFailedOriginalRestored, .rebuildFailedArchiveRetained]
        XCTAssertEqual(Set(all.map(KeychainWorker.exitCode(for:))).count, all.count)
        for error in all {
            XCTAssertNotEqual(KeychainWorker.exitCode(for: error), 0)
            XCTAssertEqual(KeychainWorker.outcome(KeychainWorker.exitCode(for: error)), error)
        }
        XCTAssertNil(KeychainWorker.outcome(0))
        XCTAssertEqual(KeychainWorker.outcome(nil), .unavailable, "被杀或超时不能当成功")
        XCTAssertEqual(KeychainWorker.outcome(99), .unavailable)
    }

    // MARK: 父进程侧适配器

    func testPrivilegedAdapterHandsSecretsOnlyToTheWorkerAndMapsItsResult() throws {
        let seen = OSAllocatedUnfairLock<[String]>(initialState: [])
        let exitCode = OSAllocatedUnfairLock<Int32?>(initialState: 0)
        let adapter = PrivilegedUserKeychainAdapter(effectiveUID: { 0 }, runWorker: { request in
            let decoded = try? request.withUnsafeBytes { try KeychainWorker.decode($0) }
            seen.withLock { $0.append([decoded?.username, decoded.flatMap { Self.text($0.oldPassword) },
                                       decoded.flatMap { Self.text($0.newPassword) }].map { $0 ?? "nil" }.joined(separator: "|")) }
            return exitCode.withLock { $0 }
        })
        let old = try secret("old123"), new = try secret("new456")
        XCTAssertNoThrow(try adapter.reencrypt(username: "alice", oldPassword: old, newPassword: new))
        XCTAssertEqual(seen.withLock { $0 }, ["alice|old123|new456"])
        XCTAssertTrue(wiped(old) && wiped(new))

        exitCode.withLock { $0 = KeychainWorker.exitCode(for: .changeFailed) }
        XCTAssertThrowsError(try adapter.reencrypt(username: "alice", oldPassword: try secret("a"), newPassword: try secret("b"))) {
            XCTAssertEqual($0 as? KeychainSyncError, .changeFailed)
        }
        exitCode.withLock { $0 = nil }
        XCTAssertThrowsError(try adapter.archiveAndRebuild(username: "alice", newPassword: try secret("b"))) {
            XCTAssertEqual($0 as? KeychainSyncError, .unavailable)
        }
        XCTAssertEqual(seen.withLock { $0 }.last, "alice|nil|b")
    }

    func testPrivilegedAdapterNeverStartsTheWorkerWithoutRootOrAnOpenWindow() throws {
        let nonRoot = PrivilegedUserKeychainAdapter(effectiveUID: { 501 }, runWorker: { _ in
            XCTFail("非 root 不得启动工作进程"); return 0
        })
        let old = try secret("old123"), new = try secret("new456")
        XCTAssertThrowsError(try nonRoot.reencrypt(username: "alice", oldPassword: old, newPassword: new)) {
            XCTAssertEqual($0 as? KeychainSyncError, .wrongUserContext)
        }
        XCTAssertTrue(wiped(old) && wiped(new))

        let closed = PrivilegedUserKeychainAdapter(effectiveUID: { 0 }, beforeCommit: { false }, runWorker: { _ in
            XCTFail("写入窗口已关闭不得启动工作进程"); return 0
        })
        XCTAssertThrowsError(try closed.reencrypt(username: "alice", oldPassword: try secret("o"), newPassword: try secret("n"))) {
            XCTAssertEqual($0 as? KeychainSyncError, .unavailable)
        }
    }

    // MARK: 工作进程侧

    func testWorkerRefusesNonRootBeforeReadingInputAndReportsEachFailure() throws {
        let nonRoot = KeychainWorker.run(isRoot: { false }, readInput: { XCTFail("非 root 不得读取口令"); return nil },
                                         perform: { _ in XCTFail("非 root 不得执行") })
        XCTAssertEqual(nonRoot, KeychainWorker.exitCode(for: .wrongUserContext))

        let garbage = KeychainWorker.run(isRoot: { true }, readInput: { [1, 2, 3] }, perform: { _ in XCTFail("坏请求不得执行") })
        XCTAssertEqual(garbage, KeychainWorker.exitCode(for: .invalidInput))

        let valid = bytes(try KeychainWorker.encode(action: .reencrypt, username: "alice",
                                                    oldPassword: try secret("old"), newPassword: try secret("new")))
        let failed = KeychainWorker.run(isRoot: { true }, readInput: { valid }, perform: { _ throws(KeychainSyncError) in
            throw .changeFailed
        })
        XCTAssertEqual(failed, KeychainWorker.exitCode(for: .changeFailed))

        var received: String?
        let ok = KeychainWorker.run(isRoot: { true }, readInput: { valid }, perform: { received = "\($0.username)|\(self.string($0.oldPassword) ?? "")" })
        XCTAssertEqual(ok, 0)
        XCTAssertEqual(received, "alice|old")
    }

    // MARK: 真实启动子进程

    func testWorkerProcessDeliversStdinAndReturnsTheExitStatus() throws {
        let process = KeychainWorkerCommandRunner(executable: "/bin/sh", arguments: ["-c", "exit $(( $(/usr/bin/wc -c) ))"],
                                            timeout: .seconds(10))
        XCTAssertEqual(process.run(input: try secret("12345")), 5)
    }

    func testWorkerProcessIsKilledAtTheDeadline() throws {
        let process = KeychainWorkerCommandRunner(executable: "/bin/sh", arguments: ["-c", "/bin/sleep 30"],
                                            timeout: .milliseconds(300))
        let start = ContinuousClock.now
        XCTAssertNil(process.run(input: try secret("x")))
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(5))
    }

    func testWorkerThatExitsWithoutReadingDoesNotRaiseSIGPIPE() throws {
        // 子进程关掉 stdin 就退出；写管道撞上 EPIPE 时本测试进程不能被 SIGPIPE 杀掉。
        // 没写完就返回 nil，写完了就拿到退出码，两种都可以接受。
        let process = KeychainWorkerCommandRunner(executable: "/bin/sh", arguments: ["-c", "exec 0<&-; exit 3"], timeout: .seconds(10))
        for _ in 0..<5 {
            var big = [UInt8](repeating: 0x41, count: 65_536)
            let result = process.run(input: try SecureBuffer(consuming: &big))
            XCTAssertTrue(result == nil || result == 3, "\(String(describing: result))")
        }
        let killed = KeychainWorkerCommandRunner(executable: "/bin/sh", arguments: ["-c", "kill -9 $$"], timeout: .seconds(10))
        XCTAssertNil(killed.run(input: try secret("x")))
    }

    func testWorkerProcessOnlyStartsRootOwnedExecutables() throws {
        XCTAssertTrue(KeychainWorkerCommandRunner.trusted("/bin/sh"))
        let path = NSTemporaryDirectory() + "kb-worker-\(UUID().uuidString)"
        FileManager.default.createFile(atPath: path, contents: Data("#!/bin/sh\nexit 0\n".utf8),
                                       attributes: [.posixPermissions: 0o755])
        defer { try? FileManager.default.removeItem(atPath: path) }
        XCTAssertFalse(KeychainWorkerCommandRunner.trusted(path))
        XCTAssertNil(KeychainWorkerCommandRunner(executable: path, arguments: [], timeout: .seconds(5)).run(input: try secret("x")))
        XCTAssertFalse(KeychainWorkerCommandRunner.trusted("bin/sh"))
    }
}
