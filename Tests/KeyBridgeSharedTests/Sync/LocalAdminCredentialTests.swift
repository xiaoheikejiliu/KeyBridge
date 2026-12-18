import Darwin
import Foundation
@testable import KeyBridgeShared
import XCTest

/// keybridge-admin 保存的管理员凭据：只认属主正确、0600、目录不可被他人写的普通文件；命令行任何输出都不含密码。
final class LocalAdminCredentialTests: XCTestCase {
    private var directory: String!
    private var store: LocalAdminCredentialStore!

    override func setUpWithError() throws {
        directory = NSTemporaryDirectory() + "kbla-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        store = LocalAdminCredentialStore(path: directory + "/local-admin", owner: getuid())
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(atPath: directory)
    }

    private func secret(_ text: String) throws -> SecureBuffer {
        var bytes = Array(text.utf8)
        return try SecureBuffer(consuming: &bytes)
    }

    func testSavedCredentialRoundTripsWithOwnerOnlyPermissions() throws {
        XCTAssertFalse(store.isConfigured())
        XCTAssertThrowsError(try store.load()) { XCTAssertEqual($0 as? LocalAdminCredentialError, .missing) }
        try store.save(username: "kbadmin", password: try secret("Adm1n pass"))
        XCTAssertTrue(store.isConfigured())
        let mode = try FileManager.default.attributesOfItem(atPath: store.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
        let loaded = try store.load()
        XCTAssertEqual(loaded.username, "kbadmin")
        XCTAssertEqual(loaded.password.withUnsafeBytes { Array($0) }, Array("Adm1n pass".utf8))
        try store.clear()
        XCTAssertFalse(store.isConfigured())
        try store.clear()
    }

    func testRefusesFilesOthersCouldReadOrRedirect() throws {
        try store.save(username: "kbadmin", password: try secret("Adm1nPass"))
        chmod(store.path, 0o644)
        XCTAssertThrowsError(try store.load()) { XCTAssertEqual($0 as? LocalAdminCredentialError, .unsafeLocation) }

        try store.clear()
        let elsewhere = directory + "/elsewhere"
        FileManager.default.createFile(atPath: elsewhere, contents: Data("KBLA1\nkbadmin\nAdm1nPass".utf8),
                                       attributes: [.posixPermissions: 0o600])
        XCTAssertEqual(symlink(elsewhere, store.path), 0)
        XCTAssertThrowsError(try store.load()) { XCTAssertEqual($0 as? LocalAdminCredentialError, .unsafeLocation) }

        unlink(store.path)
        chmod(directory, 0o777)
        XCTAssertThrowsError(try store.save(username: "kbadmin", password: try secret("Adm1nPass"))) {
            XCTAssertEqual($0 as? LocalAdminCredentialError, .unsafeLocation)
        }
        chmod(directory, 0o700)
    }

    func testRejectsMalformedContent() throws {
        for content in ["", "KBLA1\n", "KBLA1\nkbadmin\n", "KBLA2\nkbadmin\npw", "KBLA1\n../x\npw"] {
            XCTAssertThrowsError(try LocalAdminCredentialStore.decode(Array(content.utf8)), content) {
                XCTAssertEqual($0 as? LocalAdminCredentialError, .malformed)
            }
        }
    }

    private func runCLI(_ args: [String], isRoot: Bool = true, password: String? = "Adm1nPass",
                        check: LocalAdminCredentialCheck = .usable) -> (Int32, String) {
        var lines: [String] = []
        let code = LocalAdminCLI.run(args, store: store, isRoot: isRoot,
                                     readPassword: { password.flatMap { try? self.secret($0) } },
                                     check: { _ in check }, output: { lines.append($0) })
        return (code, lines.joined(separator: "\n"))
    }

    func testCommandLineSavesOnlyVerifiedAdminAndNeverPrintsThePassword() {
        XCTAssertEqual(runCLI([]).0, 2)
        XCTAssertEqual(runCLI(["set-local-admin", "kbadmin"], isRoot: false).0, 3)
        XCTAssertFalse(store.isConfigured())

        let rejected = runCLI(["set-local-admin", "kbadmin"], check: .noSecureToken)
        XCTAssertEqual(rejected.0, 1)
        XCTAssertFalse(store.isConfigured())

        let saved = runCLI(["set-local-admin", "kbadmin"])
        XCTAssertEqual(saved.0, 0)
        XCTAssertTrue(store.isConfigured())

        let shown = runCLI(["show-local-admin"])
        XCTAssertEqual(shown.0, 0)
        XCTAssertTrue(shown.1.contains("kbadmin"))
        XCTAssertEqual(runCLI(["show-local-admin"], check: .wrongPassword).0, 1)

        for output in [rejected.1, saved.1, shown.1] { XCTAssertFalse(output.contains("Adm1nPass")) }

        XCTAssertEqual(runCLI(["clear-local-admin"]).0, 0)
        XCTAssertFalse(store.isConfigured())
        XCTAssertEqual(runCLI(["show-local-admin"]).0, 1)
        XCTAssertEqual(runCLI(["set-local-admin", "kbadmin"], password: nil).0, 2)
    }
}
