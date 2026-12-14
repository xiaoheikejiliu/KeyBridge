import XCTest
@_spi(Daemon) @testable import KeyBridgeShared

final class FileVaultRefreshInputTests: XCTestCase {
    func testOnlySameAccountAndExactEscapedCredentialsAreStreamed() throws {
        var a = Array("<&\r测试".utf8), b = Array("\"</string>\t".utf8)
        let old = try SecureBuffer(consuming: &a), new = try SecureBuffer(consuming: &b)
        defer { old.wipe(); new.wipe() }
        var data = Data()
        XCTAssertTrue(PrivilegedFileVaultRefresher.writeRequest(name: "alice", old: old, new: new) {
            data.append(contentsOf: $0); return true
        })
        let fields = try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? NSDictionary)
        XCTAssertEqual(fields, ["Username": "alice", "Password": "<&\r测试",
                                "AdditionalUsers": [["Username": "alice", "Password": "\"</string>\t"]]] as NSDictionary)
        XCTAssertFalse(PrivilegedFileVaultRefresher.writeRequest(name: "<user>", old: old, new: new) { _ in XCTFail(); return true })
        XCTAssertFalse(PrivilegedFileVaultRefresher.writeRequest(name: "alice", old: old, new: new) { _ in false })
    }
}
