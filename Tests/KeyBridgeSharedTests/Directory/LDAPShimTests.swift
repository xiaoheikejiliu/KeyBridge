import CLDAPShim
import XCTest

final class LDAPShimTests: XCTestCase {
    func testOnlySingleSecureEndpointAndBoundedTimeout() {
        var session: OpaquePointer?
        for uri in ["ldap://127.0.0.1", "ldaps://", "ldaps://127.0.0.1:389", "ldaps://a:65536",
                    "ldaps://a ldap://b", "ldaps://a,b", "ldaps://a/%20", "ldaps://user@host"] {
            XCTAssertNotEqual(kb_ldap_open(uri, 500, &session), 0)
            XCTAssertNil(session)
        }
        for timeout: Int32 in [0, -1, 5001] {
            XCTAssertNotEqual(kb_ldap_open("ldaps://127.0.0.1:1", timeout, &session), 0)
            XCTAssertNil(session)
        }
        kb_ldap_close(nil)
    }

    func testLoopbackRefusalReturnsWithinBudget() {
        let finished = expectation(description: "LDAPS 本机拒绝连接")
        DispatchQueue.global().async {
            defer { finished.fulfill() }
            var session: OpaquePointer?
            let code = kb_ldap_open("ldaps://127.0.0.1:1", 1000, &session)
            XCTAssertEqual(code, 0)
            guard let session else { return XCTFail("未创建会话") }
            defer { kb_ldap_close(session) }
            XCTAssertNotEqual(kb_ldap_read_root(session), 0)
            let start = ContinuousClock.now
            let error = kb_ldap_bind_gssapi(session)
            XCTAssertLessThan(start.duration(to: .now), .seconds(1))
            XCTAssertNotEqual(error, 0)
            XCTAssertFalse(String(cString: kb_ldap_error_string(error)).isEmpty)
            XCTAssertNotEqual(kb_ldap_read_user(session, "DC=test", "(objectClass=*)"), 0)
        }
        wait(for: [finished], timeout: 2)
    }
}
