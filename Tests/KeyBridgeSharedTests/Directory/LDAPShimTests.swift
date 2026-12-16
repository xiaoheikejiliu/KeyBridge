import CLDAPShim
import XCTest

final class LDAPShimTests: XCTestCase {
    func testOnlySingleSecureEndpointAndBoundedTimeout() {
        var session: OpaquePointer?
        for uri in ["ldap://127.0.0.1", "ldaps://", "ldaps://127.0.0.1:389", "ldaps://a:65536",
                    "ldaps://a ldap://b", "ldaps://a,b", "ldaps://a/%20", "ldaps://user@host",
                    "ldaps://a..test", "ldaps://-a.test", "ldaps://test-"] {
            XCTAssertNotEqual(kb_ldap_open(uri, 500, &session), 0)
            XCTAssertNil(session)
        }
        for timeout: Int32 in [0, -1, 5001] {
            XCTAssertNotEqual(kb_ldap_open("ldaps://127.0.0.1:1", timeout, &session), 0)
            XCTAssertNil(session)
        }
        kb_ldap_close(nil)
    }

    func testGSSAPIOverLDAPSNegotiatesNoSASLSecurityLayer() throws {
        // AD 拒绝在 TLS 上叠加 GSSAPI 签名/加密（实验室 Samba 报 "Sign or Seal are not allowed if TLS is used"）。
        var handle: OpaquePointer?
        XCTAssertEqual(kb_ldap_open("ldaps://127.0.0.1:1", 500, &handle), 0)
        let session = try XCTUnwrap(handle)
        defer { kb_ldap_close(session) }
        XCTAssertEqual(kb_ldap_sasl_max_ssf(session), 0)
        XCTAssertEqual(kb_ldap_sasl_max_ssf(nil), -1)
    }

    func testRootFallbackOnlyForMissingOrUnreadableContext() {
        // LDAP 结果码：noSuchAttribute / noSuchObject / insufficientAccessRights。
        for code: Int32 in [16, 32, 50] { XCTAssertTrue(kb_ldap_root_unavailable(code)) }
        for code: Int32 in [-1, 3, 10, 49, 52] { XCTAssertFalse(kb_ldap_root_unavailable(code)) }
    }

    func testExhaustedStepBudgetAndSessionDeadline() throws {
        var handle: OpaquePointer?
        XCTAssertEqual(kb_ldap_open("ldaps://127.0.0.1:1", 20, &handle), 0)
        let session = try XCTUnwrap(handle)
        defer { kb_ldap_close(session) }
        for ms: Int32 in [0, -1] {
            XCTAssertTrue(kb_ldap_is_timeout(kb_ldap_bind_gssapi(session, ms)))
            XCTAssertTrue(kb_ldap_is_timeout(kb_ldap_read_root(session, ms)))
            XCTAssertTrue(kb_ldap_is_timeout(kb_ldap_read_user(session, "DC=test", "(objectClass=*)", ms)))
        }
        Thread.sleep(forTimeInterval: 0.03)
        XCTAssertTrue(kb_ldap_is_timeout(kb_ldap_bind_gssapi(session, 5000)))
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
            XCTAssertNotEqual(kb_ldap_read_root(session, 1000), 0)
            let start = ContinuousClock.now
            let error = kb_ldap_bind_gssapi(session, 1000)
            XCTAssertLessThan(start.duration(to: .now), .seconds(1))
            XCTAssertNotEqual(error, 0)
            XCTAssertFalse(String(cString: kb_ldap_error_string(error)).isEmpty)
            XCTAssertNotEqual(kb_ldap_read_user(session, "DC=test", "(objectClass=*)", 1000), 0)
        }
        wait(for: [finished], timeout: 2)
    }
}
