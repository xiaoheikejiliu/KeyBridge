import XCTest
@testable import KeyBridgeShared

final class LDAPClientTests: XCTestCase {
    func testRFC4515AndUserFilters() throws {
        XCTAssertEqual(LDAPQuery.escapeFilterValue("张三\0(*)\\"), "张三\\00\\28\\2a\\29\\5c")
        XCTAssertEqual(LDAPQuery.escapeFilterValue("*\u{301}"), "\\2a\u{301}")
        XCTAssertEqual(try LDAPQuery.userFilter("*)(x=*"),
                       "(&(objectCategory=person)(objectClass=user)(sAMAccountName=\\2a\\29\\28x=\\2a))")
        XCTAssertTrue(try LDAPQuery.userFilter("u@example.test").hasSuffix("(userPrincipalName=u@example.test))"))
        XCTAssertThrowsError(try LDAPQuery.userFilter(""))
    }

    func testRootDSEBeforeDomainAndNoUntrustedDNFragments() {
        XCTAssertEqual(LDAPQuery.baseDN(defaultNamingContext: "DC=other,DC=test", domain: "a.test"), "DC=other,DC=test")
        XCTAssertEqual(LDAPQuery.baseDN(defaultNamingContext: " ", domain: "Corp.Example.TEST."), "DC=corp,DC=example,DC=test")
        XCTAssertEqual(LDAPQuery.baseDN(defaultNamingContext: nil, domain: "a.test"), "DC=a,DC=test")
        XCTAssertNil(LDAPQuery.baseDN(defaultNamingContext: nil, domain: "a,OU=b.test"))
        XCTAssertNil(LDAPQuery.baseDN(defaultNamingContext: nil, domain: "a..test"))
        XCTAssertNil(LDAPQuery.baseDN(defaultNamingContext: nil, domain: nil))
    }

    func testDecodeStrictNumbersAndMultipleGroups() throws {
        var fields = ["userAccountControl": ["512"], "msDS-User-Account-Control-Computed": ["16"],
                      "msDS-UserPasswordExpiryTimeComputed": [String(Int64.max)], "pwdLastSet": ["123"],
                      "lockoutTime": ["42"], "memberOf": ["CN=A", "CN=B"]]
        func decode() throws -> ADPasswordAttributes {
            try SystemLDAPClient.decode { key, index in
                guard let values = fields[key], values.indices.contains(index) else { return nil }
                return values[index]
            }
        }
        XCTAssertEqual(try decode(), .init(userAccountControl: 512, computedAccountControl: 16, lockoutTime: 42,
                                           pwdLastSet: 123, passwordExpiryTime: .max, memberOf: ["CN=A", "CN=B"]))
        fields["msDS-UserPasswordExpiryTimeComputed"] = ["invalid"]
        XCTAssertThrowsError(try decode())
        fields["msDS-UserPasswordExpiryTimeComputed"] = nil
        XCTAssertNil(try decode().passwordExpiryTime)
        fields["userAccountControl"] = nil
        XCTAssertThrowsError(try decode())
    }

    func testBindAndSearchesShareOneMonotonicDeadline() throws {
        let start = DispatchTime.now()
        let deadline = start + .seconds(5)
        func remaining(_ elapsed: Int) throws -> Int32 {
            try SystemLDAPClient.remainingMilliseconds(until: deadline, now: start + .microseconds(elapsed))
        }
        XCTAssertEqual(try remaining(0), 5000)
        XCTAssertEqual(try remaining(1_200_001), 3799)
        XCTAssertEqual(try remaining(4_999_000), 1)
        for elapsed in [4_999_001, 5_000_000, 5_200_000] {
            XCTAssertThrowsError(try remaining(elapsed)) { XCTAssertEqual($0 as? LDAPClientError, .timedOut) }
        }
    }

    func testConfigurationAndLoopbackError() async throws {
        XCTAssertThrowsError(try SystemLDAPClient(config: .init()))
        let config = KeyBridgeConfig.parse(["ldapsHost": "127.0.0.1", "ldapsPort": 1, "networkTimeout": 1]).config
        let client = try SystemLDAPClient(config: config)
        do {
            _ = try await client.fetchPasswordAttributes(for: "fixture")
            XCTFail("不应连接成功")
        } catch LDAPClientError.directory(let code, let description) {
            XCTAssertNotEqual(code, 0)
            XCTAssertFalse(description.contains("fixture"))
        }
    }
}
