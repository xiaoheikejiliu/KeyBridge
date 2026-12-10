import CLDAPShim
import XCTest

final class LDAPLinkTests: XCTestCase {
    func testNativeLibraryIsLinkedWithoutOpeningAConnection() {
        XCTAssertTrue(kb_ldap_available())
    }
}
