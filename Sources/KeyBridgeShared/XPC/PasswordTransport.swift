import Foundation

extension Data {
    /// 只覆写本端持有的可变存储。NSXPC/NSData 的内部副本由系统管理。
    @_spi(Daemon) public mutating func wipePassword() {
        withUnsafeMutableBytes { bytes in
            if let base = bytes.baseAddress, !bytes.isEmpty { _ = memset_s(base, bytes.count, 0, bytes.count) }
        }
    }

    @_spi(Daemon) public mutating func consumePassword() throws -> SecureBuffer {
        defer { wipePassword() }
        guard (1...65_536).contains(count) else { throw KeyBridgeXPCError.invalidPassword }
        do { return try withUnsafeBytes { try SecureBuffer(copying: $0) } }
        catch { throw KeyBridgeXPCError.serviceUnavailable }
    }
}

extension SecureBuffer {
    /// 复用锁页 UTF-16 转换供 CFOpenDirectory 同步借用，禁止返回或保留字符串。
    @_spi(Daemon) public func withConsumedPassword(_ body: (CFString) throws -> Void) throws {
        let password: GSSPassword
        do { password = try GSSPassword(consuming: self) }
        catch KerberosError.invalidPassword { throw KeyBridgeXPCError.invalidPassword }
        catch { throw KeyBridgeXPCError.serviceUnavailable }
        try password.withString(body)
    }
}
