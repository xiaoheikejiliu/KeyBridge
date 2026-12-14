import Foundation

/// 独占定长存储，清零不经过 Data 的写时复制。系统 XPC 编解码器持有的副本不由本模块管理。
final class PasswordTransport {
    private let storage: NSMutableData
    private let offset: Int

    init(consuming source: SecureBuffer) {
        // 即使使用 bytesNoCopy，短 Data 也可能内联复制。非零起点切片保留原存储。
        let prefix = MemoryLayout<Data>.size
        offset = prefix
        storage = source.consume { bytes in
            let data = NSMutableData(length: prefix)!
            data.append(bytes.baseAddress!, length: bytes.count)
            return data
        }
    }

    init(receiving data: consuming Data) throws {
        guard (1...65_536).contains(data.count) else { throw KeyBridgeXPCError.invalidPassword }
        // XPC 传入的 NSData 可能只读，不能强转其指针写入。独立拷贝后立即转入锁页区。
        offset = 0
        storage = data.withUnsafeBytes { NSMutableData(bytes: $0.baseAddress, length: $0.count) }
    }

    private func wipe() {
        let length = storage.length
        _ = memset_s(storage.mutableBytes, length, 0, length)
    }

    func withBytes<T>(_ body: (UnsafeRawBufferPointer) throws -> T) rethrows -> T {
        try body(.init(start: storage.bytes + offset, count: storage.length - offset))
    }

    func consumeBuffer() throws -> SecureBuffer {
        defer { wipe() }
        do { return try withBytes { try SecureBuffer(copying: $0) } }
        catch { throw KeyBridgeXPCError.serviceUnavailable }
    }

    /// 仅同步借给 proxy 编码。若 Foundation 延长视图寿命，仍保持底层存储有效但已被擦除。
    func withWireData(_ send: (Data) throws -> Void) rethrows {
        defer { wipe() }
        let view = Data(bytesNoCopy: storage.mutableBytes, count: storage.length,
                        deallocator: .custom { [storage] _, _ in _ = storage })
        try send(view.dropFirst(offset))
    }

    deinit { wipe() }
}

extension SecureBuffer {
    /// 复用锁页 UTF-16 转换供 CFOpenDirectory 同步借用，禁止返回或保留字符串。
    func withConsumedPassword(_ body: (CFString) throws -> Void) throws {
        let password: GSSPassword
        do { password = try GSSPassword(consuming: self) }
        catch KerberosError.invalidPassword { throw KeyBridgeXPCError.invalidPassword }
        catch { throw KeyBridgeXPCError.serviceUnavailable }
        try password.withString(body)
    }
}
