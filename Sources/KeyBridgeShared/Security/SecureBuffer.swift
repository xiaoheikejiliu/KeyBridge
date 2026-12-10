import Darwin
import Foundation

public enum SecureBufferError: Error {
    case invalidSize, allocationFailed, lockFailed
}

/// 独占匿名内存页并禁止换出；无法锁页时拒绝接收密码，不退回普通堆内存。
public final class SecureBuffer: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private let lock = NSLock()
    private let storage: UnsafeMutableRawPointer
    public let count: Int

    private init(count: Int) throws {
        guard (1...65_536).contains(count) else { throw SecureBufferError.invalidSize }
        guard let memory = mmap(nil, count, PROT_READ | PROT_WRITE,
                                MAP_ANON | MAP_PRIVATE, -1, 0), memory != MAP_FAILED else {
            throw SecureBufferError.allocationFailed
        }
        guard mlock(memory, count) == 0 else {
            munmap(memory, count)
            throw SecureBufferError.lockFailed
        }
        storage = memory
        self.count = count
    }

    /// 调用方仍拥有输入区，须负责清理；本类型不接受 String。
    public convenience init(copying bytes: UnsafeRawBufferPointer) throws {
        guard let source = bytes.baseAddress else { throw SecureBufferError.invalidSize }
        try self.init(count: bytes.count)
        storage.copyMemory(from: source, byteCount: count)
    }

    /// 输入数组应为唯一持有；无论成功或失败，均覆写该数组当前的存储。
    public convenience init(consuming bytes: inout [UInt8]) throws {
        defer {
            bytes.withUnsafeMutableBytes { raw in
                if let base = raw.baseAddress, !raw.isEmpty { _ = memset_s(base, raw.count, 0, raw.count) }
            }
        }
        try self.init(count: bytes.count)
        bytes.withUnsafeBytes { raw in storage.copyMemory(from: raw.baseAddress!, byteCount: count) }
    }

    /// 仅可在闭包内同步借用；不可逃逸指针，也不可从闭包内再次借用或清零本对象。
    public func withUnsafeBytes<T>(_ body: (UnsafeRawBufferPointer) throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body(UnsafeRawBufferPointer(start: storage, count: count))
    }

    public func wipe() {
        lock.lock()
        defer { lock.unlock() }
        _ = memset_s(storage, count, 0, count)
    }

    deinit {
        wipe()
        munlock(storage, count)
        munmap(storage, count)
    }

    public var description: String { "<SecureBuffer: 已隐藏>" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}
