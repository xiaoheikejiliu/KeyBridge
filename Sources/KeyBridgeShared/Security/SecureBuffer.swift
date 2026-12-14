import Darwin
import Foundation

public enum SecureBufferError: Error { case invalidSize, allocationFailed, lockFailed }

/// 独占匿名内存页并禁止换出；无法锁页时拒绝接收密码，不退回普通堆内存。
final class LockedRegion {
    let base: UnsafeMutableRawPointer
    let count: Int
    private var locked = true

    init(count: Int) throws {
        guard count > 0 else { throw SecureBufferError.invalidSize }
        guard let page = mmap(nil, count, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0),
              page != MAP_FAILED else { throw SecureBufferError.allocationFailed }
        guard mlock(page, count) == 0 else {
            munmap(page, count)
            throw SecureBufferError.lockFailed
        }
        self.base = page
        self.count = count
    }

    func wipe() {
        _ = memset_s(base, count, 0, count)
        if locked {
            munlock(base, count)
            locked = false
        }
    }

    deinit { wipe(); munmap(base, count) }
}

public final class SecureBuffer: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private let lock = NSLock()
    private let region: LockedRegion
    public var count: Int { region.count }

    /// 调用方仍拥有输入区，须负责清理；本类型不接受 String。
    public init(copying bytes: UnsafeRawBufferPointer) throws {
        guard (1...65_536).contains(bytes.count), let source = bytes.baseAddress else { throw SecureBufferError.invalidSize }
        region = try LockedRegion(count: bytes.count)
        region.base.copyMemory(from: source, byteCount: bytes.count)
    }

    /// 输入数组应为唯一持有；无论成功或失败，均覆写该数组当前的存储。
    public init(consuming bytes: inout [UInt8]) throws {
        defer {
            bytes.withUnsafeMutableBytes { raw in
                if let base = raw.baseAddress, !raw.isEmpty { _ = memset_s(base, raw.count, 0, raw.count) }
            }
        }
        guard (1...65_536).contains(bytes.count) else { throw SecureBufferError.invalidSize }
        region = try LockedRegion(count: bytes.count)
        bytes.withUnsafeBytes { raw in region.base.copyMemory(from: raw.baseAddress!, byteCount: raw.count) }
    }

    /// 仅可在闭包内同步借用；不可逃逸指针，也不可从闭包内再次借用或清零本对象。
    public func withUnsafeBytes<T>(_ body: (UnsafeRawBufferPointer) throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body(UnsafeRawBufferPointer(start: region.base, count: count))
    }

    /// 读取与擦除不可分割；另一线程不会看到部分转换的内容。
    func consume<T>(_ body: (UnsafeRawBufferPointer) throws -> T) rethrows -> T {
        try withUnsafeBytes { raw in defer { region.wipe() }; return try body(raw) }
    }

    public func wipe() {
        lock.lock()
        defer { lock.unlock() }
        region.wipe()
    }

    public var description: String { "<SecureBuffer: 已隐藏>" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}
