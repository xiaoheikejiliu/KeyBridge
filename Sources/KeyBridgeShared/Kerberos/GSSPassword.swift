import Foundation

/// Apple 改密接口要求 CFString。直接从 UTF-8 转入锁页的 UTF-16 区，不创建 Swift String、Data 或临时文件。
/// 对象是一次操作独占的；只读借用，系统 API 返回后释放。系统框架自身的内部拷贝不由本模块管理。
final class GSSPassword: @unchecked Sendable, CustomReflectable, CustomDebugStringConvertible {
    private let region: LockedRegion
    private let units: Int

    init(consuming source: SecureBuffer) throws {
        (region, units) = try source.consume { raw in
            let region = try LockedRegion(count: raw.count * MemoryLayout<UniChar>.stride)
            var used = 0
            let output = region.base.bindMemory(to: UniChar.self, capacity: raw.count)
            guard !raw.contains(0) else { throw KerberosError.invalidPassword }
            let invalid = transcode(raw.makeIterator(), from: UTF8.self, to: UTF16.self, stoppingOnError: true) { unit in
                output[used] = unit; used += 1
            }
            guard !invalid, used > 0 else { throw KerberosError.invalidPassword }
            return (region, used)
        }
    }

    func withString<T>(_ body: (CFString) throws -> T) throws -> T {
        try withExtendedLifetime(region) {
            guard let value = CFStringCreateMutableWithExternalCharactersNoCopy(nil,
                region.base.assumingMemoryBound(to: UniChar.self), units, region.count / 2, kCFAllocatorNull) else {
                throw SecureBufferError.allocationFailed
            }
            return try body(value)
        }
    }

    var debugDescription: String { "<GSSPassword: 已隐藏>" }
    var customMirror: Mirror { Mirror(self, children: [:]) }
}
