import Foundation
import os

/// 只在锁内登记/撤销所有权；锁内不调用后端、不跨 await。后端不可跨 I/O
/// 持有 withUnsafeBytes。耗时的同步借用显式移出待擦除集合，由借用者负责归还。
final class LoginSessionBuffers: Sendable {
    private typealias Entries = [ObjectIdentifier: SecureBuffer]
    private let active = OSAllocatedUnfairLock<Entries?>(initialState: [:])
    var isActive: Bool { active.withLock { $0 != nil } }

    func register(_ buffer: SecureBuffer) throws {
        let accepted = active.withLock { entries in
            guard entries != nil else { return false }
            entries?[ObjectIdentifier(buffer)] = buffer
            return true
        }
        if !accepted {
            buffer.wipe()
            throw CancellationError()
        }
    }

    func copy(_ source: SecureBuffer) throws -> SecureBuffer {
        try Task.checkCancellation()
        return try active.withLock { entries in
            guard entries != nil else { throw CancellationError() }
            let value = try source.withUnsafeBytes(SecureBuffer.init(copying:))
            entries?[ObjectIdentifier(value)] = value
            return value
        }
    }

    func release(_ buffer: SecureBuffer) {
        buffer.wipe()
        _ = active.withLock { $0?.removeValue(forKey: ObjectIdentifier(buffer)) }
    }

    /// 仅限会消耗口令的同步操作。借出与 invalidate 互斥，失效后不能再借。
    func consume<T>(_ values: [SecureBuffer], _ body: () throws -> T) throws -> T {
        try active.withLock { entries in
            guard let current = entries, values.allSatisfy({ current[ObjectIdentifier($0)] != nil }) else {
                throw CancellationError()
            }
            for value in values { entries?.removeValue(forKey: ObjectIdentifier(value)) }
        }
        defer { for value in values { value.wipe() } }
        return try body()
    }

    func invalidate() {
        let owned = active.withLock { entries in
            defer { entries = nil }
            return entries
        }
        if let owned { for value in owned.values { value.wipe() } }
    }
}
