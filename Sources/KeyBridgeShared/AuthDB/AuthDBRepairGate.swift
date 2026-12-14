import Darwin
import Foundation
import os

/// 单个 watchdog 共享的受管开关。发布撤权与启动写命令串行，不在等待命令退出期间持锁。
@_spi(Daemon) public final class AuthDBRepairGate: Sendable {
    private let enabled = OSAllocatedUnfairLock(initialState: false)
    private let authorized: @Sendable () -> Bool

    public convenience init() {
        self.init(authorized: { AuthDBWriteAuthorization.fromManagedPolicy() != nil })
    }

    init(authorized: @escaping @Sendable () -> Bool) { self.authorized = authorized }

    public func update(_ snapshot: ConfigSnapshot) { update(snapshot, euid: geteuid()) }

    func update(_ snapshot: ConfigSnapshot, euid: uid_t) {
        enabled.withLock {
            $0 = euid == 0 && snapshot.issues.isEmpty && snapshot.forcedKeys.contains(.authDBRepairEnabled)
                && snapshot.config.authDBRepairEnabled && authorized()
        }
    }

    func withAuthorization(_ body: @Sendable () throws -> Void) throws {
        try enabled.withLock {
            guard $0, authorized() else { throw AuthDBCommandRunner.Failure.unauthorized }
            try body()
        }
    }
}
