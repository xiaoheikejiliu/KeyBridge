import Darwin
import Foundation
import os

/// 单个 watchdog 共享的受管开关。发布撤权与启动写命令串行，且在真实写入边界重新执行全量双遍受管快照校验。
@_spi(Daemon) public final class AuthDBRepairGate: Sendable {
    private struct State {
        var enabled = false
        var lastEUID: uid_t = 0
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let authorized: @Sendable () -> Bool
    private let readManagedSnapshot: (@Sendable () -> ConfigSnapshot)?
    private let effectiveUID: (@Sendable () -> uid_t)?

    public convenience init() {
        self.init(
            authorized: { AuthDBWriteAuthorization.fromManagedPolicy() != nil },
            readManagedSnapshot: { Self.liveManagedSnapshot() },
            effectiveUID: { geteuid() }
        )
    }

    init(authorized: @escaping @Sendable () -> Bool,
         readManagedSnapshot: (@Sendable () -> ConfigSnapshot)? = nil,
         effectiveUID: (@Sendable () -> uid_t)? = nil) {
        self.authorized = authorized
        self.readManagedSnapshot = readManagedSnapshot
        self.effectiveUID = effectiveUID
    }

    public func update(_ snapshot: ConfigSnapshot) {
        update(snapshot, euid: effectiveUID?() ?? geteuid())
    }

    func update(_ snapshot: ConfigSnapshot, euid: uid_t) {
        state.withLock { s in
            s.lastEUID = euid
            s.enabled = permits(snapshot, euid: euid)
        }
    }

    func withAuthorization(_ body: @Sendable () throws -> Void) throws {
        try state.withLock { s in
            guard s.enabled else { throw AuthDBCommandRunner.Failure.unauthorized }
            if let readManagedSnapshot {
                let uid = effectiveUID?() ?? s.lastEUID
                let fresh = readManagedSnapshot()
                guard permits(fresh, euid: uid) else {
                    s.enabled = false
                    throw AuthDBCommandRunner.Failure.unauthorized
                }
            } else {
                guard s.lastEUID == 0, authorized() else {
                    s.enabled = false
                    throw AuthDBCommandRunner.Failure.unauthorized
                }
            }
            try body()
        }
    }

    private func permits(_ snapshot: ConfigSnapshot, euid: uid_t) -> Bool {
        euid == 0
            && snapshot.issues.isEmpty
            && snapshot.forcedKeys.contains(.authDBRepairEnabled)
            && snapshot.config.authDBRepairEnabled
            && authorized()
    }

    static func liveManagedSnapshot() -> ConfigSnapshot {
        let raw = SystemPreferencesReader().read()
        let values = raw.values.filter { name, _ in
            guard let key = ConfigKey(rawValue: name) else { return false }
            return raw.forcedKeys.contains(key)
        }
        let missing = raw.forcedKeys.filter { raw.values[$0.rawValue] == nil }
        let parsed = KeyBridgeConfig.parse(values, failedKeys: raw.failedKeys.union(missing))
        return ConfigSnapshot(config: parsed.config, forcedKeys: raw.forcedKeys, issues: parsed.issues)
    }
}
