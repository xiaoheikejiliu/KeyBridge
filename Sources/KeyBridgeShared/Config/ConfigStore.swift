import Foundation
import os

public struct PreferenceValues {
    public var values: [String: Any]
    public var forcedKeys: Set<ConfigKey>

    /// 无法可靠判定的受管策略键；不同于未下发。
    public var failedKeys: Set<ConfigKey>

    public init(values: [String: Any], forcedKeys: Set<ConfigKey> = [], failedKeys: Set<ConfigKey> = []) {
        self.values = values
        self.forcedKeys = forcedKeys
        self.failedKeys = failedKeys
    }
}

public protocol PreferencesReading {
    func read() -> PreferenceValues
}

public struct SystemPreferencesReader: PreferencesReading {
    private let synchronize: () -> Bool
    private let isForced: (ConfigKey) -> Bool
    private let copyValue: (ConfigKey) -> Any?

    public init() {
        let domain = KeyBridgeIdentifiers.preferencesDomain as CFString
        self.init(synchronize: { CFPreferencesAppSynchronize(domain) },
                  isForced: { CFPreferencesAppValueIsForced($0.rawValue as CFString, domain) },
                  copyValue: { CFPreferencesCopyAppValue($0.rawValue as CFString, domain) })
    }

    init(synchronize: @escaping () -> Bool, isForced: @escaping (ConfigKey) -> Bool,
         copyValue: @escaping (ConfigKey) -> Any?) {
        self.synchronize = synchronize
        self.isForced = isForced
        self.copyValue = copyValue
    }

    private struct Sample: Equatable {
        let forcedBefore: Bool
        let value: NSObject?
        let forcedAfter: Bool

        static func == (lhs: Self, rhs: Self) -> Bool {
            lhs.forcedBefore == rhs.forcedBefore && lhs.forcedAfter == rhs.forcedAfter && equalValues(lhs.value, rhs.value)
        }

        // NSNumber.isEqual 会把 true 与 1 视为相同，但策略解析严格区分布尔与数字。
        private static func equalValues(_ lhs: NSObject?, _ rhs: NSObject?) -> Bool {
            guard let lhs, let rhs else { return lhs == nil && rhs == nil }
            guard CFGetTypeID(lhs) == CFGetTypeID(rhs) else { return false }
            if let a = lhs as? [NSObject], let b = rhs as? [NSObject] {
                return a.count == b.count && zip(a, b).allSatisfy(equalValues)
            }
            if let a = lhs as? [String: NSObject], let b = rhs as? [String: NSObject] {
                return a.count == b.count && a.allSatisfy { equalValues($0.value, b[$0.key]) }
            }
            return lhs.isEqual(rhs)
        }
    }

    private func readPass() -> [ConfigKey: Sample]? {
        guard synchronize() else { return nil }
        var samples: [ConfigKey: Sample] = [:]
        for key in ConfigKey.allCases {
            let before = isForced(key)
            let value = copyValue(key) as? NSObject
            samples[key] = Sample(forcedBefore: before, value: value, forcedAfter: isForced(key))
        }
        return samples
    }

    public func read() -> PreferenceValues {
        // 先比较完整的原始观测，再过滤未受管的值，避免合成从未下发的策略。
        guard let first = readPass(), let second = readPass(), first == second else {
            return .init(values: [:], failedKeys: Set(ConfigKey.allCases))
        }
        var result = PreferenceValues(values: [:])
        for (key, sample) in second {
            guard sample.forcedBefore == sample.forcedAfter, !sample.forcedBefore || sample.value != nil else {
                result.failedKeys.insert(key)
                continue
            }
            if sample.forcedBefore { result.forcedKeys.insert(key) }
            if sample.forcedBefore || !key.requiresManagement { result.values[key.rawValue] = sample.value }
        }
        return result
    }
}

public struct ConfigSnapshot: Equatable, Sendable {
    public let config: KeyBridgeConfig
    public let forcedKeys: Set<ConfigKey>
    public let issues: [ConfigIssue]
}

/// 默认只采纳 MDM 强制值；开发环境可显式选择本地偏好。读取、发布与回调串行。
@MainActor
public final class ConfigStore {
    public private(set) var current: ConfigSnapshot
    private let source: any PreferencesReading
    private let managedOnly: Bool
    private var polling: Task<Void, Never>?
    private var onChange: ((ConfigSnapshot) -> Void)?

    public init(source: any PreferencesReading = SystemPreferencesReader(), managedOnly: Bool = true) {
        self.source = source
        self.managedOnly = managedOnly
        current = Self.snapshot(from: source.read(), managedOnly: managedOnly)
        Self.report(current.issues)
    }

    /// 首次立即回调，之后仅在配置、来源或校验结果变更时回调。定时重读不依赖 MDM 通知的投递。
    public func start(pollInterval: Duration = .seconds(30), onChange: @escaping (ConfigSnapshot) -> Void) {
        stop()
        self.onChange = onChange
        let interval = max(pollInterval, .milliseconds(10))
        polling = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: interval) } catch { return }
                guard !Task.isCancelled, let self else { return }
                reload()
            }
        }
        onChange(current)
    }

    public func reload() {
        let next = Self.snapshot(from: source.read(), managedOnly: managedOnly)
        guard next != current else { return }
        Self.report(next.issues.filter { !current.issues.contains($0) })
        current = next
        onChange?(next)
    }

    public func stop() {
        polling?.cancel()
        polling = nil
        onChange = nil
    }

    deinit { polling?.cancel() }

    private static func snapshot(from raw: PreferenceValues, managedOnly: Bool) -> ConfigSnapshot {
        let values = raw.values.filter { name, _ in
            guard let key = ConfigKey(rawValue: name) else { return false }
            return raw.forcedKeys.contains(key) || (!managedOnly && !key.requiresManagement)
        }
        let missing = raw.forcedKeys.filter { raw.values[$0.rawValue] == nil }
        let parsed = KeyBridgeConfig.parse(values, failedKeys: raw.failedKeys.union(missing))
        return .init(config: parsed.config, forcedKeys: raw.forcedKeys, issues: parsed.issues)
    }

    private static func report(_ issues: [ConfigIssue]) {
        for issue in issues {
            KeyBridgeLog.logger(.config).warning("配置回落：\(issue.key.rawValue, privacy: .public)，\(issue.reason, privacy: .public)")
        }
    }
}
