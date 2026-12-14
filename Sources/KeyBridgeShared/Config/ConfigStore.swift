import Foundation
import os

public struct PreferenceValues {
    public var values: [String: Any]
    public var forcedKeys: Set<ConfigKey>

    public init(values: [String: Any], forcedKeys: Set<ConfigKey> = []) {
        self.values = values
        self.forcedKeys = forcedKeys
    }
}

public protocol PreferencesReading {
    func read() -> PreferenceValues
}

public struct SystemPreferencesReader: PreferencesReading {
    public init() {}

    public func read() -> PreferenceValues {
        let domain = KeyBridgeIdentifiers.preferencesDomain as CFString
        CFPreferencesAppSynchronize(domain)
        var result = PreferenceValues(values: [:])
        for key in ConfigKey.allCases {
            let name = key.rawValue as CFString
            if let value = CFPreferencesCopyAppValue(name, domain) {
                result.values[key.rawValue] = value
                if CFPreferencesAppValueIsForced(name, domain) { result.forcedKeys.insert(key) }
            }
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
        let parsed = KeyBridgeConfig.parse(values)
        return .init(config: parsed.config, forcedKeys: raw.forcedKeys, issues: parsed.issues)
    }

    private static func report(_ issues: [ConfigIssue]) {
        for issue in issues {
            KeyBridgeLog.logger(.config).warning("配置回落：\(issue.key.rawValue, privacy: .public)，\(issue.reason, privacy: .public)")
        }
    }
}
