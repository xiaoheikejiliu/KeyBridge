import Darwin
import Foundation
import KeyBridgeShared
import Security
import os

@_cdecl("KeyBridgeAuthPluginVersion")
public func keyBridgeAuthPluginVersion() -> Int32 { 1 }

@_cdecl("KeyBridgeMatchesMechanism")
func matchesMechanism(_ identifier: UnsafePointer<CChar>) -> Int32 {
    guard let name = String(validatingCString: identifier) else { return 0 }
    return LoginMechanism(rawValue: name) == nil ? 0 : 1
}

/// 由 ARC 独占生命周期、全引擎回调串行受锁的机制句柄：
/// - 所有 AuthorizationCallbacks 访问与 deactivate/destroy 共用同一把 NSLock；
/// - 一旦 deactivate 或 destroy 将 engineActive 置为 false，绝不再发起任何引擎 I/O 或 SetResult；
/// - 从 C AuthorizationValue 字节区直接复制到锁页 SecureBuffer，避免多余堆数组副本。
private final class NativeMechanismHandle: LoginEngineIO, @unchecked Sendable {
    let mechanism: LoginMechanism
    let callbacksStorage: UnsafeMutablePointer<AuthorizationCallbacks>
    let engine: AuthorizationEngineRef
    let hasContextIO: Bool

    private let engineLock = NSLock()
    private var started = false
    private var engineActive = true
    private var resultCommitted = false
    private var handoffWritten = false
    private var task: Task<Void, Never>?

    init(mechanism: LoginMechanism, callbacks: AuthorizationCallbacks,
         engine: AuthorizationEngineRef, hasContextIO: Bool) {
        self.mechanism = mechanism
        self.callbacksStorage = .allocate(capacity: 1)
        self.callbacksStorage.initialize(to: callbacks)
        self.engine = engine
        self.hasContextIO = hasContextIO
    }

    deinit {
        callbacksStorage.deinitialize(count: 1)
        callbacksStorage.deallocate()
    }

    func invoke() {
        engineLock.lock()
        guard !started, engineActive, !resultCommitted else {
            engineLock.unlock()
            return
        }
        started = true
        if !hasContextIO {
            // 最小 ABI 夹具（未提供上下文/Hint 回调）在锁内同步安全放行。
            resultCommitted = true
            let fn = callbacksStorage.pointee.SetResult
            _ = fn(engine, .allow)
            engineLock.unlock()
            return
        }
        let controller = LoginStageController()
        let work = Task.detached(priority: .userInitiated) { [weak self] in
            guard let self else { return }
            switch self.mechanism {
            case .login:
                let prompter = SecurityAgentOldPasswordPrompter(callbacks: self.callbacksStorage, engine: self.engine) { [weak self] in
                    self?.canDisplayUI() == true
                }
                await controller.runLogin(io: self, prompt: prompter)
            case .apply:
                await controller.runApply(io: self)
            }
        }
        task = work
        engineLock.unlock()
    }

    func deactivate() -> OSStatus {
        let running: Task<Void, Never>?
        let status: OSStatus
        engineLock.lock()
        if engineActive {
            if hasContextIO && (mechanism == .apply || !handoffWritten) {
                clearHintLocked(key: LoginEngineHintKey.oldCredential)
                clearHintLocked(key: LoginEngineHintKey.newCredential)
                clearHintLocked(key: LoginEngineHintKey.stageIntent)
            }
            engineActive = false
            resultCommitted = true
            running = task
            task = nil
            // 在同一 engineLock 临界区内调用 DidDeactivate，确保此后绝无并发或迟到引擎回调。
            status = callbacksStorage.pointee.DidDeactivate(engine)
        } else {
            running = nil
            status = errSecSuccess
        }
        engineLock.unlock()
        if running != nil { oldPasswordPromptLog.notice("mechanism deactivated while running") }
        running?.cancel()
        return status
    }

    func destroy() {
        let running: Task<Void, Never>?
        engineLock.lock()
        if hasContextIO && engineActive && (mechanism == .apply || !handoffWritten) {
            clearHintLocked(key: LoginEngineHintKey.oldCredential)
            clearHintLocked(key: LoginEngineHintKey.newCredential)
            clearHintLocked(key: LoginEngineHintKey.stageIntent)
        }
        engineActive = false
        resultCommitted = true
        running = task
        task = nil
        engineLock.unlock()
        running?.cancel()
    }

    private func canDisplayUI() -> Bool {
        engineLock.lock()
        defer { engineLock.unlock() }
        return engineActive && !resultCommitted
    }

    func readContextString(key: String) -> String? {
        engineLock.lock()
        defer { engineLock.unlock() }
        guard hasContextIO, engineActive else { return nil }
        let getter = callbacksStorage.pointee.GetContextValue
        var flags = AuthorizationContextFlags(rawValue: 0)
        var rawValue: UnsafePointer<AuthorizationValue>?
        let status = key.withCString { getter(engine, $0, &flags, &rawValue) }
        guard status == errSecSuccess, let value = rawValue?.pointee, let data = value.data, value.length > 0 else {
            return nil
        }
        let bytes = UnsafeRawBufferPointer(start: data, count: value.length)
        return String(decoding: bytes.prefix(while: { $0 != 0 }), as: UTF8.self)
    }

    func readContextSecret(key: String) throws -> SecureBuffer? {
        engineLock.lock()
        defer { engineLock.unlock() }
        guard hasContextIO, engineActive else { return nil }
        let getter = callbacksStorage.pointee.GetContextValue
        var flags = AuthorizationContextFlags(rawValue: 0)
        var rawValue: UnsafePointer<AuthorizationValue>?
        let status = key.withCString { getter(engine, $0, &flags, &rawValue) }
        guard status == errSecSuccess, let value = rawValue?.pointee, let data = value.data, value.length > 0 else {
            return nil
        }
        // 直接从 C 字节区切片复制到锁页 SecureBuffer，不创建多余 Swift 堆数组。
        let raw = UnsafeRawBufferPointer(start: data, count: value.length)
        let count = raw.firstIndex(of: 0) ?? raw.count
        guard count > 0 else { return nil }
        return try SecureBuffer(copying: UnsafeRawBufferPointer(start: data, count: count))
    }

    func readHintData(key: String) -> Data? {
        engineLock.lock()
        defer { engineLock.unlock() }
        guard hasContextIO, engineActive else { return nil }
        let getter = callbacksStorage.pointee.GetHintValue
        var rawValue: UnsafePointer<AuthorizationValue>?
        let status = key.withCString { getter(engine, $0, &rawValue) }
        // 在分配 Data 前就按最大意图长度拦截异常输入（LOW-03）。
        guard status == errSecSuccess, let value = rawValue?.pointee, let data = value.data,
              value.length > 0, value.length <= LoginEngineHintKey.maxIntentBytes else {
            return nil
        }
        return Data(bytes: data, count: value.length)
    }

    func writeHintData(key: String, data: Data) throws {
        engineLock.lock()
        defer { engineLock.unlock() }
        guard hasContextIO, engineActive, !resultCommitted else { throw KeyBridgeXPCError.serviceUnavailable }
        let setter = callbacksStorage.pointee.SetHintValue
        let status: OSStatus = data.withUnsafeBytes { raw in
            var value = AuthorizationValue(length: raw.count, data: UnsafeMutableRawPointer(mutating: raw.baseAddress))
            return key.withCString { setter(engine, $0, &value) }
        }
        guard status == errSecSuccess else { throw KeyBridgeXPCError.serviceUnavailable }
    }

    func readHintSecret(key: String) throws -> SecureBuffer? {
        engineLock.lock()
        defer { engineLock.unlock() }
        guard hasContextIO, engineActive else { return nil }
        let getter = callbacksStorage.pointee.GetHintValue
        var rawValue: UnsafePointer<AuthorizationValue>?
        let status = key.withCString { getter(engine, $0, &rawValue) }
        guard status == errSecSuccess, let value = rawValue?.pointee, let data = value.data, value.length > 0 else {
            return nil
        }
        return try SecureBuffer(copying: UnsafeRawBufferPointer(start: data, count: value.length))
    }

    func writeHintSecret(key: String, secret: SecureBuffer) throws {
        engineLock.lock()
        defer { engineLock.unlock() }
        guard hasContextIO, engineActive, !resultCommitted else { throw KeyBridgeXPCError.serviceUnavailable }
        let setter = callbacksStorage.pointee.SetHintValue
        let status: OSStatus = secret.withUnsafeBytes { raw in
            var value = AuthorizationValue(length: raw.count, data: UnsafeMutableRawPointer(mutating: raw.baseAddress))
            return key.withCString { setter(engine, $0, &value) }
        }
        guard status == errSecSuccess else { throw KeyBridgeXPCError.serviceUnavailable }
    }

    @discardableResult
    func clearHint(key: String) -> Bool {
        engineLock.lock()
        defer { engineLock.unlock() }
        guard hasContextIO, engineActive else { return false }
        if key == LoginEngineHintKey.stageIntent { handoffWritten = false }
        return clearHintLocked(key: key)
    }

    @discardableResult
    private func clearHintLocked(key: String) -> Bool {
        let setter = callbacksStorage.pointee.SetHintValue
        var zero = AuthorizationValue(length: 0, data: nil)
        let status = key.withCString { setter(engine, $0, &zero) }
        return status == errSecSuccess
    }

    func writeContextSecret(key: String, secret: SecureBuffer) throws {
        engineLock.lock()
        defer { engineLock.unlock() }
        guard hasContextIO, engineActive else { throw KeyBridgeXPCError.serviceUnavailable }
        guard secret.withUnsafeBytes({ !$0.isEmpty && !$0.contains(0) }) else { throw KeyBridgeXPCError.serviceUnavailable }
        // 沿用系统原来给这个键设的标志（登录窗口的 password 是可提取的）。
        var flags = AuthorizationContextFlags(rawValue: 0)
        var current: UnsafePointer<AuthorizationValue>?
        if key.withCString({ callbacksStorage.pointee.GetContextValue(engine, $0, &flags, &current) }) != errSecSuccess {
            flags = .extractable
        }
        let setter = callbacksStorage.pointee.SetContextValue
        let status: OSStatus = secret.withUnsafeBytes { raw in
            var value = AuthorizationValue(length: raw.count, data: UnsafeMutableRawPointer(mutating: raw.baseAddress))
            return key.withCString { setter(engine, $0, flags, &value) }
        }
        guard status == errSecSuccess else { throw KeyBridgeXPCError.serviceUnavailable }
    }

    func commitHandoffAndAllow(intentData: Data, oldSecret: SecureBuffer?, newSecret: SecureBuffer?,
                               deadline: DispatchTime) -> Bool {
        engineLock.lock()
        defer { engineLock.unlock() }
        guard hasContextIO, engineActive, !resultCommitted else { return false }
        func failCommit() -> Bool {
            clearHintLocked(key: LoginEngineHintKey.oldCredential)
            clearHintLocked(key: LoginEngineHintKey.newCredential)
            clearHintLocked(key: LoginEngineHintKey.stageIntent)
            handoffWritten = false
            return false
        }
        guard DispatchTime.now() < deadline, !Task.isCancelled else { return failCommit() }
        let setter = callbacksStorage.pointee.SetHintValue
        if let oldSecret {
            guard oldSecret.withUnsafeBytes({ !$0.isEmpty && !$0.contains(0) }) else { return failCommit() }
            let secretStatus: OSStatus = oldSecret.withUnsafeBytes { raw in
                var value = AuthorizationValue(length: raw.count, data: UnsafeMutableRawPointer(mutating: raw.baseAddress))
                return LoginEngineHintKey.oldCredential.withCString { setter(engine, $0, &value) }
            }
            guard secretStatus == errSecSuccess else { return failCommit() }
        }
        if let newSecret {
            guard newSecret.withUnsafeBytes({ !$0.isEmpty && !$0.contains(0) }) else { return failCommit() }
            let newStatus: OSStatus = newSecret.withUnsafeBytes { raw in
                var value = AuthorizationValue(length: raw.count, data: UnsafeMutableRawPointer(mutating: raw.baseAddress))
                return LoginEngineHintKey.newCredential.withCString { setter(engine, $0, &value) }
            }
            guard newStatus == errSecSuccess else { return failCommit() }
        }
        let intentStatus: OSStatus = intentData.withUnsafeBytes { raw in
            var value = AuthorizationValue(length: raw.count, data: UnsafeMutableRawPointer(mutating: raw.baseAddress))
            return LoginEngineHintKey.stageIntent.withCString { setter(engine, $0, &value) }
        }
        guard intentStatus == errSecSuccess, DispatchTime.now() < deadline, !Task.isCancelled else {
            return failCommit()
        }
        resultCommitted = true
        let resultStatus = callbacksStorage.pointee.SetResult(engine, .allow)
        guard resultStatus == errSecSuccess else { return failCommit() }
        // 仅在 SetResult(.allow) 返回 errSecSuccess 后才标记交接完成。
        handoffWritten = true
        return true
    }

    func setResult(_ result: LoginResult) {
        engineLock.lock()
        defer { engineLock.unlock() }
        guard engineActive, !resultCommitted else { return }
        resultCommitted = true
        let value: AuthorizationResult = switch result {
        case .allow: .allow
        case .deny: .deny
        case .userCanceled: .userCanceled
        }
        _ = callbacksStorage.pointee.SetResult(engine, value)
    }
}

@_cdecl("KeyBridgeMechanismCreate")
func mechanismCreate(_ identifier: UnsafePointer<CChar>,
                     _ callbacks: UnsafePointer<AuthorizationCallbacks>,
                     _ engine: AuthorizationEngineRef,
                     _ hasContextIO: Int32) -> UnsafeMutableRawPointer? {
    guard let name = String(validatingCString: identifier),
          let mechanism = LoginMechanism(rawValue: name) else { return nil }
    let handle = NativeMechanismHandle(mechanism: mechanism, callbacks: callbacks.pointee,
                                       engine: engine, hasContextIO: hasContextIO != 0)
    return Unmanaged.passRetained(handle).toOpaque()
}

@_cdecl("KeyBridgeMechanismInvoke")
func mechanismInvoke(_ opaque: UnsafeMutableRawPointer?) {
    guard let opaque else { return }
    Unmanaged<NativeMechanismHandle>.fromOpaque(opaque).takeUnretainedValue().invoke()
}

@_cdecl("KeyBridgeMechanismDeactivate")
func mechanismDeactivate(_ opaque: UnsafeMutableRawPointer?) -> OSStatus {
    guard let opaque else { return errSecParam }
    return Unmanaged<NativeMechanismHandle>.fromOpaque(opaque).takeUnretainedValue().deactivate()
}

@_cdecl("KeyBridgeMechanismDestroy")
func mechanismDestroy(_ opaque: UnsafeMutableRawPointer?) {
    guard let opaque else { return }
    let handle = Unmanaged<NativeMechanismHandle>.fromOpaque(opaque).takeRetainedValue()
    handle.destroy()
}
