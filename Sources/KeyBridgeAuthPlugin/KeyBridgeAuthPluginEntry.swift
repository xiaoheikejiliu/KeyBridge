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

/// 由 ARC 独占生命周期的机制句柄：不回指已释放的 C Mechanism 结构体，
/// 锁内序列化 started/finished/destroyed 状态，确保 SetResult 最多提交一次且销毁后零引擎回调。
private final class NativeMechanismHandle: LoginEngineIO, @unchecked Sendable {
    private struct State {
        var started = false
        var finished = false
        var destroyed = false
        var task: Task<Void, Never>?
    }

    let mechanism: LoginMechanism
    let callbacksStorage: UnsafeMutablePointer<AuthorizationCallbacks>
    let engine: AuthorizationEngineRef
    let hasContextIO: Bool
    private let state = OSAllocatedUnfairLock(initialState: State())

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
        let shouldStart = state.withLock { s -> Bool in
            guard !s.started, !s.finished, !s.destroyed else { return false }
            s.started = true
            return true
        }
        guard shouldStart else { return }

        // 最小 ABI 夹具（未提供上下文/Hint 回调）直接同步安全放行，避免无上下文时启动异步任务或 UI。
        guard hasContextIO else {
            setResult(.allow)
            return
        }
        let controller = LoginStageController()
        let work = Task.detached(priority: .userInitiated) { [weak self] in
            guard let self else { return }
            switch self.mechanism {
            case .login:
                let prompter = SecurityAgentOldPasswordPrompter(callbacks: self.callbacksStorage, engine: self.engine)
                await controller.runLogin(io: self, prompt: prompter)
            case .apply:
                await controller.runApply(io: self)
            }
        }
        let cancelImmediately = state.withLock { s -> Bool in
            if s.finished || s.destroyed { return true }
            s.task = work
            return false
        }
        if cancelImmediately { work.cancel() }
    }

    func deactivate() {
        let running = state.withLock { s -> Task<Void, Never>? in
            s.finished = true
            defer { s.task = nil }
            return s.task
        }
        running?.cancel()
    }

    func destroy() {
        if mechanism == .apply {
            clearHint(key: LoginEngineHintKey.oldCredential)
            clearHint(key: LoginEngineHintKey.stageIntent)
        }
        let running = state.withLock { s -> Task<Void, Never>? in
            s.finished = true
            s.destroyed = true
            defer { s.task = nil }
            return s.task
        }
        running?.cancel()
    }

    private func isAlive() -> Bool {
        state.withLock { !$0.destroyed }
    }

    func readContextString(key: String) -> String? {
        guard hasContextIO, isAlive() else { return nil }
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
        guard hasContextIO, isAlive() else { return nil }
        let getter = callbacksStorage.pointee.GetContextValue
        var flags = AuthorizationContextFlags(rawValue: 0)
        var rawValue: UnsafePointer<AuthorizationValue>?
        let status = key.withCString { getter(engine, $0, &flags, &rawValue) }
        guard status == errSecSuccess, let value = rawValue?.pointee, let data = value.data, value.length > 0 else {
            return nil
        }
        let bytes = UnsafeRawBufferPointer(start: data, count: value.length)
        var mutable = Array(bytes.prefix(while: { $0 != 0 }))
        defer { _ = mutable.withUnsafeMutableBytes { memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        guard !mutable.isEmpty else { return nil }
        return try SecureBuffer(consuming: &mutable)
    }

    func readHintData(key: String) -> Data? {
        guard hasContextIO, isAlive() else { return nil }
        let getter = callbacksStorage.pointee.GetHintValue
        var rawValue: UnsafePointer<AuthorizationValue>?
        let status = key.withCString { getter(engine, $0, &rawValue) }
        guard status == errSecSuccess, let value = rawValue?.pointee, let data = value.data, value.length > 0 else {
            return nil
        }
        return Data(bytes: data, count: value.length)
    }

    func writeHintData(key: String, data: Data) throws {
        guard hasContextIO, isAlive() else { throw KeyBridgeXPCError.serviceUnavailable }
        let setter = callbacksStorage.pointee.SetHintValue
        let status: OSStatus = data.withUnsafeBytes { raw in
            var value = AuthorizationValue(length: raw.count, data: UnsafeMutableRawPointer(mutating: raw.baseAddress))
            return key.withCString { setter(engine, $0, &value) }
        }
        guard status == errSecSuccess else { throw KeyBridgeXPCError.serviceUnavailable }
    }

    func readHintSecret(key: String) throws -> SecureBuffer? {
        guard hasContextIO, isAlive() else { return nil }
        let getter = callbacksStorage.pointee.GetHintValue
        var rawValue: UnsafePointer<AuthorizationValue>?
        let status = key.withCString { getter(engine, $0, &rawValue) }
        guard status == errSecSuccess, let value = rawValue?.pointee, let data = value.data, value.length > 0 else {
            return nil
        }
        var mutable = Array(UnsafeRawBufferPointer(start: data, count: value.length))
        defer { _ = mutable.withUnsafeMutableBytes { memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        return try SecureBuffer(consuming: &mutable)
    }

    func writeHintSecret(key: String, secret: SecureBuffer) throws {
        guard hasContextIO, isAlive() else { throw KeyBridgeXPCError.serviceUnavailable }
        let setter = callbacksStorage.pointee.SetHintValue
        let status: OSStatus = secret.withUnsafeBytes { raw in
            var value = AuthorizationValue(length: raw.count, data: UnsafeMutableRawPointer(mutating: raw.baseAddress))
            return key.withCString { setter(engine, $0, &value) }
        }
        guard status == errSecSuccess else { throw KeyBridgeXPCError.serviceUnavailable }
    }

    func clearHint(key: String) {
        guard hasContextIO, isAlive() else { return }
        let setter = callbacksStorage.pointee.SetHintValue
        var zero = AuthorizationValue(length: 0, data: nil)
        _ = key.withCString { setter(engine, $0, &zero) }
    }

    func setResult(_ result: LoginResult) {
        let shouldCommit = state.withLock { s -> Bool in
            guard !s.finished, !s.destroyed else { return false }
            s.finished = true
            return true
        }
        guard shouldCommit else { return }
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
func mechanismDeactivate(_ opaque: UnsafeMutableRawPointer?) {
    guard let opaque else { return }
    Unmanaged<NativeMechanismHandle>.fromOpaque(opaque).takeUnretainedValue().deactivate()
}

@_cdecl("KeyBridgeMechanismDestroy")
func mechanismDestroy(_ opaque: UnsafeMutableRawPointer?) {
    guard let opaque else { return }
    let handle = Unmanaged<NativeMechanismHandle>.fromOpaque(opaque).takeRetainedValue()
    handle.destroy()
}
