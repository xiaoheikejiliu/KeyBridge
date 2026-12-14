import AppKit
import Foundation
import KeyBridgeShared
import Security
import SecurityInterface
import os

/// 当 AD 新域密码已通过、本地密码发生漂移时，在 SecurityAgent 登录窗口原地展示的原生旧口令收集视图。
/// 不记录用户名或口令，不调用 super.buttonPressed（由外层单次 SetResult 状态机统一裁决）。
final class OldPasswordPluginView: SFAuthorizationPluginView, @unchecked Sendable {
    private let allowArchive: Bool
    private let completion: @Sendable (LoginOldPasswordChoice) -> Void
    private let resolved = OSAllocatedUnfairLock(initialState: false)
    private var container: NSView?
    private var secretField: NSSecureTextField?
    private var archiveCheckbox: NSButton?

    init(callbacks: UnsafePointer<AuthorizationCallbacks>, engineRef: AuthorizationEngineRef,
         allowArchive: Bool, completion: @escaping @Sendable (LoginOldPasswordChoice) -> Void) {
        self.allowArchive = allowArchive
        self.completion = completion
        super.init(callbacks: callbacks, andEngineRef: engineRef)
    }

    deinit {
        finish(.failed)
    }

    override func view(for type: SFViewType) -> NSView {
        MainActor.assumeIsolated {
            if let container { return container }
            let root = NSView(frame: NSRect(x: 0, y: 0, width: 340, height: allowArchive ? 108 : 78))
            let title = NSTextField(labelWithString: "检测到域密码已更新，请输入旧的 Mac 本地密码以同步钥匙串与磁盘解锁：")
            title.lineBreakMode = .byWordWrapping
            title.maximumNumberOfLines = 2
            title.frame = NSRect(x: 0, y: allowArchive ? 68 : 38, width: 340, height: 36)

            let field = NSSecureTextField(frame: NSRect(x: 0, y: allowArchive ? 34 : 6, width: 340, height: 24))
            field.placeholderString = "旧本地密码"
            root.addSubview(title)
            root.addSubview(field)
            self.secretField = field

            if allowArchive {
                let check = NSButton(checkboxWithTitle: "忘记旧密码：归档旧钥匙串并创建新登录钥匙串",
                                     target: self, action: #selector(toggleArchive))
                check.frame = NSRect(x: 0, y: 4, width: 340, height: 22)
                root.addSubview(check)
                self.archiveCheckbox = check
            }
            self.container = root
            return root
        }
    }

    override func firstKeyView() -> NSView? { secretField }
    override func lastKeyView() -> NSView? { archiveCheckbox ?? secretField }
    override func firstResponder() -> NSResponder? { secretField }

    override func setEnabled(_ inEnabled: Bool) {
        MainActor.assumeIsolated {
            secretField?.isEnabled = inEnabled && archiveCheckbox?.state != .on
            archiveCheckbox?.isEnabled = inEnabled
        }
    }

    override func buttonPressed(_ inButtonType: SFButtonType) {
        MainActor.assumeIsolated {
            if inButtonType == SFButtonTypeCancel {
                clearField()
                finish(.cancelled)
                return
            }
            if allowArchive, archiveCheckbox?.state == .on {
                clearField()
                finish(.archiveAndRebuild)
                return
            }
            // 直接从 AppKit 文本字段 UTF-8 缓冲复制到锁页 SecureBuffer，立刻清空字段；
            // 空输入或锁页分配异常均返回 .failed（fail-open 降级），不冒充用户取消。
            guard let field = secretField else {
                finish(.failed)
                return
            }
            let extracted: SecureBuffer? = autoreleasepool {
                let text = field.stringValue as NSString
                defer { field.stringValue = "" }
                guard let cstr = text.utf8String else { return nil }
                let len = strlen(cstr)
                guard len > 0 else { return nil }
                return try? SecureBuffer(copying: UnsafeRawBufferPointer(start: cstr, count: len))
            }
            guard let buffer = extracted else {
                finish(.failed)
                return
            }
            finish(.confirmed(buffer))
        }
    }

    override func didDeactivate() {
        MainActor.assumeIsolated { clearField() }
        finish(.failed)
    }

    func cancelPrompt() {
        DispatchQueue.main.async { [weak self] in
            MainActor.assumeIsolated { self?.clearField() }
            self?.finish(.failed)
        }
    }

    @MainActor
    @objc private func toggleArchive() {
        let archiving = archiveCheckbox?.state == .on
        secretField?.isEnabled = !archiving
        if archiving { clearField() }
    }

    @MainActor
    private func clearField() {
        secretField?.stringValue = ""
    }

    private func finish(_ choice: LoginOldPasswordChoice) {
        let shouldSend = resolved.withLock { done in
            guard !done else { return false }
            done = true
            return true
        }
        if shouldSend {
            completion(choice)
        } else if case let .confirmed(buffer) = choice {
            buffer.wipe()
        }
    }
}

/// 将 SFAuthorizationPluginView 适配为 async/await，统一仲裁取消、超时与引擎失效状态（杜绝创建前取消竞态）。
final class SecurityAgentOldPasswordPrompter: LoginOldPasswordPrompting, @unchecked Sendable {
    private let callbacks: UnsafePointer<AuthorizationCallbacks>
    private let engine: AuthorizationEngineRef
    private let isEngineLive: @Sendable () -> Bool

    init(callbacks: UnsafePointer<AuthorizationCallbacks>, engine: AuthorizationEngineRef,
         isEngineLive: @escaping @Sendable () -> Bool) {
        self.callbacks = callbacks
        self.engine = engine
        self.isEngineLive = isEngineLive
    }

    func prompt(username: String, allowArchive: Bool, deadline: DispatchTime) async -> LoginOldPasswordChoice {
        guard DispatchTime.now() < deadline, !Task.isCancelled, isEngineLive() else { return .failed }
        struct PromptState {
            var finished = false
            var cancelled = false
            var view: OldPasswordPluginView?
        }
        let state = OSAllocatedUnfairLock(initialState: PromptState())
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                @Sendable func resolve(_ choice: LoginOldPasswordChoice) {
                    let first = state.withLock { s -> Bool in
                        guard !s.finished else { return false }
                        s.finished = true
                        s.view = nil
                        return true
                    }
                    if first {
                        continuation.resume(returning: choice)
                    } else if case let .confirmed(buffer) = choice {
                        buffer.wipe()
                    }
                }
                DispatchQueue.global().asyncAfter(deadline: deadline) {
                    let view = state.withLock { s -> OldPasswordPluginView? in
                        s.cancelled = true
                        return s.view
                    }
                    view?.cancelPrompt()
                    resolve(.failed)
                }
                DispatchQueue.main.async {
                    let shouldShow = state.withLock { !$0.finished && !$0.cancelled }
                    guard shouldShow, DispatchTime.now() < deadline, !Task.isCancelled, self.isEngineLive() else {
                        resolve(.failed)
                        return
                    }
                    let view = OldPasswordPluginView(callbacks: self.callbacks, engineRef: self.engine,
                                                     allowArchive: allowArchive, completion: resolve)
                    let attached = state.withLock { s -> Bool in
                        guard !s.finished && !s.cancelled else { return false }
                        s.view = view
                        return true
                    }
                    guard attached, self.isEngineLive() else {
                        view.cancelPrompt()
                        resolve(.failed)
                        return
                    }
                    view.display()
                }
            }
        } onCancel: {
            let view = state.withLock { s -> OldPasswordPluginView? in
                s.cancelled = true
                return s.view
            }
            view?.cancelPrompt()
        }
    }
}
