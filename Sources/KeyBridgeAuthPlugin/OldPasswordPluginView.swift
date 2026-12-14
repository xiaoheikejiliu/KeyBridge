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
        finish(.cancelled)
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
            let raw = secretField?.stringValue ?? ""
            clearField()
            var bytes = Array(raw.utf8)
            guard !bytes.isEmpty, let buffer = try? SecureBuffer(consuming: &bytes) else {
                finish(.cancelled)
                return
            }
            finish(.confirmed(buffer))
        }
    }

    override func didDeactivate() {
        MainActor.assumeIsolated { clearField() }
        finish(.cancelled)
    }

    func cancelPrompt() {
        DispatchQueue.main.async { [weak self] in
            MainActor.assumeIsolated { self?.clearField() }
            self?.finish(.cancelled)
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

/// 将 SFAuthorizationPluginView 适配为 async/await 并绑定截止时间与任务取消。
final class SecurityAgentOldPasswordPrompter: LoginOldPasswordPrompting, @unchecked Sendable {
    private let callbacks: UnsafePointer<AuthorizationCallbacks>
    private let engine: AuthorizationEngineRef

    init(callbacks: UnsafePointer<AuthorizationCallbacks>, engine: AuthorizationEngineRef) {
        self.callbacks = callbacks
        self.engine = engine
    }

    func prompt(username: String, allowArchive: Bool, deadline: DispatchTime) async -> LoginOldPasswordChoice {
        guard DispatchTime.now() < deadline, !Task.isCancelled else { return .cancelled }
        let holder = OSAllocatedUnfairLock<OldPasswordPluginView?>(initialState: nil)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let finished = OSAllocatedUnfairLock(initialState: false)
                @Sendable func resolve(_ choice: LoginOldPasswordChoice) {
                    let first = finished.withLock { done in
                        guard !done else { return false }
                        done = true
                        return true
                    }
                    if first {
                        holder.withLock { $0 = nil }
                        continuation.resume(returning: choice)
                    } else if case let .confirmed(buffer) = choice {
                        buffer.wipe()
                    }
                }
                DispatchQueue.global().asyncAfter(deadline: deadline) {
                    holder.withLock { $0 }?.cancelPrompt()
                    resolve(.cancelled)
                }
                DispatchQueue.main.async {
                    guard DispatchTime.now() < deadline, !Task.isCancelled else {
                        resolve(.cancelled)
                        return
                    }
                    let view = OldPasswordPluginView(callbacks: self.callbacks, engineRef: self.engine,
                                                     allowArchive: allowArchive, completion: resolve)
                    holder.withLock { $0 = view }
                    view.display()
                }
            }
        } onCancel: {
            holder.withLock { $0 }?.cancelPrompt()
        }
    }
}
