import AppKit
import Foundation
import KeyBridgeShared
import Security
import SecurityInterface
import os

/// 旧密码提示框各退出路径的诊断（只记录路径名，不含用户名或口令）。
let oldPasswordPromptLog = Logger(subsystem: "com.keybridge.client", category: "authPlugin")

/// 当 AD 新域密码已通过、本地密码发生漂移时，在 SecurityAgent 登录窗口原地展示的原生旧口令收集视图。
/// 不记录用户名或口令，不调用 super.buttonPressed（由外层单次 SetResult 状态机统一裁决）。
final class OldPasswordPluginView: SFAuthorizationPluginView, @unchecked Sendable {
    private let allowArchive: Bool
    private let host: LoginPromptHost
    private let completion: @Sendable (LoginOldPasswordChoice) -> Void
    private let isCorrect: @Sendable (SecureBuffer) -> Bool
    private let resolved = OSAllocatedUnfairLock(initialState: false)
    private var container: NSView?
    private var titleLabel: NSTextField?
    private var secretField: NSSecureTextField?
    /// 正在核对旧密码时忽略重复的确定（只在主线程读写）。
    private var checking = false
    private var archiveCheckbox: NSButton?

    /// 系统的 initWithCallbacks:andEngineRef: 可能返回 nil（导入为 init!）。非可失败初始化器会在这里
    /// 隐式解包触发 SIGTRAP，直接打崩 SecurityAgentHelper；改为可失败，由调用方按 .failed 降级放行。
    init?(callbacks: UnsafePointer<AuthorizationCallbacks>, engineRef: AuthorizationEngineRef,
          allowArchive: Bool, host: LoginPromptHost,
          isCorrect: @escaping @Sendable (SecureBuffer) -> Bool,
          completion: @escaping @Sendable (LoginOldPasswordChoice) -> Void) {
        self.allowArchive = allowArchive
        self.host = host
        self.isCorrect = isCorrect
        self.completion = completion
        super.init(callbacks: callbacks, andEngineRef: engineRef)
    }

    static let contentWidth: CGFloat = 256
    static let message = "域密码已更新。请输入旧的 Mac 登录密码，用于同步钥匙串和磁盘解锁："
    static let retryMessage = "旧密码不对，请再输入一次旧的 Mac 登录密码："
    static let archiveMessage = "将用新的域密码重置本机密码。旧钥匙串会被归档，里面保存的密码不能再用。按右侧箭头继续。"
    static let archiveTitle = "忘了旧密码：归档旧钥匙串并新建"

    /// 登录窗口把插件界面直接画在桌面图片上，默认的深色文字看不清（实验室录屏）；改用与登录窗口一致的白字加阴影。
    private static func checkboxImage(_ symbol: String, colors: [NSColor]) -> NSImage? {
        let config = NSImage.SymbolConfiguration(pointSize: 15, weight: .semibold)
            .applying(NSImage.SymbolConfiguration(paletteColors: colors))
        return NSImage(systemSymbolName: symbol, accessibilityDescription: nil)?.withSymbolConfiguration(config)
    }

    private static func loginWindowText(_ text: String, font: NSFont?) -> NSAttributedString {
        let shadow = NSShadow()
        shadow.shadowColor = NSColor.black.withAlphaComponent(0.5)
        shadow.shadowOffset = NSSize(width: 0, height: -1)
        shadow.shadowBlurRadius = 2
        var attributes: [NSAttributedString.Key: Any] = [.foregroundColor: NSColor.white, .shadow: shadow]
        if let font { attributes[.font] = font }
        return NSAttributedString(string: text, attributes: attributes)
    }

    deinit {
        finish(.failed, path: "released")
    }

    override func view(for type: SFViewType) -> NSView {
        MainActor.assumeIsolated {
            if let container { return container }
            // 新版 SecurityAgent 对话框的内容区只有约 260pt 宽，且不会替插件缩放视图：按窄宽度排版并随容器伸缩。
            let width = Self.contentWidth
            let titleY: CGFloat = allowArchive ? 70 : 40
            // 顶部一行放品牌 logo 和名称，让用户知道是 KeyBridge 在要旧密码；说明文字仍占满整行宽度
            // （放在文字左侧会挤窄文字，对话框里实测右侧被截断）。资源缺失时不留这一行。
            let logo = Bundle(for: OldPasswordPluginView.self).image(forResource: "KeyBridgeLogo")
            let header: CGFloat = logo == nil ? 0 : 28
            let root = NSView(frame: NSRect(x: 0, y: 0, width: width, height: (allowArchive ? 126 : 96) + header))
            if let logo {
                let side: CGFloat = 24
                let mark = NSImageView(frame: NSRect(x: 0, y: titleY + 56, width: side, height: side))
                mark.image = logo
                mark.imageScaling = .scaleProportionallyUpOrDown
                mark.setAccessibilityElement(false)
                let name = NSTextField(labelWithString: "KeyBridge")
                name.font = .boldSystemFont(ofSize: NSFont.systemFontSize)
                if host == .loginWindow {
                    name.attributedStringValue = Self.loginWindowText("KeyBridge", font: name.font)
                }
                name.frame = NSRect(x: side + 6, y: titleY + 59, width: width - side - 6, height: 18)
                name.autoresizingMask = [.width]
                root.addSubview(mark)
                root.addSubview(name)
            }
            let title = NSTextField(wrappingLabelWithString: Self.message)
            title.maximumNumberOfLines = 3
            if host == .loginWindow {
                title.attributedStringValue = Self.loginWindowText(Self.message, font: title.font)
            }
            title.frame = NSRect(x: 0, y: titleY, width: width, height: 52)
            title.autoresizingMask = [.width]

            let field = NSSecureTextField(frame: NSRect(x: 0, y: allowArchive ? 36 : 6, width: width, height: 24))
            field.autoresizingMask = [.width]
            field.placeholderString = "旧本地密码"
            root.addSubview(title)
            root.addSubview(field)
            self.titleLabel = title
            self.secretField = field

            if allowArchive {
                let check = NSButton(checkboxWithTitle: Self.archiveTitle,
                                     target: self, action: #selector(toggleArchive))
                check.frame = NSRect(x: 0, y: 4, width: width, height: 22)
                if host == .loginWindow {
                    check.attributedTitle = Self.loginWindowText(Self.archiveTitle, font: check.font)
                    // 登录窗口把视图直接画在壁纸上，系统画的未勾选方框几乎看不见；深色外观加深色底后仍很淡
                    // （虚拟机实测三轮）。改用白色描边的方框图标，并在整行下面垫一块半透明深色底。
                    check.appearance = NSAppearance(named: .darkAqua)
                    if let off = Self.checkboxImage("square", colors: [.white]),
                       let on = Self.checkboxImage("checkmark.square.fill", colors: [.white, .systemBlue]) {
                        check.image = off
                        check.alternateImage = on
                        check.imagePosition = .imageLeading
                        check.imageHugsTitle = true
                    }
                    let backing = NSView(frame: NSRect(x: 0, y: 1, width: width, height: 28))
                    backing.wantsLayer = true
                    backing.layer?.backgroundColor = NSColor.black.withAlphaComponent(0.45).cgColor
                    backing.layer?.cornerRadius = 6
                    backing.autoresizingMask = [.width]
                    backing.setAccessibilityElement(false)
                    root.addSubview(backing)
                    check.frame = NSRect(x: 6, y: 4, width: width - 12, height: 22)
                }
                check.autoresizingMask = [.width]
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
            // 鼠标点 OK 时 SecurityAgent 先禁用插件视图再调 buttonPressed；禁用正在编辑的文本框会丢弃
            // 字段编辑器里尚未提交的输入，于是读到空密码。禁用前先把输入提交回控件。
            if !inEnabled, let field = secretField, field.currentEditor() != nil {
                oldPasswordPromptLog.notice("old-password prompt: committing edit before disable")
                field.validateEditing()
            }
            secretField?.isEnabled = inEnabled && archiveCheckbox?.state != .on
            archiveCheckbox?.isEnabled = inEnabled
        }
    }

    override func buttonPressed(_ inButtonType: SFButtonType) {
        MainActor.assumeIsolated {
            if inButtonType == SFButtonTypeCancel {
                clearField()
                finish(.cancelled, path: "cancel-button")
                return
            }
            if allowArchive, archiveCheckbox?.state == .on {
                clearField()
                finish(.archiveAndRebuild, path: "archive")
                return
            }
            // 直接从 AppKit 文本字段 UTF-8 缓冲复制到锁页 SecureBuffer，立刻清空字段；
            // 空输入或锁页分配异常均返回 .failed（fail-open 降级），不冒充用户取消。
            guard let field = secretField else {
                finish(.failed, path: "no-field")
                return
            }
            let extracted: SecureBuffer? = autoreleasepool {
                if field.currentEditor() != nil { field.validateEditing() }
                let text = field.stringValue as NSString
                defer { field.stringValue = "" }
                guard let cstr = text.utf8String else { return nil }
                let len = strlen(cstr)
                guard len > 0 else { return nil }
                return try? SecureBuffer(copying: UnsafeRawBufferPointer(start: cstr, count: len))
            }
            guard let buffer = extracted else {
                finish(.failed, path: "empty-input")
                return
            }
            guard !checking else {
                buffer.wipe()
                return
            }
            // 先在本机核对旧密码（约 0.1～0.3 秒，不放在主线程），错了原地重输。
            checking = true
            let check = isCorrect
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                let accepted = check(buffer)
                DispatchQueue.main.async {
                    guard let self else {
                        buffer.wipe()
                        return
                    }
                    MainActor.assumeIsolated { self.checking = false }
                    if accepted {
                        self.finish(.confirmed(buffer), path: "ok-button")
                    } else {
                        buffer.wipe()
                        MainActor.assumeIsolated { self.askAgain() }
                    }
                }
            }
        }
    }

    @MainActor
    private func setMessage(_ text: String) {
        guard let title = titleLabel else { return }
        if host == .loginWindow {
            title.attributedStringValue = Self.loginWindowText(text, font: title.font)
        } else {
            title.stringValue = text
        }
    }

    @MainActor
    private func askAgain() {
        guard !resolved.withLock({ $0 }) else { return }
        oldPasswordPromptLog.notice("old-password prompt: wrong old password, asking again")
        if archiveCheckbox?.state == .on { archiveCheckbox?.state = .off }
        setMessage(Self.retryMessage)
        clearField()
        setEnabled(true)
        setButton(SFButtonTypeOK, enabled: true)
        if let field = secretField { field.window?.makeFirstResponder(field) }
    }

    override func didDeactivate() {
        MainActor.assumeIsolated { clearField() }
        finish(.failed, path: "deactivated")
    }

    func cancelPrompt() {
        DispatchQueue.main.async { [weak self] in
            MainActor.assumeIsolated { self?.clearField() }
            self?.finish(.failed, path: "cancelled-by-engine")
        }
    }

    @MainActor
    @objc private func toggleArchive() {
        let archiving = archiveCheckbox?.state == .on
        secretField?.isEnabled = !archiving
        if archiving { clearField() }
        setMessage(archiving ? Self.archiveMessage : Self.message)
    }

    @MainActor
    private func clearField() {
        secretField?.stringValue = ""
    }

    private func finish(_ choice: LoginOldPasswordChoice, path: StaticString) {
        let shouldSend = resolved.withLock { done in
            guard !done else { return false }
            done = true
            return true
        }
        if shouldSend {
            oldPasswordPromptLog.notice("old-password prompt finished: \(String(describing: path), privacy: .public)")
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

    func prompt(username: String, allowArchive: Bool, host: LoginPromptHost, deadline: DispatchTime,
                isCorrect: @escaping @Sendable (SecureBuffer) -> Bool) async -> LoginOldPasswordChoice {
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
                    if state.withLock({ !$0.finished }) { oldPasswordPromptLog.notice("old-password prompt: timed out") }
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
                    guard let view = OldPasswordPluginView(callbacks: self.callbacks, engineRef: self.engine,
                                                           allowArchive: allowArchive, host: host,
                                                           isCorrect: isCorrect, completion: resolve) else {
                        oldPasswordPromptLog.error("old-password prompt: SFAuthorizationPluginView init returned nil")
                        KeyBridgeLog.record(.failed, category: .authPlugin)
                        resolve(.failed)
                        return
                    }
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
