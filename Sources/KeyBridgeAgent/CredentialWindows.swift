import Combine
import KeyBridgeShared
import SwiftUI

@MainActor
final class CredentialWindows: NSObject, NSWindowDelegate {
    private var window: NSWindow?
    private var fields: CredentialFields?

    func open(_ action: AgentAction, model: AgentViewModel) {
        window?.close()
        let fields = CredentialFields()
        self.fields = fields
        let window = NSWindow(contentRect: .zero, styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.isRestorable = false
        window.title = action.title
        window.delegate = self
        let form = CredentialForm(action: action, config: model.state.config, model: model,
                                  fields: fields, close: { [weak window] in window?.close() })
        let host = NSHostingView(rootView: form)
        window.contentView = host
        window.setContentSize(host.fittingSize)
        window.center()
        self.window = window
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func windowWillClose(_ notification: Notification) {
        fields?.clear()
        fields = nil
        window = nil
    }
}

/// SecureField 的绑定接口要求 String；仅在控件读写的同步边界转换，
/// 不把明文保存在 SwiftUI 状态或异步任务中。每次编辑都擦除被替换的锁页区。
@MainActor
private final class CredentialFields: ObservableObject {
    @Published private(set) var old: SecureBuffer?
    @Published private(set) var password: SecureBuffer?
    @Published private(set) var failed = false

    func binding(previous: Bool) -> Binding<String> {
        Binding(get: {
            let buffer = previous ? self.old : self.password
            return buffer?.withUnsafeBytes { String(decoding: $0, as: UTF8.self) } ?? ""
        }, set: { value in
            var bytes = Array(value.utf8)
            do {
                let next = bytes.isEmpty ? nil : try SecureBuffer(consuming: &bytes)
                self.failed = false
                if previous {
                    self.old?.wipe()
                    self.old = next
                } else {
                    self.password?.wipe()
                    self.password = next
                }
            } catch {
                self.clear()
                self.failed = true
            }
        })
    }

    func take() -> (SecureBuffer?, SecureBuffer?) {
        defer { old = nil; password = nil }
        return (old, password)
    }

    func clear() {
        let (previous, next) = take()
        previous?.wipe()
        next?.wipe()
    }
}

private struct CredentialForm: View {
    let action: AgentAction
    let config: KeyBridgeConfig
    @ObservedObject var model: AgentViewModel
    @ObservedObject var fields: CredentialFields
    let close: () -> Void
    // 本机账号由 JIT 按 AD 短名建立，默认就是当前用户；仍可改。
    @State private var username = NSUserName()
    @State private var submitted = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                if let logo = NSImage(named: "KeyBridgeLogo") {
                    Image(nsImage: logo).resizable().aspectRatio(contentMode: .fit).frame(height: 44)
                        .accessibilityHidden(true)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text(action.title).font(.title2.bold())
                    Text("域：\(config.kerberosRealm ?? "未配置")").foregroundStyle(.secondary)
                }
            }
            if submitted {
                if action != .login, let review = model.state.writeReview {
                    Text(review.message).fixedSize(horizontal: false, vertical: true)
                } else if model.state.isBusy {
                    ProgressView("正在处理，请勿重复提交…")
                } else if let result = model.state.lastResult {
                    Text(result.message).fixedSize(horizontal: false, vertical: true)
                }
            } else if config != model.state.config {
                Text("域配置或策略已变更，请重新打开窗口。")
            } else {
                if action != .login {
                    Text("此操作将同步当前 Mac 用户的本地密码和登录钥匙串。请确认域账号属于本人。")
                        .fixedSize(horizontal: false, vertical: true)
                }
                TextField("域账号（不含 @ 域名）", text: $username)
                if action != .login {
                    SecureField(action == .manualSync ? "旧本地密码" : "当前域密码（应与本地密码相同）",
                                text: fields.binding(previous: true))
                }
                SecureField(action == .login ? "域密码" : "新域密码", text: fields.binding(previous: false))
                if fields.failed { Text("无法安全存储输入，请重新输入。").foregroundStyle(.red) }
            }
            HStack {
                Spacer()
                Button(submitted ? "关闭" : "取消", action: close).keyboardShortcut(.cancelAction)
                if !submitted && config == model.state.config {
                    Button(action.title, action: submit)
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.state.isBusy || username.isEmpty || fields.password == nil ||
                                  (action != .login && fields.old == nil))
                }
            }
        }
        .textFieldStyle(.roundedBorder)
        .padding(24)
        .frame(width: 400)
        .onChange(of: model.state.config) { _ in fields.clear() }
        .onDisappear { fields.clear() }
    }

    private func submit() {
        let (previous, next) = fields.take()
        guard let next else { previous?.wipe(); return }
        submitted = true
        model.submit(action, username: username, config: config, password: next, old: previous)
        username = ""
    }
}
