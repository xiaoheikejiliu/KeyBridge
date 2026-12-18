import Foundation
import KeyBridgeShared
import UserNotifications

struct SystemNotifications: NotificationDispatcher {
    func dispatch(_ reminder: ExpiryReminder) async -> Bool {
        // 非应用进程调用 current() 可能触发 Objective-C 异常，必须在获取中心之前检查。
        guard Bundle.main.bundleURL.pathExtension == "app",
              Bundle.main.bundleIdentifier == "com.keybridge.agent", !Task.isCancelled else { return false }
        let center = UNUserNotificationCenter.current()
        do {
            // 首次提醒会触发系统的通知授权请求；用户没点「允许」时这里报错，返回 false 让下次检查重发。
            guard try await center.requestAuthorization(options: [.alert, .sound]), !Task.isCancelled else { return false }
            let content = UNMutableNotificationContent()
            content.title = "KeyBridge · 域密码提醒"
            content.sound = .default
            switch reminder {
            case let .threshold(days): content.body = "域密码将在 \(days) 天内到期，请及时修改。"
            case let .daily(daysRemaining): content.body = "域密码剩余 \(daysRemaining) 天，请尽快修改。"
            case .expired: content.body = "域密码已过期，请修改密码或联系 IT。"
            }
            try await center.add(UNNotificationRequest(identifier: "com.keybridge.agent.expiry", content: content, trigger: nil))
            return true
        } catch {
            KeyBridgeLog.record(.failed, category: .agent)
            return false
        }
    }
}
