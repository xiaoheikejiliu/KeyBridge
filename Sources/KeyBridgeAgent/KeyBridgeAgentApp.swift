import KeyBridgeShared
import SwiftUI

@main
struct KeyBridgeAgentApp: App {
    var body: some Scene {
        MenuBarExtra("KeyBridge", systemImage: "key") {
            Text("KeyBridge 尚未启用同步")
            Button("退出") { NSApplication.shared.terminate(nil) }
        }
    }
}
