import Foundation
import KeyBridgeShared
import Security

/// M07 Authorization Plugin 占位入口，将在 kb/m07 分支完整实现 `AuthorizationPluginCreate`。
@_cdecl("KeyBridgeAuthPluginVersion")
public func keyBridgeAuthPluginVersion() -> Int32 {
    1
}
