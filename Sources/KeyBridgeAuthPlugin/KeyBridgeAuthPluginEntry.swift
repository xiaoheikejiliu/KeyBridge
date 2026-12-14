import KeyBridgeShared

@_cdecl("KeyBridgeAuthPluginVersion")
public func keyBridgeAuthPluginVersion() -> Int32 { 1 }

@_cdecl("KeyBridgeMatchesMechanism")
func matchesMechanism(_ identifier: UnsafePointer<CChar>) -> Int32 {
    guard let name = String(validatingCString: identifier) else { return 0 }
    return LoginMechanism(rawValue: name) == nil ? 0 : 1
}
