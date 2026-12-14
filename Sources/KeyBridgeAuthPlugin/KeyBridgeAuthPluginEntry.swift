import KeyBridgeShared

@_cdecl("KeyBridgeAuthPluginVersion")
public func keyBridgeAuthPluginVersion() -> Int32 { 1 }

@_cdecl("KeyBridgeMatchesMechanism")
func matchesMechanism(_ identifier: UnsafePointer<CChar>) -> Int32 {
    String(validatingCString: identifier) == LoginMechanism.identifier ? 1 : 0
}
