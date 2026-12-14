public enum AuditRedactor {
    public static let replacement = "[REDACTED]"

    // Only exact, field-specific vocabulary can leave this boundary. Emit the canonical
    // literals from these lists, not the input (even when Swift considers the strings equal).
    private static let vocabulary: [String: [String]] = [
        "source": ["agent", "daemon", "authPlugin", "migrator"],
        "method": ["kerberos", "local", "xpc"],
        "trigger": ["manual", "login", "scheduled", "startup", "configUpdate"],
        "networkMode": ["online", "offline", "unknown"],
        "stage": ["preflight", "apply", "verify", "rollback"],
    ]
    private static let identityKeys: Set<String> = ["username", "user", "userid", "user_name", "upn", "principal", "account"]
    private static let sensitiveKeyFragments = [
        "password", "passwd", "passphrase", "pwd", "secret", "token", "hash", "shadow",
        "keychain", "credential", "stderr", "distinguishedname", "bearer",
    ]

    /// Unknown/sensitive keys coalesce into a single marker. Keys themselves can hold secrets,
    /// and preserving arbitrary key names or their count would defeat the output allowlist.
    public static func redact(_ metadata: [String: String]) -> [String: String] {
        var result: [String: String] = [:]
        for (key, value) in metadata {
            guard key.utf8.prefix(33).count <= 32 else {
                result["redacted"] = replacement
                continue
            }
            let lowerKey = key.lowercased()
            // Common identity fields share a presence-only mask, with no digest to correlate.
            if identityKeys.contains(lowerKey) {
                result["username"] = replacement
                continue
            }
            guard !sensitiveKeyFragments.contains(where: { lowerKey.contains($0) }),
                  let canonicalKey = vocabulary.keys.first(where: { $0 == key }) else {
                result["redacted"] = replacement
                continue
            }
            // No heuristics can reliably identify a short password or system error. Deny
            // everything other than these literals, including DN, Base64 and control characters.
            result[canonicalKey] = value.utf8.prefix(33).count <= 32
                ? vocabulary[canonicalKey]?.first(where: { $0 == value }) ?? replacement
                : replacement
        }
        return result
    }
}
