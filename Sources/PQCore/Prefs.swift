import Foundation

/// One user-level preference value as `defaults` reports it, kept raw so undo can write it back exactly.
public struct DefaultsValue: Codable, Sendable, Equatable {
    /// `boolean`, `integer`, `float` or `string`, from `defaults read-type`.
    public var type: String
    /// What `defaults read` printed, trimmed.
    public var raw: String

    public init(type: String, raw: String) {
        self.type = type
        self.raw = raw
    }

    public var asBool: Bool? { Prefs.bool(from: raw) }

    /// The `defaults write` type flag that recreates this value, or nil for types Quantum Guard won't write.
    public var writeFlag: String? {
        switch type {
        case "boolean": return "-bool"
        case "integer": return "-int"
        case "float": return "-float"
        case "string": return "-string"
        default: return nil
        }
    }
}

public enum Prefs {
    static let defaultsTool = "/usr/bin/defaults"

    /// Reads a user-level value with `/usr/bin/defaults`. A fresh process each time, so a change
    /// made a moment ago by another `defaults` call is never hidden by an in-process cache.
    public static func readUser(domain: String, key: String) -> DefaultsValue? {
        let value = Shell.run(defaultsTool, ["read", domain, key], timeout: 5)
        guard value.ok else { return nil }
        let type = Shell.run(defaultsTool, ["read-type", domain, key], timeout: 5)
        return DefaultsValue(type: parseReadType(type.stdout) ?? "unknown",
                             raw: value.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// "Type is boolean" -> "boolean".
    public static func parseReadType(_ output: String) -> String? {
        let text = output.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.hasPrefix("Type is ") else { return nil }
        return String(text.dropFirst("Type is ".count))
    }

    /// Interprets the ways a preference can say yes or no: 1/0, true/false, YES/NO.
    public static func bool(from text: String) -> Bool? {
        switch text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "1", "true", "yes": return true
        case "0", "false", "no": return false
        default: return nil
        }
    }

    /// The same for a value read out of a plist or JSON.
    public static func bool(fromPlist value: Any?) -> Bool? {
        switch value {
        case let b as Bool: return b
        case let n as NSNumber: return n.boolValue
        case let s as String: return bool(from: s)
        default: return nil
        }
    }

    /// The top-level dictionary of a plist file, or nil if it's missing or unreadable.
    public static func plistDictionary(at url: URL) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: url.path) else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
    }

    /// Configuration profiles put forced values here, machine-wide and per user.
    public static func managedPlistURLs(domain: String, env: PQEnvironment) -> [URL] {
        let base = env.systemPath("/Library/Managed Preferences")
        return [
            base.appendingPathComponent("\(domain).plist"),
            base.appendingPathComponent(NSUserName()).appendingPathComponent("\(domain).plist"),
        ]
    }

    /// A forced (profile-managed) boolean, if any profile sets the key.
    public static func managedBool(domain: String, key: String, env: PQEnvironment) -> Bool? {
        for url in managedPlistURLs(domain: domain, env: env) {
            if let b = bool(fromPlist: plistDictionary(at: url)?[key]) { return b }
        }
        return nil
    }
}
