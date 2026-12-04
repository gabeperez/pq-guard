import Foundation

/// Output people may paste into a public bug report. The home folder path always becomes `~`.
public enum Redact {
    public static func home(_ text: String) -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var out = text.replacingOccurrences(of: home, with: "~")
        out = out.replacingOccurrences(of: "/Users/\(NSUserName())", with: "~")
        return out
    }

    /// Also hides SSH Host aliases (as host-1, host-2, ...) and the values of lines that can name a
    /// machine, user or key.
    public static func full(_ text: String, aliases: [String]) -> String {
        var out = home(text)
        let named = aliases.filter { $0 != "*" && !$0.isEmpty }.sorted { $0.count > $1.count }
        for (i, alias) in named.enumerated() {
            let pattern = "(?<![A-Za-z0-9._-])" + NSRegularExpression.escapedPattern(for: alias) + "(?![A-Za-z0-9_-])(?!\\.[A-Za-z0-9])"
            out = out.replacingOccurrences(of: pattern, with: "host-\(i + 1)", options: .regularExpression)
        }
        let keys = "HostName|User|IdentityFile|CertificateFile|ProxyJump|ProxyCommand|LocalForward|RemoteForward"
        return out.replacingOccurrences(of: "(?im)^([ \\t+-]*(?:\(keys))[ \\t=]+).*$", with: "$1<redacted>", options: .regularExpression)
    }
}
