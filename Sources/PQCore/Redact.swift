import Foundation

/// Output people may paste into a public bug report. The home folder path always becomes `~`.
public enum Redact {
    public static func home(_ text: String) -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var out = text.replacingOccurrences(of: home, with: "~")
        out = out.replacingOccurrences(of: "/Users/\(NSUserName())", with: "~")
        return out
    }

    /// Every name a Host or Match line can mention, wildcards included (a pattern like
    /// `*.corp.example` names a company too).
    public static func hostNames(in config: String, aliases: [String]) -> [String] {
        var names = aliases
        for d in SSHConfigText.directives(config) where d.keyword == "host" || d.keyword == "match" {
            // Match lines: every value except the criteria keywords (also `!host`, `host=x`).
            // Over-redacting is harmless.
            let keywords: Set = ["all", "canonical", "final", "exec", "host", "originalhost", "user", "localuser",
                                 "localnetwork", "tagged", "version", "sessiontype", "command", "address", "localaddress", "localport", "rdomain"]
            let args: [String] = d.keyword == "host" ? d.args : d.args.flatMap { raw -> [String] in
                let arg = String(raw.drop { $0 == "!" })
                if let eq = arg.firstIndex(of: "="), keywords.contains(arg[..<eq].lowercased()) { return [String(arg[arg.index(after: eq)...])] }
                return keywords.contains(arg.lowercased()) ? [] : [arg]
            }
            for arg in args {
                for part in arg.split(separator: ",") {
                    let name = String(part.drop { $0 == "!" })
                    if !name.isEmpty, name.contains(where: { $0.isLetter || $0.isNumber }), !names.contains(name) { names.append(name) }
                }
            }
        }
        return names
    }

    /// Also hides SSH Host aliases (as host-1, host-2, ...) and the values of lines that can name a
    /// machine, user or key.
    public static func full(_ text: String, aliases: [String]) -> String {
        var out = home(text)
        // Very short names, numbers and words the output itself uses reveal nothing and would garble it.
        let common: Set = ["ssh", "git", "key", "keys", "curl", "tls", "host", "hosts", "all", "the", "and", "github", "localhost"]
        let named = aliases.filter { $0 != "*" && $0.count >= 3 && !$0.allSatisfy(\.isNumber) && !common.contains($0.lowercased()) }.sorted { $0.count > $1.count }
        for (i, alias) in named.enumerated() {
            let pattern = "(?<![A-Za-z0-9._-])" + NSRegularExpression.escapedPattern(for: alias) + "(?![A-Za-z0-9_-])(?!\\.[A-Za-z0-9])"
            out = out.replacingOccurrences(of: pattern, with: "host-\(i + 1)", options: .regularExpression)
        }
        let keys = "HostName|User|IdentityFile|CertificateFile|ProxyJump|ProxyCommand|LocalForward|RemoteForward"
        return out.replacingOccurrences(of: "(?im)^([ \\t+-]*(?:\(keys))[ \\t=]+).*$", with: "$1<redacted>", options: .regularExpression)
    }
}
