import Foundation

/// Read-only parsing plus the exact text edits Quantum Guard makes to ssh_config files.
/// Lines are split on "\n" and re-joined with "\n", so untouched bytes round-trip exactly.
public enum SSHConfigText {
    public static let beginMarker = "# Quantum Guard:"
    public static let endMarker = "# Quantum Guard end"
    /// Markers written before the rename (0.3.0). Still recognized so those blocks can be found and undone.
    static let legacyBeginMarker = "# PQ Guard:"
    static let legacyEndMarker = "# PQ Guard end"

    public struct Directive: Sendable {
        public var keyword: String  // lowercased
        public var args: [String]
        public var line: Int        // 0-based
    }

    /// ssh splits only on ASCII whitespace. A no-break or ideographic space is part of a name.
    static func isSpace(_ c: Character) -> Bool { c == " " || c == "\t" || c == "\r" || c == "\n" }

    public static func directives(_ text: String) -> [Directive] {
        var result: [Directive] = []
        for (index, raw) in text.components(separatedBy: "\n").enumerated() {
            let line = String(raw.drop(while: isSpace).reversed().drop(while: isSpace).reversed())
            if line.isEmpty || line.hasPrefix("#") { continue }
            var keyword = ""
            var rest = Substring(line)
            while let c = rest.first, !isSpace(c), c != "=" { keyword.append(c); rest = rest.dropFirst() }
            rest = rest.drop(while: isSpace)
            if rest.first == "=" { rest = rest.dropFirst().drop(while: isSpace) }
            result.append(Directive(keyword: keyword.lowercased(), args: tokenize(String(rest)), line: index))
        }
        return result
    }

    static func tokenize(_ s: String) -> [String] {
        var tokens: [String] = []
        var current = ""
        // Follows OpenSSH's argv_split: ' and " quote, backslash escapes quotes, backslash and
        // (outside quotes) space, and # starts a comment only at the start of a token.
        var quote: Character?
        var hasToken = false
        let chars = Array(s)
        var i = 0
        while i < chars.count {
            let c = chars[i]
            defer { i += 1 }
            if c == "\\", i + 1 < chars.count,
               chars[i + 1] == "'" || chars[i + 1] == "\"" || chars[i + 1] == "\\" || (quote == nil && chars[i + 1] == " ") {
                i += 1; current.append(chars[i]); hasToken = true; continue
            }
            if quote == nil && isSpace(c) {
                if hasToken { tokens.append(current); current = ""; hasToken = false }
                continue
            }
            if quote == nil && c == "#" && !hasToken { break }
            if quote == nil && (c == "\"" || c == "'") { quote = c; hasToken = true; continue }
            if let q = quote, c == q { quote = nil; continue }
            current.append(c)
            hasToken = true
        }
        if hasToken { tokens.append(current) }
        return tokens
    }

    /// Concrete names in `Match host` / `Match originalhost` criteria (not negated, no wildcards).
    public static func matchHostNames(_ text: String) -> [String] {
        var out: [String] = []
        for d in directives(text) where d.keyword == "match" {
            var i = 0
            while i < d.args.count {
                var key = d.args[i].lowercased(), value: String?
                if ["all", "canonical", "final", "!canonical", "!final"].contains(key) { i += 1; continue }  // take no value
                if let eq = key.firstIndex(of: "=") {
                    value = String(d.args[i][d.args[i].index(after: eq)...]); key = String(key[..<eq])
                } else if i + 1 < d.args.count { value = d.args[i + 1]; i += 1 }
                if key == "host" || key == "originalhost", let value {
                    for name in value.split(separator: ",").map(String.init) where isConcreteAlias(name) && !out.contains(name) { out.append(name) }
                }
                i += 1
            }
        }
        return out
    }

    /// Wildcard Host patterns whose block sets HostName to one of `names` (literal, no % tokens).
    /// A host typed as `web2` reaches `Match host 10.0.0.5` through `Host web*` + `HostName 10.0.0.5`.
    public static func wildcardPatternsReaching(_ names: Set<String>, in text: String) -> [String] {
        var out: [String] = []
        var current: Directive?
        for d in directives(text) {
            if d.keyword == "host" || d.keyword == "match" { current = d; continue }
            guard d.keyword == "hostname", let block = current, block.keyword == "host",
                  let target = d.args.first, names.contains(target.lowercased()) else { continue }
            for p in block.args where !p.hasPrefix("!") && !isConcreteAlias(p) && p != "*" && !out.contains(p) { out.append(p) }
        }
        return out
    }

    /// Names in `Match host`/`originalhost` criteria of Match blocks that set KexAlgorithms.
    public static func matchPinnedNames(_ text: String) -> [String] {
        var out: [String] = []
        var current: Directive?
        for d in directives(text) {
            if d.keyword == "host" || d.keyword == "match" { current = d; continue }
            guard d.keyword == "kexalgorithms", let block = current, block.keyword == "match" else { continue }
            let line = "Match " + block.args.joined(separator: " ")
            for n in matchHostNames(line) where !out.contains(n) { out.append(n) }
        }
        return out
    }

    static func isConcreteAlias(_ token: String) -> Bool {
        !token.contains("*") && !token.contains("?") && !token.hasPrefix("!") && !token.isEmpty
    }

    /// Concrete Host aliases, in file order, without duplicates.
    public static func hostAliases(_ text: String) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for d in directives(text) where d.keyword == "host" {
            for token in d.args where isConcreteAlias(token) && seen.insert(token).inserted {
                out.append(token)
            }
        }
        return out
    }

    public static func includes(_ text: String) -> [String] {
        directives(text).filter { $0.keyword == "include" }.flatMap(\.args)
    }

    /// Host patterns whose own block sets KexAlgorithms. A global line placed above them
    /// would win ("first value wins"), so the fix exempts them instead of overriding them.
    public static func pinnedKexHosts(_ text: String) -> (hosts: [String], inMatchBlock: Bool, wildcardHostBlock: Bool) {
        var current: Directive?
        var hosts: [String] = []
        var inMatch = false
        var wildcard = false
        for d in directives(text) {
            if d.keyword == "host" || d.keyword == "match" { current = d; continue }
            guard d.keyword == "kexalgorithms", let block = current else { continue }
            if block.keyword == "host" {
                if block.args.contains("*") { wildcard = true }
                for token in block.args where !token.hasPrefix("!") && token != "*" && !hosts.contains(token) {
                    hosts.append(token)
                }
            } else {
                inMatch = true
            }
        }
        return (hosts, inMatch, wildcard)
    }

    /// The first top-level KexAlgorithms value, if the file sets one outside any Host/Match block.
    public static func topLevelKex(_ text: String) -> String? {
        for d in directives(text) {
            if d.keyword == "host" || d.keyword == "match" { return nil }
            if d.keyword == "kexalgorithms" { return d.args.first }
        }
        return nil
    }

    /// Keeps only the algorithms this Mac's OpenSSH knows, so the line never breaks an older ssh
    /// (macOS 15 may ship OpenSSH without mlkem768x25519-sha256). Nil when none are left.
    public static func directive(_ directive: String, keepingOnly supported: Set<String>) -> String? {
        let parts = directive.split(separator: " ", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { return nil }
        var list = Substring(parts[1])
        var prefix = ""
        if let c = list.first, "^+-".contains(c) { prefix = String(c); list = list.dropFirst() }
        let kept = list.split(separator: ",").map(String.init).filter(supported.contains)
        return kept.isEmpty ? nil : "\(parts[0]) \(prefix)\(kept.joined(separator: ","))"
    }

    /// Hosts the fix's block exempts (`Match originalhost *,!a,!b` inside the markers).
    public static func blockExemptions(_ text: String) -> [String] {
        var inside = false
        for line in text.components(separatedBy: "\n") {
            if isBegin(line) { inside = true; continue }
            if isEnd(line) { break }
            let t = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if inside, t.hasPrefix("Match originalhost ") {
                return t.dropFirst("Match originalhost ".count).split(separator: ",").filter { $0.hasPrefix("!") }.map { String($0.dropFirst()) }
            }
        }
        return []
    }

    /// The algorithm names in a `KexAlgorithms` line, without a leading ^, + or -.
    public static func algorithms(of directive: String) -> [String] {
        let parts = directive.split(separator: " ", maxSplits: 1)
        guard parts.count == 2 else { return [] }
        return parts[1].trimmingCharacters(in: CharacterSet(charactersIn: "^+-")).split(separator: ",").map(String.init)
    }

    /// `^` puts algorithms in front of OpenSSH's built-in list, which is wider than a restricted list
    /// (Apple's FIPS profile, or the user's own KexAlgorithms line). For those, this lists the current
    /// algorithms explicitly with post-quantum ones in front, so nothing else becomes allowed. A list
    /// with no X25519 (FIPS style) gets the P-256 hybrid instead.
    public static func explicitKex(adding pq: [String], to current: [String], supported: Set<String>) -> String? {
        let allowsX25519 = current.contains { $0.contains("25519") }
        let front = (allowsX25519 ? pq : ["mlkem768nistp256-sha256"]).filter(supported.contains)
        guard !front.isEmpty, !current.isEmpty else { return nil }
        return "KexAlgorithms " + (front + current.filter { !front.contains($0) }).joined(separator: ",")
    }

    /// True if either marker is present, so a half-deleted block is never followed by a second one.
    public static func containsBlock(_ text: String) -> Bool {
        text.components(separatedBy: "\n").contains { isBegin($0) || isEnd($0) }
    }

    static func isBegin(_ line: String) -> Bool {
        let t = line.trimmingCharacters(in: .whitespacesAndNewlines)
        // The generated line always carries "(added <date>)" and "Undo in", so a user's own
        // "# Quantum Guard: note" comment is never taken for the start of a block.
        return (t.hasPrefix(beginMarker) || t.hasPrefix(legacyBeginMarker)) && t.contains("(added ") && t.contains("Undo in ")
    }
    static func isEnd(_ line: String) -> Bool {
        let t = line.trimmingCharacters(in: .whitespacesAndNewlines)
        return t == endMarker || t == legacyEndMarker
    }

    /// A Host pattern safe to write unquoted into `Match originalhost`. A quoted name with spaces
    /// would split into extra Match criteria there, and `exec` among them runs a command.
    public static func isPlainHostPattern(_ token: String) -> Bool {
        !token.isEmpty && token.unicodeScalars.allSatisfy {
            CharacterSet.alphanumerics.contains($0) || "._-%:@[]*?".unicodeScalars.contains($0)
        } && token.unicodeScalars.allSatisfy(\.isASCII)
    }

    /// The block for the end of the file. `Match all` first, so the line isn't read as part of
    /// the user's last Host or Match block.
    public static func makeEndBlock(directive: String, date: String) -> [String] {
        ["\(beginMarker) prefer post-quantum key exchange (added \(date)). Undo in Quantum Guard, or delete through the end marker.",
         "Match all", "    \(directive)", endMarker]
    }

    /// True if a KexAlgorithms line applies only to hosts that can't be listed by name: inside a
    /// Match block with criteria other than `all` or concrete host / originalhost names, or in a
    /// Host block that has a wildcard and Includes another file (whose lines then apply there).
    public static func hasUnnamedKexPin(_ text: String) -> Bool {
        var current: Directive?
        for d in directives(text) {
            if d.keyword == "host" || d.keyword == "match" { current = d; continue }
            guard let block = current, d.keyword == "include" || d.keyword == "kexalgorithms" else { continue }
            if block.keyword == "host" {
                // A wildcard Host block (other than a plain `Host *`) reaches hosts that can't be listed,
                // through an Include or its own KexAlgorithms line (e.g. `Host * !*.corp` leaves *.corp out).
                if block.args != ["*"], block.args.contains(where: { !isConcreteAlias($0) }) { return true }
            } else if !matchCriteriaAreNamed(block.args) {
                return true  // KexAlgorithms or an Include under a Match that names no concrete hosts
            }
        }
        return false
    }

    /// True if a Match line selects only concrete host / originalhost names (plus `all`, `canonical`, `final`).
    static func matchCriteriaAreNamed(_ rawArgs: [String]) -> Bool {
        let args = rawArgs.map { $0.lowercased() }
        var i = 0
        while i < args.count {
            let arg = args[i]
            if ["all", "canonical", "final"].contains(arg) { i += 1; continue }
            var key = arg, value: String?
            if let eq = arg.firstIndex(of: "=") { key = String(arg[..<eq]); value = String(arg[arg.index(after: eq)...]) }
            else if i + 1 < args.count { value = args[i + 1]; i += 1 }
            guard key == "host" || key == "originalhost", let value,
                  value.split(separator: ",").allSatisfy({ isConcreteAlias(String($0)) }) else { return false }
            i += 1
        }
        return true
    }

    public static func makeBlock(directive: String, exemptHosts: [String], date: String) -> [String] {
        let exemptHosts = exemptHosts.filter(isPlainHostPattern)
        let begin = "\(beginMarker) prefer post-quantum key exchange (added \(date)). Undo in Quantum Guard, or delete through the end marker."
        if exemptHosts.isEmpty {
            return [begin, directive, endMarker]
        }
        let exempt = exemptHosts.map { "!\($0)" }.joined(separator: ",")
        return [
            begin,
            "# Hosts with their own KexAlgorithms line keep it: \(exemptHosts.joined(separator: ", "))",
            "Match originalhost *,\(exempt)",
            "    \(directive)",
            "Match all",
            endMarker,
        ]
    }

    /// The file's own line ending, so added lines match it: CRLF when most lines use it.
    static func lineEnding(of text: String) -> String {
        let lines = text.components(separatedBy: "\n").dropLast()
        guard !lines.isEmpty else { return "\n" }
        return lines.filter { $0.hasSuffix("\r") }.count * 2 > lines.count ? "\r\n" : "\n"
    }

    /// Puts the block at the very top, above every Host, Match and Include line.
    public static func insert(block: [String], into text: String) -> String {
        let eol = lineEnding(of: text)
        let blockText = block.joined(separator: eol)
        return text.isEmpty ? blockText + eol : blockText + eol + text
    }

    /// Appends the block at the end (shell profiles, where the last PATH change wins).
    public static func append(block: [String], to text: String) -> String {
        let eol = lineEnding(of: text)
        let blockText = block.joined(separator: eol) + eol
        if text.isEmpty { return blockText }
        return text + (text.hasSuffix("\n") ? "" : eol) + blockText
    }

    /// Removes the first marked block. Returns nil when no complete block is present.
    public static func removeBlock(from text: String) -> String? {
        var lines = text.components(separatedBy: "\n")
        guard lines.filter(isBegin).count == 1, lines.filter(isEnd).count == 1,
              let start = lines.firstIndex(where: isBegin),
              let end = lines[start...].firstIndex(where: isEnd)
        else { return nil }
        // An end block put `Match all` above anything added after it. Keep that line so later
        // lines stay top-level instead of joining the user's last Host block.
        let endStyle = lines[(start + 1)..<end].first { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("#") }?
            .trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "match all"
        let next = lines[(end + 1)...].lazy.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first { !$0.isEmpty && !$0.hasPrefix("#") }
        let keyword = next.flatMap { directives($0).first?.keyword }
        let directivesFollow = keyword != nil && keyword != "host" && keyword != "match"
        let eol = lines[start].hasSuffix("\r") ? "\r" : ""
        lines.replaceSubrange(start...end, with: endStyle && directivesFollow ? ["Match all" + eol] : [])
        return lines.joined(separator: "\n")
    }

    public struct AliasRemoval: Sendable {
        public var text: String
        /// Diff-style preview of what changes.
        public var preview: [String]
        public var removed: [String]
        /// A Host line that also keeps other names but uses backslashes, single quotes or `#` in a
        /// name. Rewriting it could change what the remaining names mean, so the edit is refused.
        public var unsafeLine: String? = nil
    }

    /// Removes Host aliases. A name that shares its Host line with others is taken off that line;
    /// a block left with no names is deleted, keeping comments that introduce the next block.
    public static func removeAliases(_ aliases: Set<String>, from text: String) -> AliasRemoval {
        var lines = text.components(separatedBy: "\n")
        var preview: [String] = []
        var removed: [String] = []
        func isBlockStart(_ line: String) -> Bool {
            guard let d = directives(line).first else { return false }
            return d.keyword == "host" || d.keyword == "match"
        }
        var i = 0
        while i < lines.count {
            guard let d = directives(lines[i]).first, d.keyword == "host", d.args.contains(where: aliases.contains) else {
                i += 1; continue
            }
            let keep = d.args.filter { !aliases.contains($0) }
            removed += d.args.filter(aliases.contains)
            if !keep.isEmpty {
                if lines[i].contains("\\") || lines[i].contains("'") || keep.contains(where: { $0.contains("#") }) {
                    return AliasRemoval(text: text, preview: [], removed: [], unsafeLine: lines[i])
                }
                let indent = String(lines[i].prefix { $0 == " " || $0 == "\t" })
                let keyword = lines[i].trimmingCharacters(in: .whitespaces).prefix { !$0.isWhitespace && $0 != "=" }
                // Re-quote names with spaces so `"my box"` stays one alias; keep a trailing comment.
                let names = keep.map { $0.contains(where: \.isWhitespace) ? "\"\($0)\"" : $0 }
                var newLine = "\(indent)\(keyword) \(names.joined(separator: " "))"
                if !lines[i].contains("\""), let hash = lines[i].range(of: #"\s#.*$"#, options: .regularExpression) {
                    newLine += lines[i][hash]
                }
                if lines[i].hasSuffix("\r") && !newLine.hasSuffix("\r") { newLine += "\r" }  // keep CRLF
                preview += ["- " + lines[i], "+ " + newLine]
                lines[i] = newLine
                i += 1
                continue
            }
            // Stop at the next block, and before the final empty element so the file keeps its
            // trailing newline. An Include inside the block only applied to it, so it goes too.
            let limit = lines.last == "" ? lines.count - 1 : lines.count
            var end = i + 1
            while end < limit && !isBlockStart(lines[end]) { end += 1 }
            if end < limit {
                // Comments and blank lines right above the next block belong to it.
                while end - 1 > i, lines[end - 1].trimmingCharacters(in: .whitespaces).isEmpty || lines[end - 1].trimmingCharacters(in: .whitespaces).hasPrefix("#") {
                    end -= 1
                }
            }
            preview += lines[i..<end].map { "- " + $0 }
            lines.removeSubrange(i..<end)
        }
        return AliasRemoval(text: lines.joined(separator: "\n"), preview: preview, removed: removed)
    }
}
