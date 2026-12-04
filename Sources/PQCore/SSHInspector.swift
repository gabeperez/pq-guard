import Foundation

/// Asks /usr/bin/ssh itself what it would do, instead of re-implementing ssh_config semantics.
public struct SSHInspector: Sendable {
    public let env: PQEnvironment

    public init(env: PQEnvironment) { self.env = env }

    /// `ssh -F x` skips /etc/ssh/ssh_config, so a candidate or non-default file is checked
    /// through a wrapper that includes it first and the system config second, which is the
    /// order ssh uses for ~/.ssh/config.
    func withConfigArgs<T>(_ config: URL?, _ body: ([String]) -> T) -> T {
        let config = config ?? env.sshConfig
        if config.standardizedFileURL.path == env.defaultSSHConfig.standardizedFileURL.path {
            return body([])
        }
        // ssh treats Include as a glob and silently skips one that matches nothing, so a path with
        // glob characters could make ssh check only the system config.
        guard !config.path.contains(where: { "\"*?[\\".contains($0) || $0.isNewline }) else {
            return body(["-F", "/nonexistent/quantum-guard-refused-path"])  // ssh fails, so nothing is trusted
        }
        try? env.ensureDirectories()
        let wrapper = env.tmpDir.appendingPathComponent("wrapper-\(UUID().uuidString.prefix(8)).conf")
        let text = "Include \"\(config.path)\"\nInclude \(env.systemSSHConfig)\n"
        FileManager.default.createFile(atPath: wrapper.path, contents: Data(text.utf8), attributes: [.posixPermissions: 0o600])
        defer { try? FileManager.default.removeItem(at: wrapper) }
        return body(["-F", wrapper.path])
    }

    public struct Effective: Sendable {
        public var ok: Bool
        public var values: [String: String]
        public var error: String
        public var kex: [String] { values["kexalgorithms"]?.split(separator: ",").map(String.init) ?? [] }
    }

    /// `ssh -G host`: the fully resolved client config, without connecting.
    /// "*" means "any host": a name that none of the config's Host patterns match (other than `*`
    /// itself), so `Host ?`, `Host *.*` or `Host * !web` blocks don't stand in for the default.
    static let anyHostCandidates = ["pq-guard-any-host.invalid", "pqguardanyhost", "zq9-unmatched-7x", "q.z9.unmatched.qg", "_qg_"]

    public func anyHost() -> String {
        let text = SafeFile.read(env.sshConfig).map { String(decoding: $0, as: UTF8.self) } ?? ""
        let patterns = ([text] + includedTexts(text)).flatMap { t in
            SSHConfigText.directives(t).filter { $0.keyword == "host" }.flatMap(\.args)
        }.map { $0.hasPrefix("!") ? String($0.dropFirst()) : $0 }.filter { $0 != "*" }
        return Self.anyHostCandidates.first { name in
            !patterns.contains { fnmatch($0.lowercased(), name, 0) == 0 }
        } ?? Self.anyHostCandidates[0]
    }

    public func effective(host: String, config: URL? = nil) -> Effective {
        let host = host == "*" ? anyHost() : host
        return withConfigArgs(config) { extra in
            // `--` so a host name can never be read as an option (e.g. "-oProxyCommand=…").
            let r = Shell.run(env.sshBinary, extra + ["-G", "--", host], timeout: 15)
            var values: [String: String] = [:]
            for line in r.stdout.lineList {
                guard let space = line.firstIndex(of: " ") else { continue }
                let key = String(line[..<space])
                if values[key] == nil { values[key] = String(line[line.index(after: space)...]) }
            }
            let error = r.stderr.lineList
                .filter { !$0.contains("Pseudo-terminal") }
                .joined(separator: "\n")
            return Effective(ok: r.ok, values: values, error: error)
        }
    }

    public func supportedKex() -> [String] {
        Shell.run(env.sshBinary, ["-Q", "kex"]).stdout.lineList.map(String.init)
    }

    /// Hosts worth checking: "*" plus every concrete alias in the user config and the files it includes.
    public func aliases(configText: String) -> [String] {
        var out = ["*"]
        for alias in SSHConfigText.hostAliases(configText) + includedAliases(configText) + SSHConfigText.matchHostNames(configText)
            where !out.contains(alias) && !alias.hasPrefix("-") { out.append(alias) }
        return out
    }

    /// The text of every file the config Includes, followed to any depth (ssh allows 16), for
    /// finding pinned hosts in them.
    public func includedTexts(_ text: String) -> [String] {
        var seen = Set<String>()
        return includedTexts(text, base: env.sshConfig.deletingLastPathComponent().path, depth: 0, seen: &seen)
    }

    func includedTexts(_ text: String, base: String, depth: Int, seen: inout Set<String>) -> [String] {
        guard depth < 16 else { return [] }
        var out: [String] = []
        for pattern in SSHConfigText.includes(text) {
            var p = pattern
            if p.hasPrefix("~/") { p = env.home.path + p.dropFirst(1) }
            if !p.hasPrefix("/") { p = base + "/" + p }
            for file in glob(p) where seen.insert(file).inserted {
                guard let data = FileManager.default.contents(atPath: file) else { continue }
                let included = String(decoding: data, as: UTF8.self)
                out.append(included)
                out += includedTexts(included, base: base, depth: depth + 1, seen: &seen)
            }
        }
        return out
    }

    /// Host names in the user's included files and in the system config (/etc/ssh/ssh_config and
    /// what it includes), since the fix's line can affect those too.
    func includedAliases(_ text: String) -> [String] {
        var seen = Set<String>()
        var texts = includedTexts(text)
        if let data = FileManager.default.contents(atPath: env.systemSSHConfig) {
            let system = String(decoding: data, as: UTF8.self)
            texts.append(system)
            texts += includedTexts(system, base: (env.systemSSHConfig as NSString).deletingLastPathComponent, depth: 0, seen: &seen)
        }
        return texts.flatMap { SSHConfigText.hostAliases($0) + SSHConfigText.matchHostNames($0) }
    }

    func glob(_ pattern: String) -> [String] {
        var g = glob_t()
        defer { globfree(&g) }
        guard Darwin.glob(pattern, 0, nil, &g) == 0 else { return [] }
        return (0..<Int(g.gl_matchc)).compactMap { g.gl_pathv[$0].flatMap { String(cString: $0) } }
    }

    /// Live key-exchange check. Every authentication method, the agent and connection sharing
    /// are switched off, so no key or password is ever offered. Key exchange happens before
    /// authentication, so ssh still reports the algorithm, then fails to log in.
    public func probe(host: String, config: URL? = nil, pqAlgorithms: Set<String>, extraOptions: [String] = [], timeout: TimeInterval = 12) -> ProbeResult {
        guard !host.hasPrefix("-") else {
            return ProbeResult(host: host, kex: nil, isPQ: false, error: "Not a valid host name", skipped: nil)
        }
        let eff = effective(host: host, config: config)
        guard eff.ok else {
            return ProbeResult(host: host, kex: nil, isPQ: false, error: "ssh couldn't read the config for this host", skipped: nil)
        }
        if eff.values["proxyjump"] != nil || eff.values["proxycommand"] != nil {
            return ProbeResult(host: host, kex: nil, isPQ: false, error: nil,
                               skipped: "Uses a jump host or proxy command; skipped so nothing is sent to the jump host.")
        }
        let options = [
            "BatchMode=yes", "PubkeyAuthentication=no", "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no", "GSSAPIAuthentication=no", "HostbasedAuthentication=no",
            "IdentityAgent=none", "UpdateHostKeys=no", "ConnectTimeout=6",
            "ControlMaster=no", "ControlPath=none", "ClearAllForwardings=yes", "PermitLocalCommand=no",
            // The host key is checked against known_hosts (read only, never written), so a machine in the
            // middle can't pass off its own key exchange as the server's.
            "StrictHostKeyChecking=yes", "CheckHostIP=no", "KnownHostsCommand=none", "RemoteCommand=none", "ProxyCommand=none", "ProxyJump=none",
        ]
        // ssh sends a user name with its first login request. The public git hosts get "git", never
        // the Mac's user name. Your own hosts keep your configured user, because changing it would
        // change which `Match user` blocks apply, and so what's being tested.
        let publicHost = ["github.com", "gitlab.com", "bitbucket.org"].contains(host.lowercased())
        let r: ShellResult = withConfigArgs(config) { extra in
            var args = extra + ["-v", "-T", "-n"]
            for o in extraOptions + options + (publicHost ? ["User=git"] : []) { args += ["-o", o] }
            args += ["--", host, "true"]
            return Shell.run(env.sshBinary, args, environment: Shell.baseEnvironment(keepAgent: false), timeout: timeout)
        }
        let text = r.stderr
        let kex = Self.negotiatedKex(text)
        var error: String?
        if kex == nil {
            if text.contains("Could not resolve hostname") { error = "Could not resolve the host name" }
            else if text.contains("timed out") || r.timedOut { error = "Timed out" }
            else if text.contains("Connection refused") { error = "Connection refused" }
            else if text.contains("no matching key exchange method") { error = "No shared key exchange method" }
            else if text.contains("No route to host") { error = "No route to host" }
            else {
                // ssh's own message can name the real address or HostName, so it isn't shown.
                error = "Connection failed (exit \(r.status))"
            }
        }
        let verified = text.lineList.contains { $0.hasPrefix("debug1: Host '") && $0.contains("' is known and matches the ") }
        var result = ProbeResult(host: host, kex: kex, isPQ: verified && (kex.map(pqAlgorithms.contains) ?? false), error: error, skipped: nil)
        if kex != nil && !verified { result.unverified = true }
        return result
    }

    /// The algorithm from `ssh -v` output. A failed negotiation logs "kex: algorithm: (no match)",
    /// which must count as no key exchange, not as an algorithm.
    public static func negotiatedKex(_ stderr: String) -> String? {
        // Whole lines only: a server's version banner is logged too and could contain this text.
        let prefix = "debug1: kex: algorithm: "
        for line in stderr.lineList where line.hasPrefix(prefix) {
            let value = String(line.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
            let isName = !value.isEmpty && value.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "-@.".contains($0)) }
            return isName ? value : nil
        }
        return nil
    }

    public func probeAll(_ hosts: [String], config: URL? = nil, pqAlgorithms: Set<String>) -> [ProbeResult] {
        let results = UnsafeMutableBufferPointer<ProbeResult?>.allocate(capacity: hosts.count)
        results.initialize(repeating: nil)
        defer { results.deallocate() }
        DispatchQueue.concurrentPerform(iterations: hosts.count) { i in
            results[i] = probe(host: hosts[i], config: config, pqAlgorithms: pqAlgorithms)
        }
        return results.compactMap { $0 }
    }

    /// Where Apple's classical preference comes from, for the explanation shown to the user.
    public func systemPreferenceSource() -> String? {
        let path = "/etc/ssh/crypto.conf"
        let link = try? FileManager.default.destinationOfSymbolicLink(atPath: path)
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        let line = String(decoding: data, as: UTF8.self).lineList
            .first { $0.trimmingCharacters(in: .whitespaces).lowercased().hasPrefix("kexalgorithms") }
        guard let line else { return nil }
        let via = link.map { " (links to \($0))" } ?? ""
        return "Apple's \(path)\(via) sets: \(line.trimmingCharacters(in: .whitespaces))"
    }
}
