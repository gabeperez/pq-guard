import Foundation

/// Git's HTTPS helper links Apple's /usr/lib/libcurl (classical TLS) even in Homebrew's git.
/// Once SSH prefers post-quantum key exchange, routing git hosts through SSH makes them PQ.
public final class GitHTTPSRule: PQRule, @unchecked Sendable {
    public let spec: RuleSpec
    public init(spec: RuleSpec) { self.spec = spec }

    var hosts: [String] { spec.gitHosts ?? ["github.com"] }

    func gitPath() -> String {
        LoginShell.which("git", shell: LoginShell.userShell()) ?? "/usr/bin/git"
    }

    func git(_ git: String, _ args: [String], agent: Bool = false) -> ShellResult {
        Shell.run(git, args, environment: Shell.baseEnvironment(keepAgent: agent), timeout: 20)
    }

    func isRouted(_ host: String, git: String) -> Bool {
        let r = self.git(git, ["config", "--global", "--get-all", "url.git@\(host):.insteadof"])
        return r.stdout.lineList.contains { $0.trimmingCharacters(in: .whitespaces) == "https://\(host)/" }
    }

    /// Which TLS library git's HTTPS transport is linked against.
    func httpsLinksSystemCurl(git: String) -> Bool? {
        let exec = self.git(git, ["--exec-path"]).stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !exec.isEmpty else { return nil }
        let r = Shell.run("/usr/bin/otool", ["-L", exec + "/git-remote-https"], timeout: 10)
        guard r.ok else { return nil }
        return r.stdout.contains("/usr/lib/libcurl")
    }

    func sshKexIsPQ(_ ctx: RuleContext) -> Bool {
        guard let first = ctx.inspector.effective(host: "*").kex.first else { return false }
        let pq = RuleCatalog.bundled().spec("ssh-kex")?.pqAlgorithms ?? []
        return pq.contains(first)
    }

    enum Access: String { case works, keyNotAdded, notUsed }

    /// Uses the user's own key and agent: this is the one check that is meant to log in.
    func sshAuthWorks(_ host: String) -> Bool {
        let r = Shell.run("/usr/bin/ssh", ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "git@\(host)"],
                          environment: Shell.baseEnvironment(keepAgent: true), timeout: 15)
        let text = r.combined.lowercased()
        return text.contains("successfully authenticated") || text.contains("welcome to gitlab")
            || text.contains("authenticated via ssh key") || text.contains("logged in as")
    }

    /// A host with no entry in known_hosts has never been used over SSH from this Mac,
    /// so it doesn't count against the status.
    func knownHost(_ host: String, ctx: RuleContext) -> Bool {
        let file = ctx.env.home.appendingPathComponent(".ssh/known_hosts").path
        return Shell.run("/usr/bin/ssh-keygen", ["-F", host, "-f", file], timeout: 5).ok
    }

    /// A working key is cached for a day; a missing one only briefly, so adding the key
    /// on the website shows up on the next check.
    func access(_ host: String, ctx: RuleContext) -> Access {
        guard knownHost(host, ctx: ctx) else { return .notUsed }
        let key = "gitauth|\(host)"
        if !ctx.fresh {
            if ctx.state.cached(key, maxAge: 24 * 3600) == "works" { return .works }
            if ctx.state.cached(key, maxAge: 120) == "keyNotAdded" { return .keyNotAdded }
        }
        let result: Access = sshAuthWorks(host) ? .works : .keyNotAdded
        ctx.state.setCached(key, result.rawValue)
        return result
    }

    static let keyPages = [
        "github.com": ("GitHub", "https://github.com/settings/ssh/new"),
        "gitlab.com": ("GitLab", "https://gitlab.com/-/user_settings/ssh_keys"),
        "bitbucket.org": ("Bitbucket", "https://bitbucket.org/account/settings/ssh-keys/"),
    ]

    /// The public half of the key ssh would offer to this host.
    func publicKey(for host: String, ctx: RuleContext) -> (path: String, text: String)? {
        let out = Shell.run("/usr/bin/ssh", ["-G", "git@\(host)"], timeout: 10).stdout
        var candidates: [String] = []
        for line in out.lineList where line.hasPrefix("identityfile ") {
            var path = String(line.dropFirst("identityfile ".count))
            if path.hasPrefix("~/") { path = ctx.env.home.path + path.dropFirst(1) }
            candidates.append(path + ".pub")
        }
        for path in candidates {
            if let data = FileManager.default.contents(atPath: path) {
                return (path, String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
            }
        }
        return nil
    }

    func globalConfigURL(_ ctx: RuleContext) -> URL {
        let home = ctx.env.home.appendingPathComponent(".gitconfig")
        let xdg = ctx.env.home.appendingPathComponent(".config/git/config")
        if !FileManager.default.fileExists(atPath: home.path) && FileManager.default.fileExists(atPath: xdg.path) { return xdg }
        return home
    }

    public func detect(_ ctx: RuleContext) -> CheckResult {
        var result = CheckResult(id: spec.id, title: spec.title, group: spec.group, status: .unknown, summary: "")
        result.canUndo = ctx.state.record(spec.id) != nil
        let git = gitPath()
        guard FileManager.default.isExecutableFile(atPath: git) else {
            result.status = .info
            result.summary = "Git isn't installed"
            return result
        }
        let systemCurl = httpsLinksSystemCurl(git: git)
        let routed = Set(hosts.filter { isRouted($0, git: git) })
        if systemCurl == false && routed.isEmpty {
            result.summary = "git's HTTPS transport doesn't use Apple's libcurl"
            result.details = ["Not tested yet. PQ Guard only knows that Apple's libcurl is classical."]
            return result
        }

        let sshPQ = sshKexIsPQ(ctx)
        // Checking SSH access only matters (and only logs in) once SSH itself is post-quantum.
        var access: [String: Access] = [:]
        for host in hosts { access[host] = routed.contains(host) ? .works : (sshPQ ? self.access(host, ctx: ctx) : (knownHost(host, ctx: ctx) ? .keyNotAdded : .notUsed)) }
        var inUse = hosts.filter { access[$0] != .notUsed || routed.contains($0) }
        if inUse.isEmpty { inUse = [hosts.first ?? "github.com"] }

        for host in hosts {
            let line: String
            if routed.contains(host) { line = "HTTPS URLs go over SSH" }
            else if access[host] == .notUsed { line = "not used over SSH on this Mac" }
            else if access[host] == .works { line = "your SSH key works; HTTPS URLs still use TLS" }
            else { line = sshPQ ? "your SSH key isn't added yet" : "HTTPS URLs use TLS" }
            result.details.append("\(host): \(line)")
        }
        if systemCurl == true { result.details.append("git's HTTPS transport links Apple's /usr/lib/libcurl (LibreSSL 3.3.6), which is classical.") }

        let pending = inUse.filter { !routed.contains($0) }
        if pending.isEmpty {
            result.status = .pq
            result.summary = inUse.count == 1 ? "\(Self.keyPages[inUse[0]]?.0 ?? inUse[0]) clones go over post-quantum SSH" : "Git hosts go over post-quantum SSH"
            return result
        }
        result.status = .notPQ
        guard sshPQ else {
            result.summary = "HTTPS clones use classical TLS"
            result.fix = .needsPrerequisite
            result.fixNote = "Fix SSH key exchange first. Routing git through SSH only helps once SSH is post-quantum."
            return result
        }
        let ready = pending.filter { access[$0] == .works }
        if !ready.isEmpty {
            result.summary = "\(ready.map { Self.keyPages[$0]?.0 ?? $0 }.joined(separator: ", ")) clones use classical TLS"
            result.fix = .available
            return result
        }
        let host = pending[0]
        let (name, url) = Self.keyPages[host] ?? (host, "https://\(host)")
        result.summary = "Your SSH key isn't on \(name) yet"
        result.fix = .needsSetup
        let key = publicKey(for: host, ctx: ctx)
        result.setup = SetupAction(
            label: "Add key to \(name)…",
            url: url,
            copyText: key?.text,
            hint: key.map { "Copied \(($0.path as NSString).lastPathComponent) to the clipboard. Paste it on the \(name) page, save, then reopen this menu." }
                ?? "No SSH public key found. Create one with ssh-keygen -t ed25519, then add it on \(name)."
        )
        result.fixNote = "git's HTTPS uses Apple's classical TLS. Once \(name) accepts your SSH key, PQ Guard can send \(name) clones over post-quantum SSH instead."
        return result
    }

    public func plan(_ ctx: RuleContext) throws -> FixPlan {
        guard sshKexIsPQ(ctx) else { throw PQError.notApplicable("Fix SSH key exchange first.") }
        let git = gitPath()
        let candidates = hosts.filter { !isRouted($0, git: git) && knownHost($0, ctx: ctx) }
        var working: [String] = []
        var skipped: [String] = []
        let fresh = RuleContext(env: ctx.env, state: ctx.state, fresh: true)
        for host in candidates {
            if access(host, ctx: fresh) == .works { working.append(host) } else { skipped.append(host) }
        }
        guard !working.isEmpty else {
            throw PQError.notApplicable("None of \(candidates.joined(separator: ", ")) accepted your SSH key, so git can't switch to SSH for them. Add your key to the host first.")
        }
        let configURL = globalConfigURL(ctx)
        let preview = working.map { "$ git config --global --add url.\"git@\($0):\".insteadOf \"https://\($0)/\"" }.joined(separator: "\n")
        var warnings = [
            "Every https:// URL for these hosts will use SSH, including clones made by Homebrew, package managers and editors.",
            "PQ Guard checked that your SSH key works with: \(working.joined(separator: ", ")).",
        ]
        if !skipped.isEmpty { warnings.append("Skipped (your key wasn't accepted): \(skipped.joined(separator: ", ")).") }
        return FixPlan(
            ruleId: spec.id,
            title: "Send git HTTPS traffic over post-quantum SSH",
            explanation: "git's HTTPS transport uses Apple's classical TLS. These settings make git rewrite https:// URLs for the hosts below to SSH, which now prefers post-quantum key exchange.",
            steps: [PlanStep(kind: .command, title: "Update your global git config (\(configURL.path))", path: configURL.path, preview: preview)],
            warnings: warnings,
            requiresAdmin: false,
            payload: ["hosts": working.joined(separator: ","), "git": git, "config": configURL.path,
                      "sourceSHA": SafeFile.read(configURL).map(SafeFile.sha256) ?? ""]
        )
    }

    public func apply(_ plan: FixPlan, _ ctx: RuleContext) throws -> AppliedRecord {
        try ctx.env.ensureDirectories()
        guard let git = plan.payload["git"], let configPath = plan.payload["config"],
              let hostList = plan.payload["hosts"] else { throw PQError.io("Plan is incomplete.") }
        let configURL = URL(fileURLWithPath: configPath)
        let before = SafeFile.read(configURL)
        guard (before.map(SafeFile.sha256) ?? "") == plan.payload["sourceSHA"] else { throw PQError.fileChanged(configPath) }
        let backup = try before.map { try SafeFile.backup($0, label: "gitconfig", into: ctx.env.backupDir) }

        let hosts = hostList.split(separator: ",").map(String.init)
        var added: [String] = []
        for host in hosts {
            let r = self.git(git, ["config", "--global", "--add", "url.git@\(host):.insteadOf", "https://\(host)/"])
            guard r.ok else {
                for done in added { unset(done, git: git) }
                throw PQError.commandFailed("git config failed for \(host): \(r.stderr)")
            }
            added.append(host)
        }
        let after = SafeFile.read(configURL)
        var record = AppliedRecord(
            ruleId: spec.id, appliedAt: Date(), targetPath: (try? SafeFile.resolveTarget(configURL).path) ?? configPath,
            backupPath: backup?.path, originalExisted: before != nil,
            originalSHA256: before.map(SafeFile.sha256), writtenSHA256: after.map(SafeFile.sha256) ?? "",
            extra: ["hosts": hostList, "git": git]
        )
        // Applied before for other hosts: keep the first backup and remember every host, so Undo
        // takes all of them out, not only the latest ones.
        if let earlier = ctx.state.record(spec.id) {
            record.backupPath = earlier.backupPath
            record.originalExisted = earlier.originalExisted
            record.originalSHA256 = earlier.originalSHA256
            let all = (earlier.extra["hosts"] ?? "").split(separator: ",").map(String.init) + hosts
            record.extra["hosts"] = all.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }.joined(separator: ",")
        }
        return record
    }

    func unset(_ host: String, git: String) {
        _ = self.git(git, ["config", "--global", "--fixed-value", "--unset-all", "url.git@\(host):.insteadOf", "https://\(host)/"])
    }

    public func undo(_ ctx: RuleContext) throws -> UndoReport {
        guard let record = ctx.state.record(spec.id) else { throw PQError.notApplied(spec.title) }
        let url = URL(fileURLWithPath: record.targetPath)
        let current = FileManager.default.contents(atPath: url.path)
        if current.map(SafeFile.sha256) == record.writtenSHA256 {
            let original: Data? = record.backupPath.flatMap { FileManager.default.contents(atPath: $0) }
            if original != nil || !record.originalExisted {
                _ = try SafeFile.replace(url, with: original, expectedSHA256: record.writtenSHA256, backupDir: nil,
                                         backupLabel: "gitconfig", defaultMode: 0o644)
                let identical = FileManager.default.contents(atPath: url.path).map(SafeFile.sha256) == record.originalSHA256
                return UndoReport(ruleId: spec.id, mode: .restoredBackup, message: "Restored your git config byte for byte.", byteIdentical: identical)
            }
        }
        let git = record.extra["git"] ?? gitPath()
        for host in (record.extra["hosts"] ?? "").split(separator: ",") { unset(String(host), git: git) }
        return UndoReport(ruleId: spec.id, mode: .removedBlock,
                          message: "Your git config changed after the fix, so only PQ Guard's insteadOf settings were removed.",
                          byteIdentical: nil)
    }
}
