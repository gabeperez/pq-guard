import Foundation

/// Git's HTTPS helper links Apple's /usr/lib/libcurl (classical TLS) even in Homebrew's git.
/// Once SSH prefers post-quantum key exchange, routing git hosts through SSH makes them PQ.
public final class GitHTTPSRule: PQRule, @unchecked Sendable {
    public let spec: RuleSpec
    public init(spec: RuleSpec) { self.spec = spec }

    var hosts: [String] { spec.gitHosts ?? ["github.com"] }

    func gitPath(_ ctx: RuleContext) -> String {
        ctx.which("git", fallback: "/usr/bin/git") ?? "/usr/bin/git"
    }

    func git(_ git: String, _ args: [String], agent: Bool = false) -> ShellResult {
        Shell.run(git, args, environment: Shell.baseEnvironment(keepAgent: agent), timeout: 20)
    }

    /// True if any insteadOf rule (system or global config, following [include]s) sends
    /// https://host/ to SSH, in either the `git@host:` or the `ssh://git@host/` form.
    func isRouted(_ host: String, git: String) -> Bool {
        let r = self.git(git, ["config", "--includes", "-z", "--get-regexp", #"^url\..*\.insteadof$"#])
        for record in r.stdout.split(separator: "\0") {
            let parts = record.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            guard parts.count == 2 else { continue }
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            guard value == "https://\(host)/" || value == "https://\(host)" else { continue }
            let base = parts[0].dropFirst("url.".count).dropLast(".insteadof".count).lowercased()
            if base.hasPrefix("git@\(host):") || base.hasPrefix("ssh://git@\(host)/") || base.hasPrefix("ssh://git@\(host):") { return true }
        }
        return false
    }

    /// Which TLS library git's HTTPS transport is linked against.
    func httpsLinksSystemCurl(git: String) -> Bool? {
        let exec = self.git(git, ["--exec-path"]).stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !exec.isEmpty else { return nil }
        let r = Shell.run("/usr/bin/otool", ["-L", exec + "/git-remote-https"], timeout: 10)
        guard r.ok else { return nil }
        return r.stdout.contains("/usr/lib/libcurl")
    }

    func sshKexIsPQ(_ ctx: RuleContext) -> Bool { sshKexIsPQ(ctx, host: "*") }

    /// Per host, because a `Host github.com` block can pin its own classical KexAlgorithms.
    func sshKexIsPQ(_ ctx: RuleContext, host: String) -> Bool {
        guard let first = ctx.inspector.effective(host: host).kex.first else { return false }
        let pq = RuleCatalog.bundled().spec("ssh-kex")?.pqAlgorithms ?? []
        return pq.contains(first)
    }

    enum Access: String { case works, keyNotAdded, notUsed, unreachable }

    /// Uses the user's own key and agent, exactly like `git clone git@host:…`: this is the one check
    /// that logs in. Forwarding, connection sharing and remote commands from the user's config are off.
    func sshAuth(_ host: String, env: PQEnvironment) -> Access {
        var args = ["-T"]
        if !env.usesDefaultSSHConfig { args += ["-F", env.sshConfig.path] }
        for o in ["BatchMode=yes", "ConnectTimeout=8", "UpdateHostKeys=no", "ForwardAgent=no", "ForwardX11=no",
                  "ClearAllForwardings=yes", "ControlMaster=no", "ControlPath=none", "RemoteCommand=none",
                  "PermitLocalCommand=no", "StrictHostKeyChecking=yes", "CheckHostIP=no"] { args += ["-o", o] }
        args += ["--", "git@\(host)"]
        let r = Shell.run("/usr/bin/ssh", args, environment: Shell.baseEnvironment(keepAgent: true), timeout: 15)
        let text = r.combined.lowercased()
        if text.contains("successfully authenticated") || text.contains("welcome to gitlab")
            || text.contains("authenticated via ssh key") || text.contains("logged in as") { return .works }
        // Only a refused key means the key isn't added; offline, DNS or timeouts say nothing about it.
        return text.contains("permission denied") ? .keyNotAdded : .unreachable
    }

    /// A host with no entry in known_hosts has never been used over SSH from this Mac, so it doesn't
    /// count against the status. Looks the host up the way ssh would: its HostName, Port and
    /// UserKnownHostsFile from the config.
    func knownHost(_ host: String, ctx: RuleContext) -> Bool {
        let eff = ctx.inspector.effective(host: host)
        let name = eff.values["hostname"] ?? host
        let port = eff.values["port"] ?? "22"
        let key = port == "22" ? name : "[\(name)]:\(port)"
        var files = (eff.values["userknownhostsfile"] ?? "~/.ssh/known_hosts").split(separator: " ").map(String.init)
        if files.isEmpty { files = ["~/.ssh/known_hosts"] }
        for file in files {
            let path = file.hasPrefix("~/") ? ctx.env.home.path + file.dropFirst(1) : file
            guard FileManager.default.fileExists(atPath: path) else { continue }
            if Shell.run("/usr/bin/ssh-keygen", ["-F", key, "-f", path], timeout: 5).ok { return true }
        }
        return false
    }

    /// Signing in offers the user's agent keys and can trigger agent prompts, so background checks
    /// reuse results: a working key for a day, a refused one for 12 hours, an unreachable host for 2. A manual refresh (fresh) checks again, so a newly added key shows up then.
    func access(_ host: String, ctx: RuleContext) -> Access {
        guard knownHost(host, ctx: ctx) else { return .notUsed }
        let key = "gitauth|\(host)"
        if !ctx.fresh {
            if ctx.state.cached(key, maxAge: 24 * 3600) == "works" { return .works }
            // Failures are cached too, so routine checks don't keep logging in. Refresh skips the cache.
            if ctx.state.cached(key, maxAge: 12 * 3600) == "keyNotAdded" { return .keyNotAdded }
            if ctx.state.cached(key, maxAge: 2 * 3600) == "unreachable" { return .unreachable }
        }
        let result = sshAuth(host, env: ctx.env)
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
        let git = gitPath(ctx)
        guard FileManager.default.isExecutableFile(atPath: git) else {
            result.status = .info
            result.summary = "Git isn't installed"
            return result
        }
        let systemCurl = httpsLinksSystemCurl(git: git)
        let routed = Set(hosts.filter { isRouted($0, git: git) })
        if systemCurl == false && routed.isEmpty {
            result.summary = "git's HTTPS transport doesn't use Apple's libcurl"
            result.details = ["Not tested. Quantum Guard only knows Apple's libcurl is classical."]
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
            else if access[host] == .unreachable { line = "couldn't reach it to check your SSH key" }
            else { line = sshPQ ? "your SSH key isn't added yet" : "HTTPS URLs use TLS" }
            result.details.append("\(host): \(line)")
        }
        if systemCurl == true { result.details.append("git's HTTPS uses Apple's /usr/lib/libcurl, which is classical.") }

        // git can run its own SSH command with its own settings; ssh -G can't see those.
        let sshCommand = self.git(git, ["config", "--includes", "--get", "core.sshCommand"]).stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if !routed.isEmpty, !sshCommand.isEmpty, !["ssh", "/usr/bin/ssh"].contains(sshCommand) {
            result.status = .unknown
            result.summary = "git uses its own SSH command"
            result.details.append("core.sshCommand is set (\(sshCommand)). Quantum Guard can't tell which key exchange it uses.")
            return result
        }

        // Going over SSH only counts if SSH to that host is post-quantum.
        let classicalSSH = routed.filter { !sshKexIsPQ(ctx, host: $0) }
        let pending = inUse.filter { !routed.contains($0) || classicalSSH.contains($0) }
        if pending.isEmpty {
            result.status = .pq
            result.summary = inUse.count == 1 ? "\(Self.keyPages[inUse[0]]?.0 ?? inUse[0]) clones go over post-quantum SSH" : "Git hosts go over post-quantum SSH"
            return result
        }
        if pending.allSatisfy(classicalSSH.contains) {
            let names = pending.map { Self.keyPages[$0]?.0 ?? $0 }.joined(separator: ", ")
            result.status = .notPQ
            result.summary = "\(names) clones go over SSH, but SSH isn't quantum-secure yet"
            if sshPQ {
                result.fixNote = "~/.ssh/config sets its own classical KexAlgorithms for \(pending.joined(separator: ", ")). Quantum Guard leaves that line alone."
            } else {
                result.fix = .needsPrerequisite
                result.fixNote = "Fix SSH key exchange first."
            }
            return result
        }
        result.status = .notPQ
        guard sshPQ else {
            result.summary = "HTTPS clones use classical TLS"
            result.fix = .needsPrerequisite
            result.fixNote = "Fix SSH key exchange first. Git over SSH only helps once SSH is quantum-secure."
            return result
        }
        let ready = pending.filter { access[$0] == .works && !classicalSSH.contains($0) }
        if !ready.isEmpty {
            result.summary = "\(ready.map { Self.keyPages[$0]?.0 ?? $0 }.joined(separator: ", ")) clones use classical TLS"
            result.fix = .available
            return result
        }
        if !classicalSSH.isEmpty {
            let names = classicalSSH.map { Self.keyPages[$0]?.0 ?? $0 }.joined(separator: ", ")
            result.summary = "\(names) clones go over SSH, but SSH isn't quantum-secure yet"
            result.fixNote = "~/.ssh/config sets its own classical KexAlgorithms for \(classicalSSH.joined(separator: ", ")). Quantum Guard leaves that line alone."
            return result
        }
        guard let host = pending.first(where: { access[$0] == .keyNotAdded }) else {
            result.status = .unknown
            result.summary = "Couldn't reach \(pending.map { Self.keyPages[$0]?.0 ?? $0 }.joined(separator: ", ")) to check your SSH key"
            return result
        }
        let (name, url) = Self.keyPages[host] ?? (host, "https://\(host)")
        result.summary = "Your SSH key isn't on \(name) yet"
        result.fix = .needsSetup
        let key = publicKey(for: host, ctx: ctx)
        result.setup = SetupAction(
            label: "Add key to \(name)…",
            url: url,
            copyText: key?.text,
            hint: key.map { "Copied \(($0.path as NSString).lastPathComponent). Paste it on the \(name) page, save, then reopen this menu." }
                ?? "No SSH public key found. Create one with ssh-keygen -t ed25519, then add it on \(name)."
        )
        result.fixNote = "git's HTTPS uses classical TLS. Once \(name) has your SSH key, Quantum Guard can send \(name) clones over post-quantum SSH."
        return result
    }

    public func plan(_ ctx: RuleContext) throws -> FixPlan {
        guard sshKexIsPQ(ctx) else { throw PQError.notApplicable("Fix SSH key exchange first.") }
        let git = gitPath(ctx)
        let candidates = hosts.filter { !isRouted($0, git: git) && knownHost($0, ctx: ctx) }
        var working: [String] = []
        var skipped: [String] = []
        let fresh = RuleContext(env: ctx.env, state: ctx.state, fresh: true)
        for host in candidates {
            if access(host, ctx: fresh) == .works && sshKexIsPQ(ctx, host: host) { working.append(host) } else { skipped.append(host) }
        }
        guard !working.isEmpty else {
            throw PQError.notApplicable("None of \(candidates.joined(separator: ", ")) accepted your SSH key. Add your key to the host first.")
        }
        let configURL = globalConfigURL(ctx)
        let preview = working.map { "$ git config --global --add url.\"git@\($0):\".insteadOf \"https://\($0)/\"" }.joined(separator: "\n")
        var warnings = [
            "All https:// URLs for these hosts will use SSH, including clones by Homebrew, package managers and editors.",
            "Quantum Guard checked that your SSH key works with: \(working.joined(separator: ", ")).",
        ]
        if !skipped.isEmpty { warnings.append("Skipped (your key wasn't accepted): \(skipped.joined(separator: ", ")).") }
        return FixPlan(
            ruleId: spec.id,
            title: "Send git HTTPS traffic over post-quantum SSH",
            explanation: "git's HTTPS uses classical TLS. These settings make git use SSH, which now prefers post-quantum key exchange, for the hosts below.",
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
            // Restoring the first backup is only safe if nothing else changed the file in between;
            // otherwise keep the new backup, and Undo falls back to removing each host's setting.
            if earlier.writtenSHA256 == before.map(SafeFile.sha256) && earlier.extra["perHost"] == nil {
                record.backupPath = earlier.backupPath
                record.originalExisted = earlier.originalExisted
                record.originalSHA256 = earlier.originalSHA256
            } else {
                // The newest backup already holds the earlier hosts' lines, so restoring it would leave them.
                record.extra["perHost"] = "1"
            }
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
        try SafeFile.checkUndoPaths(record, env: ctx.env) { SafeFile.isHomeDotfile($0, env: ctx.env, names: [".gitconfig", ".config/git/config"]) }
        let url = URL(fileURLWithPath: record.targetPath)
        let current = FileManager.default.contents(atPath: url.path)
        if current.map(SafeFile.sha256) == record.writtenSHA256, record.extra["perHost"] == nil {
            let original: Data? = record.backupPath.flatMap { FileManager.default.contents(atPath: $0) }
            if original != nil || !record.originalExisted {
                _ = try SafeFile.replace(url, with: original, expectedSHA256: record.writtenSHA256, backupDir: nil,
                                         backupLabel: "gitconfig", defaultMode: 0o644)
                let identical = FileManager.default.contents(atPath: url.path).map(SafeFile.sha256) == record.originalSHA256
                return UndoReport(ruleId: spec.id, mode: .restoredBackup, message: "Restored your git config byte for byte.", byteIdentical: identical)
            }
        }
        let git = gitPath(ctx)
        let hosts = (record.extra["hosts"] ?? "").split(separator: ",").map(String.init).filter { Self.keyPages[$0] != nil }
        for host in hosts { unset(host, git: git) }
        // Confirm, so a failed `git config` (e.g. a lock file) never reports success and drops the record.
        let left = hosts.filter {
            // Exit 1 means not found. Anything else (unreadable config, timeout) can't confirm removal.
            self.git(git, ["config", "--global", "--fixed-value", "--get-all", "url.git@\($0):.insteadOf", "https://\($0)/"]).status != 1
        }
        guard left.isEmpty else {
            throw PQError.commandFailed("Couldn't remove the setting for \(left.joined(separator: ", ")). Nothing else was changed; try again.")
        }
        return UndoReport(ruleId: spec.id, mode: .removedBlock,
                          message: "Your git config changed after the fix. Only Quantum Guard's insteadOf settings were removed.",
                          byteIdentical: nil)
    }
}
