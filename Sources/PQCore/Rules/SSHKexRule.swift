import Foundation

/// The proof point: macOS ships a client preference that puts classical ECDH first,
/// so SSH skips post-quantum key exchange even though OpenSSH supports it.
public final class SSHKexRule: PQRule, @unchecked Sendable {
    public let spec: RuleSpec
    var directive: String { spec.directive ?? "" }

    /// The fix line, trimmed to what the installed ssh supports. Nil when it has no post-quantum algorithm.
    func usableDirective(_ ctx: RuleContext) -> String? {
        SSHConfigText.directive(directive, keepingOnly: Set(ctx.inspector.supportedKex()))
    }
    public var pqSet: Set<String> { Set(spec.pqAlgorithms ?? []) }

    public init(spec: RuleSpec) { self.spec = spec }

    func readConfig(_ env: PQEnvironment) -> (text: String, sha: String?) {
        guard let data = SafeFile.read(env.sshConfig) else { return ("", nil) }
        return (String(decoding: data, as: UTF8.self), SafeFile.sha256(data))
    }

    public func detect(_ ctx: RuleContext) -> CheckResult {
        let inspector = ctx.inspector
        let (text, _) = readConfig(ctx.env)
        var result = CheckResult(id: spec.id, title: spec.title, group: spec.group, status: .unknown, summary: "")
        result.canUndo = ctx.state.record(spec.id) != nil

        let star = inspector.effective(host: "*")
        guard star.ok, let first = star.kex.first else {
            result.summary = "ssh could not read your config"
            result.details = [star.error.isEmpty ? "ssh -G failed." : star.error]
            return result
        }

        var hosts: [HostKex] = []
        for alias in inspector.aliases(configText: text) {
            let kex = alias == "*" ? star.kex : inspector.effective(host: alias).kex
            hosts.append(HostKex(host: alias == "*" ? "All hosts (*)" : alias, firstAlgorithm: kex.first, isPQ: kex.first.map(pqSet.contains) ?? false))
        }
        result.hosts = hosts

        let starPQ = pqSet.contains(first)
        // Hosts with their own KexAlgorithms line are the user's choice, and the fix exempts them on
        // purpose, so they don't count as "still classical". Details list them.
        // Patterns match the way ssh matches them (`*.corp` covers box.corp); the fix's own block also
        // names the hosts it exempted.
        let patterns = ((try? pinnedHosts(ctx, text: text).pinned.hosts) ?? SSHConfigText.pinnedKexHosts(text).hosts)
            + SSHConfigText.blockExemptions(text)
        let ownChoice: (String) -> Bool = { host in patterns.contains { fnmatch($0, host, 0) == 0 } }
        let classicalAliases = hosts.dropFirst().filter { !$0.isPQ && !ownChoice($0.host) }
        if !starPQ {
            result.status = .notPQ
            result.summary = "SSH offers \(first) first"
        } else if !classicalAliases.isEmpty {
            result.status = .warning
            result.summary = "\(classicalAliases.count) host\(classicalAliases.count == 1 ? "" : "s") still classical"
        } else {
            result.status = .pq
            result.summary = "SSH offers \(first) first"
        }

        result.details.append("Effective order: " + star.kex.prefix(5).joined(separator: ", ") + (star.kex.count > 5 ? ", …" : ""))
        if !starPQ {
            if let own = SSHConfigText.topLevelKex(text) {
                result.details.append("Your ~/.ssh/config sets: KexAlgorithms \(own)")
            } else if let source = inspector.systemPreferenceSource() {
                result.details.append(source)
            }
        }
        if let pinned = Optional(SSHConfigText.pinnedKexHosts(text)), !pinned.hosts.isEmpty {
            result.details.append("Your config sets KexAlgorithms for: \(pinned.hosts.joined(separator: ", ")). The fix leaves them alone.")
        }

        let blockPresent = SSHConfigText.containsBlock(text)
        if result.canUndo && !blockPresent {
            result.fixNote = "Quantum Guard's lines were removed from ~/.ssh/config by hand. Quantum Guard won't re-add them on its own."
        }
        if result.status != .pq && !blockPresent && usableDirective(ctx) == nil {
            result.fixNote = "This Mac's OpenSSH has no post-quantum key exchange yet. A macOS update adds it."
        } else if result.status != .pq && !blockPresent, let blocker = planBlocker(ctx) {
            result.fixNote = blocker
        } else if result.status != .pq && !blockPresent {
            result.fix = .available
        } else if result.status != .pq && blockPresent {
            result.fixNote = "Quantum Guard's line is there, but an earlier line overrides it."
        }
        return result
    }

    /// Why the fix can't be made, checked during the scan so a fix is never offered and then refused.
    func planBlocker(_ ctx: RuleContext) -> String? {
        do {
            _ = try plan(ctx)
            return nil
        } catch {
            return error.localizedDescription.replacingOccurrences(of: " Nothing was changed.", with: "")
        }
    }

    /// Hosts with their own KexAlgorithms line, in the config and the files it includes.
    func pinnedHosts(_ ctx: RuleContext, text: String) throws -> (pinned: (hosts: [String], inMatchBlock: Bool, wildcardHostBlock: Bool), includedSetsKex: Bool) {
        var pinned = SSHConfigText.pinnedKexHosts(text)
        var includedSetsKex = false
        for included in ctx.inspector.includedTexts(text) {
            if SSHConfigText.topLevelKex(included) != nil { includedSetsKex = true }
            let more = SSHConfigText.pinnedKexHosts(included)
            for host in more.hosts where !pinned.hosts.contains(host) { pinned.hosts.append(host) }
            pinned.inMatchBlock = pinned.inMatchBlock || more.inMatchBlock
            pinned.wildcardHostBlock = pinned.wildcardHostBlock || more.wildcardHostBlock
        }
        // Names reaching a pinned `Match host` through a wildcard Host block's HostName keep it too.
        let texts = [text] + ctx.inspector.includedTexts(text)
        let matchPinned = Set(texts.flatMap(SSHConfigText.matchPinnedNames).map { $0.lowercased() })
        if !matchPinned.isEmpty {
            for p in texts.flatMap({ SSHConfigText.wildcardPatternsReaching(matchPinned, in: $0) }) where !pinned.hosts.contains(p) {
                pinned.hosts.append(p)
            }
        }
        let unusual = pinned.hosts.filter { !SSHConfigText.isPlainHostPattern($0) }
        guard unusual.isEmpty else {
            throw PQError.notApplicable("\(unusual.count) Host name(s) in your SSH config can't be copied safely (for example, ones with spaces or quotes). Edit ~/.ssh/config by hand.")
        }
        return (pinned, includedSetsKex)
    }

    public func plan(_ ctx: RuleContext) throws -> FixPlan {
        try SafeFile.checkReplaceable(ctx.env.sshConfig)
        let (_, sha) = readConfig(ctx.env)
        let text = try SafeFile.editableText(SafeFile.read(ctx.env.sshConfig), name: "~/.ssh/config")
        if SSHConfigText.containsBlock(text) {
            throw PQError.notApplicable("~/.ssh/config already has Quantum Guard's line.")
        }
        // Hosts pinned in included files count too: the line at the top would override them as well.
        let (pinned, includedSetsKex) = try pinnedHosts(ctx, text: text)
        guard var directive = usableDirective(ctx) else {
            throw PQError.notApplicable("This Mac's OpenSSH has no post-quantum key exchange yet. A macOS update adds it.")
        }
        // The fix may only add post-quantum algorithms. If `^` would also allow others (a restricted
        // list), list the current ones explicitly instead.
        let before = ctx.inspector.effective(host: "*").kex
        var explicit = false
        if !before.isEmpty, let after = effectiveKex(ctx, text: text, directive: directive),
           !Set(after).subtracting(before).isSubset(of: SSHConfigText.algorithms(of: directive)) {
            guard let line = SSHConfigText.explicitKex(adding: SSHConfigText.algorithms(of: directive), to: before,
                                                       supported: Set(ctx.inspector.supportedKex())) else {
                throw PQError.notApplicable("Your SSH settings limit key exchange to methods with no post-quantum version here. Nothing was changed.")
            }
            directive = line
            explicit = true
        }
        let allowed = Set(before).union(SSHConfigText.algorithms(of: directive))
        // Every host must keep every algorithm it has now. A host pinned somewhere the scan can't see
        // (a deep Include, a Match block) is exempted by name; if that still isn't enough, refuse.
        var exempt = pinned.hosts
        let hosts = ctx.inspector.aliases(configText: text)
        let beforeByHost = kexByHost(ctx, hosts: hosts, config: nil)
        var block = SSHConfigText.makeBlock(directive: directive, exemptHosts: exempt, date: Dates.day())
        for attempt in 0..<2 {
            let lost = hostsChangedBeyondPQ(ctx, hosts: hosts, before: beforeByHost, candidateText: SSHConfigText.insert(block: block, into: text))
            if lost.isEmpty { break }
            let fixable = lost.filter { $0 != "*" && SSHConfigText.isPlainHostPattern($0) && !exempt.contains($0) }
            guard attempt == 0, fixable.count == lost.count else {
                throw PQError.notApplicable("The change would alter the key exchange methods of \(lost.count) host(s) beyond adding post-quantum. Nothing was changed.")
            }
            exempt += fixable
            block = SSHConfigText.makeBlock(directive: directive, exemptHosts: exempt, date: Dates.day())
        }
        let target = (try? SafeFile.resolveTarget(ctx.env.sshConfig)) ?? ctx.env.sshConfig

        var warnings: [String] = []
        if target.path != ctx.env.sshConfig.path {
            warnings.append("\(ctx.env.sshConfig.path) is a link; the change is written to \(target.path).")
        }
        if !SSHConfigText.includes(text).isEmpty {
            warnings.append("The line goes above your Include lines. In ssh_config, the first value wins.")
        }
        if !exempt.isEmpty {
            warnings.append("Hosts with their own KexAlgorithms line keep it: \(exempt.joined(separator: ", ")).")
        }
        if pinned.wildcardHostBlock {
            warnings.append("A Host * block in your config sets KexAlgorithms. Quantum Guard's line comes first and overrides it.")
        }
        if includedSetsKex {
            warnings.append("An included file sets KexAlgorithms. Quantum Guard's line comes first, so it replaces that setting.")
        }
        if pinned.inMatchBlock {
            warnings.append("A Match block in your config sets KexAlgorithms. Quantum Guard's line overrides it.")
        }
        if explicit {
            warnings.append("Your settings limit key exchange, so the line lists the allowed methods with post-quantum first. Nothing else is allowed.")
        }
        if sha == nil {
            warnings.append("~/.ssh/config doesn't exist yet. Quantum Guard will create it with permissions 600.")
        }

        return FixPlan(
            ruleId: spec.id,
            title: "Prefer post-quantum SSH key exchange",
            explanation: "Adds one KexAlgorithms line at the top of ~/.ssh/config, between two marker comments. "
                + (explicit ? "It lists the methods you allow now, with post-quantum first, so older servers still connect. "
                            : "The ^ puts post-quantum algorithms first and keeps the classical ones as fallback, so older servers still connect. ")
                + "No system files change. No admin password needed.",
            steps: [PlanStep(kind: .editFile, title: "Edit ~/.ssh/config", path: target.path, preview: Preview.insertion(block, before: text))],
            warnings: warnings,
            requiresAdmin: false,
            payload: ["block": block.joined(separator: "\n"), "sourceSHA": sha ?? "",
                      "allowedKex": before.isEmpty ? "" : allowed.sorted().joined(separator: ",")]
        )
    }

    /// Each host's effective KexAlgorithms, from `ssh -G`.
    func kexByHost(_ ctx: RuleContext, hosts: [String], config: URL?) -> [String: [String]] {
        // Concurrent: a config with Match exec runs that command on every ssh -G.
        let results = UnsafeMutableBufferPointer<[String]?>.allocate(capacity: hosts.count)
        results.initialize(repeating: nil)
        defer { results.deallocate() }
        let inspector = ctx.inspector
        DispatchQueue.concurrentPerform(iterations: hosts.count) { i in
            let eff = inspector.effective(host: hosts[i], config: config)
            if eff.ok { results[i] = eff.kex }
        }
        var out: [String: [String]] = [:]
        for (i, host) in hosts.enumerated() { if let k = results[i] { out[host] = k } }
        return out
    }

    /// Hosts that would lose an algorithm they have now, checked on a temporary copy.
    func hostsChangedBeyondPQ(_ ctx: RuleContext, hosts: [String], before: [String: [String]], candidateText: String) -> [String] {
        try? ctx.env.ensureDirectories()
        let url = ctx.env.tmpDir.appendingPathComponent("candidate-\(UUID().uuidString.prefix(8)).conf")
        guard FileManager.default.createFile(atPath: url.path, contents: Data(candidateText.utf8), attributes: [.posixPermissions: 0o600]) else { return hosts }
        defer { try? FileManager.default.removeItem(at: url) }
        return Self.changed(pq: pqSet, before: before, after: kexByHost(ctx, hosts: hosts, config: url))
    }

    /// Hosts that would lose an algorithm, or gain one other than post-quantum.
    static func changed(pq: Set<String>, before: [String: [String]], after: [String: [String]]) -> [String] {
        before.keys.sorted().filter { host in
            let old = Set(before[host] ?? []), new = Set(after[host] ?? [])
            return !old.isSubset(of: new) || !new.subtracting(old).isSubset(of: pq)
        }
    }

    /// What ssh would use for `*` with the line added, checked on a temporary copy.
    func effectiveKex(_ ctx: RuleContext, text: String, directive: String) -> [String]? {
        try? ctx.env.ensureDirectories()
        let url = ctx.env.tmpDir.appendingPathComponent("candidate-\(UUID().uuidString.prefix(8)).conf")
        let candidate = SSHConfigText.insert(block: [directive], into: text)
        guard FileManager.default.createFile(atPath: url.path, contents: Data(candidate.utf8), attributes: [.posixPermissions: 0o600]) else { return nil }
        defer { try? FileManager.default.removeItem(at: url) }
        let eff = ctx.inspector.effective(host: "*", config: url)
        return eff.ok ? eff.kex : nil
    }

    public func apply(_ plan: FixPlan, _ ctx: RuleContext) throws -> AppliedRecord {
        try ctx.env.ensureDirectories()
        let (_, sha) = readConfig(ctx.env)
        guard (sha ?? "") == plan.payload["sourceSHA"] else { throw PQError.fileChanged("~/.ssh/config") }
        let text = try SafeFile.editableText(SafeFile.read(ctx.env.sshConfig), name: "~/.ssh/config")
        guard let blockText = plan.payload["block"] else { throw PQError.io("Plan is missing its change.") }
        let newText = SSHConfigText.insert(block: blockText.components(separatedBy: "\n"), into: text)

        let inspector = ctx.inspector
        let pq = pqSet
        let allowed = (plan.payload["allowedKex"] ?? "").split(separator: ",").map(String.init)
        let hosts = inspector.aliases(configText: text)
        let before = kexByHost(ctx, hosts: hosts, config: nil)
        let outcome = try SafeFile.replace(
            ctx.env.sshConfig, with: Data(newText.utf8), expectedSHA256: sha,
            backupDir: ctx.env.backupDir, backupLabel: "ssh-config"
        ) { candidate in
            let eff = inspector.effective(host: "*", config: candidate)
            guard eff.ok else { throw PQError.validationFailed(eff.error) }
            guard let first = eff.kex.first, pq.contains(first) else {
                throw PQError.validationFailed("With the change, ssh would still offer \(eff.kex.first ?? "nothing") first.")
            }
            if !allowed.isEmpty, let extra = eff.kex.first(where: { !allowed.contains($0) }) {
                throw PQError.validationFailed("The change would also allow \(extra), which your settings don't allow now.")
            }
            let lost = Self.changed(pq: pq, before: before, after: self.kexByHost(ctx, hosts: hosts, config: candidate))
            guard lost.isEmpty else {
                throw PQError.validationFailed("The change would alter the key exchange methods of \(lost.count) host(s) beyond adding post-quantum.")
            }
        }
        return AppliedRecord(
            ruleId: spec.id, appliedAt: Date(), targetPath: outcome.target.path,
            backupPath: outcome.backup?.path, originalExisted: outcome.originalExisted,
            originalSHA256: outcome.originalSHA256, writtenSHA256: outcome.writtenSHA256 ?? ""
        )
    }

    public func undo(_ ctx: RuleContext) throws -> UndoReport {
        guard let record = ctx.state.record(spec.id) else { throw PQError.notApplied(spec.title) }
        let inspector = ctx.inspector
        return try BlockFile.undo(record, ctx: ctx, label: "ssh-config",
                                 allowedTarget: { SafeFile.isSSHConfig($0, env: ctx.env) }) { candidate in
            let eff = inspector.effective(host: "*", config: candidate)
            guard eff.ok else { throw PQError.validationFailed(eff.error) }
        }
    }
}
