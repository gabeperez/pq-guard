import Foundation

public final class Engine: @unchecked Sendable {
    public let env: PQEnvironment
    public let state: StateStore
    public let catalog: RuleCatalog
    public let rules: [PQRule]

    public init(env: PQEnvironment = .current(), catalog: RuleCatalog = .bundled()) {
        self.env = env
        self.catalog = catalog
        self.state = StateStore(env: env)
        self.rules = catalog.rules.compactMap { spec in
            switch spec.kind {
            case "sshKexPrepend": return SSHKexRule(spec: spec)
            case "homebrewCurlPath": return CurlRule(spec: spec)
            case "gitInsteadOfSSH": return GitHTTPSRule(spec: spec)
            case "sshdKexDropIn": return RemoteLoginRule(spec: spec)
            case "appleTLSFallback": return AppleTLSRule(spec: spec)
            case "browserVersions": return BrowserRule(spec: spec)
            default: return nil  // a newer catalog than this build understands
            }
        }
    }

    func context(fresh: Bool = false, interactive: Bool = true) -> RuleContext {
        RuleContext(env: env, state: state, fresh: fresh, interactive: interactive)
    }

    public func rule(_ id: String) throws -> PQRule {
        guard let r = rules.first(where: { $0.spec.id == id }) else { throw PQError.unknownRule(id) }
        return r
    }

    public var sshRule: SSHKexRule? { rules.first { $0 is SSHKexRule } as? SSHKexRule }

    /// Runs every rule's detection concurrently; results keep catalog order.
    public func audit(only ids: [String]? = nil, fresh: Bool = false, interactive: Bool = true) -> [CheckResult] {
        let selected = rules.filter { ids == nil || ids!.contains($0.spec.id) }
        let ctx = context(fresh: fresh, interactive: interactive)
        let out = UnsafeMutableBufferPointer<CheckResult?>.allocate(capacity: selected.count)
        out.initialize(repeating: nil)
        defer { out.deallocate() }
        DispatchQueue.concurrentPerform(iterations: selected.count) { i in
            out[i] = selected[i].detect(ctx)
        }
        return out.compactMap { $0 }
    }

    public func plan(_ id: String) throws -> FixPlan {
        try rule(id).plan(context())
    }

    /// Hosts for live SSH checks: the well-known git hosts, plus the user's own aliases if asked.
    public func liveHosts(includeMine: Bool) -> [String] {
        var hosts = sshRule?.spec.verifyHosts ?? []
        if includeMine {
            let text = SafeFile.read(env.sshConfig).map { String(decoding: $0, as: UTF8.self) } ?? ""
            for alias in SSHInspector(env: env).aliases(configText: text) where alias != "*" && !hosts.contains(alias) {
                hosts.append(alias)
            }
        }
        return hosts
    }

    public func probe(_ hosts: [String]) -> [ProbeResult] {
        SSHInspector(env: env).probeAll(hosts, pqAlgorithms: sshRule?.pqSet ?? [])
    }

    /// Applies a reviewed plan. For the SSH rule with live hosts: probe before, write, probe after,
    /// and restore the backup if any host that connected before no longer does.
    func checkEditable(_ id: String) throws {
        if let allowed = env.editableRules, !allowed.contains(id) {
            throw PQError.notApplicable("Test mode only edits the copied SSH config. This fix is skipped.")
        }
    }

    public func apply(_ plan: FixPlan, liveHosts: [String] = []) throws -> ApplyReport {
        try checkEditable(plan.ruleId)
        if plan.ruleId == Self.hostRemovalId { return try applyHostRemoval(plan) }
        let rule = try rule(plan.ruleId)
        let isSSH = rule is SSHKexRule
        let before = isSSH && !liveHosts.isEmpty ? probe(liveHosts) : []

        let record = try rule.apply(plan, context())
        state.setRecord(record, for: rule.spec.id)
        state.setCached("applied-once|\(rule.spec.id)", "1")
        SafeFile.pruneBackups(in: env.backupDir, protecting: state.referencedBackups())
        var report = ApplyReport(ruleId: rule.spec.id, message: "Applied.", backupPath: record.backupPath, before: before)

        guard isSSH, !liveHosts.isEmpty else { return report }
        report.after = probe(liveHosts)
        let reachableBefore = Set(before.filter(\.reachedKex).map(\.host))
        report.regressions = report.after.filter { reachableBefore.contains($0.host) && !$0.reachedKex }.map(\.host)

        if !report.regressions.isEmpty {
            let hosts = report.regressions.joined(separator: ", ")
            do {
                let undo = try rule.undo(context())
                state.setRecord(nil, for: rule.spec.id)
                report.rolledBack = true
                report.message = "Rolled back: \(hosts) connected before the change but not after. \(undo.message)"
            } catch {
                // The change is still in place; say so instead of failing with only the undo error.
                report.message = "\(hosts) connected before the change but not after. Restoring the file failed: \(error.localizedDescription) The change is still applied. Backup: \(record.backupPath ?? "none")"
            }
        } else {
            let pq = report.after.filter(\.isPQ).count
            report.message = "Applied. \(pq) of \(report.after.count) hosts negotiated post-quantum key exchange."
        }
        return report
    }

    public func undo(_ id: String) throws -> UndoReport {
        try checkEditable(id)
        let rule = try rule(id)
        let report = try rule.undo(context())
        state.setRecord(nil, for: id)
        return report
    }

    // MARK: Removing SSH hosts the user no longer uses

    /// True once a fix has been applied by the app or the CLI, even if it was undone since.
    public func wasEverApplied(_ id: String) -> Bool {
        state.cached("applied-once|\(id)", maxAge: .greatestFiniteMagnitude) != nil
    }

    public static let hostRemovalId = "ssh-host-removal"

    public func planHostRemoval(_ aliases: [String]) throws -> FixPlan {
        try SafeFile.checkReplaceable(env.sshConfig)
        guard let data = SafeFile.read(env.sshConfig) else { throw PQError.notApplicable("~/.ssh/config doesn't exist.") }
        let text = try SafeFile.editableText(data, name: "~/.ssh/config")
        let removal = SSHConfigText.removeAliases(Set(aliases), from: text)
        if removal.unsafeLine != nil {
            throw PQError.notApplicable("That Host line uses quotes, backslashes or # in a name. Edit ~/.ssh/config by hand.")
        }
        guard !removal.removed.isEmpty else {
            throw PQError.notApplicable("\(aliases.joined(separator: ", ")) isn't a Host name in ~/.ssh/config.")
        }
        let target = (try? SafeFile.resolveTarget(env.sshConfig)) ?? env.sshConfig
        let names = removal.removed.joined(separator: ", ")
        var warnings = ["\"Could not resolve the host name\" often just means Tailscale or a VPN is off."]
        let removedIncludes = removal.preview.filter { $0.hasPrefix("- ") && SSHConfigText.directives(String($0.dropFirst(2))).first?.keyword == "include" }
        if !removedIncludes.isEmpty {
            warnings.append("Include lines inside this block are removed too: \(removedIncludes.map { $0.dropFirst(2).trimmingCharacters(in: .whitespaces) }.joined(separator: ", ")).")
        }
        return FixPlan(
            ruleId: Self.hostRemovalId,
            title: "Remove \(names) from your SSH config",
            explanation: "Deletes these Host entries from ~/.ssh/config, so `ssh \(removal.removed[0])` stops working. Keys, known_hosts and the machines are not touched. A backup is kept. Restore it from Settings.",
            steps: [PlanStep(kind: .editFile, title: "Edit ~/.ssh/config", path: target.path, preview: removal.preview.joined(separator: "\n"))],
            warnings: warnings,
            requiresAdmin: false,
            payload: ["aliases": removal.removed.joined(separator: ","), "sourceSHA": SafeFile.sha256(data), "applyLabel": "Remove"]
        )
    }

    func applyHostRemoval(_ plan: FixPlan) throws -> ApplyReport {
        try env.ensureDirectories()
        guard let data = SafeFile.read(env.sshConfig), SafeFile.sha256(data) == plan.payload["sourceSHA"] else {
            throw PQError.fileChanged("~/.ssh/config")
        }
        let aliases = Set((plan.payload["aliases"] ?? "").split(separator: ",").map(String.init))
        let removal = SSHConfigText.removeAliases(aliases, from: try SafeFile.editableText(data, name: "~/.ssh/config"))
        guard removal.unsafeLine == nil, !removal.removed.isEmpty else {
            throw PQError.notApplicable("That Host line can't be changed safely. Edit ~/.ssh/config by hand.")
        }
        let inspector = SSHInspector(env: env)
        // Every other host must resolve exactly as before (removing a block can also drop an Include
        // or a Match final that other hosts relied on).
        let others = inspector.aliases(configText: String(decoding: data, as: UTF8.self)).filter { !removal.removed.contains($0) }
        let before = Dictionary(uniqueKeysWithValues: others.map { ($0, inspector.effective(host: $0)) })
        let outcome = try SafeFile.replace(env.sshConfig, with: Data(removal.text.utf8), expectedSHA256: SafeFile.sha256(data),
                                           backupDir: env.backupDir, backupLabel: "ssh-config") { candidate in
            let eff = inspector.effective(host: "*", config: candidate)
            guard eff.ok else { throw PQError.validationFailed(eff.error) }
            let changed = others.filter { host in
                guard let old = before[host], old.ok else { return false }
                let new = inspector.effective(host: host, config: candidate)
                return !new.ok || new.values != old.values
            }
            guard changed.isEmpty else {
                throw PQError.validationFailed("Removing it would also change the settings of \(changed.joined(separator: ", ")).")
            }
        }
        var record = AppliedRecord(ruleId: Self.hostRemovalId, appliedAt: Date(), targetPath: outcome.target.path,
                                   backupPath: outcome.backup?.path, originalExisted: true,
                                   originalSHA256: outcome.originalSHA256, writtenSHA256: outcome.writtenSHA256 ?? "",
                                   extra: ["aliases": removal.removed.joined(separator: ",")])
        // An earlier removal is still undoable: keep its backup so Restore brings back every host.
        if let earlier = state.record(Self.hostRemovalId), earlier.writtenSHA256 == SafeFile.sha256(data) {
            record.backupPath = earlier.backupPath
            record.originalSHA256 = earlier.originalSHA256
            record.extra["aliases"] = ((earlier.extra["aliases"] ?? "").split(separator: ",").map(String.init) + removal.removed)
                .joined(separator: ",")
        }
        state.setRecord(record, for: Self.hostRemovalId)
        SafeFile.pruneBackups(in: env.backupDir, protecting: state.referencedBackups())
        return ApplyReport(ruleId: Self.hostRemovalId, message: "Removed \(removal.removed.joined(separator: ", ")) from ~/.ssh/config.",
                           backupPath: outcome.backup?.path)
    }

    /// Puts the pre-removal file back, but only if nothing changed since; otherwise points to the backup.
    public func undoHostRemoval() throws -> UndoReport {
        guard let record = state.record(Self.hostRemovalId) else { throw PQError.notApplied("removed hosts") }
        try SafeFile.checkUndoPaths(record, env: env) { SafeFile.isSSHConfig($0, env: env) }
        let url = URL(fileURLWithPath: record.targetPath)
        let current = FileManager.default.contents(atPath: url.path).map(SafeFile.sha256)
        guard current == record.writtenSHA256, let backup = record.backupPath, let original = FileManager.default.contents(atPath: backup) else {
            throw PQError.notApplicable("~/.ssh/config changed after the hosts were removed. Quantum Guard didn't overwrite it. Backup: \(record.backupPath ?? "?").")
        }
        _ = try SafeFile.replace(url, with: original, expectedSHA256: current, backupDir: nil, backupLabel: "ssh-config")
        state.setRecord(nil, for: Self.hostRemovalId)
        return UndoReport(ruleId: Self.hostRemovalId, mode: .restoredBackup,
                          message: "Restored \(record.extra["aliases"] ?? "the removed hosts") in ~/.ssh/config.", byteIdentical: true)
    }

    public var removedHosts: String? { state.record(Self.hostRemovalId)?.extra["aliases"] }
}
