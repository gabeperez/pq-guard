import Foundation

/// Apple's TLS stack (URLSession, Network.framework, Safari) offers X25519MLKEM768 by default
/// since macOS 26. `AllowPQTLSFallback` in `com.apple.network.tls` is a temporary compatibility
/// switch that turns that off. The user-level value can be removed; system and profile values are
/// reported only.
public final class AppleTLSRule: PQRule, @unchecked Sendable {
    public let spec: RuleSpec
    public init(spec: RuleSpec) { self.spec = spec }

    var domain: String { spec.defaultsDomain ?? "com.apple.network.tls" }
    var key: String { spec.defaultsKey ?? "AllowPQTLSFallback" }
    var minOS: Int { spec.minOSMajor ?? 26 }

    /// Everything detection looks at, gathered first so the decision is a pure function.
    public struct Observed: Sendable {
        public var osMajor: Int
        public var user: DefaultsValue?
        public var system: Bool?
        public var managed: Bool?
        public var hasRecord: Bool

        public init(osMajor: Int, user: DefaultsValue?, system: Bool?, managed: Bool?, hasRecord: Bool = false) {
            self.osMajor = osMajor
            self.user = user
            self.system = system
            self.managed = managed
            self.hasRecord = hasRecord
        }
    }

    func observe(_ ctx: RuleContext) -> Observed {
        let systemPlist = ctx.env.systemPath("/Library/Preferences/\(domain).plist")
        return Observed(
            osMajor: ctx.env.macOSMajor,
            user: Prefs.readUser(domain: domain, key: key),
            system: Prefs.bool(fromPlist: Prefs.plistDictionary(at: systemPlist)?[key]),
            managed: Prefs.managedBool(domain: domain, key: key, env: ctx.env),
            hasRecord: ctx.state.record(spec.id) != nil
        )
    }

    /// Precedence follows macOS: a profile's forced value wins, then the user's, then the machine-wide one.
    public static func decide(_ o: Observed, spec: RuleSpec) -> CheckResult {
        let domain = spec.defaultsDomain ?? "com.apple.network.tls"
        let key = spec.defaultsKey ?? "AllowPQTLSFallback"
        let minOS = spec.minOSMajor ?? 26
        var r = CheckResult(id: spec.id, title: spec.title, group: spec.group, status: .pq, summary: "")
        r.canUndo = o.hasRecord
        let userOn = o.user?.asBool == true

        guard o.osMajor >= minOS else {
            r.status = .notPQ
            r.summary = "macOS \(o.osMajor) doesn't offer post-quantum TLS"
            r.details = ["Apple's TLS stack offers X25519MLKEM768 starting with macOS \(minOS)."]
            r.fixNote = "Update macOS to version \(minOS) or later."
            return r
        }

        if let managed = o.managed {
            if managed {
                r.status = .warning
                r.summary = "A configuration profile allows fallback to classical TLS"
                r.details = ["\(key) is set to true by a profile in /Library/Managed Preferences."]
                r.fixNote = "Your admin or IT department sets this with a profile. Ask them to remove \(key)."
            } else {
                r.summary = "Offers X25519MLKEM768 by default"
                r.details = ["A configuration profile sets \(key) to false, which keeps post-quantum TLS on."]
            }
            return r
        }

        if userOn {
            r.status = .warning
            r.summary = "\(key) is on, so Apple apps can fall back to classical TLS"
            r.details = ["Set at user level: defaults read \(domain) \(key) returns \(o.user?.raw ?? "1")."]
            if o.system == true {
                r.details.append("Also set for every user in /Library/Preferences/\(domain).plist.")
                r.fixNote = "The machine-wide setting would still apply. An admin can run: sudo defaults delete /Library/Preferences/\(domain) \(key)"
            } else {
                r.fix = .available
            }
            return r
        }

        if o.user == nil, o.system == true {
            r.status = .warning
            r.summary = "\(key) is on for every user, so Apple apps can fall back to classical TLS"
            r.details = ["Set in /Library/Preferences/\(domain).plist."]
            r.fixNote = "Machine-wide setting. An admin can run: sudo defaults delete /Library/Preferences/\(domain) \(key)"
            return r
        }

        r.summary = "Offers X25519MLKEM768 by default"
        if let user = o.user, user.asBool == nil {
            r.details = ["\(key) has an unexpected value (\(user.raw)). Quantum Guard treats it as not set."]
        } else {
            r.details = ["\(key) is not turned on."]
        }
        return r
    }

    public func detect(_ ctx: RuleContext) -> CheckResult {
        Self.decide(observe(ctx), spec: spec)
    }

    public func plan(_ ctx: RuleContext) throws -> FixPlan {
        let o = observe(ctx)
        let check = Self.decide(o, spec: spec)
        guard check.fix == .available, let user = o.user else {
            throw PQError.notApplicable(check.fixNote ?? "\(key) isn't on at user level. Nothing to change.")
        }
        return FixPlan(
            ruleId: spec.id,
            title: "Turn post-quantum TLS back on for Apple apps",
            explanation: "Removes \(key) from your user preferences, so Apple's TLS offers X25519MLKEM768 again. Only your user account changes. Undo writes the old value back.",
            steps: [PlanStep(
                kind: .command,
                title: "Remove \(key) from \(domain)",
                path: nil,
                preview: "$ \(Prefs.defaultsTool) delete \(domain) \(key)\n- \(key) = \(user.raw) (\(user.type))"
            )],
            warnings: [
                "Running apps may keep the old setting until reopened.",
                "It may have been turned on for a server that fails. If something stops connecting, Undo restores it.",
            ],
            requiresAdmin: false,
            payload: ["previousType": user.type, "previousRaw": user.raw]
        )
    }

    public func apply(_ plan: FixPlan, _ ctx: RuleContext) throws -> AppliedRecord {
        guard let type = plan.payload["previousType"], let raw = plan.payload["previousRaw"] else {
            throw PQError.io("Plan is incomplete.")
        }
        guard Prefs.readUser(domain: domain, key: key) == DefaultsValue(type: type, raw: raw) else {
            throw PQError.fileChanged("The \(key) setting")
        }
        let r = Shell.run(Prefs.defaultsTool, ["delete", domain, key], timeout: 10)
        guard r.ok, Prefs.readUser(domain: domain, key: key) == nil else {
            throw PQError.commandFailed("defaults delete failed: \(r.stderr.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        return AppliedRecord(
            ruleId: spec.id, appliedAt: Date(),
            targetPath: ctx.env.home.appendingPathComponent("Library/Preferences/\(domain).plist").path,
            backupPath: nil, originalExisted: true, originalSHA256: nil, writtenSHA256: "",
            extra: ["domain": domain, "key": key, "previousType": type, "previousRaw": raw]
        )
    }

    public func undo(_ ctx: RuleContext) throws -> UndoReport {
        guard let record = ctx.state.record(spec.id) else { throw PQError.notApplied(spec.title) }
        let domain = self.domain, key = self.key  // never names taken from the state file
        guard let type = record.extra["previousType"], let raw = record.extra["previousRaw"] else {
            throw PQError.io("The record for this change is incomplete. Quantum Guard can't restore the old value.")
        }
        let previous = DefaultsValue(type: type, raw: raw)
        if let current = Prefs.readUser(domain: domain, key: key) {
            let message = current == previous
                ? "\(key) is already back to its old value."
                : "\(key) was set again after the fix (now \(current.raw)). Quantum Guard left it alone."
            return UndoReport(ruleId: spec.id, mode: .nothingToUndo, message: message, byteIdentical: nil)
        }
        guard let flag = previous.writeFlag else {
            throw PQError.notApplicable("The old value had type \(type), which Quantum Guard can't write back. It was: \(raw)")
        }
        // defaults prints booleans as 1/0; write them back in the form defaults accepts.
        let value = type == "boolean" ? ((previous.asBool ?? true) ? "true" : "false") : raw
        let r = Shell.run(Prefs.defaultsTool, ["write", domain, key, flag, value], timeout: 10)
        guard r.ok else { throw PQError.commandFailed("defaults write failed: \(r.stderr.trimmingCharacters(in: .whitespacesAndNewlines))") }
        let restored = Prefs.readUser(domain: domain, key: key) == previous
        return UndoReport(ruleId: spec.id, mode: .restoredBackup,
                          message: restored ? "Set \(key) back to \(raw)." : "Wrote \(key) back, but reading it again gave a different value.",
                          byteIdentical: restored)
    }
}
