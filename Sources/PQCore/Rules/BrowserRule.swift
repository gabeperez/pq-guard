import Foundation

/// Report only: which installed browsers offer post-quantum key exchange, from their versions and
/// the settings or policies that can turn it off. PQ Guard doesn't edit browser files.
public final class BrowserRule: PQRule, @unchecked Sendable {
    public let spec: RuleSpec
    public init(spec: RuleSpec) { self.spec = spec }

    public func detect(_ ctx: RuleContext) -> CheckResult {
        let findings = BrowserChecks.scan(env: ctx.env, spec: spec) { domain in
            Prefs.readUser(domain: domain, key: BrowserChecks.chromiumPolicyKey)?.asBool
        }
        return BrowserChecks.summarize(findings, spec: spec)
    }

    public func plan(_ ctx: RuleContext) throws -> FixPlan {
        throw PQError.notApplicable("PQ Guard only reports on browsers. Update the browser, or change the setting it names.")
    }

    public func apply(_ plan: FixPlan, _ ctx: RuleContext) throws -> AppliedRecord {
        throw PQError.notApplicable("PQ Guard only reports on browsers.")
    }

    public func undo(_ ctx: RuleContext) throws -> UndoReport {
        throw PQError.notApplied(spec.title)
    }
}

/// One installed browser's result: a status, one line for the details list, and what to do about it.
public struct BrowserFinding: Sendable, Equatable {
    public var name: String
    public var status: CheckStatus
    public var lines: [String]
    public var advice: String?
}

/// A Chromium `PostQuantumKeyAgreementEnabled` value and where it came from.
public struct ChromiumPolicy: Sendable, Equatable {
    public var enabled: Bool
    /// Forced by a configuration profile, as opposed to the user's own preferences.
    public var managed: Bool
}

public struct FirefoxProfile: Sendable {
    public var name: String
    public var prefsJS: [String: String]
    public var userJS: [String: String]

    public init(name: String, prefsJS: [String: String], userJS: [String: String]) {
        self.name = name
        self.prefsJS = prefsJS
        self.userJS = userJS
    }
}

public enum BrowserChecks {
    public static let chromiumPolicyKey = "PostQuantumKeyAgreementEnabled"

    struct ChromiumApp {
        var name: String
        var bundle: String
        var policyDomain: String?
        /// The bundle version is the Chromium version (Chrome, Edge, Brave). Arc's is its own.
        var versionIsChromium: Bool
    }

    static let chromiumApps = [
        ChromiumApp(name: "Google Chrome", bundle: "Google Chrome.app", policyDomain: "com.google.Chrome", versionIsChromium: true),
        ChromiumApp(name: "Microsoft Edge", bundle: "Microsoft Edge.app", policyDomain: "com.microsoft.Edge", versionIsChromium: true),
        ChromiumApp(name: "Brave", bundle: "Brave Browser.app", policyDomain: "com.brave.Browser", versionIsChromium: true),
        ChromiumApp(name: "Arc", bundle: "Arc.app", policyDomain: nil, versionIsChromium: false),
    ]

    /// Firefox prefs that turn ML-KEM off, and what each one covers.
    static let firefoxPrefs: [(key: String, what: String, status: CheckStatus)] = [
        ("security.tls.enable_kyber", "TLS", .notPQ),
        ("network.http.http3.enable_kyber", "HTTP/3", .warning),
        ("media.webrtc.enable_pq_hybrid_kex", "WebRTC", .warning),
    ]

    // MARK: Pure decisions

    /// The leading number of a dotted version.
    public static func major(_ version: String) -> Int? {
        version.split(separator: ".").first.flatMap { Int($0.trimmingCharacters(in: .whitespaces)) }
    }

    /// The Chromium major version from a bundle version. Chromium majors are far above 50, so a
    /// small leading number (such as Brave's own 1.x scheme) means the Chromium version is unknown.
    public static func chromiumMajor(fromBundleVersion version: String) -> Int? {
        guard let m = major(version), m >= 50 else { return nil }
        return m
    }

    public static func chromium(name: String, version: String?, chromiumMajor: Int?, policy: ChromiumPolicy?,
                                policyDomain: String?, spec: RuleSpec) -> BrowserFinding {
        let pqMajor = spec.chromiumPQMajor ?? 131
        let policyRemoved = spec.chromiumPolicyRemovedMajor ?? 147
        let label = version.map { "\(name) \($0)" } ?? name

        guard let m = chromiumMajor else {
            return BrowserFinding(name: name, status: .unknown,
                                  lines: ["\(label): Chromium version unknown, so PQ Guard can't tell whether it offers post-quantum TLS."],
                                  advice: nil)
        }
        if m >= 124 && m < pqMajor {
            return BrowserFinding(name: name, status: .warning,
                                  lines: ["\(label): offers X25519Kyber768, the pre-standard post-quantum hybrid. Chromium \(pqMajor) and later use the standard X25519MLKEM768."],
                                  advice: "Update \(name).")
        }
        if m < pqMajor {
            return BrowserFinding(name: name, status: .notPQ,
                                  lines: ["\(label): classical TLS. Post-quantum key exchange is on by default from Chromium \(pqMajor)."],
                                  advice: "Update \(name).")
        }
        if let policy, !policy.enabled {
            if m >= policyRemoved {
                return BrowserFinding(name: name, status: .pq,
                                      lines: ["\(label): offers X25519MLKEM768. \(chromiumPolicyKey) is set to false, but version \(policyRemoved) and later ignore it."],
                                      advice: nil)
            }
            let advice: String
            if policy.managed {
                advice = "\(name): a configuration profile sets \(chromiumPolicyKey) to false. Your admin or IT department controls it."
            } else {
                advice = "\(name): \(chromiumPolicyKey) is false in your preferences. Remove it with: defaults delete \(policyDomain ?? "<domain>") \(chromiumPolicyKey)"
            }
            return BrowserFinding(name: name, status: .notPQ,
                                  lines: ["\(label): post-quantum key exchange is turned off by the \(chromiumPolicyKey) policy\(policy.managed ? " (set by a profile)" : "")."],
                                  advice: advice)
        }
        return BrowserFinding(name: name, status: .pq, lines: ["\(label): offers X25519MLKEM768."], advice: nil)
    }

    public static func firefox(version: String?, profiles: [FirefoxProfile], policy: [String: Bool], spec: RuleSpec) -> BrowserFinding {
        let pqMajor = spec.firefoxPQMajor ?? 132
        let label = version.map { "Firefox \($0)" } ?? "Firefox"
        guard let m = version.flatMap(major) else {
            return BrowserFinding(name: "Firefox", status: .unknown, lines: ["\(label): version unknown."], advice: nil)
        }
        if m < pqMajor {
            return BrowserFinding(name: "Firefox", status: .notPQ,
                                  lines: ["\(label): classical TLS. Post-quantum key exchange is on by default from Firefox \(pqMajor)."],
                                  advice: "Update Firefox.")
        }

        var status = CheckStatus.pq
        var lines: [String] = []
        var advice: [String] = []
        for pref in firefoxPrefs {
            if policy[pref.key] == false {
                status = max(status, pref.status)
                lines.append("\(label): post-quantum \(pref.what) is off. The Firefox policies.json sets \(pref.key) to false.")
                advice.append("Firefox: \(pref.key) is set by policies.json in the app bundle. Whoever installed it (your admin or IT department) controls it.")
                continue
            }
            for profile in profiles {
                // user.js is applied at every start, over what prefs.js saved.
                if let value = profile.userJS[pref.key], Prefs.bool(from: value) == false {
                    status = max(status, pref.status)
                    lines.append("\(label): post-quantum \(pref.what) is off in profile \(profile.name). user.js sets \(pref.key) to false.")
                    advice.append("Firefox: with Firefox closed, delete the \(pref.key) line from user.js in profile \(profile.name).")
                } else if profile.userJS[pref.key] == nil, let value = profile.prefsJS[pref.key], Prefs.bool(from: value) == false {
                    status = max(status, pref.status)
                    lines.append("\(label): post-quantum \(pref.what) is off in profile \(profile.name). \(pref.key) is false in about:config.")
                    advice.append("Firefox: open about:config in profile \(profile.name), search for \(pref.key), and reset it.")
                }
            }
        }
        if lines.isEmpty { lines = ["\(label): offers X25519MLKEM768."] }
        return BrowserFinding(name: "Firefox", status: status, lines: lines, advice: advice.isEmpty ? nil : advice.joined(separator: " "))
    }

    public static func summarize(_ findings: [BrowserFinding], spec: RuleSpec) -> CheckResult {
        var r = CheckResult(id: spec.id, title: spec.title, group: spec.group, status: .info, summary: "")
        guard !findings.isEmpty else {
            r.summary = "No supported browsers found"
            r.details = ["Looked for Chrome, Edge, Brave, Arc and Firefox in /Applications and ~/Applications."]
            return r
        }
        r.status = findings.map(\.status).max() ?? .unknown
        r.details = findings.flatMap(\.lines)
        let names = { (s: CheckStatus) in findings.filter { $0.status == s }.map(\.name).joined(separator: ", ") }
        switch r.status {
        case .pq, .info:
            r.summary = findings.count == 1 ? "\(findings[0].name) offers post-quantum TLS" : "All \(findings.count) browsers offer post-quantum TLS"
        case .unknown:
            r.summary = "Couldn't tell for \(names(.unknown))"
        case .warning:
            r.summary = "Partly quantum-secure: \(names(.warning))"
        case .notPQ:
            r.summary = "Not quantum-secure: \(names(.notPQ))"
        }
        let advice = findings.compactMap(\.advice)
        if !advice.isEmpty { r.fixNote = advice.joined(separator: " ") }
        return r
    }

    // MARK: Parsing

    /// `user_pref("key", value);` lines from prefs.js or user.js. Later lines win, like Firefox.
    public static func parsePrefsJS(_ text: String) -> [String: String] {
        var out: [String: String] = [:]
        let pattern = #"^\s*(?:user_pref|pref|lockPref|sticky_pref)\s*\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*(.*?)\s*\)\s*;"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return out }
        for line in text.lineList {
            let s = String(line)
            if s.trimmingCharacters(in: .whitespaces).hasPrefix("//") { continue }
            let range = NSRange(s.startIndex..., in: s)
            guard let m = regex.firstMatch(in: s, range: range),
                  let k = Range(m.range(at: 1), in: s), let v = Range(m.range(at: 2), in: s) else { continue }
            var value = String(s[v])
            if value.count >= 2, value.hasPrefix("\""), value.hasSuffix("\"") { value = String(value.dropFirst().dropLast()) }
            out[String(s[k])] = value
        }
        return out
    }

    /// Boolean prefs from a policies.json `Preferences` policy, in either the
    /// `"pref": false` form or the `"pref": {"Value": false, "Status": "locked"}` form.
    public static func parsePoliciesJSON(_ data: Data) -> [String: Bool] {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let policies = root["policies"] as? [String: Any],
              let prefs = policies["Preferences"] as? [String: Any] else { return [:] }
        var out: [String: Bool] = [:]
        for (key, raw) in prefs {
            let value = (raw as? [String: Any])?["Value"] ?? raw
            if let b = Prefs.bool(fromPlist: value) { out[key] = b }
        }
        return out
    }

    // MARK: Reading the machine

    static func findApp(_ bundle: String, env: PQEnvironment) -> URL? {
        let candidates = [env.systemPath("/Applications").appendingPathComponent(bundle),
                          env.home.appendingPathComponent("Applications").appendingPathComponent(bundle)]
        return candidates.first { FileManager.default.fileExists(atPath: $0.appendingPathComponent("Contents/Info.plist").path) }
    }

    static func bundleVersion(_ app: URL) -> String? {
        Prefs.plistDictionary(at: app.appendingPathComponent("Contents/Info.plist"))?["CFBundleShortVersionString"] as? String
    }

    static func chromiumPolicy(domain: String, env: PQEnvironment, userPolicy: (String) -> Bool?) -> ChromiumPolicy? {
        if let managed = Prefs.managedBool(domain: domain, key: chromiumPolicyKey, env: env) {
            return ChromiumPolicy(enabled: managed, managed: true)
        }
        return userPolicy(domain).map { ChromiumPolicy(enabled: $0, managed: false) }
    }

    static func firefoxProfiles(env: PQEnvironment) -> [FirefoxProfile] {
        let dir = env.home.appendingPathComponent("Library/Application Support/Firefox/Profiles")
        let names = ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).sorted()
        return names.compactMap { name in
            let profile = dir.appendingPathComponent(name)
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: profile.path, isDirectory: &isDir), isDir.boolValue else { return nil }
            let read = { (file: String) in
                FileManager.default.contents(atPath: profile.appendingPathComponent(file).path)
                    .map { parsePrefsJS(String(decoding: $0, as: UTF8.self)) } ?? [:]
            }
            return FirefoxProfile(name: name, prefsJS: read("prefs.js"), userJS: read("user.js"))
        }
    }

    /// Installed browsers only, in a fixed order. `userPolicy` reads the user-level policy value for
    /// a preference domain, so tests can supply it instead of reading this Mac's preferences.
    public static func scan(env: PQEnvironment, spec: RuleSpec, userPolicy: (String) -> Bool?) -> [BrowserFinding] {
        var findings: [BrowserFinding] = []
        for app in chromiumApps {
            guard let url = findApp(app.bundle, env: env) else { continue }
            let version = bundleVersion(url)
            let major = app.versionIsChromium ? version.flatMap(chromiumMajor(fromBundleVersion:)) : nil
            let policy = app.policyDomain.flatMap { chromiumPolicy(domain: $0, env: env, userPolicy: userPolicy) }
            findings.append(chromium(name: app.name, version: version, chromiumMajor: major, policy: policy,
                                     policyDomain: app.policyDomain, spec: spec))
        }
        if let url = findApp("Firefox.app", env: env) {
            let policiesFile = url.appendingPathComponent("Contents/Resources/distribution/policies.json")
            let policy = FileManager.default.contents(atPath: policiesFile.path).map(parsePoliciesJSON) ?? [:]
            findings.append(firefox(version: bundleVersion(url), profiles: firefoxProfiles(env: env), policy: policy, spec: spec))
        }
        return findings
    }
}
