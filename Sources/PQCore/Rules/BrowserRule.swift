import Foundation

/// Report only: which installed browsers offer post-quantum key exchange, from their versions and
/// the settings or policies that can turn it off. Quantum Guard doesn't edit browser files.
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
        throw PQError.notApplicable("Quantum Guard only reports on browsers. Update the browser or change the named setting.")
    }

    public func apply(_ plan: FixPlan, _ ctx: RuleContext) throws -> AppliedRecord {
        throw PQError.notApplicable("Quantum Guard only reports on browsers.")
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
        /// The bundle version is the Chromium version (Chrome, Edge, Brave). Others carry their own,
        /// and the Chromium version is read from the bundled framework instead.
        var versionIsChromium: Bool
    }

    static let chromiumApps = [
        ChromiumApp(name: "Google Chrome", bundle: "Google Chrome.app", policyDomain: "com.google.Chrome", versionIsChromium: true),
        ChromiumApp(name: "Google Chrome Beta", bundle: "Google Chrome Beta.app", policyDomain: "com.google.Chrome.beta", versionIsChromium: true),
        ChromiumApp(name: "Google Chrome Dev", bundle: "Google Chrome Dev.app", policyDomain: "com.google.Chrome.dev", versionIsChromium: true),
        ChromiumApp(name: "Google Chrome Canary", bundle: "Google Chrome Canary.app", policyDomain: "com.google.Chrome.canary", versionIsChromium: true),
        ChromiumApp(name: "Chromium", bundle: "Chromium.app", policyDomain: "org.chromium.Chromium", versionIsChromium: true),
        ChromiumApp(name: "Microsoft Edge", bundle: "Microsoft Edge.app", policyDomain: "com.microsoft.Edge", versionIsChromium: true),
        ChromiumApp(name: "Microsoft Edge Beta", bundle: "Microsoft Edge Beta.app", policyDomain: "com.microsoft.Edge.Beta", versionIsChromium: true),
        ChromiumApp(name: "Microsoft Edge Dev", bundle: "Microsoft Edge Dev.app", policyDomain: "com.microsoft.Edge.Dev", versionIsChromium: true),
        ChromiumApp(name: "Microsoft Edge Canary", bundle: "Microsoft Edge Canary.app", policyDomain: "com.microsoft.Edge.Canary", versionIsChromium: true),
        ChromiumApp(name: "Brave", bundle: "Brave Browser.app", policyDomain: "com.brave.Browser", versionIsChromium: true),
        ChromiumApp(name: "Brave Beta", bundle: "Brave Browser Beta.app", policyDomain: "com.brave.Browser.beta", versionIsChromium: true),
        ChromiumApp(name: "Brave Nightly", bundle: "Brave Browser Nightly.app", policyDomain: "com.brave.Browser.nightly", versionIsChromium: true),
        ChromiumApp(name: "Arc", bundle: "Arc.app", policyDomain: nil, versionIsChromium: false),
        ChromiumApp(name: "Vivaldi", bundle: "Vivaldi.app", policyDomain: nil, versionIsChromium: false),
        ChromiumApp(name: "Dia", bundle: "Dia.app", policyDomain: nil, versionIsChromium: false),
        ChromiumApp(name: "Comet", bundle: "Comet.app", policyDomain: nil, versionIsChromium: false),
        ChromiumApp(name: "Helium", bundle: "Helium.app", policyDomain: nil, versionIsChromium: false),
    ]

    /// Installed browsers whose post-quantum support Quantum Guard can't read from the bundle.
    static let uncheckedApps = [("Opera", "Opera.app"), ("DuckDuckGo", "DuckDuckGo.app"), ("Orion", "Orion.app"),
                                ("Zen", "Zen.app"), ("LibreWolf", "LibreWolf.app"), ("Floorp", "Floorp.app"), ("Waterfox", "Waterfox.app")]

    /// Firefox builds that share Firefox's version scheme, prefs and profile folder.
    static let firefoxBundles = ["Firefox.app", "Firefox Developer Edition.app", "Firefox Nightly.app"]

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
            return BrowserFinding(name: name, status: .info,
                                  lines: ["\(label): not checked (Chromium version unknown)."],
                                  advice: nil)
        }
        if m >= 124 && m < pqMajor {
            return BrowserFinding(name: name, status: .warning,
                                  lines: ["\(label): offers pre-standard X25519Kyber768. Chromium \(pqMajor)+ uses the standard X25519MLKEM768."],
                                  advice: "Update \(name).")
        }
        if m < pqMajor {
            return BrowserFinding(name: name, status: .notPQ,
                                  lines: ["\(label): classical TLS. Chromium \(pqMajor)+ has post-quantum key exchange on by default."],
                                  advice: "Update \(name).")
        }
        if let policy, !policy.enabled {
            if m >= policyRemoved {
                return BrowserFinding(name: name, status: .pq,
                                      lines: ["\(label): offers X25519MLKEM768. \(chromiumPolicyKey) is false, but version \(policyRemoved)+ ignores it."],
                                      advice: nil)
            }
            let advice: String
            if policy.managed {
                advice = "\(name): a configuration profile sets \(chromiumPolicyKey) to false. Ask your admin or IT department."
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
                                  lines: ["\(label): classical TLS. Firefox \(pqMajor)+ has post-quantum key exchange on by default."],
                                  advice: "Update Firefox.")
        }

        var status = CheckStatus.pq
        var lines: [String] = []
        var advice: [String] = []
        for pref in firefoxPrefs {
            if policy[pref.key] == false {
                status = max(status, pref.status)
                lines.append("\(label): post-quantum \(pref.what) is off. policies.json sets \(pref.key) to false.")
                advice.append("Firefox: \(pref.key) is set by policies.json in the app bundle. Ask your admin or IT department.")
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
            r.details = ["Looked for Chromium-based browsers and Firefox in /Applications and ~/Applications."]
            return r
        }
        r.status = findings.map(\.status).max() ?? .unknown
        r.details = findings.flatMap(\.lines)
        let names = { (s: CheckStatus) in findings.filter { $0.status == s }.map(\.name).joined(separator: ", ") }
        switch r.status {
        case .pq, .info:
            let checked = findings.filter { $0.status == .pq }
            if checked.isEmpty {
                r.summary = "Couldn't check \(names(.info))"
            } else {
                r.summary = checked.count == 1 ? "\(checked[0].name) offers post-quantum TLS" : "All \(checked.count) checked browsers offer post-quantum TLS"
                if checked.count < findings.count { r.summary += ". Not checked: \(names(.info))" }
            }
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
    static func managedFirefoxPolicy(env: PQEnvironment) -> [String: Bool] {
        for url in Prefs.managedPlistURLs(domain: "org.mozilla.firefox", env: env) {
            guard let dict = Prefs.plistDictionary(at: url), let prefs = dict["Preferences"] as? [String: Any] else { continue }
            var out: [String: Bool] = [:]
            for (key, raw) in prefs {
                let value = (raw as? [String: Any])?["Value"] ?? raw
                if let b = Prefs.bool(fromPlist: value) { out[key] = b }
            }
            return out
        }
        return [:]
    }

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

    /// `Path=` entries of profiles.ini sections, with whether each is relative to the Firefox folder.
    public static func parseProfilesINI(_ text: String) -> [(path: String, relative: Bool)] {
        var out: [(String, Bool)] = []
        var path: String?
        var relative = true
        func flush() { if let p = path, !p.isEmpty { out.append((p, relative)) }; path = nil; relative = true }
        for raw in text.lineList {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("[") { flush(); continue }
            if line.hasPrefix("Path=") { path = String(line.dropFirst(5)) }
            if line.hasPrefix("IsRelative=") { relative = line.dropFirst(11) != "0" }
        }
        flush()
        return out
    }

    // MARK: Reading the machine

    /// In /Applications or ~/Applications, or one folder down (for example /Applications/Browsers).
    static func findApp(_ bundle: String, env: PQEnvironment) -> URL? {
        let fm = FileManager.default
        for root in [env.systemPath("/Applications"), env.home.appendingPathComponent("Applications")] {
            var candidates = [root.appendingPathComponent(bundle)]
            for sub in ((try? fm.contentsOfDirectory(atPath: root.path)) ?? []).sorted() where !sub.hasSuffix(".app") && !sub.hasPrefix(".") {
                candidates.append(root.appendingPathComponent(sub).appendingPathComponent(bundle))
            }
            if let hit = candidates.first(where: { fm.fileExists(atPath: $0.appendingPathComponent("Contents/Info.plist").path) }) { return hit }
        }
        return nil
    }

    /// The Chromium version of the framework inside the bundle (four-part, major 50 or above).
    static func frameworkChromiumMajor(_ app: URL) -> Int? {
        let fm = FileManager.default
        let frameworks = app.appendingPathComponent("Contents/Frameworks")
        for fw in ((try? fm.contentsOfDirectory(atPath: frameworks.path)) ?? []) where fw.hasSuffix(".framework") {
            let versions = ((try? fm.contentsOfDirectory(atPath: frameworks.appendingPathComponent(fw).appendingPathComponent("Versions").path)) ?? [])
            let majors = versions.filter { $0.split(separator: ".").count == 4 }.compactMap(chromiumMajor(fromBundleVersion:))
            if let m = majors.max() { return m }
        }
        return nil
    }

    static func bundleVersion(_ app: URL) -> String? {
        Prefs.plistDictionary(at: app.appendingPathComponent("Contents/Info.plist"))?["CFBundleShortVersionString"] as? String
    }

    static func chromiumPolicy(domain: String, env: PQEnvironment, userPolicy: (String) -> Bool?) -> ChromiumPolicy? {
        if let managed = Prefs.managedBool(domain: domain, key: chromiumPolicyKey, env: env) {
            return ChromiumPolicy(enabled: managed, managed: true)
        }
        if let user = userPolicy(domain) { return ChromiumPolicy(enabled: user, managed: false) }
        // Mac-wide preferences (an admin's file), which Chrome also reads.
        let macWide = env.systemPath("/Library/Preferences").appendingPathComponent("\(domain).plist")
        return Prefs.bool(fromPlist: Prefs.plistDictionary(at: macWide)?[chromiumPolicyKey]).map { ChromiumPolicy(enabled: $0, managed: true) }
    }

    /// Every profile folder: the ones under Profiles/ plus any profiles.ini points elsewhere.
    static func firefoxProfiles(env: PQEnvironment) -> [FirefoxProfile] {
        let root = env.home.appendingPathComponent("Library/Application Support/Firefox")
        let dir = root.appendingPathComponent("Profiles")
        var folders = ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).sorted().map { dir.appendingPathComponent($0) }
        if let ini = FileManager.default.contents(atPath: root.appendingPathComponent("profiles.ini").path) {
            for path in parseProfilesINI(String(decoding: ini, as: UTF8.self)) {
                let url = path.relative ? root.appendingPathComponent(path.path) : URL(fileURLWithPath: path.path)
                if !folders.contains(where: { $0.standardizedFileURL == url.standardizedFileURL }) { folders.append(url) }
            }
        }
        return folders.compactMap { profile in
            let name = profile.lastPathComponent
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
            let major = app.versionIsChromium ? version.flatMap(chromiumMajor(fromBundleVersion:)) : frameworkChromiumMajor(url)
            let policy = app.policyDomain.flatMap { chromiumPolicy(domain: $0, env: env, userPolicy: userPolicy) }
            findings.append(chromium(name: app.name, version: version, chromiumMajor: major, policy: policy,
                                     policyDomain: app.policyDomain, spec: spec))
        }
        for bundle in firefoxBundles {
            guard let url = findApp(bundle, env: env) else { continue }
            let policiesFile = url.appendingPathComponent("Contents/Resources/distribution/policies.json")
            var policy = FileManager.default.contents(atPath: policiesFile.path).map(parsePoliciesJSON) ?? [:]
            // A configuration profile can set the same Preferences policy.
            for (k, v) in managedFirefoxPolicy(env: env) { policy[k] = v }
            var finding = firefox(version: bundleVersion(url), profiles: firefoxProfiles(env: env), policy: policy, spec: spec)
            if bundle != "Firefox.app" {
                let name = String(bundle.dropLast(4))
                finding.name = name
                finding.lines = finding.lines.map { $0.replacingOccurrences(of: "Firefox ", with: "\(name) ", options: .anchored) }
            }
            findings.append(finding)
        }
        for (name, bundle) in uncheckedApps where findApp(bundle, env: env) != nil {
            findings.append(BrowserFinding(name: name, status: .info, lines: ["\(name): not checked."], advice: nil))
        }
        return findings
    }
}
