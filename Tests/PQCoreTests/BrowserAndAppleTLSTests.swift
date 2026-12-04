import Foundation
import Testing
@testable import PQCore

private let catalog = RuleCatalog.bundled()
private var browserSpec: RuleSpec { catalog.spec("browsers")! }
private var appleSpec: RuleSpec { catalog.spec("apple-tls")! }

/// A fake home and system root in a temp folder, so nothing reads this Mac's real files.
struct FakeMac {
    let root: URL
    let env: PQEnvironment

    init() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("pqguard-mac-\(UUID().uuidString.prefix(8))")
        let home = root.appendingPathComponent("home")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        var env = PQEnvironment(home: home, sshConfig: home.appendingPathComponent(".ssh/config"),
                                stateDir: root.appendingPathComponent("state"))
        env.systemRoot = root.appendingPathComponent("sys")
        env.macOSMajor = 26  // the round-trip tests exercise the macOS 26+ path on any runner
        self.env = env
    }

    func write(_ url: URL, _ data: Data) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url)
    }

    func plist(_ url: URL, _ dict: [String: Any]) throws {
        try write(url, try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0))
    }

    func app(_ bundle: String, version: String, inHome: Bool = false) throws {
        let base = inHome ? env.home.appendingPathComponent("Applications") : env.systemPath("/Applications")
        try plist(base.appendingPathComponent(bundle).appendingPathComponent("Contents/Info.plist"),
                  ["CFBundleShortVersionString": version])
    }

    func firefoxProfile(_ name: String, prefs: String? = nil, user: String? = nil) throws {
        let dir = env.home.appendingPathComponent("Library/Application Support/Firefox/Profiles").appendingPathComponent(name)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let prefs { try write(dir.appendingPathComponent("prefs.js"), Data(prefs.utf8)) }
        if let user { try write(dir.appendingPathComponent("user.js"), Data(user.utf8)) }
    }
}

@Suite struct BrowserDecisionTests {
    @Test func chromiumMajorFromBundleVersion() {
        #expect(BrowserChecks.chromiumMajor(fromBundleVersion: "158.0.8127.108") == 158)
        #expect(BrowserChecks.chromiumMajor(fromBundleVersion: "131.1.73.89") == 131)
        // Brave's own 1.x numbering doesn't tell us the Chromium version.
        #expect(BrowserChecks.chromiumMajor(fromBundleVersion: "1.73.89") == nil)
        #expect(BrowserChecks.chromiumMajor(fromBundleVersion: "garbage") == nil)
    }

    @Test func chromiumThresholds() {
        let old = BrowserChecks.chromium(name: "Google Chrome", version: "123.0.1", chromiumMajor: 123, policy: nil, policyDomain: "com.google.Chrome", spec: browserSpec)
        #expect(old.status == .notPQ)
        #expect(old.advice == "Update Google Chrome.")
        // 124-130 offered the pre-standard X25519Kyber768 hybrid: partly post-quantum.
        let kyber = BrowserChecks.chromium(name: "Google Chrome", version: "130.0.1", chromiumMajor: 130, policy: nil, policyDomain: "com.google.Chrome", spec: browserSpec)
        #expect(kyber.status == .warning)
        let first = BrowserChecks.chromium(name: "Google Chrome", version: "131.0.1", chromiumMajor: 131, policy: nil, policyDomain: "com.google.Chrome", spec: browserSpec)
        #expect(first.status == .pq)
        let unknown = BrowserChecks.chromium(name: "Arc", version: "1.89.1", chromiumMajor: nil, policy: nil, policyDomain: nil, spec: browserSpec)
        #expect(unknown.status == .info)  // not checked: says so, without lowering the result
        #expect(unknown.lines[0].contains("not checked"))
    }

    @Test func chromiumPolicyCountsOnlyBeforeRemoval() {
        let managedOff = ChromiumPolicy(enabled: false, managed: true)
        let before = BrowserChecks.chromium(name: "Microsoft Edge", version: "140.0", chromiumMajor: 140, policy: managedOff, policyDomain: "com.microsoft.Edge", spec: browserSpec)
        #expect(before.status == .notPQ)
        #expect(before.advice?.contains("configuration profile") == true)
        let userOff = BrowserChecks.chromium(name: "Google Chrome", version: "140.0", chromiumMajor: 140, policy: ChromiumPolicy(enabled: false, managed: false), policyDomain: "com.google.Chrome", spec: browserSpec)
        #expect(userOff.advice?.contains("defaults delete com.google.Chrome PostQuantumKeyAgreementEnabled") == true)
        let after = BrowserChecks.chromium(name: "Microsoft Edge", version: "147.0", chromiumMajor: 147, policy: managedOff, policyDomain: "com.microsoft.Edge", spec: browserSpec)
        #expect(after.status == .pq)
        let on = BrowserChecks.chromium(name: "Google Chrome", version: "140.0", chromiumMajor: 140, policy: ChromiumPolicy(enabled: true, managed: true), policyDomain: "com.google.Chrome", spec: browserSpec)
        #expect(on.status == .pq)
    }

    @Test func prefsJSParsing() {
        let text = """
        // Mozilla User Preferences
        user_pref("security.tls.enable_kyber", false);
        user_pref("browser.startup.homepage", "https://example.com/a,b");
          user_pref( "network.http.http3.enable_kyber" , true ) ;
        // user_pref("media.webrtc.enable_pq_hybrid_kex", false);
        user_pref("security.tls.enable_kyber", true);
        """
        let prefs = BrowserChecks.parsePrefsJS(text)
        #expect(prefs["security.tls.enable_kyber"] == "true")  // later line wins
        #expect(prefs["network.http.http3.enable_kyber"] == "true")
        #expect(prefs["browser.startup.homepage"] == "https://example.com/a,b")
        #expect(prefs["media.webrtc.enable_pq_hybrid_kex"] == nil)  // commented out
    }

    @Test func policiesJSONBothForms() {
        let json = #"""
        {"policies": {"Preferences": {
          "security.tls.enable_kyber": {"Value": false, "Status": "locked"},
          "network.http.http3.enable_kyber": false,
          "browser.foo": "bar"
        }}}
        """#
        let p = BrowserChecks.parsePoliciesJSON(Data(json.utf8))
        #expect(p["security.tls.enable_kyber"] == false)
        #expect(p["network.http.http3.enable_kyber"] == false)
        #expect(p["browser.foo"] == nil)
        #expect(BrowserChecks.parsePoliciesJSON(Data("not json".utf8)).isEmpty)
    }

    @Test func firefoxDecisions() {
        #expect(BrowserChecks.firefox(version: "131.0", profiles: [], policy: [:], spec: browserSpec).status == .notPQ)
        #expect(BrowserChecks.firefox(version: "132.0", profiles: [], policy: [:], spec: browserSpec).status == .pq)
        #expect(BrowserChecks.firefox(version: nil, profiles: [], policy: [:], spec: browserSpec).status == .unknown)

        let tlsOff = FirefoxProfile(name: "a.default", prefsJS: ["security.tls.enable_kyber": "false"], userJS: [:])
        let f1 = BrowserChecks.firefox(version: "140.0", profiles: [tlsOff], policy: [:], spec: browserSpec)
        #expect(f1.status == .notPQ)
        #expect(f1.advice?.contains("about:config") == true)

        // user.js true overrides a prefs.js false.
        let overridden = FirefoxProfile(name: "b", prefsJS: ["security.tls.enable_kyber": "false"], userJS: ["security.tls.enable_kyber": "true"])
        #expect(BrowserChecks.firefox(version: "140.0", profiles: [overridden], policy: [:], spec: browserSpec).status == .pq)

        let userJSOff = FirefoxProfile(name: "c", prefsJS: [:], userJS: ["security.tls.enable_kyber": "false"])
        #expect(BrowserChecks.firefox(version: "140.0", profiles: [userJSOff], policy: [:], spec: browserSpec).advice?.contains("user.js") == true)

        let h3Off = FirefoxProfile(name: "d", prefsJS: ["network.http.http3.enable_kyber": "false"], userJS: [:])
        #expect(BrowserChecks.firefox(version: "140.0", profiles: [h3Off], policy: [:], spec: browserSpec).status == .warning)

        let byPolicy = BrowserChecks.firefox(version: "140.0", profiles: [], policy: ["security.tls.enable_kyber": false], spec: browserSpec)
        #expect(byPolicy.status == .notPQ)
        #expect(byPolicy.lines[0].contains("policies.json"))
    }

    @Test func summaryIsWorstAndEmptyIsInfo() {
        let empty = BrowserChecks.summarize([], spec: browserSpec)
        #expect(empty.status == .info)
        #expect(empty.summary == "No supported browsers found")
        let mixed = BrowserChecks.summarize([
            BrowserFinding(name: "Google Chrome", status: .pq, lines: ["a"], advice: nil),
            BrowserFinding(name: "Firefox", status: .notPQ, lines: ["b"], advice: "Update Firefox."),
            BrowserFinding(name: "Arc", status: .unknown, lines: ["c"], advice: nil),
        ], spec: browserSpec)
        #expect(mixed.status == .notPQ)
        #expect(mixed.summary == "Not quantum-secure: Firefox")
        #expect(mixed.details == ["a", "b", "c"])
        #expect(mixed.fixNote == "Update Firefox.")
        #expect(mixed.fix == .none)
    }

    @Test func scanReadsOnlyTheFakeMac() throws {
        let mac = try FakeMac()
        #expect(BrowserChecks.scan(env: mac.env, spec: browserSpec) { _ in nil }.isEmpty)

        try mac.app("Google Chrome.app", version: "140.0.1.2")
        try mac.app("Brave Browser.app", version: "120.1.70.1", inHome: true)
        try mac.app("Arc.app", version: "1.89.1")
        try mac.app("Firefox.app", version: "145.0")
        try mac.plist(mac.env.systemPath("/Library/Managed Preferences/com.google.Chrome.plist"),
                      ["PostQuantumKeyAgreementEnabled": false])
        try mac.firefoxProfile("x.default-release", prefs: #"user_pref("network.http.http3.enable_kyber", false);"#)
        try mac.write(mac.env.systemPath("/Applications/Firefox.app/Contents/Resources/distribution/policies.json"),
                      Data(#"{"policies":{}}"#.utf8))

        var asked: [String] = []
        let findings = BrowserChecks.scan(env: mac.env, spec: browserSpec) { domain in asked.append(domain); return nil }
        #expect(findings.map(\.name) == ["Google Chrome", "Brave", "Arc", "Firefox"])
        #expect(findings.map(\.status) == [.notPQ, .notPQ, .info, .warning])
        // The managed value for Chrome wins, so only Brave falls through to user preferences.
        #expect(asked == ["com.brave.Browser"])
    }

    @Test func policiesAndProfilesFromEveryPlace() throws {
        let mac = try FakeMac()
        try FileManager.default.createDirectory(at: mac.env.systemPath("/Applications/Browsers"), withIntermediateDirectories: true)
        try mac.app("Browsers/Firefox.app", version: "140.0")
        try mac.app("Google Chrome.app", version: "140.0.1.2")
        try mac.plist(mac.env.systemPath("/Library/Preferences/com.google.Chrome.plist"), ["PostQuantumKeyAgreementEnabled": false])
        // A profile outside Profiles/, listed only in profiles.ini.
        let elsewhere = mac.env.home.appendingPathComponent("ff-profile")
        try mac.write(elsewhere.appendingPathComponent("prefs.js"), Data(#"user_pref("security.tls.enable_kyber", false);"#.utf8))
        try mac.write(mac.env.home.appendingPathComponent("Library/Application Support/Firefox/profiles.ini"),
                      Data("[Profile0]\nName=work\nIsRelative=0\nPath=\(elsewhere.path)\n".utf8))
        let findings = BrowserChecks.scan(env: mac.env, spec: browserSpec) { _ in nil }
        #expect(findings.map(\.name) == ["Google Chrome", "Firefox"])
        #expect(findings.map(\.status) == [.notPQ, .notPQ])
        #expect(BrowserChecks.parseProfilesINI("[P]\nPath=Profiles/a\n[Q]\nIsRelative=0\nPath=/x\n").map(\.relative) == [true, false])
    }
}

@Suite struct AppleTLSDecisionTests {
    func decide(os: Int = 26, user: DefaultsValue? = nil, system: Bool? = nil, managed: Bool? = nil) -> CheckResult {
        AppleTLSRule.decide(.init(osMajor: os, user: user, system: system, managed: managed), spec: appleSpec)
    }
    let on = DefaultsValue(type: "boolean", raw: "1")
    let off = DefaultsValue(type: "boolean", raw: "0")

    @Test func defaultsOutputParsing() {
        #expect(Prefs.parseReadType("Type is boolean\n") == "boolean")
        #expect(Prefs.parseReadType("Domain x does not exist") == nil)
        #expect(Prefs.bool(from: "1\n") == true)
        #expect(Prefs.bool(from: "NO") == false)
        #expect(Prefs.bool(from: "maybe") == nil)
        #expect(on.writeFlag == "-bool")
        #expect(DefaultsValue(type: "dictionary", raw: "{}").writeFlag == nil)
    }

    @Test func notSetIsPQ() {
        let r = decide()
        #expect(r.status == .pq)
        #expect(r.fix == .none)
        #expect(decide(user: off).status == .pq)
    }

    @Test func olderMacOSIsClassical() {
        let r = decide(os: 15)
        #expect(r.status == .notPQ)
        #expect(r.fix == .none)
        #expect(r.fixNote?.contains("Update macOS") == true)
    }

    @Test func userLevelOnOffersFix() {
        let r = decide(user: on)
        #expect(r.status == .warning)
        #expect(r.fix == .available)
    }

    @Test func managedAndSystemAreReportOnly() {
        let managed = decide(user: on, managed: true)
        #expect(managed.status == .warning)
        #expect(managed.fix == .none)
        #expect(managed.fixNote?.contains("admin or IT") == true)
        // A profile forcing it off wins over the user's value.
        #expect(decide(user: on, managed: false).status == .pq)

        let system = decide(system: true)
        #expect(system.status == .warning)
        #expect(system.fix == .none)
        // User true on top of system true: deleting the user value wouldn't help, so no fix.
        let both = decide(user: on, system: true)
        #expect(both.status == .warning)
        #expect(both.fix == .none)
        // The user's explicit false overrides the machine-wide true.
        #expect(decide(user: off, system: true).status == .pq)
    }

    @Test func systemPlistIsReadFromSystemRoot() throws {
        let mac = try FakeMac()
        try mac.plist(mac.env.systemPath("/Library/Preferences/com.apple.network.tls.plist"), ["AllowPQTLSFallback": true])
        #expect(Prefs.bool(fromPlist: Prefs.plistDictionary(at: mac.env.systemPath("/Library/Preferences/com.apple.network.tls.plist"))?["AllowPQTLSFallback"]) == true)
        try mac.plist(mac.env.systemPath("/Library/Managed Preferences/com.apple.network.tls.plist"), ["AllowPQTLSFallback": "YES"])
        #expect(Prefs.managedBool(domain: "com.apple.network.tls", key: "AllowPQTLSFallback", env: mac.env) == true)
    }
}

/// Runs the real defaults delete/write path against a plist in a temp folder (defaults accepts a
/// full path as the domain), so ~/Library/Preferences and com.apple.network.tls are never touched.
@Suite struct AppleTLSRoundTripTests {
    @Test func applyThenUndoRestoresExactValue() throws {
        let mac = try FakeMac()
        var spec = appleSpec
        spec.defaultsDomain = mac.root.appendingPathComponent("prefs/unittest").path
        let domain = spec.defaultsDomain!, key = spec.defaultsKey!
        defer { try? FileManager.default.removeItem(at: mac.root) }
        #expect(Shell.run("/usr/bin/defaults", ["write", domain, key, "-bool", "true"]).ok)

        let rule = AppleTLSRule(spec: spec)
        let ctx = RuleContext(env: mac.env, state: StateStore(env: mac.env), fresh: true)
        #expect(rule.detect(ctx).fix == .available)

        let plan = try rule.plan(ctx)
        #expect(plan.steps[0].preview.contains("delete \(domain) \(key)"))
        let record = try rule.apply(plan, ctx)
        ctx.state.setRecord(record, for: spec.id)
        #expect(Prefs.readUser(domain: domain, key: key) == nil)
        #expect(record.extra["previousType"] == "boolean")
        let after = rule.detect(ctx)
        #expect(after.status == .pq)
        #expect(after.canUndo)

        let undo = try rule.undo(ctx)
        #expect(undo.byteIdentical == true)
        #expect(Prefs.readUser(domain: domain, key: key) == DefaultsValue(type: "boolean", raw: "1"))

        // A second undo finds the value already back and changes nothing.
        #expect(try rule.undo(ctx).mode == .nothingToUndo)
    }

    @Test func applyRefusesIfValueChangedSinceReview() throws {
        let mac = try FakeMac()
        var spec = appleSpec
        spec.defaultsDomain = mac.root.appendingPathComponent("prefs/unittest2").path
        let domain = spec.defaultsDomain!, key = spec.defaultsKey!
        defer { try? FileManager.default.removeItem(at: mac.root) }
        Shell.run("/usr/bin/defaults", ["write", domain, key, "-bool", "true"])
        let rule = AppleTLSRule(spec: spec)
        let ctx = RuleContext(env: mac.env, state: StateStore(env: mac.env), fresh: true)
        let plan = try rule.plan(ctx)
        Shell.run("/usr/bin/defaults", ["write", domain, key, "-string", "yes"])
        #expect(throws: PQError.self) { try rule.apply(plan, ctx) }
        #expect(Prefs.readUser(domain: domain, key: key)?.raw == "yes")
    }
}
