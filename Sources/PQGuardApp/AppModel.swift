import AppKit
import PQCore
import ServiceManagement
import SwiftUI
import UserNotifications

@MainActor
final class AppModel: ObservableObject {
    static let shared = AppModel()

    let engine: Engine
    /// Launched with `--ssh-config` (test mode): edits a copy, and leaves login items and first-run state alone.
    let sandboxed: Bool
    let updates = Updates()

    @Published var checks: [CheckResult] = []
    @Published var auditing = false
    @Published var lastChecked: Date?
    @Published var liveResults: [ProbeResult] = []
    @Published var liveTesting = false
    @Published var message: String?

    // Fix review window
    @Published var reviewRuleId: String?
    @Published var plan: FixPlan?
    @Published var planning = false
    @Published var planError: String?
    @Published var applying = false
    @Published var applyReport: ApplyReport?
    @Published var applyError: String?

    // Settings
    @Published var autoApply: Bool { didSet { defaults.set(autoApply, forKey: "autoApply"); autoApplyPausedThisSession = false } }
    @Published var liveTestOnFix: Bool { didSet { defaults.set(liveTestOnFix, forKey: "liveTestOnFix") } }
    @Published var includeMyHosts: Bool { didSet { defaults.set(includeMyHosts, forKey: "includeMyHosts") } }
    @Published var launchAtLogin: Bool = SMAppService.mainApp.status == .enabled

    /// Sandboxed runs use their own settings domain, so test runs never share real preferences.
    private let defaults: PersistentDefaults
    private var watcher: FileWatcher?
    private var debounce: DispatchWorkItem?
    private var timer: Timer?
    private var refreshQueued = false
    private var queuedFresh = false
    private var queuedInteractive = false
    private var started = false
    /// Identifies the review the window is showing; results for an older request are dropped.
    private var reviewToken = UUID()
    /// Start time of the newest results shown, so a slower, older audit can't replace them.
    private var resultsStartedAt = Date.distantPast
    /// Rules the user just undid: their next status drop is expected, not a regression.
    private var expectedDrops: [String: Date] = [:]  // rule id -> when its undo happened
    /// One change at a time across the review window, auto-apply, Undo and onboarding.
    @Published var changing = false {
        didSet {
            guard changing != oldValue else { return }
            if changing { changeBegan = Date() }
            else if let began = changeBegan { changeSpans = Array((changeSpans + [began...Date()]).suffix(8)); changeBegan = nil }
        }
    }
    /// When changes ran, so a scan that overlapped one (and saw a half-done or rolled-back state) isn't
    /// used for regression alerts or saved as the last known status.
    private var changeBegan: Date?
    private var changeSpans: [ClosedRange<Date>] = []
    /// Notifications need a real app bundle; a bare debug binary crashes when it asks.
    let canNotify = Bundle.main.bundleIdentifier != nil

    init() {
        let args = LaunchArgs.all
        func arg(_ name: String) -> String? {
            guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
            return args[i + 1]
        }
        sandboxed = arg("--ssh-config") != nil
        if sandboxed {
            UserDefaults.standard.removePersistentDomain(forName: "com.gabeperez.pqguard.sandbox")
            defaults = PersistentDefaults(UserDefaults(suiteName: "com.gabeperez.pqguard.sandbox")!, domain: "com.gabeperez.pqguard.sandbox")
        } else {
            defaults = PersistentDefaults(.standard, domain: Bundle.main.bundleIdentifier ?? "com.gabeperez.pqguard")
        }
        hiddenHosts = defaults.stringArray(forKey: "hiddenHosts") ?? []
        engine = Engine(env: .current(sshConfig: arg("--ssh-config").map { URL(fileURLWithPath: $0) },
                                      stateDir: arg("--state-dir").map { URL(fileURLWithPath: $0) }))
        defaults.register(defaults: ["autoApply": false, "liveTestOnFix": true, "includeMyHosts": false])
        autoApply = defaults.bool(forKey: "autoApply")
        liveTestOnFix = defaults.bool(forKey: "liveTestOnFix")
        includeMyHosts = defaults.bool(forKey: "includeMyHosts")
    }

    /// Icon color: red only when there is a fix you can apply right now, amber when something
    /// still needs you (or couldn't be checked), green when everything is post-quantum.
    var level: CheckStatus? {
        if checks.isEmpty { return nil }
        if checks.contains(where: { $0.fix == .available || $0.fix == .adminRequired }) { return .notPQ }
        if checks.contains(where: { $0.status > .info }) { return .warning }
        return .pq
    }

    var summaryLine: String {
        if checks.isEmpty { return "Checking this Mac…" }
        let fixed = checks.filter { $0.canUndo && $0.status <= .info }.count
        let available = checks.filter { $0.fix == .available || $0.fix == .adminRequired }.count
        let setup = checks.filter { $0.fix == .needsSetup || $0.fix == .needsPrerequisite }.count
        let unknown = checks.filter { $0.status == .unknown }.count
        var parts: [String] = []
        if available > 0 { parts.append("\(available) fix\(available == 1 ? "" : "es") ready") }
        if setup > 0 { parts.append("\(setup) need\(setup == 1 ? "s" : "") setup") }
        if unknown > 0 { parts.append("\(unknown) not checked") }
        if fixed > 0 { parts.append("\(fixed) fixed") }
        if available + setup + unknown == 0 { parts.insert("Everything is quantum-secure", at: 0) }
        return parts.joined(separator: " · ")
    }

    // MARK: Live test hosts

    @Published var hiddenHosts: [String] = [] {
        didSet { defaults.set(hiddenHosts, forKey: "hiddenHosts") }
    }
    @Published var setupHint: [String: String] = [:]

    func hide(_ host: String) {
        if !hiddenHosts.contains(host) { hiddenHosts.append(host) }
        liveResults.removeAll { $0.host == host }
    }

    func unhide(_ host: String) { hiddenHosts.removeAll { $0 == host } }

    /// Hosts from ~/.ssh/config can be removed there; the built-in git hosts can only be hidden.
    func isConfigHost(_ host: String) -> Bool {
        !(engine.sshRule?.spec.verifyHosts ?? []).contains(host)
    }

    func beginHostRemoval(_ hosts: [String]) {
        guard !applying else { return }
        reviewToken = UUID()
        reviewRuleId = Engine.hostRemovalId
        plan = nil; planError = nil; applyReport = nil; applyError = nil; planning = false
        do { plan = try engine.planHostRemoval(hosts) } catch { planError = error.localizedDescription }
    }

    var removedHosts: String? { engine.removedHosts }

    func restoreRemovedHosts() {
        guard !changing else { return }
        changing = true
        defer { changing = false }
        do {
            message = try engine.undoHostRemoval().message
        } catch {
            message = error.localizedDescription
        }
        objectWillChange.send()
        refresh(reason: "restore hosts")
    }

    func performSetup(_ check: CheckResult) {
        guard let action = check.setup else { return }
        if let text = action.copyText {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
        }
        if let url = URL(string: action.url) { NSWorkspace.shared.open(url) }
        setupHint[check.id] = action.hint
    }

    /// Opening the menu re-checks if the last check is stale, so coming back from a website shows the result.
    func menuOpened() {
        if let last = lastChecked, Date().timeIntervalSince(last) < 20 { return }
        refresh(reason: "menu opened")
    }

    // MARK: Lifecycle

    func start() {
        guard !started else { return }
        started = true
        // Notification permission is asked for in onboarding (or on the first alert), not at every launch.
        if !sandboxed { updates.start() }

        // The login item is now offered in onboarding instead of being switched on silently.
        defaults.set(true, forKey: "didFirstLaunch")

        var reason = "launch"
        let build = Self.osBuild()
        if let last = defaults.string(forKey: "lastOSBuild"), last != build { reason = "macOS update" }
        defaults.set(build, forKey: "lastOSBuild")

        let sshDir = engine.env.sshConfig.deletingLastPathComponent().path
        watcher = FileWatcher(paths: [sshDir, "/etc/ssh"]) { [weak self] in
            Task { @MainActor in self?.scheduleRefresh(reason: "config change") }
        }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.refresh(reason: "wake") }
        }
        timer = Timer.scheduledTimer(withTimeInterval: 6 * 3600, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh(reason: "periodic") }
        }
        refresh(reason: reason)
    }

    static func osBuild() -> String {
        var size = 0
        sysctlbyname("kern.osversion", nil, &size, nil, 0)
        var buf = [CChar](repeating: 0, count: size)
        sysctlbyname("kern.osversion", &buf, &size, nil, 0)
        return String(cString: buf)
    }

    func scheduleRefresh(reason: String) {
        debounce?.cancel()
        let item = DispatchWorkItem { [weak self] in Task { @MainActor in self?.refresh(reason: reason) } }
        debounce = item
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5, execute: item)
    }

    // MARK: Audit

    /// Scans nobody asked for. They never start the user's shell (see RuleContext.interactive).
    static let backgroundReasons: Set = ["launch", "macOS update", "config change", "wake", "periodic", "queued", "auto-apply"]

    func refresh(reason: String = "manual", fresh: Bool = false) {
        if auditing {
            refreshQueued = true; queuedFresh = queuedFresh || fresh
            queuedInteractive = queuedInteractive || !Self.backgroundReasons.contains(reason)
            return
        }
        defaults.set("\(reason) \(Date().ISO8601Format())", forKey: "lastRefresh")
        auditing = true
        let engine = engine
        let started = Date()
        // Scans nobody asked for don't start the user's shell (see RuleContext.interactive).
        let interactive = !Self.backgroundReasons.contains(reason)
        Task.detached {
            let results = engine.audit(fresh: fresh, interactive: interactive)
            await MainActor.run { self.finishAudit(results, reason: reason, startedAt: started) }
        }
    }

    private func finishAudit(_ results: [CheckResult], reason: String, startedAt: Date) {
        auditing = false
        if startedAt < resultsStartedAt {
            // Newer results (e.g. onboarding's post-apply scan) are already showing.
            runQueuedRefreshOrAutoApply()
            return
        }
        // Compare with the last statuses we saw, persisted so regressions across an OS update are caught.
        let previous = defaults.dictionary(forKey: "lastStatuses") as? [String: Int] ?? [:]
        let overlappedChange = changeBegan != nil || changeSpans.contains { $0.upperBound >= startedAt }
        if overlappedChange {
            checks = results
            lastChecked = Date()
            resultsStartedAt = startedAt
            runQueuedRefreshOrAutoApply()
            return
        }
        for check in results {
            if let since = expectedDrops[check.id] {
                // An audit that started before the undo still shows the old status; wait for the drop.
                // Cleared by the drop, or by the first scan that started after the undo either way.
                if check.status > .info || startedAt > since { expectedDrops[check.id] = nil }
                continue
            }
            if let old = previous[check.id].flatMap(CheckStatus.init(rawValue:)), old <= .info, check.status == .notPQ {
                let why = reason == "macOS update" ? " after a macOS update" : ""
                notify("\(check.title) is no longer quantum-secure\(why)", "Open Quantum Guard for details.")
            }
        }
        // An undecided result (offline, nothing cached) keeps the last known status, so a later real drop still alerts.
        var saved = previous
        for check in results where check.status != .unknown { saved[check.id] = check.status.rawValue }
        defaults.set(saved, forKey: "lastStatuses")

        checks = results
        lastChecked = Date()
        resultsStartedAt = startedAt
        runQueuedRefreshOrAutoApply()
    }

    private func runQueuedRefreshOrAutoApply() {
        if refreshQueued {
            let fresh = queuedFresh, interactive = queuedInteractive
            refreshQueued = false; queuedFresh = false; queuedInteractive = false
            refresh(reason: interactive ? "queued manual" : "queued", fresh: fresh)
        } else {
            autoApplyIfEnabled()
        }
    }

    // MARK: Fix flow

    func beginReview(_ ruleId: String) {
        // While a change is being applied the window keeps showing it; its result would otherwise land on the new review.
        guard !applying else { return }
        let token = UUID()
        reviewToken = token
        reviewRuleId = ruleId
        plan = nil
        planError = nil
        applyReport = nil
        applyError = nil
        planning = true
        let engine = engine
        Task.detached {
            do {
                let plan = try engine.plan(ruleId)
                await MainActor.run {
                    guard self.reviewToken == token else { return }
                    self.plan = plan; self.planning = false
                }
            } catch {
                await MainActor.run {
                    guard self.reviewToken == token else { return }
                    self.planError = error.localizedDescription; self.planning = false
                }
            }
        }
    }

    func applyReviewedPlan() {
        guard let plan, !applying, !changing else { return }
        applying = true
        changing = true
        applyError = nil
        let engine = engine
        let live = plan.ruleId == "ssh-kex" && liveTestOnFix
        let mine = includeMyHosts
        let hidden = Set(hiddenHosts)
        Task.detached {
            let hosts = live ? engine.liveHosts(includeMine: mine).filter { !hidden.contains($0) } : []
            do {
                let report = try engine.apply(plan, liveHosts: hosts)
                await MainActor.run {
                    self.applyReport = report
                    self.applying = false
                    self.changing = false
                    // A rolled-back fix stays off auto-apply, or the next audit would retry it in a loop.
                    self.setAutoApplySuppressed(plan.ruleId, report.rolledBack)
                    self.autoApplyPausedThisSession = false
                    if report.rolledBack { self.notify("Quantum Guard rolled back a change", Self.rollbackNote) }
                    if plan.ruleId == Engine.hostRemovalId {
                        let gone = Set((plan.payload["aliases"] ?? "").split(separator: ",").map(String.init))
                        self.liveResults.removeAll { gone.contains($0.host) }
                    }
                    self.refresh(reason: "applied", fresh: true)
                }
            } catch {
                await MainActor.run { self.applyError = error.localizedDescription; self.applying = false; self.changing = false }
            }
        }
    }

    func undo(_ ruleId: String) {
        guard !changing else { return }
        changing = true
        let engine = engine
        Task.detached {
            do {
                let report = try engine.undo(ruleId)
                await MainActor.run {
                    self.changing = false
                    self.expectedDrops[ruleId] = Date()
                    // git over SSH depends on the SSH fix, so undoing that drops git too.
                    if ruleId == "ssh-kex" { self.expectedDrops["git-https"] = Date() }
                    self.autoApplyPausedThisSession = false
                    // An undone fix is never re-applied automatically.
                    self.setAutoApplySuppressed(ruleId, true)
                    self.message = report.message
                    self.refresh(reason: "undo", fresh: true)
                }
            } catch {
                await MainActor.run { self.message = error.localizedDescription; self.changing = false }
            }
        }
    }

    func runLiveTest() {
        liveTesting = true
        let engine = engine
        let mine = includeMyHosts
        let hidden = Set(hiddenHosts)
        Task.detached {
            let results = engine.probe(engine.liveHosts(includeMine: mine).filter { !hidden.contains($0) })
            await MainActor.run { self.liveResults = results; self.liveTesting = false }
        }
    }

    // MARK: Auto-apply

    private var autoApplyRetried = false
    private var autoApplyPausedThisSession = false

    private func isAutoApplySuppressed(_ id: String) -> Bool {
        (defaults.stringArray(forKey: "autoApplySuppressed") ?? []).contains(id)
    }

    func setAutoApplySuppressed(_ id: String, _ on: Bool) {
        var set = Set(defaults.stringArray(forKey: "autoApplySuppressed") ?? [])
        if on { set.insert(id) } else { set.remove(id) }
        defaults.set(Array(set), forKey: "autoApplySuppressed")
    }

    /// Only the verified, user-level SSH rule; never when the user undid it or removed the line by hand.
    private func autoApplyIfEnabled() {
        // Never before onboarding is finished: the user hasn't seen or approved anything yet.
        guard autoApply, !autoApplyPausedThisSession, !applying, !changing, defaults.bool(forKey: "didOnboard"), !sandboxed,
              let ssh = checks.first(where: { $0.id == "ssh-kex" }),
              ssh.fix == .available, !ssh.canUndo, engine.state.record("ssh-kex") == nil, !isAutoApplySuppressed("ssh-kex"),
              !engine.wasEverApplied("ssh-kex")  // covers an undo done with the CLI
        else { return }
        changing = true
        let engine = engine
        let mine = includeMyHosts
        let hidden = Set(hiddenHosts)
        Task.detached {
            let result: Result<ApplyReport, Error> = Result {
                let plan = try engine.plan("ssh-kex")
                return try engine.apply(plan, liveHosts: engine.liveHosts(includeMine: mine).filter { !hidden.contains($0) })
            }
            await MainActor.run {
                self.changing = false
                if case .success = result { self.autoApplyRetried = false }
                switch result {
                case .success(let report) where !report.regressions.isEmpty && !report.rolledBack:
                    self.setAutoApplySuppressed("ssh-kex", true)
                    self.notify("Quantum Guard couldn't undo a failed SSH fix", "Open Quantum Guard to see which hosts failed.")
                case .success(let report):
                    if report.rolledBack { self.setAutoApplySuppressed("ssh-kex", true) }
                    self.notify(report.rolledBack ? "Quantum Guard rolled back a change" : "SSH now prefers post-quantum key exchange",
                                report.rolledBack ? Self.rollbackNote : "Undo is in the Quantum Guard menu.")
                case .failure(PQError.fileChanged(_)) where !self.autoApplyRetried:
                    self.autoApplyRetried = true  // the file changed after the scan; one re-check
                case .failure(PQError.notApplicable(_)), .failure(PQError.fileChanged(_)):
                    // Usually temporary (the CLI raced us, a file is locked): stop for this session only.
                    self.autoApplyPausedThisSession = true
                case .failure:
                    self.setAutoApplySuppressed("ssh-kex", true)
                    self.notify("Quantum Guard couldn't apply the SSH fix", "Open Quantum Guard for details.")
                }
                self.refresh(reason: "auto-apply", fresh: true)
            }
        }
    }

    // MARK: Onboarding

    var needsOnboarding: Bool { sandboxed || LaunchArgs.all.contains("--onboarding") || !defaults.bool(forKey: "didOnboard") }

    func finishOnboarding() {
        if !sandboxed { defaults.set(true, forKey: "didOnboard") }
    }

    /// The single most useful thing to do next, shown at the top of the menu.
    var nextStep: CheckResult? {
        checks.first { $0.fix == .available || $0.fix == .adminRequired } ?? checks.first { $0.fix == .needsSetup }
    }

    var protectedCount: Int { checks.filter { $0.status <= .info }.count }

    func setChecks(_ results: [CheckResult], startedAt: Date = Date()) {
        guard startedAt >= resultsStartedAt else { return }
        checks = results
        lastChecked = Date()
        resultsStartedAt = startedAt
    }

    // MARK: Misc

    func setLaunchAtLogin(_ on: Bool) {
        guard !sandboxed else { return }
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            message = "Couldn't change the login item: \(error.localizedDescription)"
        }
        launchAtLogin = SMAppService.mainApp.status == .enabled
    }

    /// Notifications can show on the lock screen, so they never name hosts or file paths.
    static let rollbackNote = "A host stopped connecting after the change. The backup was restored."

    func notify(_ title: String, _ body: String) {
        guard canNotify, !sandboxed else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        let center = UNUserNotificationCenter.current()
        // Ask on the first alert if onboarding's "Allow" was skipped; macOS shows the prompt only once.
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            guard granted else { return }
            center.add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
        }
    }

    func revealBackup(_ path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }
}

/// FSEvents on whole folders: atomic saves replace files, so watching a file's inode would miss them.
final class FileWatcher {
    private var stream: FSEventStreamRef?
    private let handler: () -> Void

    init(paths: [String], handler: @escaping () -> Void) {
        self.handler = handler
        var context = FSEventStreamContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        let callback: FSEventStreamCallback = { _, info, _, _, _, _ in
            guard let info else { return }
            Unmanaged<FileWatcher>.fromOpaque(info).takeUnretainedValue().handler()
        }
        let existing = paths.filter { FileManager.default.fileExists(atPath: $0) }
        guard let stream = FSEventStreamCreate(nil, callback, &context, existing as CFArray,
                                               FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 1.0,
                                               FSEventStreamCreateFlags(kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer))
        else { return }
        self.stream = stream
        FSEventStreamSetDispatchQueue(stream, .main)
        FSEventStreamStart(stream)
    }

    deinit {
        if let stream {
            FSEventStreamStop(stream)
            FSEventStreamInvalidate(stream)
            FSEventStreamRelease(stream)
        }
    }
}

/// Launch flags like --ssh-config, --state-dir and --review are for tests and screenshots. A release
/// build ignores them, so another process can't start the signed app pointed at a crafted config or state.
enum LaunchArgs {
    #if DEBUG
    static let all = CommandLine.arguments
    #else
    static let all = Array(CommandLine.arguments.prefix(1))
    #endif
}

/// Settings as the app itself saved them. Plain UserDefaults also reads `-key value` launch
/// arguments, which would let another process turn on auto-apply or skip onboarding.
final class PersistentDefaults {
    private let store: UserDefaults
    private let domain: String
    private var registered: [String: Any] = [:]

    init(_ store: UserDefaults, domain: String) { self.store = store; self.domain = domain }

    private func value(_ key: String) -> Any? { store.persistentDomain(forName: domain)?[key] ?? registered[key] }

    func register(defaults: [String: Any]) { registered.merge(defaults) { $1 } }
    func bool(forKey key: String) -> Bool { (value(key) as? NSNumber)?.boolValue ?? false }
    func string(forKey key: String) -> String? { value(key) as? String }
    func stringArray(forKey key: String) -> [String]? { value(key) as? [String] }
    func dictionary(forKey key: String) -> [String: Any]? { value(key) as? [String: Any] }
    func set(_ value: Any?, forKey key: String) { store.set(value, forKey: key) }
}
