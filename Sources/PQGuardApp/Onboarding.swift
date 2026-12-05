import AppKit
import PQCore
import SwiftUI
import UserNotifications

/// First-run flow: scan, review every safe fix at once, apply them in order, walk through the
/// steps only the user can do, then set up ongoing protection.
@MainActor
final class Onboarding: ObservableObject {
    enum Step: Int, CaseIterable, Identifiable {
        case welcome, scan, fixes, apply, yourSteps, protect, done
        var id: Int { rawValue }
        var title: String {
            switch self {
            case .welcome: return "Welcome"
            case .scan: return "Scan"
            case .fixes: return "Fixes"
            case .apply: return "Apply"
            case .yourSteps: return "Your steps"
            case .protect: return "Stay protected"
            case .done: return "Done"
            }
        }
    }

    enum Progress: Equatable {
        case waiting, running, done(String), rolledBack(String), failed(String)
    }

    @Published var step: Step = .welcome
    @Published var scanResults: [String: CheckResult] = [:]
    @Published var before: [CheckResult] = []
    @Published var plans: [String: FixPlan] = [:]
    @Published var planErrors: [String: String] = [:]
    @Published var preparing = false
    @Published var selected: Set<String> = []
    @Published var testedHosts: [String] = []
    @Published var progress: [String: Progress] = [:]
    @Published var applying = false
    @Published var checkingAgain: Set<String> = []
    @Published var notificationsAllowed: Bool?
    /// Fixes applied one by one on "Your steps"; they stay listed so their result is visible.
    @Published var appliedOnYourSteps: Set<String> = []

    let app: AppModel
    var engine: Engine { app.engine }
    var ruleOrder: [String] { engine.rules.map(\.spec.id) }

    init(app: AppModel) { self.app = app }

    var current: [CheckResult] { app.checks }

    // MARK: Scan

    /// Runs each rule on its own so results appear one by one.
    func startScan() {
        step = .scan
        scanResults = [:]
        let engine = engine
        for id in ruleOrder {
            Task.detached {
                let result = engine.audit(only: [id], fresh: true).first
                await MainActor.run {
                    if let result { self.scanResults[id] = result }
                    if self.scanResults.count == self.ruleOrder.count { self.finishScan() }
                }
            }
        }
    }

    private func finishScan() {
        before = ruleOrder.compactMap { scanResults[$0] }
        if app.sandboxed {  // test runs only: lets CI see what the scan decided
            for c in before { FileHandle.standardError.write(Data("SCAN \(c.id) status=\(c.status.token) fix=\(c.fix.rawValue) note=\(c.fixNote ?? "-") summary=\(c.summary) details=\(c.details.joined(separator: " | "))\n".utf8)) }
        }
        app.setChecks(before)
        preparePlans()
    }

    var scanDone: Bool { scanResults.count == ruleOrder.count }

    // MARK: Fixes

    var fixable: [CheckResult] { current.filter { $0.fix == .available || $0.fix == .adminRequired } }

    /// Fixes that unlock once another one is applied (git routing needs post-quantum SSH first).
    var unlockLater: [CheckResult] { current.filter { $0.fix == .needsPrerequisite } }

    func preparePlans() {
        let ids = fixable.map(\.id).filter { plans[$0] == nil }
        guard !ids.isEmpty else { return }
        preparing = true
        let engine = engine
        Task.detached {
            var made: [String: FixPlan] = [:]
            var errors: [String: String] = [:]
            for id in ids {
                do { made[id] = try engine.plan(id) } catch { errors[id] = error.localizedDescription }
            }
            let madePlans = made, planFailures = errors
            await MainActor.run {
                self.plans.merge(madePlans) { $1 }
                self.planErrors.merge(planFailures) { $1 }
                // Safe, user-level fixes start selected; anything that needs the admin password doesn't.
                for (id, plan) in madePlans where !plan.requiresAdmin && self.engine.env.editableRules?.contains(id) != false {
                    self.selected.insert(id)
                }
                self.preparing = false
            }
        }
    }

    // MARK: Apply

    func applySelected() {
        guard !app.changing else { return }
        step = .apply
        applying = true
        app.changing = true
        let order = ruleOrder.filter { selected.contains($0) && self.plans[$0] != nil }
        for id in order { progress[id] = .waiting }
        let engine = engine
        let plans = plans
        let live = app.liveTestOnFix
        let hidden = Set(app.hiddenHosts)
        testedHosts = order.contains("ssh-kex") && live ? engine.liveHosts(includeMine: false).filter { !hidden.contains($0) } : []
        Task.detached {
            for id in order {
                await MainActor.run { self.progress[id] = .running }
                let outcome: Progress
                do {
                    let hosts = id == "ssh-kex" && live ? engine.liveHosts(includeMine: false).filter { !hidden.contains($0) } : []
                    let report = try engine.apply(plans[id]!, liveHosts: hosts)
                    outcome = report.rolledBack ? .rolledBack(report.message)
                        : (report.regressions.isEmpty ? .done(report.message) : .failed(report.message))
                    if report.rolledBack { await MainActor.run { self.app.setAutoApplySuppressed(id, true) } }
                } catch {
                    outcome = .failed(error.localizedDescription)
                }
                await MainActor.run { self.progress[id] = outcome }
            }
            let started = Date()
            let after = engine.audit(fresh: true)
            await MainActor.run {
                self.app.setChecks(after, startedAt: started)
                self.applying = false
                self.app.changing = false
                // Anything that became possible because of an earlier fix gets planned for "Your steps".
                self.preparePlans()
            }
        }
    }

    // MARK: Your steps

    /// Steps left for the user: setup actions, plus fixes that became ready after applying.
    var userSteps: [CheckResult] {
        // Fixes that were offered on the Fixes step (applied, unchecked or skipped) aren't offered
        // again here; only ones that became possible afterwards. A fix that can't be planned
        // already shows its reason on the Fixes step and in the menu.
        let offeredBefore = Set(before.filter { $0.fix == .available || $0.fix == .adminRequired }.map(\.id))
        return current.filter {
            appliedOnYourSteps.contains($0.id) || $0.fix == .needsSetup
                || ($0.fix == .available && !offeredBefore.contains($0.id) && planErrors[$0.id] == nil)
        }
    }

    func checkAgain(_ id: String) {
        checkingAgain.insert(id)
        let engine = engine
        Task.detached {
            let result = engine.audit(only: [id], fresh: true).first
            await MainActor.run {
                if let result, let i = self.app.checks.firstIndex(where: { $0.id == id }) { self.app.checks[i] = result }
                self.checkingAgain.remove(id)
                self.plans[id] = nil
                self.preparePlans()
            }
        }
    }

    func applyOne(_ id: String) {
        guard let plan = plans[id], !app.changing else { return }
        appliedOnYourSteps.insert(id)
        progress[id] = .running
        app.changing = true
        let engine = engine
        let live = app.liveTestOnFix
        let hidden = Set(app.hiddenHosts)
        Task.detached {
            let outcome: Progress
            do {
                // Same before/after test and rollback as the bulk apply.
                let hosts = id == "ssh-kex" && live ? engine.liveHosts(includeMine: false).filter { !hidden.contains($0) } : []
                let report = try engine.apply(plan, liveHosts: hosts)
                outcome = report.rolledBack ? .rolledBack(report.message)
                        : (report.regressions.isEmpty ? .done(report.message) : .failed(report.message))
                if report.rolledBack { await MainActor.run { self.app.setAutoApplySuppressed(id, true) } }
            } catch {
                outcome = .failed(error.localizedDescription)
            }
            let started = Date()
            let after = engine.audit(fresh: true)
            await MainActor.run {
                self.progress[id] = outcome
                self.app.setChecks(after, startedAt: started)
                self.app.changing = false
            }
        }
    }

    // MARK: Stay protected

    func refreshNotificationStatus() {
        guard app.canNotify else { return }
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            // nil = never asked, so the row offers "Allow" instead of sending people to System Settings.
            let allowed: Bool? = switch settings.authorizationStatus {
            case .notDetermined: nil
            case .authorized, .provisional, .ephemeral: true
            default: false
            }
            Task { @MainActor in self.notificationsAllowed = allowed }
        }
    }

    func requestNotifications() {
        guard app.canNotify else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, _ in
            Task { @MainActor in self.notificationsAllowed = granted }
        }
    }

    // MARK: Navigation

    private var lastAdvance = Date.distantPast

    func next() {
        // A double press (or key repeat) must not skip a screen the user hasn't read.
        guard Date().timeIntervalSince(lastAdvance) > 0.6 else { return }
        lastAdvance = Date()
        switch step {
        case .welcome: startScan()
        case .scan: step = .fixes
        case .fixes:
            for id in plans.keys { app.setAutoApplySuppressed(id, !selected.contains(id)) }
            selected.isEmpty ? goToYourSteps() : applySelected()
        case .apply: goToYourSteps()
        case .yourSteps: step = .protect; refreshNotificationStatus()
        case .protect: step = .done
        case .done: break
        }
    }

    private func goToYourSteps() {
        if userSteps.isEmpty { step = .protect; refreshNotificationStatus() } else { step = .yourSteps }
    }

    var applyHeader: String {
        let outcomes = progress.values
        let ok = outcomes.filter { if case .done = $0 { return true }; return false }.count
        if ok == 0 { return "No fixes were applied" }
        return ok == outcomes.count ? "Fixes applied" : "Some fixes were applied"
    }

    var beforeProtected: Int { before.filter { $0.status <= .info }.count }
    var nowProtected: Int { current.filter { $0.status <= .info }.count }
}

// MARK: - Views

struct OnboardingView: View {
    @StateObject var flow: Onboarding
    @EnvironmentObject var app: AppModel
    @Environment(\.dismissWindow) private var dismissWindow

    var body: some View {
        HStack(spacing: 0) {
            StepRail(current: flow.step)
            Divider()
            VStack(alignment: .leading, spacing: 0) {
                ScrollView {
                    content
                        .padding(.horizontal, 32).padding(.top, 30).padding(.bottom, 20)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                Divider()
                footer.padding(.horizontal, 24).padding(.vertical, 14)
            }
        }
        .frame(width: 780, height: 600)
        .tint(.green)
        .task { await autoAdvanceForTesting() }
        // Closing the window with the red button counts like "Finish later" once the user has started.
        .onDisappear { if flow.step != .welcome { app.finishOnboarding() } }
    }

    /// Test-only (sandboxed runs): `--onboarding-advance N` presses the primary button N times,
    /// waiting for each step's work to finish, so every screen can be captured without clicks.
    func autoAdvanceForTesting() async {
        let args = LaunchArgs.all
        guard app.sandboxed, let i = args.firstIndex(of: "--onboarding-advance"), i + 1 < args.count,
              let count = Int(args[i + 1]) else { return }
        for _ in 0..<count {
            try? await Task.sleep(for: .seconds(1))
            while primaryDisabled { try? await Task.sleep(for: .milliseconds(200)) }
            flow.next()
        }
    }

    @ViewBuilder var content: some View {
        switch flow.step {
        case .welcome: WelcomeStep()
        case .scan: ScanStep(flow: flow)
        case .fixes: FixesStep(flow: flow)
        case .apply: ApplyStep(flow: flow)
        case .yourSteps: YourStepsStep(flow: flow)
        case .protect: ProtectStep(flow: flow)
        case .done: DoneStep(flow: flow)
        }
    }

    var primaryTitle: String {
        switch flow.step {
        case .welcome: return "Scan this Mac"
        case .scan: return "Continue"
        case .fixes: return flow.selected.isEmpty ? "Skip fixes" : "Apply \(flow.selected.count) fix\(flow.selected.count == 1 ? "" : "es")"
        case .apply: return "Continue"
        case .yourSteps: return "Continue"
        case .protect: return "Continue"
        case .done: return "Finish"
        }
    }

    var primaryDisabled: Bool {
        switch flow.step {
        case .scan: return !flow.scanDone
        case .fixes: return flow.preparing
        case .apply: return flow.applying
        default: return false
        }
    }

    var footer: some View {
        HStack {
            if flow.step == .welcome {
                Text("Nothing changes until you approve it.").font(.callout).foregroundStyle(.secondary)
            } else if flow.step == .yourSteps {
                Text("You can do these later from the menu.").font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            if flow.step != .done && flow.step != .welcome {
                Button("Finish later") { app.finishOnboarding(); dismissWindow(id: "onboarding") }
                    .buttonStyle(.borderless).foregroundStyle(.secondary)
            }
            Button(primaryTitle) {
                if flow.step == .done { app.finishOnboarding(); dismissWindow(id: "onboarding") } else { flow.next() }
            }
            .prominentButtonStyle()
            .tint(.green)
            .controlSize(.large)
            // On the Fixes step this button applies changes, so it takes a click, not Return.
            .keyboardShortcut(flow.step == .fixes ? nil : .defaultAction)
            .disabled(primaryDisabled)
        }
    }
}

struct StepRail: View {
    let current: Onboarding.Step

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Image(nsImage: statusImage(.pq, pointSize: 18))
                Text("Quantum Guard").font(.headline)
            }
            .padding(.bottom, 22)

            ForEach(Onboarding.Step.allCases) { step in
                HStack(spacing: 10) {
                    ZStack {
                        Circle().strokeBorder(step.rawValue <= current.rawValue ? Color.green : Color.secondary.opacity(0.4), lineWidth: 1.5)
                            .frame(width: 18, height: 18)
                        if step.rawValue < current.rawValue {
                            Circle().fill(Color.green).frame(width: 18, height: 18)
                            Image(systemName: "checkmark").font(.system(size: 9, weight: .bold)).foregroundStyle(.white)
                        } else if step == current {
                            Circle().fill(Color.green).frame(width: 8, height: 8)
                        }
                    }
                    Text(step.title)
                        .font(.callout.weight(step == current ? .semibold : .regular))
                        .foregroundStyle(step.rawValue <= current.rawValue ? .primary : .secondary)
                }
                .padding(.vertical, 5)
            }
            Spacer()
        }
        .padding(.horizontal, 20).padding(.top, 28)
        .frame(width: 180, alignment: .leading)
        .frame(maxHeight: .infinity)
        .background(Color(nsColor: .underPageBackgroundColor).opacity(0.5))
    }
}

struct StepHeader: View {
    let title: String
    let subtitle: String
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.system(size: 26, weight: .bold))
            Text(subtitle).font(.body).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.bottom, 20)
    }
}

struct WelcomeStep: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            StepHeader(
                title: "Find and fix post-quantum gaps",
                subtitle: "Traffic recorded today could be decrypted later by a quantum computer. Your Mac supports most of the fix (ML-KEM) already, but it's often off or not offered first."
            )
            VStack(alignment: .leading, spacing: 16) {
                Promise(icon: "magnifyingglass", title: "Find the gaps",
                        text: "Checks SSH, curl, git, this Mac's SSH server, Apple TLS and your browsers.")
                Promise(icon: "doc.text.magnifyingglass", title: "Show every change first",
                        text: "See the exact lines first. Nothing changes without your OK.")
                Promise(icon: "arrow.uturn.backward", title: "Keep it reversible",
                        text: "You can undo every change. Edited files are backed up first.")
                Promise(icon: "key.slash", title: "Never send your secrets",
                        text: "Connection tests send no key or password. The git check signs in like git clone.")
            }
            Text("On Dec 2, 2026, the NSA, CISA and the White House cyber office urged a faster move to post-quantum cryptography. Major tech companies backed it.")
                .font(.caption).foregroundStyle(.secondary).padding(.top, 26)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct Promise: View {
    let icon: String, title: String, text: String
    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: icon).font(.title3).foregroundStyle(.green).frame(width: 26)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.semibold)
                Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

struct ScanStep: View {
    @ObservedObject var flow: Onboarding

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            StepHeader(
                title: flow.scanDone ? scanHeadline : "Scanning…",
                subtitle: flow.scanDone ? "What this Mac negotiates today." : "Asking ssh, curl and git what they would use. Takes a few seconds."
            )
            VStack(spacing: 0) {
                ForEach(flow.engine.rules.map(\.spec), id: \.id) { spec in
                    ScanRow(title: spec.title, result: flow.scanResults[spec.id])
                    if spec.id != flow.engine.rules.last?.spec.id { Divider() }
                }
            }
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.18)))
        }
    }

    var scanHeadline: String {
        let gaps = flow.before.filter { $0.status > .info }.count
        return gaps == 0 ? "Everything checked is quantum-secure" : "\(gaps) of \(flow.before.count) areas aren't quantum-secure"
    }
}

struct ScanRow: View {
    let title: String
    let result: CheckResult?
    var body: some View {
        HStack(spacing: 12) {
            Group {
                if let result {
                    Image(systemName: result.status <= .info ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                        .foregroundStyle(RowState(result).color)
                } else {
                    ProgressView().controlSize(.small)
                }
            }
            .font(.title3).frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.medium)
                Text(result?.summary ?? "Checking…").font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            if let result { StatusBadge(check: result) }
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
        .animation(.snappy, value: result?.summary)
    }
}

struct FixesStep: View {
    @ObservedObject var flow: Onboarding

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            StepHeader(
                title: flow.fixable.isEmpty ? "No fixes to apply" : "Review the fixes",
                subtitle: flow.fixable.isEmpty
                    ? "Nothing to fix here. Next: steps only you can do."
                    : "Each change has a backup and Undo. Expand one to see the exact lines."
            )
            if flow.preparing {
                HStack { ProgressView().controlSize(.small); Text("Preparing the changes…").foregroundStyle(.secondary) }
            }
            VStack(spacing: 10) {
                ForEach(flow.fixable) { check in
                    FixChoice(flow: flow, check: check)
                }
            }
            if !flow.unlockLater.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Unlocks after these fixes").font(.subheadline.weight(.semibold)).padding(.top, 18)
                    ForEach(flow.unlockLater) { check in
                        Label("\(check.title): \(check.summary)", systemImage: "lock.open")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}

struct FixChoice: View {
    @ObservedObject var flow: Onboarding
    let check: CheckResult
    @State private var expanded = true  // the exact change is shown before anything is applied

    var isOn: Binding<Bool> {
        Binding(get: { flow.selected.contains(check.id) },
                set: { on in if on { flow.selected.insert(check.id) } else { flow.selected.remove(check.id) } })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                Toggle(flow.plans[check.id]?.title ?? check.title, isOn: isOn).toggleStyle(.checkbox).labelsHidden()
                    .disabled(flow.plans[check.id] == nil).padding(.top, 2)
                VStack(alignment: .leading, spacing: 3) {
                    Text(flow.plans[check.id]?.title ?? check.title).fontWeight(.semibold)
                    Text(check.summary).font(.callout).foregroundStyle(.secondary)
                    if let error = flow.planErrors[check.id] {
                        Text(error).font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                    }
                    if flow.plans[check.id]?.requiresAdmin == true {
                        Label("Asks for your admin password", systemImage: "lock").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if flow.plans[check.id] != nil {
                    Button(expanded ? "Hide change" : "See change") { withAnimation(.snappy) { expanded.toggle() } }
                        .buttonStyle(.link).font(.callout)
                }
            }
            if expanded, let plan = flow.plans[check.id] {
                VStack(alignment: .leading, spacing: 8) {
                    Text(plan.explanation).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    ForEach(plan.steps) { step in
                        Text(step.title).font(.caption.weight(.semibold))
                        DiffView(text: step.preview)
                    }
                    ForEach(plan.warnings, id: \.self) { w in
                        Label(w, systemImage: "info.circle").font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.leading, 30)
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(flow.selected.contains(check.id) ? Color.green.opacity(0.6) : Color.secondary.opacity(0.18)))
    }
}

struct ApplyStep: View {
    @ObservedObject var flow: Onboarding

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            StepHeader(
                title: flow.applying ? "Applying…" : flow.applyHeader,
                subtitle: flow.applying
                    ? "Each change is backed up, checked, then saved." + (flow.testedHosts.isEmpty ? "" : " SSH is tested against \(ListFormatter.localizedString(byJoining: flow.testedHosts)) before and after.")
                    : "Here's what changed. Undo any item from the menu."
            )
            VStack(spacing: 10) {
                ForEach(flow.ruleOrder.filter { flow.progress[$0] != nil }, id: \.self) { id in
                    ApplyRow(title: flow.plans[id]?.title ?? id, progress: flow.progress[id]!)
                }
            }
        }
    }
}

struct ApplyRow: View {
    let title: String
    let progress: Onboarding.Progress
    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Group {
                switch progress {
                case .waiting: Image(systemName: "circle").foregroundStyle(.secondary)
                case .running: ProgressView().controlSize(.small)
                case .done: Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                case .rolledBack: Image(systemName: "arrow.uturn.backward.circle.fill").foregroundStyle(.orange)
                case .failed: Image(systemName: "xmark.circle.fill").foregroundStyle(.red)
                }
            }
            .font(.title3).frame(width: 24)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).fontWeight(.medium)
                switch progress {
                case .waiting: Text("Waiting").font(.callout).foregroundStyle(.secondary)
                case .running: Text("Working…").font(.callout).foregroundStyle(.secondary)
                case .done(let m), .rolledBack(let m), .failed(let m):
                    Text(m).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer()
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
    }
}

struct YourStepsStep: View {
    @ObservedObject var flow: Onboarding
    @EnvironmentObject var app: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            StepHeader(title: header.title, subtitle: header.subtitle)
            VStack(spacing: 12) {
                ForEach(flow.userSteps) { check in
                    UserStepCard(flow: flow, check: check)
                }
                if flow.userSteps.isEmpty {
                    Label("All done here.", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                }
            }
        }
    }
}

extension YourStepsStep {
    var header: (title: String, subtitle: String) {
        let setup = flow.userSteps.filter { $0.fix == .needsSetup }.count
        let ready = flow.userSteps.count - setup
        switch (setup, ready) {
        case (0, 0):
            return ("Nothing left for you to do", "Everything Quantum Guard can check is handled.")
        case (_, 0):
            return ("A few steps only you can do", "These happen in your accounts. Each takes about a minute.")
        case (0, _):
            return (ready == 1 ? "One more fix is ready" : "More fixes are ready",
                    "The first fixes made these possible. Apply now or later from the menu.")
        default:
            return ("Finish up", "Some happen in your accounts. Quantum Guard can apply the rest now.")
        }
    }
}

struct UserStepCard: View {
    @ObservedObject var flow: Onboarding
    @EnvironmentObject var app: AppModel
    let check: CheckResult

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(check.title).font(.headline)
                Spacer()
                StatusBadge(check: check)
            }
            Text(check.summary).foregroundStyle(.secondary)
            if let note = check.fixNote {
                Text(note).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }

            if check.fix == .needsSetup, let action = check.setup {
                VStack(alignment: .leading, spacing: 10) {
                    NumberedStep(n: 1, text: action.copyText == nil ? action.hint : "Copy your public key and open the page.") {
                        Button(action.label) { app.performSetup(check) }.buttonStyle(.borderedProminent).tint(.green)
                    }
                    if action.copyText != nil {
                        NumberedStep(n: 2, text: "Paste the key, give it a name like \"\(Host.current().localizedName ?? "This Mac")\", and save.") { EmptyView() }
                        NumberedStep(n: 3, text: "Come back and check.") {
                            Button("Check again") { flow.checkAgain(check.id) }
                                .disabled(flow.checkingAgain.contains(check.id))
                            if flow.checkingAgain.contains(check.id) { ProgressView().controlSize(.small) }
                        }
                    }
                }
            } else if check.fix == .available {
                if let plan = flow.plans[check.id] {
                    Text("Ready now. \(plan.explanation)").font(.callout).fixedSize(horizontal: false, vertical: true)
                    ForEach(plan.steps) { DiffView(text: $0.preview) }
                    HStack {
                        switch flow.progress[check.id] {
                        case .running?: ProgressView().controlSize(.small)
                        case .done(let m)?: Label(m, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                        case .rolledBack(let m)?: Label(m, systemImage: "arrow.uturn.backward.circle.fill").foregroundStyle(.orange)
                        case .failed(let m)?: Label(m, systemImage: "xmark.circle.fill").foregroundStyle(.red)
                        default: Button("Apply") { flow.applyOne(check.id) }.buttonStyle(.borderedProminent).tint(.green)
                        }
                    }
                } else if let error = flow.planErrors[check.id] {
                    Text(error).font(.callout).foregroundStyle(.orange)
                } else {
                    ProgressView().controlSize(.small)
                }
            }
        }
        .padding(16)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.18)))
    }
}

struct NumberedStep<Trailing: View>: View {
    let n: Int
    let text: String
    @ViewBuilder var trailing: () -> Trailing
    var body: some View {
        HStack(spacing: 10) {
            Text("\(n)").font(.caption.weight(.bold)).frame(width: 20, height: 20)
                .background(Color.secondary.opacity(0.15), in: Circle())
            Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
            Spacer()
            trailing()
        }
    }
}

struct ProtectStep: View {
    @ObservedObject var flow: Onboarding
    @EnvironmentObject var app: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            StepHeader(
                title: "Stay protected",
                subtitle: "macOS updates and other apps can undo these fixes. Quantum Guard re-checks and tells you."
            )
            VStack(spacing: 0) {
                SettingRow(title: "Open Quantum Guard at login",
                           detail: "Re-checks at login, on wake, after macOS updates, every 6 hours, and when ~/.ssh or /etc/ssh changes.") {
                    Toggle("Open Quantum Guard at login", isOn: Binding(get: { app.launchAtLogin }, set: { app.setLaunchAtLogin($0) }))
                        .toggleStyle(.switch).labelsHidden().disabled(app.sandboxed)
                }
                Divider()
                SettingRow(title: "Notify me about regressions",
                           detail: "One notification when something stops being quantum-secure.") {
                    switch flow.notificationsAllowed {
                    case true?: Label("On", systemImage: "checkmark").foregroundStyle(.green)
                    case false?: Button("Open Settings") {
                        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!)
                    }
                    case nil: Button("Allow") { flow.requestNotifications() }
                    }
                }
                Divider()
                SettingRow(title: "Fix SSH automatically",
                           detail: "If SSH stops preferring post-quantum, applies the fix. Never one you skipped, undid or removed.") {
                    Toggle("Fix SSH automatically", isOn: $app.autoApply).toggleStyle(.switch).labelsHidden()
                }
            }
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.18)))
        }
    }
}

struct SettingRow<Control: View>: View {
    let title: String
    let detail: String
    @ViewBuilder var control: () -> Control
    var body: some View {
        HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title).fontWeight(.medium)
                Text(detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            control()
        }
        .padding(14)
    }
}

struct DoneStep: View {
    @ObservedObject var flow: Onboarding

    var body: some View {
        let total = max(flow.current.count, 1)
        let remaining = flow.current.filter { $0.status > .info }
        VStack(alignment: .leading, spacing: 0) {
            StepHeader(
                title: remaining.isEmpty ? "This Mac is quantum-secure" : "Nearly there",
                subtitle: remaining.isEmpty
                    ? "Every area Quantum Guard checks now prefers post-quantum key exchange."
                    : "What's left is below. Finish any time from the menu bar."
            )
            HStack(spacing: 24) {
                ScoreBlock(label: "Before", value: flow.beforeProtected, total: total, tint: .secondary)
                Image(systemName: "arrow.right").font(.title2).foregroundStyle(.secondary)
                ScoreBlock(label: "Now", value: flow.nowProtected, total: total, tint: .green)
            }
            .padding(.bottom, 22)

            VStack(spacing: 0) {
                ForEach(flow.current) { check in
                    HStack {
                        Text(check.title)
                        Spacer()
                        StatusBadge(check: check)
                    }
                    .padding(.horizontal, 14).padding(.vertical, 10)
                    if check.id != flow.current.last?.id { Divider() }
                }
            }
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        }
    }
}

struct ScoreBlock: View {
    let label: String
    let value: Int
    let total: Int
    let tint: Color
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text("\(value)").font(.system(size: 40, weight: .bold, design: .rounded)).foregroundStyle(tint)
                Text("of \(total) protected").foregroundStyle(.secondary)
            }
        }
    }
}
