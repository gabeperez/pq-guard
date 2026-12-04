import AppKit
import PQCore
import SwiftUI

// MARK: Status visuals

enum Palette {
    static func color(_ s: CheckStatus?) -> Color {
        switch s {
        case .pq?, .info?: return .green
        case .warning?, .unknown?: return .orange
        case .notPQ?: return .red
        case nil: return .secondary
        }
    }
}

func statusImage(_ level: CheckStatus?, pointSize: CGFloat = 15) -> NSImage {
    let symbol: String
    let color: NSColor?
    switch level {
    case .pq?, .info?: symbol = "checkmark.shield.fill"; color = .systemGreen
    case .warning?, .unknown?: symbol = "exclamationmark.shield.fill"; color = .systemOrange
    case .notPQ?: symbol = "xmark.shield.fill"; color = .systemRed
    case nil: symbol = "shield"; color = nil
    }
    var config = NSImage.SymbolConfiguration(pointSize: pointSize, weight: .medium)
    if let color { config = config.applying(.init(hierarchicalColor: color)) }
    let image = NSImage(systemSymbolName: symbol, accessibilityDescription: "Quantum Guard: \(level?.label ?? "checking")")?
        .withSymbolConfiguration(config) ?? NSImage()
    image.isTemplate = color == nil
    return image
}

/// What a row means for the user: its state, and whether there's something to do.
enum RowState {
    case fixed, postQuantum, ok, fixReady, needsSetup, afterSSH, partial, notChecked

    init(_ c: CheckResult) {
        switch (c.status, c.fix) {
        case (.pq, _) where c.canUndo: self = .fixed
        case (.pq, _): self = .postQuantum
        case (.info, _): self = .ok
        case (_, .available), (_, .adminRequired): self = .fixReady
        case (_, .needsSetup): self = .needsSetup
        case (_, .needsPrerequisite): self = .afterSSH
        case (.warning, _): self = .partial
        default: self = .notChecked
        }
    }

    var label: String {
        switch self {
        case .fixed: return "Fixed"
        case .postQuantum: return "Quantum-secure"
        case .ok: return "OK"
        case .fixReady: return "Fix ready"
        case .needsSetup: return "Needs setup"
        case .afterSSH: return "After SSH fix"
        case .partial: return "Partly"
        case .notChecked: return "Not checked"
        }
    }

    var color: Color {
        switch self {
        case .fixed, .postQuantum, .ok: return .green
        case .fixReady: return .red
        case .needsSetup, .afterSSH, .partial: return .orange
        case .notChecked: return .secondary
        }
    }
}

struct StatusBadge: View {
    let check: CheckResult
    var body: some View {
        let state = RowState(check)
        HStack(spacing: 3) {
            if state == .fixed { Image(systemName: "checkmark").font(.caption2.weight(.bold)) }
            Text(state.label)
        }
        .font(.caption2.weight(.semibold))
        .padding(.horizontal, 6).padding(.vertical, 2)
        .foregroundStyle(state.color)
        .background(state.color.opacity(0.14), in: Capsule())
        .help(check.status.label)
    }
}

// MARK: Menu

struct MenuContent: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    func open(_ id: String) {
        openWindow(id: id)
        NSApp.activate(ignoringOtherApps: true)
    }

    var attention: [CheckResult] { model.checks.filter { $0.status > .info } }
    var protected: [CheckResult] { model.checks.filter { $0.status <= .info } }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SummaryHeader(open: open)

            if !attention.isEmpty {
                SectionLabel("Needs attention")
                VStack(spacing: 8) {
                    ForEach(attention) { check in
                        AttentionCard(check: check) {
                            model.beginReview(check.id)
                            open("review")
                        }
                    }
                }
                .padding(.horizontal, 12)
            }

            if !protected.isEmpty {
                SectionLabel("Protected")
                VStack(spacing: 0) {
                    ForEach(protected) { check in
                        ProtectedRow(check: check)
                        if check.id != protected.last?.id { Divider().padding(.leading, 40) }
                    }
                }
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10))
                .padding(.horizontal, 12)
            }

            if let message = model.message {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "info.circle").foregroundStyle(.secondary)
                    Text(message).font(.caption).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button { model.message = nil } label: { Image(systemName: "xmark") }.buttonStyle(.borderless)
                        .help("Dismiss").accessibilityLabel("Dismiss message")
                }
                .padding(.horizontal, 16).padding(.top, 12)
            }

            LiveTestSection().padding(.top, 14)

            Divider().padding(.top, 6)
            HStack(spacing: 14) {
                Button { open("onboarding") } label: { Label("Setup guide", systemImage: "sparkles") }
                Button { open("settings") } label: { Label("Settings", systemImage: "gearshape") }
                CheckForUpdatesButton(updates: model.updates)
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
            }
            .buttonStyle(.borderless)
            .labelStyle(.titleAndIcon)
            .font(.callout)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 16).padding(.vertical, 10)
        }
        .frame(width: 380)
        .fixedSize(horizontal: false, vertical: true)
        .background(MenuWindowFitter())
        .onAppear { model.menuOpened() }
    }
}

/// The menu bar panel grows with its content but doesn't shrink back (collapsing the connection
/// test left empty bands above and below). This keeps the panel's height equal to the content's,
/// with the top edge pinned under the menu bar.
struct MenuWindowFitter: NSViewRepresentable {
    final class FitterView: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            fit()
        }
        override func layout() {
            super.layout()
            DispatchQueue.main.async { [weak self] in self?.fit() }
        }
        func fit() {
            // Only the menu bar panel; normal windows size themselves (.windowResizability(.contentSize)).
            guard let window, window is NSPanel,
                  let content = window.contentView else { return }
            let height = bounds.height
            guard height > 0, abs(content.frame.height - height) > 0.5 else { return }
            var frame = window.frame
            let top = frame.maxY
            frame.size.height = window.frameRect(forContentRect: NSRect(x: 0, y: 0, width: frame.width, height: height)).height
            frame.origin.y = top - frame.size.height
            window.setFrame(frame, display: true, animate: false)
        }
    }
    func makeNSView(context: Context) -> FitterView { FitterView() }
    func updateNSView(_ view: FitterView, context: Context) { view.needsLayout = true }
}

struct SectionLabel: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text.uppercased())
            .font(.caption2.weight(.semibold)).tracking(0.6)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 18).padding(.top, 14).padding(.bottom, 6)
    }
}

/// The top of the menu: where this Mac stands, in one sentence, and the single next step.
struct SummaryHeader: View {
    @EnvironmentObject var model: AppModel
    let open: (String) -> Void

    var headline: String {
        if model.checks.isEmpty { return "Checking this Mac…" }
        let total = model.checks.count, ok = model.protectedCount
        if ok == total { return "This Mac is quantum-secure" }
        if let next = model.nextStep, next.fix == .available || next.fix == .adminRequired {
            let n = model.checks.filter { $0.fix == .available || $0.fix == .adminRequired }.count
            return n == 1 ? "1 fix ready" : "\(n) fixes ready"
        }
        let left = total - ok
        return left == 1 ? "1 step left" : "\(left) steps left"
    }

    var checkedText: String {
        guard let date = model.lastChecked else { return "" }
        return "Checked " + date.formatted(.relative(presentation: .named))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 12) {
                Image(nsImage: statusImage(model.level, pointSize: 26))
                VStack(alignment: .leading, spacing: 2) {
                    Text(headline).font(.title3.weight(.semibold))
                    Text(model.checks.isEmpty ? " " : "\(model.protectedCount) of \(model.checks.count) areas protected · \(checkedText)")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if model.auditing || model.applying || model.changing {
                    ProgressView().controlSize(.small)
                } else {
                    Button { model.refresh(fresh: true) } label: { Image(systemName: "arrow.clockwise") }
                        .buttonStyle(.borderless).help("Check again").accessibilityLabel("Check again")
                }
            }

            // One segment per area, so progress is visible at a glance.
            if !model.checks.isEmpty {
                HStack(spacing: 4) {
                    ForEach(model.checks) { check in
                        Capsule().fill(RowState(check).color.opacity(RowState(check).color == .secondary ? 0.3 : 0.9))
                            .frame(height: 5)
                            .help("\(check.title): \(RowState(check).label)")
                    }
                }
            }

            // With one item left its own card is the call to action; a separate "Next" would repeat it.
            if let next = model.nextStep, model.checks.filter({ $0.status > .info }).count > 1 {
                NextStepButton(check: next, open: open)
            }
        }
        .padding(16)
    }
}

struct NextStepButton: View {
    @EnvironmentObject var model: AppModel
    let check: CheckResult
    let open: (String) -> Void

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 1) {
                Text("Next").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
                Text(check.fix == .needsSetup ? check.summary : "\(check.title): apply the fix")
                    .font(.callout.weight(.medium)).lineLimit(2)
            }
            Spacer()
            if check.fix == .needsSetup, let action = check.setup {
                Button(action.label) { model.performSetup(check) }
                    .prominentButtonStyle().tint(.orange).controlSize(.regular)
            } else {
                Button("Review…") { model.beginReview(check.id); open("review") }
                    .prominentButtonStyle().tint(.green).controlSize(.regular)
            }
        }
        .padding(10)
        .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 10))
    }
}

struct AttentionCard: View {
    @EnvironmentObject var model: AppModel
    let check: CheckResult
    let review: () -> Void
    @State private var expanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.shield.fill").foregroundStyle(RowState(check).color)
                Text(check.title).fontWeight(.semibold)
                Spacer()
                StatusBadge(check: check)
            }
            Text(check.summary).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let note = check.fixNote {
                Text(note).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if let hint = model.setupHint[check.id], check.fix == .needsSetup {
                Label(hint, systemImage: "doc.on.clipboard").font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if expanded { DetailsList(check: check) }
            HStack(spacing: 10) {
                if check.fix == .available || check.fix == .adminRequired {
                    Button(check.fix == .adminRequired ? "Review fix (admin)…" : "Review fix…", action: review)
                        .buttonStyle(.borderedProminent).tint(.green).controlSize(.small)
                }
                if let action = check.setup, check.fix == .needsSetup {
                    Button(action.label) { model.performSetup(check) }.controlSize(.small)
                }
                if check.status == .unknown {
                    Button("Check again") { model.refresh(fresh: true) }.controlSize(.small)
                }
                if check.canUndo { Button("Undo") { model.undo(check.id) }.controlSize(.small).disabled(model.changing) }
                Spacer()
                if !check.details.isEmpty || check.hosts.count > 1 {
                    Button(expanded ? "Less" : "Details") { withAnimation(.snappy) { expanded.toggle() } }
                        .buttonStyle(.link).font(.caption)
                }
            }
            .padding(.top, 2)
        }
        .padding(12)
        .background(RowState(check).color.opacity(0.07), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(RowState(check).color.opacity(0.25)))
    }
}

/// Protected areas stay quiet: one line each, details and Undo on click.
struct ProtectedRow: View {
    @EnvironmentObject var model: AppModel
    let check: CheckResult
    @State private var expanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Button { withAnimation(.snappy) { expanded.toggle() } } label: {
                HStack(spacing: 10) {
                    Image(systemName: "checkmark.shield.fill").foregroundStyle(.green)
                    Text(check.title)
                    Spacer()
                    StatusBadge(check: check)
                    Image(systemName: "chevron.right").font(.caption2.weight(.semibold)).foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(expanded ? 90 : 0))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if expanded {
                VStack(alignment: .leading, spacing: 6) {
                    Text(check.summary).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    DetailsList(check: check)
                    if check.canUndo {
                        Button("Undo Quantum Guard's change") { model.undo(check.id) }.controlSize(.small).disabled(model.changing)
                    }
                }
                .padding(.leading, 28)
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
    }
}

struct DetailsList: View {
    let check: CheckResult
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(check.details, id: \.self) { line in
                Text(line).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if check.hosts.count > 1 {
                ForEach(check.hosts) { host in
                    HStack(spacing: 6) {
                        Image(systemName: host.isPQ ? "checkmark.circle.fill" : "xmark.circle")
                            .foregroundStyle(host.isPQ ? .green : .red)
                        Text(host.host).font(.caption)
                        Spacer()
                        Text(host.firstAlgorithm ?? "?").font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}

struct LiveTestSection: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow
    @State private var expanded = false

    var summary: String {
        if model.liveTesting { return "Testing…" }
        if model.liveResults.isEmpty { return "Connects without sending keys or passwords" }
        let reached = model.liveResults.filter(\.reachedKex)
        let pq = reached.filter(\.isPQ).count
        let unreachable = model.liveResults.count - reached.count
        return "\(pq) of \(reached.count) reachable hosts quantum-secure" + (unreachable > 0 ? " · \(unreachable) unreachable" : "")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Button { withAnimation(.snappy) { expanded.toggle() } } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "chevron.right").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
                            .rotationEffect(.degrees(expanded ? 90 : 0))
                        VStack(alignment: .leading, spacing: 1) {
                            Text("Connection test").font(.subheadline.weight(.medium))
                            Text(summary).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                Spacer()
                if model.liveTesting { ProgressView().controlSize(.small) }
                else {
                    Button(model.liveResults.isEmpty ? "Run" : "Run again") {
                        expanded = true
                        model.runLiveTest()
                    }
                    .controlSize(.small)
                }
            }
            if expanded {
                ForEach(model.liveResults) { probe in
                    ProbeLine(probe: probe) {
                        Menu {
                            Button("Hide from connection test") { model.hide(probe.host) }
                            if model.isConfigHost(probe.host) {
                                Divider()
                                Button("Remove \(probe.host) from SSH config…") {
                                    model.beginHostRemoval([probe.host])
                                    openWindow(id: "review")
                                    NSApp.activate(ignoringOtherApps: true)
                                }
                            }
                        } label: {
                            Image(systemName: "ellipsis.circle")
                        }
                        .accessibilityLabel("Options for this host")
                        .menuStyle(.borderlessButton)
                        .menuIndicator(.hidden)
                        .fixedSize()
                        .help("Hide or remove this host")
                    }
                }
                .padding(.leading, 20)
                if !model.hiddenHosts.isEmpty {
                    Text("\(model.hiddenHosts.count) hidden · manage in Settings").font(.caption2).foregroundStyle(.secondary)
                        .padding(.leading, 20)
                }
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 8)
    }
}

struct ProbeLine<Trailing: View>: View {
    let probe: ProbeResult
    @ViewBuilder var trailing: () -> Trailing
    @State private var hovering = false
    @Environment(\.accessibilityEnabled) private var accessibilityEnabled
    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: probe.symbol)
                .foregroundStyle(probe.isPQ ? .green : (probe.reachedKex && probe.unverified != true ? .red : .secondary))
            Text(probe.host).font(.caption)
            Spacer()
            Text(probe.label)
                .font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            trailing().opacity(hovering || accessibilityEnabled ? 1 : 0)
        }
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
    }
}

// MARK: Review window

struct ReviewView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismissWindow) private var dismissWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if model.planning {
                HStack { ProgressView().controlSize(.small); Text("Preparing the change…") }
                    .frame(maxWidth: .infinity, minHeight: 120)
            } else if let error = model.planError {
                Label("Fix not available right now", systemImage: "exclamationmark.triangle.fill").font(.title3.bold())
                Text(error).fixedSize(horizontal: false, vertical: true)
                HStack { Spacer(); Button("Close") { dismissWindow(id: "review") }.keyboardShortcut(.defaultAction) }
            } else if let report = model.applyReport {
                ResultView(report: report) { dismissWindow(id: "review") }
            } else if let plan = model.plan {
                PlanView(plan: plan) { dismissWindow(id: "review") }
            } else {
                Text("Choose a fix from the Quantum Guard menu.").foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 120)
            }
        }
        .padding(24)
        .frame(width: 640)
    }
}

struct PlanView: View {
    @EnvironmentObject var model: AppModel
    let plan: FixPlan
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 6) {
                Text(plan.title).font(.title2.bold())
                Text(plan.explanation).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }

            ForEach(plan.steps) { step in
                VStack(alignment: .leading, spacing: 6) {
                    Label(step.title, systemImage: step.kind == .editFile ? "doc.text" : (step.kind == .adminCommand ? "lock.shield" : "terminal"))
                        .font(.subheadline.weight(.semibold))
                    DiffView(text: step.preview)
                }
            }

            if !plan.warnings.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(plan.warnings, id: \.self) { w in
                        Label(w, systemImage: "info.circle").font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            if plan.ruleId == "ssh-kex" {
                VStack(alignment: .leading, spacing: 6) {
                    Toggle("Test github.com, gitlab.com and bitbucket.org before and after", isOn: $model.liveTestOnFix)
                    Toggle("Also test the hosts in my SSH config", isOn: $model.includeMyHosts)
                        .disabled(!model.liveTestOnFix)
                    Text("No key or password is sent. If a host stops connecting after the change, Quantum Guard restores the backup.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }

            if let error = model.applyError {
                Label(error, systemImage: "xmark.octagon.fill").foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Text(plan.ruleId == Engine.hostRemovalId ? "A backup is kept. Restore it from Settings."
                     : plan.steps.contains { $0.kind == .editFile } ? "A backup is kept. Undo is in the menu."
                     : "Undo is in the menu.").font(.caption).foregroundStyle(.secondary)
                Spacer()
                if model.applying || model.changing { ProgressView().controlSize(.small) }
                Button("Cancel", action: close).keyboardShortcut(.cancelAction)
                Button(plan.requiresAdmin ? "Apply (asks for admin password)" : (plan.payload["applyLabel"] ?? "Apply")) { model.applyReviewedPlan() }
                    // No Return shortcut: a change to the user's files takes a deliberate click, never a stray keypress.
                    .disabled(model.applying || model.changing)
            }
        }
    }
}

struct DiffView: View {
    let text: String
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(text.components(separatedBy: "\n").enumerated()), id: \.offset) { _, line in
                let added = line.hasPrefix("+ ") || line.hasPrefix("$ ")
                Text(line.isEmpty ? " " : line)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(added ? Color.primary : Color.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 10).padding(.vertical, 1.5)
                    .background(added ? Color.green.opacity(0.13) : Color.clear)
            }
        }
        .padding(.vertical, 6)
        .textSelection(.enabled)
        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.secondary.opacity(0.25)))
    }
}

struct ResultView: View {
    @EnvironmentObject var model: AppModel
    let report: ApplyReport
    let close: () -> Void
    /// Hosts broke and the rollback didn't happen.
    var failing: Bool { !report.regressions.isEmpty && !report.rolledBack }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(failing ? "Some hosts fail" : report.rolledBack ? "Rolled back" : "Done",
                  systemImage: failing ? "exclamationmark.triangle.fill" : report.rolledBack ? "arrow.uturn.backward.circle.fill" : "checkmark.seal.fill")
                .font(.title2.bold())
                .foregroundStyle(failing ? .red : report.rolledBack ? .orange : .green)
            Text(report.message).fixedSize(horizontal: false, vertical: true)

            if let check = model.checks.first(where: { $0.id == report.ruleId }) {
                HStack {
                    Text("Status now:")
                    StatusBadge(check: check)
                    Text(check.summary).foregroundStyle(.secondary)
                }.font(.callout)
            }

            if !report.after.isEmpty {
                Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 5) {
                    GridRow {
                        Text("Host").bold()
                        Text("Before").bold()
                        Text("After").bold()
                    }
                    .font(.caption)
                    Divider().gridCellUnsizedAxes(.horizontal)
                    ForEach(report.after) { after in
                        let before = report.before.first { $0.host == after.host }
                        GridRow {
                            Text(after.host).font(.caption)
                            KexCell(probe: before)
                            KexCell(probe: after)
                        }
                    }
                }
                .padding(12)
                .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
            }

            if let backup = report.backupPath {
                HStack {
                    Text("Backup: \(backup)").font(.caption.monospaced()).foregroundStyle(.secondary)
                        .textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                    Button("Show in Finder") { model.revealBackup(backup) }.controlSize(.small)
                }
            }

            HStack {
                Text(failing ? "The change is still applied. Undo it from the Quantum Guard menu."
                     : report.rolledBack ? "Your original file is back in place." : "Undo any time from the Quantum Guard menu.")
                    .font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Done", action: close).keyboardShortcut(.defaultAction)
            }
        }
    }
}

struct KexCell: View {
    let probe: ProbeResult?
    var body: some View {
        HStack(spacing: 4) {
            if let p = probe {
                Image(systemName: p.symbol)
                    .foregroundStyle(p.isPQ ? .green : (p.reachedKex && p.unverified != true ? .red : .secondary))
                Text(p.label).font(.caption.monospaced())
            } else {
                Text("not tested").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

// MARK: Settings

struct SettingsView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Form {
            Section {
                Toggle("Open Quantum Guard at login", isOn: Binding(get: { model.launchAtLogin }, set: { model.setLaunchAtLogin($0) })).disabled(model.sandboxed)
                Text("Re-checks at login, on wake, after macOS updates, every 6 hours, and when ~/.ssh or /etc/ssh changes.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Fixes") {
                Toggle("Fix SSH automatically", isOn: $model.autoApply)
                Text("Off by default. Same backup and checks as a manual fix. Never applies one you skipped, undid or removed.")
                    .font(.caption).foregroundStyle(.secondary)
                Toggle("Live-test hosts when applying the SSH fix", isOn: $model.liveTestOnFix)
                Toggle("Include the hosts in my SSH config", isOn: $model.includeMyHosts)
            }
            Section("Live test hosts") {
                if model.hiddenHosts.isEmpty {
                    Text("No hidden hosts. Hide one from its ⋯ menu in the live test.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                ForEach(model.hiddenHosts, id: \.self) { host in
                    LabeledContent(host) { Button("Show again") { model.unhide(host) } }
                }
                if let removed = model.removedHosts {
                    LabeledContent("Removed from SSH config: \(removed)") {
                        Button("Restore") { model.restoreRemovedHosts() }.disabled(model.changing)
                    }
                }
            }
            Section("Files") {
                LabeledContent("State and backups") {
                    Button("Show in Finder") {
                        try? model.engine.env.ensureDirectories()
                        NSWorkspace.shared.activateFileViewerSelecting([model.engine.env.backupDir])
                    }
                }
                LabeledContent("Rules", value: "v\(model.engine.catalog.version), \(model.engine.catalog.updated)")
            }
            UpdatesSettingsSection(updates: model.updates)
        }
        .formStyle(.grouped)
        .frame(width: 480)
        .fixedSize(horizontal: false, vertical: true)
    }
}

extension View {
    /// Liquid Glass on macOS 26 and later, the standard prominent button on macOS 15.
    @ViewBuilder func prominentButtonStyle() -> some View {
        if #available(macOS 26.0, *) { buttonStyle(.glassProminent) } else { buttonStyle(.borderedProminent) }
    }
}
