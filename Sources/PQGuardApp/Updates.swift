import AppKit
import Combine
import Sparkle
import SwiftUI

/// Sparkle auto-updates. Feed URL, public key and check interval live in Info.plist.
/// Created stopped; `AppModel.start()` starts it only outside sandboxed test runs, so tests never hit the network.
@MainActor
final class Updates: ObservableObject {
    private let reminders = UpdateReminders()
    private let feed = FeedPin()
    private lazy var controller = SPUStandardUpdaterController(startingUpdater: false, updaterDelegate: feed, userDriverDelegate: reminders)
    private var cancellables: Set<AnyCancellable> = []

    @Published private(set) var canCheck = false
    @Published private(set) var started = false

    var updater: SPUUpdater { controller.updater }

    var version: String {
        let info = Bundle.main.infoDictionary ?? [:]
        let short = info["CFBundleShortVersionString"] as? String ?? "dev"
        let build = info["CFBundleVersion"] as? String
        return build.map { "\(short) (\($0))" } ?? short
    }

    /// Bound to Settings. Off by default (SUAutomaticallyUpdate in Info.plist).
    var installAutomatically: Bool {
        get { updater.automaticallyDownloadsUpdates }
        set { objectWillChange.send(); updater.automaticallyDownloadsUpdates = newValue }
    }

    /// Bound to Settings. When off, Quantum Guard makes no update requests unless you click Check for Updates.
    var checkDaily: Bool {
        get { updater.automaticallyChecksForUpdates }
        set { objectWillChange.send(); updater.automaticallyChecksForUpdates = newValue }
    }

    func start() {
        guard !started else { return }
        // Sparkle reads its settings from UserDefaults, which includes `-SUxxx value` launch
        // arguments (silent installs, another feed). If any are present, skip updates this run.
        let args = UserDefaults.standard.volatileDomain(forName: UserDefaults.argumentDomain)
        guard !args.keys.contains(where: { $0.hasPrefix("SU") }) else { return }
        _ = controller.updater.clearFeedURLFromUserDefaults()
        controller.startUpdater()
        started = true
        updater.publisher(for: \.canCheckForUpdates)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] in self?.canCheck = $0 }
            .store(in: &cancellables)
    }

    func checkForUpdates() {
        guard started else { return }
        // A menu bar app is never frontmost on its own; bring Sparkle's window forward.
        NSApp.activate(ignoringOtherApps: true)
        controller.checkForUpdates(nil)
    }
}

/// Footer item in the menu.
struct CheckForUpdatesButton: View {
    @ObservedObject var updates: Updates
    var body: some View {
        Button { updates.checkForUpdates() } label: { Label("Updates", systemImage: "arrow.down.circle") }
            .help("Check for updates")
            .disabled(!updates.canCheck)
    }
}

/// The Updates section of Settings.
struct UpdatesSettingsSection: View {
    @ObservedObject var updates: Updates
    var body: some View {
        Section("Updates") {
            LabeledContent("Version", value: updates.version)
            Toggle("Check for updates daily", isOn: Binding(get: { updates.checkDaily },
                                                            set: { updates.checkDaily = $0 }))
                .disabled(!updates.started)
            Toggle("Install updates automatically", isOn: Binding(get: { updates.installAutomatically },
                                                                  set: { updates.installAutomatically = $0 }))
                .disabled(!updates.started || !updates.checkDaily)
            Text("Checks download one small file from this project's GitHub Releases. With automatic installs off, Quantum Guard asks first.")
                .font(.caption).foregroundStyle(.secondary)
            LabeledContent("") {
                Button("Check for Updates…") { updates.checkForUpdates() }.disabled(!updates.canCheck)
            }
        }
    }
}

/// Quantum Guard is a menu bar app with no Dock icon, so a scheduled update alert would open behind
/// other windows. Sparkle's gentle reminders hand that moment to us: bring the app forward first.
final class UpdateReminders: NSObject, SPUStandardUserDriverDelegate {
    var supportsGentleScheduledUpdateReminders: Bool { true }

    func standardUserDriverWillHandleShowingUpdate(_ handleShowingUpdate: Bool, forUpdate update: SUAppcastItem, state: SPUUserUpdateState) {
        guard handleShowingUpdate, !state.userInitiated else { return }
        DispatchQueue.main.async { NSApp.activate(ignoringOtherApps: true) }
    }
}

/// Sparkle lets a saved `SUFeedURL` setting override Info.plist, and any app can write that setting.
/// Always use the feed built into the app.
final class FeedPin: NSObject, SPUUpdaterDelegate {
    func feedURLString(for updater: SPUUpdater) -> String? {
        Bundle.main.object(forInfoDictionaryKey: "SUFeedURL") as? String
    }
}
