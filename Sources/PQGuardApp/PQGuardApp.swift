import AppKit
import PQCore
import SwiftUI

@main
struct PQGuardApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = AppModel.shared

    var body: some Scene {
        MenuBarExtra {
            MenuContent().environmentObject(model)
        } label: {
            MenuBarLabel().environmentObject(model)
        }
        .menuBarExtraStyle(.window)

        Window("Welcome to Quantum Guard", id: "onboarding") {
            OnboardingView(flow: Onboarding(app: AppModel.shared)).environmentObject(model)
        }
        .windowResizability(.contentSize)
        .windowStyle(.hiddenTitleBar)
        .defaultLaunchBehavior(.suppressed)

        Window("Review Fix", id: "review") {
            ReviewView().environmentObject(model)
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(.suppressed)

        // The dropdown's content in a normal window (`--dashboard`), for screenshots and testing.
        Window("Quantum Guard", id: "dashboard") {
            MenuContent().environmentObject(model)
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(.suppressed)

        Window("Quantum Guard Settings", id: "settings") {
            SettingsView().environmentObject(model)
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(.suppressed)
    }
}

/// The menu bar icon. It is also the one view that exists from launch, so it handles
/// test-only launch options: `--review <rule>`, `--remove-host <alias>`, `--run-live`, `--dashboard`, `--settings`.
struct MenuBarLabel: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Image(nsImage: statusImage(model.level))
            .task {
                let args = CommandLine.arguments
                if model.needsOnboarding {
                    openWindow(id: "onboarding")
                    NSApp.activate(ignoringOtherApps: true)
                }
                if let i = args.firstIndex(of: "--review"), i + 1 < args.count {
                    model.beginReview(args[i + 1])
                    openWindow(id: "review")
                    NSApp.activate(ignoringOtherApps: true)
                }
                if let i = args.firstIndex(of: "--remove-host"), i + 1 < args.count {
                    model.beginHostRemoval([args[i + 1]])
                    openWindow(id: "review")
                    NSApp.activate(ignoringOtherApps: true)
                }
                if args.contains("--run-live") { model.runLiveTest() }
                if args.contains("--dashboard") {
                    openWindow(id: "dashboard")
                    NSApp.activate(ignoringOtherApps: true)
                }
                if args.contains("--settings") {
                    openWindow(id: "settings")
                    NSApp.activate(ignoringOtherApps: true)
                }
            }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        Task { @MainActor in AppModel.shared.start() }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}
