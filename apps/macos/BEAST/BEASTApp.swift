import AppKit
import SwiftUI

/// Native macOS app. SwiftUI and AppKit controls only. No WebKit.
@main
struct BEASTApp: App {
    @StateObject private var model = MissionModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
                .frame(minWidth: 960, minHeight: 640)
        }
        .defaultSize(width: 1100, height: 720)
        .windowStyle(.titleBar)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("About BEAST") {
                    let credits = """
                    BEAST calls the official CLI and does not read subscription tokens. \
                    The official CLI's own sandbox is outside BEAST's path jail.
                    """
                    let options: [NSApplication.AboutPanelOptionKey: Any] = [
                        .applicationName: "BEAST",
                        .applicationVersion: "0.1.0",
                        .credits: NSAttributedString(string: credits),
                    ]
                    NSApplication.shared.orderFrontStandardAboutPanel(options: options)
                }
            }
            CommandGroup(after: .newItem) {
                Button("Open Workspace…") {
                    model.openWorkspacePanel()
                }
                .keyboardShortcut("o", modifiers: .command)
            }
            CommandMenu("Subscriptions") {
                Button("Connect Claude") {
                    model.connect(id: "claude")
                }
                .disabled(!model.canConnect(id: "claude"))
                Button("Connect Codex") {
                    model.connect(id: "codex")
                }
                .disabled(!model.canConnect(id: "codex"))
                Button("Connect Cursor") {
                    model.connect(id: "cursor")
                }
                .disabled(!model.canConnect(id: "cursor"))
                Button("Connect Gemini") {
                    model.connect(id: "gemini")
                }
                .disabled(!model.canConnect(id: "gemini"))
            }
        }
    }
}
