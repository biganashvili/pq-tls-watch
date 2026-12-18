import SwiftUI

@main
struct PQTLSWatchApp: App {
    @StateObject private var store = Store()

    var body: some Scene {
        Window("PQ TLS Watch", id: "main") {
            ContentView().environmentObject(store)
        }
        .defaultSize(width: 1320, height: 860)

        // The menu bar item keeps the app running after its window closes, so the 08:00 check still happens.
        MenuBarExtra {
            MenuContent().environmentObject(store)
        } label: {
            Text(menuTitle)
        }
    }

    private var menuTitle: String {
        if store.running { return "PQ …" }
        let verdicts = store.domains.compactMap { store.results[$0]?.verdict }
        let ready = verdicts.filter { $0 == "PQ-KEX-READY" || $0 == "FULL-PQ" }.count
        return "PQ \(ready)✓ \(verdicts.count - ready)!"
    }
}

private struct MenuContent: View {
    @EnvironmentObject var store: Store
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button(store.running ? "Checking…" : "Recheck all now") { Task { await store.runChecks(store.domains) } }
            .disabled(store.running)
        Button("Show window") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Divider()
        Toggle("Open at Login", isOn: Binding(get: { store.launchAtLogin }, set: { store.setLaunchAtLogin($0) }))
        Divider()
        Button("Quit PQ TLS Watch") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }
}
