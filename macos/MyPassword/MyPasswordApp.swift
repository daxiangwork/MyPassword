import SwiftUI

@main
struct MyPasswordApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .frame(minWidth: 760, minHeight: 480)
        }
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("关于 MyPassword") { model.screen = .about }
            }
            CommandMenu("库") {
                Button("锁定") { model.lock() }
                    .keyboardShortcut("l", modifiers: .command)
                    .disabled(!model.unlocked)
            }
        }
    }
}
