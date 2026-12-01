import SwiftUI
import UniformTypeIdentifiers

struct RootView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ZStack {
            switch model.screen {
            case .welcome:
                WelcomeView()
            case .create:
                CreateVaultView()
            case .unlock:
                UnlockView()
            case .vault:
                MainVaultView()
            case .about:
                AboutView()
            case .secrets:
                ChangeSecretView()
            }
            if model.busy {
                ProgressView("正在计算 Argon2id，大约需要一秒")
                    .padding(24)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
            model.lock()
        }
        .onAppear {
            for window in NSApp.windows {
                window.isRestorable = false
            }
        }
    }
}

private struct WelcomeView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(spacing: 16) {
            Text("MyPassword").font(.largeTitle)
            Text("本地密码库。没有账户，没有云同步，也没有人能帮你重置。")
                .foregroundStyle(.secondary)
            HStack {
                Button("新建库") { model.screen = .create }
                Button("打开已有的库") { pick() }
            }
            Button("关于") { model.screen = .about }
            if !model.message.isEmpty {
                Text(model.message).foregroundStyle(.red)
            }
        }
        .padding(32)
    }

    private func pick() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.init(filenameExtension: "mpv")].compactMap { $0 }
        panel.canChooseDirectories = false
        panel.message = "选择库文件。窗口里只显示文件名。"
        if panel.runModal() == .OK, let url = panel.url {
            model.prepareUnlock(url)
        }
    }
}
