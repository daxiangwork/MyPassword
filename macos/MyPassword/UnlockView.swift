import SwiftUI
import UniformTypeIdentifiers

struct UnlockView: View {
    @EnvironmentObject private var model: AppModel
    @State private var password = ""
    @State private var keyURL: URL?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(model.vaultURL?.lastPathComponent ?? "库").font(.title2)
            Text("这里只显示文件名。")
                .foregroundStyle(.secondary)
            SecurePasswordField(text: $password)
            if keyURL == nil && model.keyFileURL == nil {
                Button("选择密钥文件") { pickKey() }
            } else {
                Text(keyURL?.lastPathComponent ?? model.keyFileURL?.lastPathComponent ?? "")
            }
            HStack {
                Button("返回") { model.screen = .welcome }
                Spacer()
                Button("解锁") { submit() }
                    .disabled(password.isEmpty || model.busy)
            }
            if !model.message.isEmpty {
                Text(model.message).foregroundStyle(.red)
            }
        }
        .padding(32)
        .frame(maxWidth: 420)
    }

    private func submit() {
        if let keyURL { model.keyFileURL = keyURL }
        let secret = password
        password = ""
        model.unlock(password: secret)
    }

    private func pickKey() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.init(filenameExtension: "mpk")].compactMap { $0 }
        panel.message = "选择和这个库分开存放的密钥文件。"
        if panel.runModal() == .OK {
            keyURL = panel.url
        }
    }
}
