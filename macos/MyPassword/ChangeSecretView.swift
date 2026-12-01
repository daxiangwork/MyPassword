import SwiftUI

struct ChangeSecretView: View {
    @EnvironmentObject private var model: AppModel
    @State private var current = ""
    @State private var newPassword = ""
    @State private var confirm = ""

    var body: some View {
        Form {
            Section("更换主密码") {
                SecurePasswordField(text: $current)
                SecurePasswordField(text: $newPassword)
                SecurePasswordField(text: $confirm)
                Text("只重新包裹主密钥。条目不会重新加密。旧备份仍然需要旧的主密码和当时的密钥文件。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Button("更换主密码") { changePassword() }
                    .disabled(current.isEmpty || newPassword != confirm || newPassword.count < 8 || model.busy)
            }
            Section("密钥文件") {
                Button("生成新的密钥文件") { changeKey() }
                Button("改为只用主密码") { disableKey() }
                Text("新的密钥文件会写到你选的位置。旧文件不会被删除。不用密钥文件时，强度就等于主密码加上 Argon2id。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Button("返回") { model.screen = .vault }
            if !model.message.isEmpty {
                Text(model.message)
            }
        }
        .padding(24)
        .formStyle(.grouped)
    }

    private func changePassword() {
        let now = current
        let next = newPassword
        current = ""
        newPassword = ""
        confirm = ""
        model.changePassword(current: now, newPassword: next)
    }

    private func changeKey() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "新密钥.mpk"
        panel.message = "请保存到和库不同的目录。旧密钥文件不会删除。"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let now = current
        current = ""
        model.changeKeyFile(current: now, url: url)
    }

    private func disableKey() {
        let now = current
        current = ""
        model.disableKeyFile(current: now)
    }
}
