import SwiftUI

struct CreateVaultView: View {
    @EnvironmentObject private var model: AppModel
    @State private var password = ""
    @State private var confirm = ""
    @State private var forgot = false
    @State private var lostKey = false
    @State private var noReset = false
    @State private var vaultURL: URL?
    @State private var keyURL: URL?
    @State private var sameDirectoryRisk = false
    @State private var passwordOnly = false

    var body: some View {
        Form {
            Section("先确认这三件事") {
                Toggle("忘掉主密码，数据就没有了", isOn: $forgot)
                Toggle("密钥文件丢了，数据也没有了", isOn: $lostKey)
                Toggle("没有邮箱重置，也没有厂商可以恢复", isOn: $noReset)
            }
            Section("主密码") {
                SecurePasswordField(text: $password)
                SecurePasswordField(text: $confirm)
                Text("请用普通键盘字符。不要混用看起来一样的字母。少于 12 个字符也能创建，但不建议。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Section("文件位置") {
                LabeledContent("库") { Text(vaultURL?.lastPathComponent ?? "还没选") }
                Button("选择库的保存位置") { vaultURL = savePanel(name: "我的密码库.mpv") }
                if !passwordOnly {
                    LabeledContent("密钥文件") { Text(keyURL?.lastPathComponent ?? "还没选") }
                    Button("把密钥文件存到另一个位置") { keyURL = savePanel(name: "密钥.mpk") }
                    if sameFolder {
                        Toggle("我知道库和密钥文件在同一个目录，仍然要这样保存", isOn: $sameDirectoryRisk)
                    }
                }
                DisclosureGroup("只用主密码") {
                    Toggle("不使用密钥文件", isOn: $passwordOnly)
                    Text("不使用密钥文件时，强度就等于主密码加上 Argon2id。")
                        .font(.callout)
                }
            }
            HStack {
                Button("取消") { model.screen = .welcome }
                Spacer()
                Button("创建") { create() }
                    .disabled(!canCreate || model.busy)
            }
            if !model.message.isEmpty {
                Text(model.message).foregroundStyle(.red)
            }
        }
        .padding(24)
        .formStyle(.grouped)
    }

    private var sameFolder: Bool {
        guard let vaultURL, let keyURL else { return false }
        return vaultURL.deletingLastPathComponent().path == keyURL.deletingLastPathComponent().path
    }

    private var canCreate: Bool {
        let acknowledged = forgot && lostKey && noReset
        let passwordOK = password == confirm && password.count >= 8
        let filesOK = vaultURL != nil && (passwordOnly || keyURL != nil)
        let riskOK = passwordOnly || !sameFolder || sameDirectoryRisk
        let distinct = passwordOnly || vaultURL?.path != keyURL?.path
        return acknowledged && passwordOK && filesOK && riskOK && distinct
    }

    private func create() {
        guard let vaultURL else { return }
        let key = passwordOnly ? nil : keyURL
        let secret = password
        password = ""
        confirm = ""
        model.create(vault: vaultURL, keyFile: key, password: secret)
    }

    private func savePanel(name: String) -> URL? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        return panel.runModal() == .OK ? panel.url : nil
    }
}
