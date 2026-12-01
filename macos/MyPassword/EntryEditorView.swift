import SwiftUI

struct EntryEditorView: View {
    @State var entry: VaultEntry
    var onSave: (VaultEntry) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var revealed = false

    var body: some View {
        Form {
            TextField("标题", text: $entry.title)
            TextField("网址", text: $entry.url)
            TextField("用户名", text: $entry.username)
            HStack {
                if revealed {
                    TextField("口令", text: $entry.password)
                } else {
                    SecureField("口令", text: $entry.password)
                }
                Button(revealed ? "隐藏" : "显示") { revealed.toggle() }
                Button("生成") { generate() }
            }
            Text("显示时用固定的圆点占位之外，这里会显示真实口令。生成的口令直接写进这条记录，不另存历史。")
                .font(.callout)
                .foregroundStyle(.secondary)
            TextField("备注", text: $entry.notes, axis: .vertical)
            HStack {
                Button("取消") { dismiss() }
                Spacer()
                Button("保存") {
                    onSave(entry)
                    entry.password = ""
                }
            }
        }
        .padding(20)
        .frame(minWidth: 460, minHeight: 320)
    }

    private func generate() {
        if let password = try? VaultBridge.generate() {
            entry.password = password
        }
    }
}
