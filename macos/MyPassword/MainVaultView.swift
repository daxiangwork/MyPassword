import SwiftUI

struct MainVaultView: View {
    @EnvironmentObject private var model: AppModel
    @State private var editing: VaultEntry?
    @State private var showEditor = false

    var body: some View {
        NavigationSplitView {
            List(model.filtered, id: \.self) { index in
                if model.entries.indices.contains(index) {
                    let row = model.entries[index]
                    VStack(alignment: .leading) {
                        Text(row.title).font(.headline)
                        Text(row.username).foregroundStyle(.secondary)
                    }
                    .contextMenu {
                        Button("复制口令") { model.copyPassword(row) }
                        Button("编辑") { open(row) }
                        Button("删除") { model.delete(row) }
                    }
                }
            }
            .searchable(text: $model.query)
            .onChange(of: model.query) { _ in
                try? model.applySearch()
            }
            .navigationTitle("条目")
        } detail: {
            VStack(alignment: .leading, spacing: 12) {
                Text(model.message).foregroundStyle(.secondary)
                Text("口令不会出现在列表里。复制之后大约 20 秒清除，锁定时也会清除。")
                    .font(.callout)
                HStack {
                    Button("新建条目") {
                        editing = VaultEntry(
                            id: [], title: "", username: "", url: "", password: "", notes: "",
                            created: 0, modified: 0
                        )
                        showEditor = true
                    }
                    Button("锁定") { model.lock() }
                    Button("备份密文") { backup() }
                    Button("主密码和密钥文件") { model.screen = .secrets }
                    Button("关于") { model.screen = .about }
                }
            }
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .sheet(isPresented: $showEditor) {
            if let editing {
                EntryEditorView(entry: editing) { saved in
                    model.save(saved)
                    showEditor = false
                }
            }
        }
    }

    private func open(_ row: VaultEntry) {
        if let full = try? model.fullEntry(row) {
            editing = full
            showEditor = true
        }
    }

    private func backup() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "备份.mpv"
        panel.message = "这只是密文的一份副本，不含密钥文件。已存在的文件不会被覆盖。"
        if panel.runModal() == .OK, let url = panel.url {
            model.backup(to: url)
        }
    }
}
