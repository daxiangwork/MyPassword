import SwiftUI

struct AboutView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("关于 MyPassword").font(.title)
                Text(VaultBridge.version()).font(.caption).foregroundStyle(.secondary)
                Text("MyPassword 是本地密码库。没有浏览器扩展，不同步，没有账户，也没有厂商恢复。")
                Text("挡不住的事情：")
                Text("键盘记录、调试器、同一用户下的恶意程序、解锁之后查看内存、界面框架自己留下的输入缓冲、把主密码和密钥文件放在一起、全盘或启动过程中的攻击。剪贴板不是安全通道。没有隐藏卷，也没有胁迫密码。")
                Text("Swift 的字符串不能保证从内存里彻底擦掉。主密码框用的是系统安全输入框，用完会清空，窗口也不恢复。这不是一份「内存绝对安全」的承诺。")
                Button("返回") {
                    model.screen = model.unlocked ? .vault : .welcome
                }
            }
            .padding(28)
            .frame(maxWidth: 560, alignment: .leading)
        }
    }
}
