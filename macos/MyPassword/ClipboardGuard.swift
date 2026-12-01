import AppKit

/// 复制口令后，只有剪贴板里仍是这次写入的内容时才清掉。锁定时也会清。
final class ClipboardGuard {
    static let shared = ClipboardGuard()
    private var written = ""
    private var timer: Timer?
    private let board = NSPasteboard.general

    func copyPassword(_ password: String) {
        cancel()
        board.prepareForNewContents(with: .currentHostOnly)
        board.setString(password, forType: .string)
        board.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        written = password
        timer = Timer.scheduledTimer(withTimeInterval: 20, repeats: false) { [weak self] _ in
            self?.clearIfOurs()
        }
    }

    func clearIfOurs() {
        let current = board.string(forType: .string) ?? ""
        if VaultBridge.clipboardStillOurs(written: written, current: current) {
            board.clearContents()
        }
        written = ""
        timer?.invalidate()
        timer = nil
    }

    private func cancel() {
        timer?.invalidate()
        timer = nil
    }
}
