import AppKit
import Foundation

enum AppScreen {
    case welcome
    case create
    case unlock
    case vault
    case about
    case secrets
}

@MainActor
final class AppModel: ObservableObject {
    @Published var screen: AppScreen = .welcome
    @Published var entries: [VaultEntry] = []
    @Published var filtered: [Int] = []
    @Published var query = ""
    @Published var busy = false
    @Published var message = ""
    @Published var failures: UInt32 = 0
    @Published var vaultURL: URL?
    @Published var keyFileURL: URL?

    private var session: OpaquePointer?
    private let autoLock = AutoLock()

    init() {
        autoLock.onLock = { [weak self] in
            Task { @MainActor in self?.lock() }
        }
    }

    var unlocked: Bool { session != nil }

    func lock() {
        ClipboardGuard.shared.clearIfOurs()
        autoLock.stop()
        if let session {
            VaultBridge.lock(session)
            VaultBridge.free(session)
        }
        session = nil
        entries = []
        filtered = []
        query = ""
        if vaultURL != nil {
            screen = .unlock
        } else {
            screen = .welcome
        }
    }

    func create(vault: URL, keyFile: URL?, password: String) {
        let vaultPath = vault.path
        let keyPath = keyFile?.path
        busy = true
        message = ""
        Task {
            let result = await Task.detached {
                Result { try VaultBridge.create(vault: vaultPath, keyFile: keyPath, password: password) }
            }.value
            self.busy = false
            switch result {
            case .success(let session):
                self.remember(vault: vault, keyFile: keyFile)
                self.session = session
                self.finishUnlock()
            case .failure(let error):
                self.message = error.localizedDescription
            }
        }
    }

    func unlock(password: String) {
        guard let vaultURL else { return }
        let vaultPath = vaultURL.path
        let keyPath = keyFileURL?.path
        let delay = VaultBridge.failureDelay(after: failures)
        busy = true
        message = ""
        Task {
            if delay > 0 {
                try? await Task.sleep(nanoseconds: UInt64(delay) * 1_000_000)
            }
            let result = await Task.detached {
                Result { try VaultBridge.unlock(vault: vaultPath, keyFile: keyPath, password: password) }
            }.value
            self.busy = false
            switch result {
            case .success(let session):
                self.session = session
                self.failures = 0
                self.finishUnlock()
            case .failure(let error):
                self.failures += 1
                self.message = error.localizedDescription
            }
        }
    }

    private func finishUnlock() {
        do {
            try reload()
            autoLock.start()
            screen = .vault
        } catch {
            message = error.localizedDescription
            lock()
        }
    }

    func reload() throws {
        guard let session else { return }
        entries = try VaultBridge.summaries(session)
        try applySearch()
    }

    func applySearch() throws {
        guard let session else { return }
        filtered = try VaultBridge.search(session, query: query)
    }

    func fullEntry(_ row: VaultEntry) throws -> VaultEntry {
        guard let session else { throw NSError(domain: "work.daxiang.MyPassword", code: 6) }
        return try VaultBridge.entry(session, id: row.id)
    }

    func save(_ entry: VaultEntry) {
        guard let session else { return }
        run {
            _ = try VaultBridge.save(session, entry: entry)
            try self.reload()
        }
    }

    func delete(_ entry: VaultEntry) {
        guard let session else { return }
        run {
            try VaultBridge.delete(session, id: entry.id)
            try self.reload()
        }
    }

    func copyPassword(_ entry: VaultEntry) {
        guard let session else { return }
        do {
            let full = try VaultBridge.entry(session, id: entry.id)
            ClipboardGuard.shared.copyPassword(full.password)
            message = "口令已复制，约 20 秒后清除"
        } catch {
            message = error.localizedDescription
        }
    }

    func backup(to url: URL) {
        guard let session else { return }
        run {
            try VaultBridge.backup(session, dest: url.path)
            self.message = "已复制密文。这份备份不含密钥文件。"
        }
    }

    func changePassword(current: String, newPassword: String) {
        guard let session else { return }
        busy = true
        message = ""
        Task {
            let result = await Task.detached {
                Result { try VaultBridge.changePassword(session, current: current, newPassword: newPassword) }
            }.value
            self.busy = false
            if case .success = result {
                self.message = "主密码已更换。旧备份仍要用旧主密码才能打开。条目没有重新加密。"
                self.screen = .vault
            } else if case .failure(let error) = result {
                self.message = error.localizedDescription
            }
        }
    }

    func changeKeyFile(current: String, url: URL) {
        guard let session else { return }
        let path = url.path
        busy = true
        Task {
            let result = await Task.detached {
                Result { try VaultBridge.changeKeyFile(session, current: current, path: path) }
            }.value
            self.busy = false
            if case .success = result {
                self.keyFileURL = url
                self.storeBookmark(url, key: "keyFileBookmark")
                self.message = "已换了新的密钥文件。旧密钥文件没有删除，旧备份仍要用它。"
                self.screen = .vault
            } else if case .failure(let error) = result {
                self.message = error.localizedDescription
            }
        }
    }

    func disableKeyFile(current: String) {
        guard let session else { return }
        busy = true
        Task {
            let result = await Task.detached {
                Result { try VaultBridge.disableKeyFile(session, current: current) }
            }.value
            self.busy = false
            if case .success = result {
                self.keyFileURL = nil
                UserDefaults.standard.removeObject(forKey: "keyFileBookmark")
                self.message = "已改为只用主密码。强度就等于主密码加上 Argon2id。"
                self.screen = .vault
            } else if case .failure(let error) = result {
                self.message = error.localizedDescription
            }
        }
    }

    func prepareUnlock(_ url: URL) {
        vaultURL = url
        storeBookmark(url, key: "vaultBookmark")
        do {
            if try VaultBridge.requiresKeyFile(url.path) {
                keyFileURL = nil
            }
        } catch {
            message = error.localizedDescription
        }
        screen = .unlock
    }

    private func remember(vault: URL, keyFile: URL?) {
        vaultURL = vault
        keyFileURL = keyFile
        storeBookmark(vault, key: "vaultBookmark")
        if let keyFile {
            storeBookmark(keyFile, key: "keyFileBookmark")
        }
    }

    private func storeBookmark(_ url: URL, key: String) {
        guard let data = try? url.bookmarkData(options: .withSecurityScope, includingResourceValuesForKeys: nil, relativeTo: nil) else {
            return
        }
        UserDefaults.standard.set(data, forKey: key)
    }

    private func run(_ work: @escaping () throws -> Void) {
        busy = true
        message = ""
        Task {
            do {
                try work()
            } catch {
                self.message = error.localizedDescription
            }
            self.busy = false
        }
    }
}
