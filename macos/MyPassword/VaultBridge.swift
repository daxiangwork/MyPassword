import Foundation

struct VaultEntry: Identifiable {
    var id: [UInt8]
    var title: String
    var username: String
    var url: String
    var password: String
    var notes: String
    var created: Int64
    var modified: Int64

    var swiftID: String {
        id.map { String(format: "%02x", $0) }.joined()
    }
}

enum VaultBridge {
    private static let queue = DispatchQueue(label: "work.daxiang.MyPassword.core")

    static func create(vault: String, keyFile: String?, password: String) throws -> OpaquePointer {
        try queue.sync {
            try call(password: password) { bytes, count, session, err in
                vault_create(
                    vault,
                    keyFile,
                    keyFile == nil ? 1 : 0,
                    bytes,
                    count,
                    session,
                    err,
                    errCount
                )
            }
        }
    }

    static func unlock(vault: String, keyFile: String?, password: String) throws -> OpaquePointer {
        try queue.sync {
            try call(password: password) { bytes, count, session, err in
                vault_unlock(vault, keyFile, bytes, count, session, err, errCount)
            }
        }
    }

    static func lock(_ session: OpaquePointer) {
        queue.sync { vault_lock(session) }
    }

    static func free(_ session: OpaquePointer) {
        queue.sync { vault_session_free(session) }
    }

    static func requiresKeyFile(_ path: String) throws -> Bool {
        try queue.sync {
            var required: Int32 = 0
            var err = [CChar](repeating: 0, count: errCount)
            let code = path.withCString { vault_requires_keyfile($0, &required, &err, errCount) }
            if code != VAULT_OK { throw failure(code, err) }
            return required != 0
        }
    }

    static func summaries(_ session: OpaquePointer) throws -> [VaultEntry] {
        try queue.sync {
            let count = vault_entry_count(session)
            var rows: [VaultEntry] = []
            for index in 0..<count {
                var id = [UInt8](repeating: 0, count: 16)
                var title = [CChar](repeating: 0, count: 2048)
                var username = [CChar](repeating: 0, count: 2048)
                var err = [CChar](repeating: 0, count: errCount)
                let code = vault_entry_summary(
                    session, index, &id, &title, title.count, &username, username.count, &err, errCount
                )
                if code != VAULT_OK { throw failure(code, err) }
                rows.append(VaultEntry(
                    id: id,
                    title: decode(title),
                    username: decode(username),
                    url: "",
                    password: "",
                    notes: "",
                    created: 0,
                    modified: 0
                ))
                zero(&title)
                zero(&username)
            }
            return rows
        }
    }

    static func entry(_ session: OpaquePointer, id: [UInt8]) throws -> VaultEntry {
        try queue.sync {
            var id = id
            var title = [CChar](repeating: 0, count: 2048)
            var url = [CChar](repeating: 0, count: 4096)
            var username = [CChar](repeating: 0, count: 2048)
            var password = [CChar](repeating: 0, count: 2048)
            var notes = [CChar](repeating: 0, count: 8192)
            var created: Int64 = 0
            var modified: Int64 = 0
            var err = [CChar](repeating: 0, count: errCount)
            let code = vault_entry_get(
                session, &id, &title, title.count, &url, url.count, &username, username.count,
                &password, password.count, &notes, notes.count, &created, &modified, &err, errCount
            )
            if code != VAULT_OK {
                zero(&password)
                throw failure(code, err)
            }
            let row = VaultEntry(
                id: id,
                title: decode(title),
                username: decode(username),
                url: decode(url),
                password: decode(password),
                notes: decode(notes),
                created: created,
                modified: modified
            )
            zero(&title)
            zero(&url)
            zero(&username)
            zero(&password)
            zero(&notes)
            return row
        }
    }

    static func save(_ session: OpaquePointer, entry: VaultEntry) throws -> [UInt8] {
        try queue.sync {
            var idOut = [UInt8](repeating: 0, count: 16)
            var err = [CChar](repeating: 0, count: errCount)
            let existing: [UInt8]? = entry.id.count == 16 ? entry.id : nil
            let code = withCStrings(entry.title, entry.url, entry.username, entry.password, entry.notes) {
                title, url, username, password, notes in
                if let existing {
                    return existing.withUnsafeBufferPointer { raw in
                        vault_entry_upsert(
                            session, raw.baseAddress, title, url, username, password, notes,
                            &idOut, &err, errCount
                        )
                    }
                }
                return vault_entry_upsert(
                    session, nil, title, url, username, password, notes, &idOut, &err, errCount
                )
            }
            if code != VAULT_OK { throw failure(code, err) }
            return idOut
        }
    }

    static func delete(_ session: OpaquePointer, id: [UInt8]) throws {
        try queue.sync {
            var id = id
            var err = [CChar](repeating: 0, count: errCount)
            let code = vault_entry_delete(session, &id, &err, errCount)
            if code != VAULT_OK { throw failure(code, err) }
        }
    }

    static func search(_ session: OpaquePointer, query: String) throws -> [Int] {
        try queue.sync {
            let total = Int(vault_entry_count(session))
            var indexes = [UInt32](repeating: 0, count: max(total, 1))
            var count = UInt32(indexes.count)
            var err = [CChar](repeating: 0, count: errCount)
            let code = query.withCString {
                vault_search(session, $0, &indexes, &count, &err, errCount)
            }
            if code != VAULT_OK { throw failure(code, err) }
            return indexes.prefix(Int(count)).map { Int($0) }
        }
    }

    static func changePassword(_ session: OpaquePointer, current: String, newPassword: String) throws {
        try queue.sync {
            var err = [CChar](repeating: 0, count: errCount)
            let code = withSecret(current) { currentBytes, currentCount in
                withSecret(newPassword) { newBytes, newCount in
                    vault_change_master_password(
                        session, currentBytes, currentCount, newBytes, newCount, &err, errCount
                    )
                }
            }
            if code != VAULT_OK { throw failure(code, err) }
        }
    }

    static func changeKeyFile(_ session: OpaquePointer, current: String, path: String) throws {
        try queue.sync {
            var err = [CChar](repeating: 0, count: errCount)
            let code = withSecret(current) { bytes, count in
                path.withCString { vault_change_keyfile(session, bytes, count, $0, &err, errCount) }
            }
            if code != VAULT_OK { throw failure(code, err) }
        }
    }

    static func disableKeyFile(_ session: OpaquePointer, current: String) throws {
        try queue.sync {
            var err = [CChar](repeating: 0, count: errCount)
            let code = withSecret(current) { bytes, count in
                vault_disable_keyfile(session, bytes, count, &err, errCount)
            }
            if code != VAULT_OK { throw failure(code, err) }
        }
    }

    static func backup(_ session: OpaquePointer, dest: String) throws {
        try queue.sync {
            var err = [CChar](repeating: 0, count: errCount)
            let code = dest.withCString { vault_backup_copy(session, $0, &err, errCount) }
            if code != VAULT_OK { throw failure(code, err) }
        }
    }

    static func generate(length: Int = 20) throws -> String {
        try queue.sync {
            var out = [CChar](repeating: 0, count: length + 1)
            var err = [CChar](repeating: 0, count: errCount)
            let code = vault_generate_password(
                length, 1, 1, 1, 1, &out, out.count, &err, errCount
            )
            if code != VAULT_OK {
                zero(&out)
                throw failure(code, err)
            }
            let text = decode(out)
            zero(&out)
            return text
        }
    }

    static func failureDelay(after failures: UInt32) -> UInt32 {
        queue.sync { vault_failure_delay_ms(failures) }
    }

    static func clipboardStillOurs(written: String, current: String) -> Bool {
        queue.sync {
            written.withCString { left in
                current.withCString { vault_clipboard_still_ours(left, $0) != 0 }
            }
        }
    }

    static func version() -> String {
        queue.sync { String(cString: vault_core_version()) }
    }
}

private let errCount = 512

private func call(
    password: String,
    _ body: (UnsafePointer<UInt8>?, Int, UnsafeMutablePointer<OpaquePointer?>, UnsafeMutablePointer<CChar>) -> Int32
) throws -> OpaquePointer {
    var session: OpaquePointer?
    var err = [CChar](repeating: 0, count: errCount)
    let code: Int32 = try withSecretResult(password) { bytes, count in
        body(bytes, count, &session, &err)
    }
    if code != VAULT_OK || session == nil {
        if let session { vault_session_free(session) }
        throw failure(code, err)
    }
    return session!
}

private func withSecret<T>(_ text: String, _ body: (UnsafePointer<UInt8>?, Int) -> T) -> T {
    var bytes = Array(text.utf8)
    defer { zero(&bytes) }
    return bytes.withUnsafeBufferPointer { buf in
        body(buf.baseAddress, buf.count)
    }
}

private func withSecretResult<T>(_ text: String, _ body: (UnsafePointer<UInt8>?, Int) throws -> T) throws -> T {
    var bytes = Array(text.utf8)
    defer { zero(&bytes) }
    return try bytes.withUnsafeBufferPointer { buf in
        try body(buf.baseAddress, buf.count)
    }
}

private func withCStrings<T>(
    _ title: String, _ url: String, _ username: String, _ password: String, _ notes: String,
    _ body: (UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafePointer<CChar>) -> T
) -> T {
    title.withCString { title in
        url.withCString { url in
            username.withCString { username in
                password.withCString { password in
                    notes.withCString { notes in
                        body(title, url, username, password, notes)
                    }
                }
            }
        }
    }
}

private func decode(_ bytes: [CChar]) -> String {
    let data = bytes.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
    return String(bytes: data, encoding: .utf8) ?? ""
}

private func failure(_ code: Int32, _ buf: [CChar]) -> NSError {
    let message = decode(buf)
    let text = message.isEmpty ? "操作失败（\(code)）" : message
    return NSError(domain: "work.daxiang.MyPassword", code: Int(code), userInfo: [
        NSLocalizedDescriptionKey: text
    ])
}

private func zero(_ bytes: inout [CChar]) {
    bytes.withUnsafeMutableBytes { vault_memzero($0.baseAddress, $0.count) }
}

private func zero(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { vault_memzero($0.baseAddress, $0.count) }
}
