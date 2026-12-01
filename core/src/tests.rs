use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use unicode_normalization::UnicodeNormalization;

use crate::error::Kind;
use crate::format::{self, HEADER_LEN};
use crate::generate::{generate_password, Generator};
use crate::kdf::{self, hkdf_sha256, hkdf_sha256_raw};
use crate::sodium::{self, zeroize};
use crate::store::{self, atomic_replace};
use crate::vault::{self, create_vault, unlock_vault};
use crate::{failure_delay_ms, clipboard_still_ours, zero_string};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        sodium::init().unwrap();
        let mut n = [0u8; 8];
        unsafe { sodium::randombytes_buf(n.as_mut_ptr().cast(), 8) };
        let name: String = n.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir().join(format!("mypassword-{label}-{name}"));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|window| window == needle)
}

fn mode_owner_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{}", path.display());
}

fn runtime_passwords() -> (String, String) {
    let mut nfd = String::from("cafe");
    nfd.push('\u{0301}');
    nfd.push_str("-correct-horse-battery");
    let nfc = nfd.chars().nfc().collect::<String>();
    assert_ne!(nfd.as_bytes(), nfc.as_bytes());
    (nfd, nfc)
}

#[test]
fn hkdf_matches_rfc5869_and_domain_separation() {
    let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let expected = hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    let got = hkdf_sha256_raw(&ikm, &salt, &info, 42).unwrap();
    assert_eq!(got, expected);

    let seed = [7u8; 32];
    let file_a = [9u8; 32];
    let file_b = [8u8; 32];
    let with_a = hkdf_sha256(&seed, Some(&file_a)).unwrap();
    let with_b = hkdf_sha256(&seed, Some(&file_b)).unwrap();
    let password_only = hkdf_sha256(&seed, None).unwrap();
    assert_ne!(&*with_a, &*with_b);
    assert_ne!(&*with_a, &*password_only);
}

#[test]
fn default_parameters_come_from_libsodium_and_meet_the_floor() {
    let params = kdf::default_params().unwrap();
    let moderate_ops = kdf::moderate_opslimit().unwrap();
    assert_eq!(params.alg, kdf::argon2id_alg().unwrap());
    assert_eq!(params.opslimit, moderate_ops * kdf::CREATION_OPS_FACTOR);
    assert!(params.opslimit <= kdf::MAX_OPSLIMIT);
    assert!(params.memlimit >= kdf::MIN_MEMLIMIT);
    assert!(params.memlimit <= kdf::MAX_MEMLIMIT);
    assert!(kdf::moderate_memlimit().unwrap() >= 256 * 1024 * 1024);
    let mut floor = params;
    floor.opslimit = moderate_ops;
    assert!(kdf::validate_params(floor).is_ok());
    assert!(sodium::core_dumps_disabled());
}

#[test]
fn weak_or_huge_kdf_parameters_are_rejected_before_argon2() {
    let dir = TempDir::new("kdf");
    let cases = [
        (1u64, 256 * 1024 * 1024, 2u16),
        (3, 64 * 1024 * 1024, 2),
        (3, 2 * 1024 * 1024 * 1024, 2),
        (3, 256 * 1024 * 1024 + 1, 2),
        (3, 256 * 1024 * 1024, 1),
    ];
    for (index, (ops, mem, alg)) in cases.iter().enumerate() {
        let path = dir.path().join(format!("bad-{index}.mpv"));
        fs::write(&path, craft_header(*ops, *mem, *alg)).unwrap();
        let started = Instant::now();
        let err = unlock_vault(&path, None, "not-the-real-password").unwrap_err();
        assert_eq!(err.kind, Kind::KdfParams);
        assert!(started.elapsed() < Duration::from_millis(1500));
    }
    let path = dir.path().join("truncated.mpv");
    fs::write(&path, b"MYPVLT01").unwrap();
    assert_eq!(
        unlock_vault(&path, None, "not-the-real-password").unwrap_err().kind,
        Kind::Open
    );
}

#[test]
fn short_password_and_same_path_do_not_create_files() {
    let dir = TempDir::new("reject");
    let vault = dir.path().join("vault.mpv");
    let key = dir.path().join("vault.mpk");
    let err = create_vault(&vault, Some(&key), false, "short").unwrap_err();
    assert_eq!(err.kind, Kind::PasswordLength);
    assert!(!vault.exists());
    assert!(!key.exists());
    let err = create_vault(&vault, Some(&vault), false, "long-enough-password").unwrap_err();
    assert_eq!(err.kind, Kind::Args);
    assert!(!vault.exists());
}

#[test]
fn atomic_replace_keeps_the_previous_good_file() {
    let dir = TempDir::new("atomic");
    let path = dir.path().join("vault.mpv");
    fs::write(&path, b"GOOD").unwrap();
    let blocked = dir.path().join("vault.mpv.tmp");
    fs::create_dir(&blocked).unwrap();
    assert!(atomic_replace(&path, b"NEW").is_err());
    assert_eq!(fs::read(&path).unwrap(), b"GOOD");
    fs::remove_dir(&blocked).unwrap();
    atomic_replace(&path, b"NEW").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"NEW");
    assert_eq!(fs::read(store::backup_path(&path)).unwrap(), b"GOOD");
}

#[test]
fn password_generator_uses_only_the_selected_classes() {
    let spec = Generator {
        length: 20,
        lower: true,
        upper: true,
        digits: true,
        symbols: true,
    };
    for _ in 0..30 {
        let mut password = generate_password(&spec).unwrap();
        assert_eq!(password.chars().count(), 20);
        assert!(password.chars().any(|ch| ch.is_ascii_lowercase()));
        assert!(password.chars().any(|ch| ch.is_ascii_uppercase()));
        assert!(password.chars().any(|ch| ch.is_ascii_digit()));
        assert!(password.chars().any(|ch| "!@#$%^&*()-_=+[]{};:,.?".contains(ch)));
        zero_string(&mut password);
    }
    assert!(generate_password(&Generator {
        length: 4,
        lower: true,
        upper: false,
        digits: false,
        symbols: false,
    })
    .is_err());
}

#[test]
fn clipboard_and_failure_delay_follow_the_policy() {
    assert!(clipboard_still_ours("same-value", "same-value"));
    assert!(!clipboard_still_ours("same-value", "other-value"));
    assert!(!clipboard_still_ours("same-value", "same-valuE"));
    assert_eq!(failure_delay_ms(0), 0);
    assert_eq!(failure_delay_ms(1), 500);
    assert_eq!(failure_delay_ms(4), 4000);
    assert_eq!(failure_delay_ms(90), 4000);
}

#[test]
fn dropped_secret_is_gone() {
    sodium::init().unwrap();
    let mut password = generate_password(&Generator::default()).unwrap();
    let secret = crate::secret::SecretBuf::from_slice(password.as_bytes()).unwrap();
    let addr = secret.as_ptr() as usize;
    let len = secret.len();
    drop(secret);
    let mut buf = vec![0u8; len];
    let mut mem = fs::File::open("/proc/self/mem").unwrap();
    if mem.seek(SeekFrom::Start(addr as u64)).is_ok() && mem.read_exact(&mut buf).is_ok() {
        let same = buf
            .iter()
            .zip(password.as_bytes())
            .filter(|(got, want)| got == want)
            .count();
        assert_eq!(same, 0, "释放后仍有 {same} 个字节与口令相同");
    }
    let mut saved = password.as_bytes().to_vec();
    let str_addr = password.as_ptr() as usize;
    zero_string(&mut password);
    let mut buf = vec![0u8; saved.len()];
    if mem.seek(SeekFrom::Start(str_addr as u64)).is_ok() && mem.read_exact(&mut buf).is_ok() {
        let same = buf.iter().zip(saved.iter()).filter(|(got, want)| got == want).count();
        assert_eq!(same, 0, "字符串释放后仍有 {same} 个字节与口令相同");
    }
    zeroize(&mut saved);
}

#[test]
fn vault_roundtrip_locks_and_refuses_the_wrong_secrets() {
    let dir = TempDir::new("vault");
    let vault_path = dir.path().join("库.mpv");
    let key_path = dir.path().join("密钥.mpk");
    let (mut nfd, mut nfc) = runtime_passwords();
    let mut entry_password = generate_password(&Generator::default()).unwrap();
    let title = "标题-紫微垣-唯一";
    let url = "https://example.invalid/login";
    let username = "user-紫微";
    let notes = "笔记-不要出现在文件里";

    let mut vault = create_vault(&vault_path, Some(&key_path), false, &nfd).unwrap();
    assert!(requires_keyfile_of(&vault_path));
    mode_owner_only(&vault_path);
    mode_owner_only(&key_path);
    assert_eq!(fs::metadata(&key_path).unwrap().len(), 32);

    let first = vault
        .add(title, url, username, &entry_password, notes)
        .unwrap();
    let second = vault
        .add("第二个", "https://example.invalid/two", "other", "other-password-value", "")
        .unwrap();
    assert_eq!(vault.len().unwrap(), 2);
    let hits = vault.search("紫微").unwrap();
    assert_eq!(hits, vec![0]);
    let loaded = vault.get(&first).unwrap();
    assert_eq!(loaded.title, title);
    assert_eq!(loaded.url, url);
    assert_eq!(loaded.username, username);
    assert_eq!(loaded.password, entry_password);
    assert_eq!(loaded.notes, notes);
    assert!(loaded.modified_unix_ms >= loaded.created_unix_ms);

    let created = loaded.created_unix_ms;
    vault
        .update(&first, "改过的标题", url, username, &entry_password, notes)
        .unwrap();
    let updated = vault.get(&first).unwrap();
    assert_eq!(updated.created_unix_ms, created);
    assert_eq!(updated.title, "改过的标题");
    assert!(vault.search("改过的标题").unwrap().len() == 1);
    assert!(vault.search("紫微垣").unwrap().is_empty());

    let before_secret_change = fs::read(&vault_path).unwrap();
    assert!(!contains(&before_secret_change, entry_password.as_bytes()));
    assert!(!contains(&before_secret_change, nfd.as_bytes()));
    assert!(!contains(&before_secret_change, nfc.as_bytes()));
    assert!(!contains(&before_secret_change, title.as_bytes()));
    assert!(!contains(&before_secret_change, "改过的标题".as_bytes()));
    assert!(!contains(&before_secret_change, url.as_bytes()));
    assert!(!contains(&before_secret_change, username.as_bytes()));
    assert!(!contains(&before_secret_change, notes.as_bytes()));
    let key_bytes = fs::read(&key_path).unwrap();
    assert!(!contains(&before_secret_change, &key_bytes));
    assert_eq!(before_secret_change[60], 1);

    let backup = dir.path().join("备份.mpv");
    vault.backup_copy(&backup).unwrap();
    assert_eq!(fs::read(&backup).unwrap(), before_secret_change);
    assert_ne!(fs::read(&backup).unwrap(), key_bytes);
    let previous = fs::read(store::backup_path(&vault_path)).unwrap();
    assert_ne!(previous, before_secret_change);
    assert_eq!(format::parse_file(&previous).unwrap().records.len(), 2);

    let tampered_path = dir.path().join("挪动密文.mpv");
    tamper_swap_bodies(&vault_path, &tampered_path);
    let err = unlock_vault(&tampered_path, Some(&key_path), &nfd).unwrap_err();
    assert_eq!(err.kind, Kind::Open);

    let mut salted = before_secret_change.clone();
    salted[28] ^= 0xff;
    let salt_path = dir.path().join("改盐.mpv");
    fs::write(&salt_path, &salted).unwrap();
    assert_eq!(
        unlock_vault(&salt_path, Some(&key_path), &nfd).unwrap_err().kind,
        Kind::Password
    );

    vault.lock();
    assert!(vault.is_locked());
    match vault.list() {
        Err(err) => assert_eq!(err.kind, Kind::Locked),
        Ok(_) => panic!("锁定后不应该还能列出条目"),
    }

    let mut opened = unlock_vault(&vault_path, Some(&key_path), &nfc).unwrap();
    assert_eq!(opened.get(&first).unwrap().password, entry_password);
    assert_eq!(
        unlock_vault(&vault_path, None, &nfc).unwrap_err().kind,
        Kind::Keyfile
    );
    let wrong_key = dir.path().join("错的.mpk");
    fs::write(&wrong_key, [1u8; 32]).unwrap();
    let started = Instant::now();
    assert_eq!(
        unlock_vault(&vault_path, Some(&wrong_key), &nfc)
            .unwrap_err()
            .kind,
        Kind::Keyfile
    );
    assert!(started.elapsed() < Duration::from_millis(1500));
    assert_eq!(
        unlock_vault(&vault_path, Some(&key_path), "this is not the passphrase")
            .unwrap_err()
            .kind,
        Kind::Password
    );

    opened
        .change_master_password(&nfc, "replacement-passphrase-ok")
        .unwrap();
    let after_password = fs::read(&vault_path).unwrap();
    assert_ne!(&before_secret_change[..HEADER_LEN], &after_password[..HEADER_LEN]);
    assert_eq!(before_secret_change[HEADER_LEN..], after_password[HEADER_LEN..]);
    assert!(unlock_vault(&vault_path, Some(&key_path), &nfc).is_err());
    // 重新绑定不会立刻丢掉上一个已解锁的库。先锁定，避免明文留到函数结束。
    opened.lock();
    drop(opened);
    let mut opened = unlock_vault(&vault_path, Some(&key_path), "replacement-passphrase-ok").unwrap();
    assert_eq!(opened.get(&second).unwrap().username, "other");

    let new_key = dir.path().join("新密钥.mpk");
    let before_key_change = fs::read(&vault_path).unwrap();
    opened
        .change_keyfile("replacement-passphrase-ok", &new_key)
        .unwrap();
    let after_key = fs::read(&vault_path).unwrap();
    assert_ne!(&before_key_change[..HEADER_LEN], &after_key[..HEADER_LEN]);
    assert_eq!(before_key_change[HEADER_LEN..], after_key[HEADER_LEN..]);
    assert_eq!(
        unlock_vault(&vault_path, Some(&key_path), "replacement-passphrase-ok")
            .unwrap_err()
            .kind,
        Kind::Keyfile
    );
    opened.lock();
    drop(opened);
    let mut opened = unlock_vault(&vault_path, Some(&new_key), "replacement-passphrase-ok").unwrap();
    opened.delete(&second).unwrap();
    assert!(opened.get(&second).is_err());
    assert_eq!(opened.len().unwrap(), 1);
    opened.lock();

    drop(loaded);
    drop(updated);
    let nfd_bytes = nfd.as_bytes().to_vec();
    let nfc_bytes = nfc.as_bytes().to_vec();
    let entry_bytes = entry_password.as_bytes().to_vec();
    zero_string(&mut nfd);
    zero_string(&mut nfc);
    zero_string(&mut entry_password);
    drop(opened);
    drop(vault);
    drop(before_secret_change);
    drop(salted);
    drop(key_bytes);
    drop(after_password);
    drop(before_key_change);
    drop(after_key);
    let mut needles = vec![
        nfd_bytes,
        nfc_bytes,
        entry_bytes,
    ];
    assert_secrets_not_in_process(&needles);
    for needle in &mut needles {
        zeroize(needle);
    }
}

#[test]
fn password_only_vault_is_explicit_and_uses_the_other_domain() {
    let dir = TempDir::new("password-only");
    let vault_path = dir.path().join("only.mpv");
    let vault = create_vault(&vault_path, None, true, "password-only-passphrase").unwrap();
    drop(vault);
    let bytes = fs::read(&vault_path).unwrap();
    assert_eq!(bytes[60], 0);
    assert!(bytes[61..93].iter().all(|byte| *byte == 0));
    assert!(!vault::requires_keyfile(&vault_path).unwrap());
    assert_eq!(
        unlock_vault(&vault_path, None, "wrong-password-value-here")
            .unwrap_err()
            .kind,
        Kind::Password
    );
    unlock_vault(&vault_path, None, "password-only-passphrase").unwrap();
}

#[test]
fn ffi_create_add_and_lock() {
    let dir = TempDir::new("ffi");
    let vault_path = dir.path().join("ffi.mpv");
    let key_path = dir.path().join("ffi.mpk");
    let password = b"ffi-passphrase-value";
    let mut session = std::ptr::null_mut();
    let mut err = [0i8; 256];
    let vault_c = c_path(&vault_path);
    let key_c = c_path(&key_path);
    let rc = crate::ffi::vault_create(
        vault_c.as_ptr(),
        key_c.as_ptr(),
        0,
        password.as_ptr(),
        password.len(),
        &mut session,
        err.as_mut_ptr(),
        err.len(),
    );
    assert_eq!(rc, 0, "{}", c_string(&err));
    assert!(!session.is_null());
    let mut id = [0u8; 16];
    let rc = crate::ffi::vault_entry_upsert(
        session,
        std::ptr::null(),
        cstr("标题"),
        cstr("https://example.invalid"),
        cstr("名字"),
        cstr("条目口令"),
        cstr("笔记"),
        id.as_mut_ptr(),
        err.as_mut_ptr(),
        err.len(),
    );
    assert_eq!(rc, 0, "{}", c_string(&err));
    let mut title = [0i8; 64];
    let mut url = [0i8; 128];
    let mut username = [0i8; 64];
    let mut pw = [0i8; 64];
    let mut notes = [0i8; 64];
    let mut created = 0i64;
    let mut modified = 0i64;
    let rc = crate::ffi::vault_entry_get(
        session,
        id.as_ptr(),
        title.as_mut_ptr(),
        title.len(),
        url.as_mut_ptr(),
        url.len(),
        username.as_mut_ptr(),
        username.len(),
        pw.as_mut_ptr(),
        pw.len(),
        notes.as_mut_ptr(),
        notes.len(),
        &mut created,
        &mut modified,
        err.as_mut_ptr(),
        err.len(),
    );
    assert_eq!(rc, 0, "{}", c_string(&err));
    assert_eq!(c_string(&pw), "条目口令");
    crate::ffi::vault_memzero(pw.as_mut_ptr().cast(), pw.len());
    crate::ffi::vault_lock(session);
    assert_eq!(crate::ffi::vault_entry_count(session), 0);
    crate::ffi::vault_session_free(session);
    let mut required = 0;
    let rc = crate::ffi::vault_requires_keyfile(
        vault_c.as_ptr(),
        &mut required,
        err.as_mut_ptr(),
        err.len(),
    );
    assert_eq!(rc, 0);
    assert_eq!(required, 1);
}

fn requires_keyfile_of(path: &Path) -> bool {
    vault::requires_keyfile(path).unwrap()
}

fn tamper_swap_bodies(src: &Path, dest: &Path) {
    let bytes = fs::read(src).unwrap();
    let mut parsed = format::parse_file(&bytes).unwrap();
    assert!(parsed.records.len() >= 2);
    let (left, right) = parsed.records.split_at_mut(1);
    std::mem::swap(&mut left[0].body, &mut right[0].body);
    std::mem::swap(&mut left[0].body_nonce, &mut right[0].body_nonce);
    let out = format::encode_file(&parsed.header, &parsed.records).unwrap();
    fs::write(dest, out).unwrap();
}

fn craft_header(opslimit: u64, memlimit: u64, alg: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; HEADER_LEN + 4];
    bytes[..8].copy_from_slice(b"MYPVLT01");
    bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
    bytes[10..12].copy_from_slice(&alg.to_le_bytes());
    bytes[12..20].copy_from_slice(&opslimit.to_le_bytes());
    bytes[20..28].copy_from_slice(&memlimit.to_le_bytes());
    bytes
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn c_path(path: &Path) -> std::ffi::CString {
    std::ffi::CString::new(path.to_str().unwrap()).unwrap()
}

fn cstr(text: &str) -> *const i8 {
    let leaked = Box::leak(std::ffi::CString::new(text).unwrap().into_boxed_c_str());
    leaked.as_ptr()
}

fn c_string(bytes: &[i8]) -> String {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    let slice = &bytes[..end];
    let bytes = slice.iter().map(|byte| *byte as u8).collect::<Vec<_>>();
    String::from_utf8_lossy(&bytes).into_owned()
}


fn assert_secrets_not_in_process(needles: &[Vec<u8>]) {
    #[cfg(target_os = "linux")]
    {
        if needles.is_empty() || needles.iter().any(|needle| needle.is_empty()) {
            return;
        }
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let mut mem = fs::File::open("/proc/self/mem").unwrap();
        let mut page = vec![0u8; 4096];
        let keep = needles.iter().map(Vec::len).max().unwrap() - 1;
        let mut carry = vec![0u8; keep];
        #[allow(unused_assignments)]
        let mut carry_len = 0usize;
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else { continue };
            let Some(perms) = parts.next() else { continue };
            if !perms.contains('r') {
                continue;
            }
            let Some((start_s, end_s)) = range.split_once('-') else { continue };
            let Ok(start) = usize::from_str_radix(start_s, 16) else { continue };
            let Ok(end) = usize::from_str_radix(end_s, 16) else { continue };
            if end <= start || end - start > 1024 * 1024 * 1024 {
                continue;
            }
            let mut offset = start;
            #[allow(unused_assignments)]
            {
                carry_len = 0;
            }
            while offset < end {
                let chunk = (end - offset).min(page.len());
                if mem.seek(SeekFrom::Start(offset as u64)).is_err()
                    || mem.read_exact(&mut page[..chunk]).is_err()
                {
                    offset += chunk;
                    carry_len = 0;
                    continue;
                }
                if carry_len > 0 {
                    let mut bridge = vec![0u8; carry_len + chunk];
                    bridge[..carry_len].copy_from_slice(&carry[..carry_len]);
                    bridge[carry_len..].copy_from_slice(&page[..chunk]);
                    reject_matches(&bridge, offset - carry_len, needles, &page, &carry, carry_len);
                    zeroize(&mut bridge);
                }
                reject_matches(&page[..chunk], offset, needles, &page, &carry, 0);
                if keep > 0 {
                    let n = keep.min(chunk);
                    carry[..n].copy_from_slice(&page[chunk - n..chunk]);
                    if n < carry.len() {
                        zeroize(&mut carry[n..]);
                    }
                    carry_len = n;
                }
                zeroize(&mut page[..chunk]);
                offset += chunk;
            }
        }
        zeroize(&mut page);
        zeroize(&mut carry);
    }
}

fn reject_matches(
    hay: &[u8],
    base: usize,
    needles: &[Vec<u8>],
    page: &[u8],
    carry: &[u8],
    only_before: usize,
) {
    for (index, needle) in needles.iter().enumerate() {
        if hay.len() < needle.len() {
            continue;
        }
        let mut pos = 0;
        while pos + needle.len() <= hay.len() {
            if only_before > 0 && pos >= only_before {
                break;
            }
            if &hay[pos..pos + needle.len()] == needle.as_slice() {
                let abs = base + pos;
                if !overlaps(abs, needle.len(), needle.as_ptr() as usize, needle.len())
                    && !overlaps(abs, needle.len(), page.as_ptr() as usize, page.len())
                    && !overlaps(abs, needle.len(), carry.as_ptr() as usize, carry.len())
                {
                    panic!("锁定后仍能在进程内存找到秘密：第 {index} 份，长度 {}", needle.len());
                }
            }
            pos += 1;
        }
    }
}

fn overlaps(a: usize, a_len: usize, b: usize, b_len: usize) -> bool {
    a < b.saturating_add(b_len) && a.saturating_add(a_len) > b
}
