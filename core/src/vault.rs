//! 解锁会话。锁定时丢掉 VMK、条目密钥和解密出来的字段。

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::aead::{open, seal};
use crate::error::{self, VaultError};
use crate::format::{
    aad_entry_body, aad_entry_key, decode_payload, encode_file, encode_header_prefix,
    encode_payload, parse_file, EntryPlain, Header, StoredRecord, MAX_FILE,
};
use crate::kdf::{self, derive_kek, keyfile_hash, normalize_password};
use crate::secret::SecretBuf;
use crate::sodium::{self, constant_time_eq, random_array, zeroize};
use crate::store::{self, atomic_replace, normalized_path, read_vault_file};

const MAX_SHORT: usize = 2048;
const MAX_URL: usize = 4096;
const MAX_NOTES: usize = 65_536;

pub struct Vault {
    inner: Option<Inner>,
}

struct Inner {
    path: PathBuf,
    keyfile_path: Option<PathBuf>,
    header: Header,
    vmk: SecretBuf,
    entries: Vec<OpenEntry>,
}

struct OpenEntry {
    id: [u8; 16],
    key: SecretBuf,
    title: SecretBuf,
    url: SecretBuf,
    username: SecretBuf,
    password: SecretBuf,
    notes: SecretBuf,
    created_unix_ms: u64,
    modified_unix_ms: u64,
    key_nonce: [u8; 24],
    key_wrapped: [u8; 48],
    body_nonce: [u8; 24],
    body: Vec<u8>,
}

pub struct Summary {
    pub id: [u8; 16],
    pub title: String,
    pub username: String,
}

pub struct EntryData {
    pub id: [u8; 16],
    pub title: String,
    pub url: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub created_unix_ms: u64,
    pub modified_unix_ms: u64,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Vault([redacted])")
    }
}

impl std::fmt::Debug for EntryData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EntryData([redacted])")
    }
}

impl EntryData {
    pub fn zeroize_secrets(&mut self) {
        zero_string(&mut self.title);
        zero_string(&mut self.url);
        zero_string(&mut self.username);
        zero_string(&mut self.password);
        zero_string(&mut self.notes);
    }
}

impl Drop for EntryData {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl Drop for Summary {
    fn drop(&mut self) {
        zero_string(&mut self.title);
        zero_string(&mut self.username);
    }
}

pub fn unlock_vault(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    password: &str,
) -> Result<Vault, VaultError> {
    let vault_path = normalized_path(vault_path)?;
    let bytes = read_vault_file(&vault_path, MAX_FILE)?;
    let parsed = parse_file(&bytes)?;
    // 参数不合法就停，不开始 Argon2id。
    kdf::validate_params(parsed.header.params)?;

    let keyfile = if parsed.header.keyfile_required {
        let path = keyfile_path.ok_or_else(error::keyfile_err)?;
        let path = normalized_path(path)?;
        if path == vault_path {
            return Err(error::same_path_err());
        }
        let key = load_keyfile(&path)?;
        let hash = keyfile_hash(&key)?;
        if !constant_time_eq(&hash, &parsed.header.keyfile_hash) {
            return Err(error::keyfile_err());
        }
        Some((path, key))
    } else {
        None
    };

    let password = normalize_password(password)?;
    let kek = derive_kek(
        password,
        keyfile.as_ref().map(|(_, key)| key.as_ref()),
        &parsed.header.salt,
        parsed.header.params,
    )?;
    let vmk = open_vmk(&kek, &parsed.header)?;
    drop(kek);
    if vmk.len() != 32 {
        return Err(error::password_err());
    }

    let mut entries = Vec::with_capacity(parsed.records.len());
    for record in &parsed.records {
        entries.push(open_record(&vmk, &parsed.header.vault_id, record)?);
    }

    Ok(Vault {
        inner: Some(Inner {
            path: vault_path,
            keyfile_path: keyfile.map(|(path, _)| path),
            header: parsed.header,
            vmk,
            entries,
        }),
    })
}

pub fn requires_keyfile(vault_path: &Path) -> Result<bool, VaultError> {
    let vault_path = normalized_path(vault_path)?;
    let bytes = read_vault_file(&vault_path, MAX_FILE)?;
    let parsed = parse_file(&bytes)?;
    kdf::validate_params(parsed.header.params)?;
    Ok(parsed.header.keyfile_required)
}

impl Vault {
    pub fn lock(&mut self) {
        self.inner = None;
    }

    pub fn is_locked(&self) -> bool {
        self.inner.is_none()
    }

    pub fn path(&self) -> Result<&Path, VaultError> {
        Ok(&self.inner()?.path)
    }

    pub fn len(&self) -> Result<usize, VaultError> {
        Ok(self.inner()?.entries.len())
    }

    pub fn list(&self) -> Result<Vec<Summary>, VaultError> {
        let inner = self.inner()?;
        let mut out = Vec::with_capacity(inner.entries.len());
        for entry in &inner.entries {
            out.push(Summary {
                id: entry.id,
                title: secret_text(&entry.title)?,
                username: secret_text(&entry.username)?,
            });
        }
        Ok(out)
    }

    pub fn get(&self, id: &[u8; 16]) -> Result<EntryData, VaultError> {
        let entry = self.find(id)?;
        Ok(EntryData {
            id: entry.id,
            title: secret_text(&entry.title)?,
            url: secret_text(&entry.url)?,
            username: secret_text(&entry.username)?,
            password: secret_text(&entry.password)?,
            notes: secret_text(&entry.notes)?,
            created_unix_ms: entry.created_unix_ms,
            modified_unix_ms: entry.modified_unix_ms,
        })
    }

    pub fn search(&self, query: &str) -> Result<Vec<usize>, VaultError> {
        let inner = self.inner()?;
        let mut needle = query.to_lowercase();
        let mut hits = Vec::new();
        for (index, entry) in inner.entries.iter().enumerate() {
            if needle.is_empty()
                || field_has(&entry.title, &needle)
                || field_has(&entry.username, &needle)
                || field_has(&entry.url, &needle)
                || field_has(&entry.notes, &needle)
            {
                hits.push(index);
            }
        }
        zero_string(&mut needle);
        Ok(hits)
    }

    pub fn add(
        &mut self,
        title: &str,
        url: &str,
        username: &str,
        password: &str,
        notes: &str,
    ) -> Result<[u8; 16], VaultError> {
        let id = random_array::<16>()?;
        let now = now_ms();
        let mut entry = OpenEntry {
            id,
            key: random_secret(32)?,
            title: text_secret(title, MAX_SHORT)?,
            url: text_secret(url, MAX_URL)?,
            username: text_secret(username, MAX_SHORT)?,
            password: text_secret(password, MAX_SHORT)?,
            notes: text_secret(notes, MAX_NOTES)?,
            created_unix_ms: now,
            modified_unix_ms: now,
            key_nonce: [0u8; 24],
            key_wrapped: [0u8; 48],
            body_nonce: [0u8; 24],
            body: Vec::new(),
        };
        {
            let inner = self.inner()?;
            reseal(&inner.vmk, &inner.header.vault_id, &mut entry)?;
        }
        let stored = stored_from(&entry);
        let inner = self.inner_mut()?;
        let mut records = snapshot(inner);
        records.push(stored);
        save_records(inner, &records)?;
        inner.entries.push(entry);
        Ok(id)
    }

    pub fn update(
        &mut self,
        id: &[u8; 16],
        title: &str,
        url: &str,
        username: &str,
        password: &str,
        notes: &str,
    ) -> Result<(), VaultError> {
        let created = self.find(id)?.created_unix_ms;
        let index = self.index_of(id)?;
        let mut replacement = OpenEntry {
            id: *id,
            key: random_secret(32)?,
            title: text_secret(title, MAX_SHORT)?,
            url: text_secret(url, MAX_URL)?,
            username: text_secret(username, MAX_SHORT)?,
            password: text_secret(password, MAX_SHORT)?,
            notes: text_secret(notes, MAX_NOTES)?,
            created_unix_ms: created,
            modified_unix_ms: now_ms(),
            key_nonce: [0u8; 24],
            key_wrapped: [0u8; 48],
            body_nonce: [0u8; 24],
            body: Vec::new(),
        };
        {
            let inner = self.inner()?;
            reseal(&inner.vmk, &inner.header.vault_id, &mut replacement)?;
        }
        let stored = stored_from(&replacement);
        let inner = self.inner_mut()?;
        let mut records = snapshot(inner);
        records[index] = stored;
        save_records(inner, &records)?;
        inner.entries[index] = replacement;
        Ok(())
    }

    pub fn delete(&mut self, id: &[u8; 16]) -> Result<(), VaultError> {
        let index = self.index_of(id)?;
        let inner = self.inner_mut()?;
        let mut records = snapshot(inner);
        records.remove(index);
        save_records(inner, &records)?;
        inner.entries.remove(index);
        Ok(())
    }

    pub fn change_master_password(
        &mut self,
        current: &str,
        new_password: &str,
    ) -> Result<(), VaultError> {
        let current_pw = normalize_password(current)?;
        let new_pw = normalize_password(new_password)?;
        let inner = self.inner_mut()?;
        let keyfile = load_session_keyfile(inner)?;
        let kek = derive_kek(
            current_pw,
            keyfile.as_deref(),
            &inner.header.salt,
            inner.header.params,
        )?;
        let opened = open_vmk(&kek, &inner.header)?;
        if !constant_time_eq(&opened, &inner.vmk) {
            return Err(error::password_err());
        }
        drop(kek);
        drop(opened);

        let mut header = inner.header.clone();
        header.salt = random_array()?;
        let new_kek = derive_kek(
            new_pw,
            keyfile.as_deref(),
            &header.salt,
            header.params,
        )?;
        seal_vmk(&new_kek, &inner.vmk, &mut header)?;
        let records = snapshot(inner);
        let bytes = encode_file(&header, &records)?;
        let path = inner.path.clone();
        atomic_replace(&path, &bytes)?;
        if vmk_in_file(&path, &new_kek, &inner.vmk).unwrap_or(false) {
            inner.header = header;
            drop(new_kek);
            Ok(())
        } else {
            let _ = store::restore_backup(&path);
            drop(new_kek);
            Err(error::open_err())
        }
    }

    pub fn change_keyfile(&mut self, current: &str, new_path: &Path) -> Result<(), VaultError> {
        let new_path = normalized_path(new_path)?;
        let inner = self.inner()?;
        if new_path == inner.path {
            return Err(error::same_path_err());
        }
        if new_path.exists() {
            return Err(error::exists_err());
        }
        let current_pw = normalize_password(current)?;
        let old_key = load_session_keyfile(inner)?;
        let kek = derive_kek(
            current_pw,
            old_key.as_deref(),
            &inner.header.salt,
            inner.header.params,
        )?;
        let opened = open_vmk(&kek, &inner.header)?;
        if !constant_time_eq(&opened, &inner.vmk) {
            return Err(error::password_err());
        }
        drop(kek);
        drop(opened);

        let new_key = random_secret(32)?;
        let mut header = inner.header.clone();
        header.salt = random_array()?;
        header.keyfile_required = true;
        header.keyfile_hash = keyfile_hash(&new_key)?;
        let fresh_pw = normalize_password(current)?;
        let new_kek = derive_kek(fresh_pw, Some(new_key.as_ref()), &header.salt, header.params)?;
        seal_vmk(&new_kek, &inner.vmk, &mut header)?;
        store::write_new_secret_file(&new_path, &new_key)?;
        let records = snapshot(inner);
        let bytes = encode_file(&header, &records)?;
        let vault_path = inner.path.clone();
        if let Err(err) = atomic_replace(&vault_path, &bytes) {
            store::remove_if_exists(&new_path);
            return Err(err);
        }
        let written = load_keyfile(&new_path)?;
        let opened = vmk_in_file(&vault_path, &new_kek, &inner.vmk).unwrap_or(false);
        if !constant_time_eq(&written, &new_key) || !opened {
            let _ = store::restore_backup(&vault_path);
            store::remove_if_exists(&new_path);
            return Err(error::open_err());
        }
        let inner = self.inner_mut()?;
        inner.header = header;
        inner.keyfile_path = Some(new_path);
        drop(new_kek);
        drop(new_key);
        Ok(())
    }

    pub fn disable_keyfile(&mut self, current: &str) -> Result<(), VaultError> {
        let current_pw = normalize_password(current)?;
        let inner = self.inner_mut()?;
        let old_key = load_session_keyfile(inner)?;
        let kek = derive_kek(
            current_pw,
            old_key.as_deref(),
            &inner.header.salt,
            inner.header.params,
        )?;
        let opened = open_vmk(&kek, &inner.header)?;
        if !constant_time_eq(&opened, &inner.vmk) {
            return Err(error::password_err());
        }
        drop(kek);
        drop(opened);

        // 再标准化一次，因为上一份已经被 crypto_pwhash 清掉。
        let again = normalize_password(current)?;
        let mut header = inner.header.clone();
        header.salt = random_array()?;
        header.keyfile_required = false;
        header.keyfile_hash = [0u8; 32];
        let new_kek = derive_kek(again, None, &header.salt, header.params)?;
        seal_vmk(&new_kek, &inner.vmk, &mut header)?;
        let records = snapshot(inner);
        let bytes = encode_file(&header, &records)?;
        let path = inner.path.clone();
        atomic_replace(&path, &bytes)?;
        if vmk_in_file(&path, &new_kek, &inner.vmk).unwrap_or(false) {
            inner.header = header;
            inner.keyfile_path = None;
            drop(new_kek);
            Ok(())
        } else {
            let _ = store::restore_backup(&path);
            drop(new_kek);
            Err(error::open_err())
        }
    }

    pub fn backup_copy(&self, dest: &Path) -> Result<(), VaultError> {
        let inner = self.inner()?;
        let dest = normalized_path(dest)?;
        if dest == inner.path {
            return Err(error::same_path_err());
        }
        store::copy_file_exclusive(&inner.path, &dest)
    }

    fn inner(&self) -> Result<&Inner, VaultError> {
        self.inner.as_ref().ok_or_else(error::locked_err)
    }

    fn inner_mut(&mut self) -> Result<&mut Inner, VaultError> {
        self.inner.as_mut().ok_or_else(error::locked_err)
    }

    fn index_of(&self, id: &[u8; 16]) -> Result<usize, VaultError> {
        self.inner()?
            .entries
            .iter()
            .position(|entry| constant_time_eq(&entry.id, id))
            .ok_or_else(error::not_found_err)
    }

    fn find(&self, id: &[u8; 16]) -> Result<&OpenEntry, VaultError> {
        let index = self.index_of(id)?;
        Ok(&self.inner()?.entries[index])
    }
}

/// 写完库之后，用刚保存的密钥文件和主密码重新打开。打不开就把这次创建的文件删掉。
pub fn create_vault(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    password_only: bool,
    password: &str,
) -> Result<Vault, VaultError> {
    write_new_vault(vault_path, keyfile_path, password_only, password)?;
    match unlock_vault(vault_path, keyfile_path, password) {
        Ok(vault) => Ok(vault),
        Err(err) => {
            if let Ok(path) = normalized_path(vault_path) {
                store::remove_if_exists(&path);
            }
            if let Some(path) = keyfile_path {
                if let Ok(path) = normalized_path(path) {
                    store::remove_if_exists(&path);
                }
            }
            Err(err)
        }
    }
}

fn write_new_vault(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    password_only: bool,
    password: &str,
) -> Result<(), VaultError> {
    let vault_path = normalized_path(vault_path)?;
    let keyfile_path = match (password_only, keyfile_path) {
        (true, None) => None,
        (false, Some(path)) => Some(normalized_path(path)?),
        _ => return Err(error::args_err()),
    };
    if keyfile_path.as_ref() == Some(&vault_path) {
        return Err(error::same_path_err());
    }
    if path_exists(&vault_path)? {
        return Err(error::exists_err());
    }
    if let Some(path) = &keyfile_path {
        if path_exists(path)? {
            return Err(error::exists_err());
        }
    }

    let password = normalize_password(password)?;
    let params = kdf::default_params()?;
    let mut header = Header {
        params,
        salt: random_array()?,
        vault_id: random_array()?,
        keyfile_required: keyfile_path.is_some(),
        keyfile_hash: [0u8; 32],
        vmk_nonce: [0u8; 24],
        vmk_wrapped: [0u8; 48],
    };
    let vmk = random_secret(32)?;
    let keyfile = if let Some(path) = &keyfile_path {
        let key = random_secret(32)?;
        header.keyfile_hash = keyfile_hash(&key)?;
        if let Err(err) = store::write_new_secret_file(path, &key) {
            return Err(err);
        }
        Some(key)
    } else {
        None
    };

    let result = (|| {
        let kek = derive_kek(password, keyfile.as_deref(), &header.salt, header.params)?;
        seal_vmk(&kek, &vmk, &mut header)?;
        let bytes = encode_file(&header, &[])?;
        atomic_replace(&vault_path, &bytes)?;
        drop(kek);
        Ok(())
    })();
    drop(vmk);
    drop(keyfile);
    if let Err(err) = result {
        store::remove_if_exists(&vault_path);
        if let Some(path) = &keyfile_path {
            store::remove_if_exists(path);
        }
        return Err(err);
    }
    Ok(())
}

fn path_exists(path: &Path) -> Result<bool, VaultError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(error::io_err()),
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(error::io_err()),
    }
}

fn load_keyfile(path: &Path) -> Result<SecretBuf, VaultError> {
    let mut bytes = store::read_exact_file(path, 32)?;
    let secret = SecretBuf::from_slice(&bytes)?;
    zeroize(&mut bytes);
    Ok(secret)
}

fn load_session_keyfile(inner: &Inner) -> Result<Option<SecretBuf>, VaultError> {
    if !inner.header.keyfile_required {
        return Ok(None);
    }
    let path = inner.keyfile_path.as_ref().ok_or_else(error::keyfile_err)?;
    Ok(Some(load_keyfile(path)?))
}

fn seal_vmk(kek: &SecretBuf, vmk: &SecretBuf, header: &mut Header) -> Result<(), VaultError> {
    header.vmk_nonce = random_array()?;
    let aad = encode_header_prefix(header)?;
    let cipher = seal(kek, &header.vmk_nonce, &aad, vmk)?;
    if cipher.len() != 48 {
        return Err(error::open_err());
    }
    header.vmk_wrapped.copy_from_slice(&cipher);
    Ok(())
}

fn open_vmk(kek: &SecretBuf, header: &Header) -> Result<SecretBuf, VaultError> {
    let aad = encode_header_prefix(header)?;
    open(kek, &header.vmk_nonce, &aad, &header.vmk_wrapped).map_err(|_| error::password_err())
}

fn vmk_in_file(path: &Path, kek: &SecretBuf, vmk: &SecretBuf) -> Result<bool, VaultError> {
    let bytes = read_vault_file(path, MAX_FILE)?;
    let parsed = parse_file(&bytes)?;
    let opened = open_vmk(kek, &parsed.header)?;
    Ok(constant_time_eq(&opened, vmk))
}

fn open_record(
    vmk: &[u8],
    vault_id: &[u8; 16],
    record: &StoredRecord,
) -> Result<OpenEntry, VaultError> {
    let key = open(
        vmk,
        &record.key_nonce,
        &aad_entry_key(vault_id, &record.id),
        &record.key_wrapped,
    )?;
    if key.len() != 32 {
        return Err(error::open_err());
    }
    let body = open(
        &key,
        &record.body_nonce,
        &aad_entry_body(vault_id, &record.id),
        &record.body,
    )?;
    let mut plain = decode_payload(&body)?;
    drop(body);
    let entry = OpenEntry {
        id: record.id,
        key,
        title: take_string(&mut plain.title)?,
        url: take_string(&mut plain.url)?,
        username: take_string(&mut plain.username)?,
        password: take_string(&mut plain.password)?,
        notes: take_string(&mut plain.notes)?,
        created_unix_ms: plain.created_unix_ms,
        modified_unix_ms: plain.modified_unix_ms,
        key_nonce: record.key_nonce,
        key_wrapped: record.key_wrapped,
        body_nonce: record.body_nonce,
        body: record.body.clone(),
    };
    Ok(entry)
}

fn reseal(vmk: &[u8], vault_id: &[u8; 16], entry: &mut OpenEntry) -> Result<(), VaultError> {
    let mut plain = EntryPlain {
        title: secret_text(&entry.title)?,
        url: secret_text(&entry.url)?,
        username: secret_text(&entry.username)?,
        password: secret_text(&entry.password)?,
        notes: secret_text(&entry.notes)?,
        created_unix_ms: entry.created_unix_ms,
        modified_unix_ms: entry.modified_unix_ms,
    };
    let mut payload = encode_payload(&plain)?;
    zero_plain(&mut plain);
    entry.body_nonce = random_array()?;
    entry.body = seal(
        &entry.key,
        &entry.body_nonce,
        &aad_entry_body(vault_id, &entry.id),
        &payload,
    )?;
    wipe_vec(&mut payload);
    entry.key_nonce = random_array()?;
    let wrapped = seal(
        vmk,
        &entry.key_nonce,
        &aad_entry_key(vault_id, &entry.id),
        &entry.key,
    )?;
    if wrapped.len() != 48 {
        return Err(error::open_err());
    }
    entry.key_wrapped.copy_from_slice(&wrapped);
    Ok(())
}

fn snapshot(inner: &Inner) -> Vec<StoredRecord> {
    inner.entries.iter().map(stored_from).collect()
}

fn stored_from(entry: &OpenEntry) -> StoredRecord {
    StoredRecord {
        id: entry.id,
        key_nonce: entry.key_nonce,
        key_wrapped: entry.key_wrapped,
        body_nonce: entry.body_nonce,
        body: entry.body.clone(),
    }
}

fn save_records(inner: &Inner, records: &[StoredRecord]) -> Result<(), VaultError> {
    let bytes = encode_file(&inner.header, records)?;
    atomic_replace(&inner.path, &bytes)
}

fn random_secret(len: usize) -> Result<SecretBuf, VaultError> {
    let mut secret = SecretBuf::zeroed(len)?;
    unsafe {
        sodium::randombytes_buf(secret.as_mut_ptr().cast(), len);
    }
    Ok(secret)
}

fn text_secret(value: &str, max: usize) -> Result<SecretBuf, VaultError> {
    if value.len() > max || value.as_bytes().contains(&0) {
        return Err(error::args_err());
    }
    SecretBuf::from_slice(value.as_bytes())
}

fn secret_text(buf: &SecretBuf) -> Result<String, VaultError> {
    let text = std::str::from_utf8(buf).map_err(|_| error::open_err())?;
    Ok(text.to_owned())
}

fn take_string(value: &mut String) -> Result<SecretBuf, VaultError> {
    let mut bytes = std::mem::take(value).into_bytes();
    let secret = SecretBuf::from_slice(&bytes)?;
    zeroize(&mut bytes);
    Ok(secret)
}

fn zero_plain(entry: &mut EntryPlain) {
    zero_string(&mut entry.title);
    zero_string(&mut entry.url);
    zero_string(&mut entry.username);
    zero_string(&mut entry.password);
    zero_string(&mut entry.notes);
}

pub fn zero_string(value: &mut String) {
    let mut bytes = std::mem::take(value).into_bytes();
    wipe_vec(&mut bytes);
}

fn wipe_vec(bytes: &mut Vec<u8>) {
    let cap = bytes.capacity();
    if cap == 0 {
        return;
    }
    unsafe {
        sodium::sodium_memzero(bytes.as_mut_ptr().cast(), cap);
        bytes.set_len(0);
    }
}

fn field_has(buf: &SecretBuf, needle_lower: &str) -> bool {
    let Ok(text) = std::str::from_utf8(buf) else {
        return false;
    };
    let mut lower = text.to_lowercase();
    let found = lower.contains(needle_lower);
    zero_string(&mut lower);
    found
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub fn failure_delay_ms(consecutive_failures: u32) -> u32 {
    match consecutive_failures {
        0 => 0,
        1 => 500,
        2 => 1000,
        3 => 2000,
        _ => 4000,
    }
}

pub fn clipboard_still_ours(written: &str, current: &str) -> bool {
    if sodium::init().is_err() {
        return false;
    }
    constant_time_eq(written.as_bytes(), current.as_bytes())
}
