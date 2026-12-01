//! 库文件是长度明确的二进制字段。没有明文标题，也不使用通用反序列化框架。

use crate::error::{self, VaultError};
use crate::kdf::KdfParams;

pub const MAGIC: &[u8; 8] = b"MYPVLT01";
pub const FORMAT_VERSION: u16 = 1;
pub const PAYLOAD_SCHEMA: u16 = 1;
pub const HEADER_LEN: usize = 165;
pub const HEADER_PREFIX_LEN: usize = 117;
pub const MAX_RECORDS: u32 = 100_000;
pub const MAX_BODY: usize = 256 * 1024;
pub const MAX_FILE: u64 = 64 * 1024 * 1024;

const F_TITLE: u8 = 1;
const F_URL: u8 = 2;
const F_USERNAME: u8 = 3;
const F_PASSWORD: u8 = 4;
const F_NOTES: u8 = 5;
const F_CREATED: u8 = 6;
const F_MODIFIED: u8 = 7;

const MAX_SHORT: usize = 2048;
const MAX_URL: usize = 4096;
const MAX_NOTES: usize = 65_536;

#[derive(Clone)]
pub struct Header {
    pub params: KdfParams,
    pub salt: [u8; 16],
    pub vault_id: [u8; 16],
    pub keyfile_required: bool,
    pub keyfile_hash: [u8; 32],
    pub vmk_nonce: [u8; 24],
    pub vmk_wrapped: [u8; 48],
}

#[derive(Clone)]
pub struct StoredRecord {
    pub id: [u8; 16],
    pub key_nonce: [u8; 24],
    pub key_wrapped: [u8; 48],
    pub body_nonce: [u8; 24],
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub struct FileParts {
    pub header: Header,
    pub records: Vec<StoredRecord>,
}

pub struct EntryPlain {
    pub title: String,
    pub url: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub created_unix_ms: u64,
    pub modified_unix_ms: u64,
}

impl Drop for EntryPlain {
    fn drop(&mut self) {
        for field in [
            &mut self.title,
            &mut self.url,
            &mut self.username,
            &mut self.password,
            &mut self.notes,
        ] {
            let mut bytes = std::mem::take(field).into_bytes();
            let cap = bytes.capacity();
            if cap > 0 {
                unsafe {
                    crate::sodium::sodium_memzero(bytes.as_mut_ptr().cast(), cap);
                    bytes.set_len(0);
                }
            }
        }
    }
}

pub fn encode_file(header: &Header, records: &[StoredRecord]) -> Result<Vec<u8>, VaultError> {
    if records.len() > MAX_RECORDS as usize {
        return Err(error::args_err());
    }
    let mut out = encode_header(header)?;
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for record in records {
        encode_record(&mut out, record)?;
    }
    if out.len() as u64 > MAX_FILE {
        return Err(error::args_err());
    }
    Ok(out)
}

pub fn encode_header_prefix(header: &Header) -> Result<Vec<u8>, VaultError> {
    if header.params.alg < 0 || header.params.alg > u16::MAX as i32 {
        return Err(error::kdf_err());
    }
    let mut out = Vec::with_capacity(HEADER_PREFIX_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(header.params.alg as u16).to_le_bytes());
    out.extend_from_slice(&header.params.opslimit.to_le_bytes());
    out.extend_from_slice(&header.params.memlimit.to_le_bytes());
    out.extend_from_slice(&header.salt);
    out.extend_from_slice(&header.vault_id);
    out.push(u8::from(header.keyfile_required));
    out.extend_from_slice(&header.keyfile_hash);
    out.extend_from_slice(&header.vmk_nonce);
    if out.len() != HEADER_PREFIX_LEN {
        return Err(error::open_err());
    }
    Ok(out)
}

fn encode_header(header: &Header) -> Result<Vec<u8>, VaultError> {
    let mut out = encode_header_prefix(header)?;
    out.extend_from_slice(&header.vmk_wrapped);
    if out.len() != HEADER_LEN {
        return Err(error::open_err());
    }
    Ok(out)
}

fn encode_record(out: &mut Vec<u8>, record: &StoredRecord) -> Result<(), VaultError> {
    if record.body.len() > MAX_BODY || record.body.len() < 16 {
        return Err(error::args_err());
    }
    out.extend_from_slice(&record.id);
    out.extend_from_slice(&record.key_nonce);
    out.extend_from_slice(&record.key_wrapped);
    out.extend_from_slice(&record.body_nonce);
    out.extend_from_slice(&(record.body.len() as u32).to_le_bytes());
    out.extend_from_slice(&record.body);
    Ok(())
}

pub fn parse_file(bytes: &[u8]) -> Result<FileParts, VaultError> {
    if bytes.len() < HEADER_LEN + 4 || bytes.len() as u64 > MAX_FILE {
        return Err(error::open_err());
    }
    let mut cur = Cursor::new(bytes);
    let header = parse_header(&mut cur)?;
    let count = cur.u32()?;
    if count > MAX_RECORDS {
        return Err(error::open_err());
    }
    let mut records = Vec::with_capacity(count as usize);
    for _ in 0..count {
        records.push(parse_record(&mut cur)?);
    }
    cur.finish()?;
    Ok(FileParts { header, records })
}

fn parse_header(cur: &mut Cursor<'_>) -> Result<Header, VaultError> {
    let magic = cur.take(8)?;
    if magic != MAGIC {
        return Err(error::open_err());
    }
    let version = cur.u16()?;
    if version != FORMAT_VERSION {
        return Err(error::open_err());
    }
    let alg = cur.u16()? as i32;
    let opslimit = cur.u64()?;
    let memlimit = cur.u64()?;
    let salt = cur.array::<16>()?;
    let vault_id = cur.array::<16>()?;
    let flag = cur.u8()?;
    if flag > 1 {
        return Err(error::open_err());
    }
    let keyfile_hash = cur.array::<32>()?;
    let vmk_nonce = cur.array::<24>()?;
    let vmk_wrapped = cur.array::<48>()?;
    Ok(Header {
        params: KdfParams {
            opslimit,
            memlimit,
            alg,
        },
        salt,
        vault_id,
        keyfile_required: flag == 1,
        keyfile_hash,
        vmk_nonce,
        vmk_wrapped,
    })
}

fn parse_record(cur: &mut Cursor<'_>) -> Result<StoredRecord, VaultError> {
    let id = cur.array::<16>()?;
    let key_nonce = cur.array::<24>()?;
    let key_wrapped = cur.array::<48>()?;
    let body_nonce = cur.array::<24>()?;
    let body_len = cur.u32()? as usize;
    if !(16..=MAX_BODY).contains(&body_len) {
        return Err(error::open_err());
    }
    let body = cur.take(body_len)?.to_vec();
    Ok(StoredRecord {
        id,
        key_nonce,
        key_wrapped,
        body_nonce,
        body,
    })
}

pub fn encode_payload(entry: &EntryPlain) -> Result<Vec<u8>, VaultError> {
    check_field(&entry.title, MAX_SHORT)?;
    check_field(&entry.url, MAX_URL)?;
    check_field(&entry.username, MAX_SHORT)?;
    check_field(&entry.password, MAX_SHORT)?;
    check_field(&entry.notes, MAX_NOTES)?;
    // 一次分配够，避免 Vec 扩容时把已经写进明文的旧缓冲留在堆上。
    let mut out = Vec::new();
    out.reserve_exact(payload_size(entry));
    out.extend_from_slice(&PAYLOAD_SCHEMA.to_le_bytes());
    push_text(&mut out, F_TITLE, &entry.title);
    push_text(&mut out, F_URL, &entry.url);
    push_text(&mut out, F_USERNAME, &entry.username);
    push_text(&mut out, F_PASSWORD, &entry.password);
    push_text(&mut out, F_NOTES, &entry.notes);
    push_u64(&mut out, F_CREATED, entry.created_unix_ms);
    push_u64(&mut out, F_MODIFIED, entry.modified_unix_ms);
    debug_assert_eq!(out.len(), payload_size(entry));
    Ok(out)
}

fn payload_size(entry: &EntryPlain) -> usize {
    2 + text_field_size(&entry.title)
        + text_field_size(&entry.url)
        + text_field_size(&entry.username)
        + text_field_size(&entry.password)
        + text_field_size(&entry.notes)
        + (1 + 4 + 8) * 2
}

fn text_field_size(value: &str) -> usize {
    1 + 4 + value.len()
}

pub fn decode_payload(bytes: &[u8]) -> Result<EntryPlain, VaultError> {
    let mut cur = Cursor::new(bytes);
    let schema = cur.u16()?;
    if schema != PAYLOAD_SCHEMA {
        return Err(error::open_err());
    }
    let mut title = None;
    let mut url = None;
    let mut username = None;
    let mut password = None;
    let mut notes = None;
    let mut created = None;
    let mut modified = None;
    while !cur.is_empty() {
        let id = cur.u8()?;
        let len = cur.u32()? as usize;
        let data = cur.take(len)?;
        match id {
            F_TITLE => assign_once(&mut title, parse_text(data, MAX_SHORT)?)?,
            F_URL => assign_once(&mut url, parse_text(data, MAX_URL)?)?,
            F_USERNAME => assign_once(&mut username, parse_text(data, MAX_SHORT)?)?,
            F_PASSWORD => assign_once(&mut password, parse_text(data, MAX_SHORT)?)?,
            F_NOTES => assign_once(&mut notes, parse_text(data, MAX_NOTES)?)?,
            F_CREATED => assign_once(&mut created, parse_u64(data)?)?,
            F_MODIFIED => assign_once(&mut modified, parse_u64(data)?)?,
            _ => return Err(error::open_err()),
        }
    }
    Ok(EntryPlain {
        title: title.ok_or_else(error::open_err)?,
        url: url.ok_or_else(error::open_err)?,
        username: username.ok_or_else(error::open_err)?,
        password: password.ok_or_else(error::open_err)?,
        notes: notes.ok_or_else(error::open_err)?,
        created_unix_ms: created.ok_or_else(error::open_err)?,
        modified_unix_ms: modified.ok_or_else(error::open_err)?,
    })
}

pub fn aad_entry_key(vault_id: &[u8; 16], record_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(b"entry-key");
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(record_id);
    aad.extend_from_slice(b"vmk");
    aad
}

pub fn aad_entry_body(vault_id: &[u8; 16], record_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(b"entry-body");
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(&PAYLOAD_SCHEMA.to_le_bytes());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(record_id);
    aad.extend_from_slice(b"entry-key");
    aad
}

fn check_field(value: &str, max: usize) -> Result<(), VaultError> {
    if value.len() > max || value.as_bytes().contains(&0) {
        return Err(error::args_err());
    }
    Ok(())
}

fn push_text(out: &mut Vec<u8>, id: u8, value: &str) {
    out.push(id);
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn push_u64(out: &mut Vec<u8>, id: u8, value: u64) {
    out.push(id);
    out.extend_from_slice(&8u32.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
}

fn assign_once<T>(slot: &mut Option<T>, value: T) -> Result<(), VaultError> {
    if slot.is_some() {
        return Err(error::open_err());
    }
    *slot = Some(value);
    Ok(())
}

fn parse_text(data: &[u8], max: usize) -> Result<String, VaultError> {
    if data.len() > max || data.contains(&0) {
        return Err(error::open_err());
    }
    String::from_utf8(data.to_vec()).map_err(|_| error::open_err())
}

fn parse_u64(data: &[u8]) -> Result<u64, VaultError> {
    if data.len() != 8 {
        return Err(error::open_err());
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(data);
    Ok(u64::from_le_bytes(buf))
}

struct Cursor<'a> {
    data: &'a [u8],
    index: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, index: 0 }
    }

    fn is_empty(&self) -> bool {
        self.index >= self.data.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], VaultError> {
        let end = self.index.checked_add(len).ok_or_else(error::open_err)?;
        if end > self.data.len() {
            return Err(error::open_err());
        }
        let slice = &self.data[self.index..end];
        self.index = end;
        Ok(slice)
    }

    fn finish(self) -> Result<(), VaultError> {
        if self.index != self.data.len() {
            return Err(error::open_err());
        }
        Ok(())
    }

    fn u8(&mut self) -> Result<u8, VaultError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, VaultError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, VaultError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, VaultError> {
        let b = self.take(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(b);
        Ok(u64::from_le_bytes(buf))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], VaultError> {
        let b = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }
}
