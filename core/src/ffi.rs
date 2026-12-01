//! macOS 界面使用的 C 接口。不在这里实现算法。

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::ptr;

use crate::error::{self, VaultError};
use crate::generate::{generate_password, Generator};
use crate::sodium::{self, core_version};
use crate::vault::{self, create_vault, unlock_vault, Vault};

#[allow(non_camel_case_types)]
pub struct vault_session {
    vault: Vault,
}

fn write_err(buf: *mut c_char, len: usize, message: &str) {
    if buf.is_null() || len == 0 {
        return;
    }
    let bytes = message.as_bytes();
    let n = bytes.len().min(len - 1);
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast(), n);
        *buf.add(n) = 0;
    }
}

fn finish(buf: *mut c_char, len: usize, result: Result<(), VaultError>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(err) => {
            write_err(buf, len, err.message());
            err.code()
        }
    }
}

fn guard(buf: *mut c_char, len: usize, body: impl FnOnce() -> Result<(), VaultError>) -> i32 {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(result) => finish(buf, len, result),
        Err(_) => {
            write_err(buf, len, error::open_err().message());
            error::open_err().code()
        }
    }
}

fn password_from(ptr: *const u8, len: usize) -> Result<String, VaultError> {
    if ptr.is_null() {
        return Err(error::args_err());
    }
    if len > 8192 {
        return Err(error::password_length_err());
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    let text = std::str::from_utf8(bytes).map_err(|_| error::args_err())?;
    Ok(text.to_owned())
}

fn path_from(ptr: *const c_char) -> Result<PathBuf, VaultError> {
    if ptr.is_null() {
        return Err(error::args_err());
    }
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| error::args_err())?;
    if text.is_empty() {
        return Err(error::args_err());
    }
    Ok(PathBuf::from(text))
}

fn text_from(ptr: *const c_char) -> Result<String, VaultError> {
    if ptr.is_null() {
        return Ok(String::new());
    }
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| error::args_err())?;
    Ok(text.to_owned())
}

fn write_text(dest: *mut c_char, cap: usize, value: &str) -> Result<(), VaultError> {
    if dest.is_null() || cap == 0 || value.len() >= cap {
        return Err(error::args_err());
    }
    unsafe {
        ptr::copy_nonoverlapping(value.as_ptr(), dest.cast(), value.len());
        *dest.add(value.len()) = 0;
    }
    Ok(())
}

fn borrow_session<'a>(ptr: *const vault_session) -> Result<&'a Vault, VaultError> {
    if ptr.is_null() {
        return Err(error::args_err());
    }
    Ok(unsafe { &(*ptr).vault })
}

fn borrow_session_mut<'a>(ptr: *mut vault_session) -> Result<&'a mut Vault, VaultError> {
    if ptr.is_null() {
        return Err(error::args_err());
    }
    Ok(unsafe { &mut (*ptr).vault })
}

fn copy_id(id: *const u8) -> Result<[u8; 16], VaultError> {
    if id.is_null() {
        return Err(error::args_err());
    }
    let mut out = [0u8; 16];
    unsafe { ptr::copy_nonoverlapping(id, out.as_mut_ptr(), 16) };
    Ok(out)
}

#[no_mangle]
pub extern "C" fn vault_create(
    vault_path: *const c_char,
    keyfile_path: *const c_char,
    password_only: i32,
    password: *const u8,
    password_len: usize,
    out_session: *mut *mut vault_session,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        if out_session.is_null() {
            return Err(error::args_err());
        }
        let mut pw = password_from(password, password_len)?;
        let vault_path = path_from(vault_path)?;
        let key_path = if password_only != 0 {
            if !keyfile_path.is_null() {
                vault::zero_string(&mut pw);
                return Err(error::args_err());
            }
            None
        } else {
            Some(path_from(keyfile_path)?)
        };
        let created = create_vault(&vault_path, key_path.as_deref(), password_only != 0, &pw);
        vault::zero_string(&mut pw);
        let vault = created?;
        let boxed = Box::new(vault_session { vault });
        unsafe { *out_session = Box::into_raw(boxed) };
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn vault_unlock(
    vault_path: *const c_char,
    keyfile_path: *const c_char,
    password: *const u8,
    password_len: usize,
    out_session: *mut *mut vault_session,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        if out_session.is_null() {
            return Err(error::args_err());
        }
        let mut pw = password_from(password, password_len)?;
        let vault_path = path_from(vault_path)?;
        let key_path = if keyfile_path.is_null() {
            None
        } else {
            Some(path_from(keyfile_path)?)
        };
        let opened = unlock_vault(&vault_path, key_path.as_deref(), &pw);
        vault::zero_string(&mut pw);
        let vault = opened?;
        unsafe { *out_session = Box::into_raw(Box::new(vault_session { vault })) };
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn vault_lock(session: *mut vault_session) {
    if session.is_null() {
        return;
    }
    unsafe { (*session).vault.lock() };
}

#[no_mangle]
pub extern "C" fn vault_session_free(session: *mut vault_session) {
    if session.is_null() {
        return;
    }
    unsafe {
        let mut boxed = Box::from_raw(session);
        boxed.vault.lock();
    }
}

#[no_mangle]
pub extern "C" fn vault_requires_keyfile(
    vault_path: *const c_char,
    out_required: *mut i32,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        if out_required.is_null() {
            return Err(error::args_err());
        }
        let path = path_from(vault_path)?;
        let required = vault::requires_keyfile(&path)?;
        unsafe { *out_required = i32::from(required) };
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn vault_entry_count(session: *const vault_session) -> u32 {
    borrow_session(session)
        .and_then(|vault| vault.len())
        .unwrap_or(0) as u32
}

#[no_mangle]
pub extern "C" fn vault_entry_summary(
    session: *const vault_session,
    index: u32,
    id_out: *mut u8,
    title: *mut c_char,
    title_cap: usize,
    username: *mut c_char,
    username_cap: usize,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        if id_out.is_null() {
            return Err(error::args_err());
        }
        let list = borrow_session(session)?.list()?;
        let item = list.get(index as usize).ok_or_else(error::not_found_err)?;
        unsafe { ptr::copy_nonoverlapping(item.id.as_ptr(), id_out, 16) };
        write_text(title, title_cap, &item.title)?;
        write_text(username, username_cap, &item.username)?;
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn vault_entry_get(
    session: *const vault_session,
    id: *const u8,
    title: *mut c_char,
    title_cap: usize,
    url: *mut c_char,
    url_cap: usize,
    username: *mut c_char,
    username_cap: usize,
    password: *mut c_char,
    password_cap: usize,
    notes: *mut c_char,
    notes_cap: usize,
    created_unix_ms: *mut i64,
    modified_unix_ms: *mut i64,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        let id = copy_id(id)?;
        let mut entry = borrow_session(session)?.get(&id)?;
        let result = (|| {
            write_text(title, title_cap, &entry.title)?;
            write_text(url, url_cap, &entry.url)?;
            write_text(username, username_cap, &entry.username)?;
            write_text(password, password_cap, &entry.password)?;
            write_text(notes, notes_cap, &entry.notes)?;
            if !created_unix_ms.is_null() {
                unsafe { *created_unix_ms = entry.created_unix_ms as i64 };
            }
            if !modified_unix_ms.is_null() {
                unsafe { *modified_unix_ms = entry.modified_unix_ms as i64 };
            }
            Ok(())
        })();
        entry.zeroize_secrets();
        result
    })
}

#[no_mangle]
pub extern "C" fn vault_entry_upsert(
    session: *mut vault_session,
    id: *const u8,
    title: *const c_char,
    url: *const c_char,
    username: *const c_char,
    password: *const c_char,
    notes: *const c_char,
    id_out: *mut u8,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        if id_out.is_null() {
            return Err(error::args_err());
        }
        let title = text_from(title)?;
        let url = text_from(url)?;
        let username = text_from(username)?;
        let password = text_from(password)?;
        let notes = text_from(notes)?;
        let vault = borrow_session_mut(session)?;
        let new_id = if id.is_null() {
            vault.add(&title, &url, &username, &password, &notes)?
        } else {
            let existing = copy_id(id)?;
            vault.update(&existing, &title, &url, &username, &password, &notes)?;
            existing
        };
        unsafe { ptr::copy_nonoverlapping(new_id.as_ptr(), id_out, 16) };
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn vault_entry_delete(
    session: *mut vault_session,
    id: *const u8,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        let id = copy_id(id)?;
        borrow_session_mut(session)?.delete(&id)
    })
}

#[no_mangle]
pub extern "C" fn vault_search(
    session: *const vault_session,
    query: *const c_char,
    indexes_out: *mut u32,
    count_inout: *mut u32,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        if count_inout.is_null() {
            return Err(error::args_err());
        }
        let query = text_from(query)?;
        let hits = borrow_session(session)?.search(&query)?;
        let cap = unsafe { *count_inout } as usize;
        if hits.len() > cap {
            unsafe { *count_inout = hits.len() as u32 };
            return Err(error::args_err());
        }
        if !indexes_out.is_null() {
            for (offset, index) in hits.iter().enumerate() {
                unsafe { *indexes_out.add(offset) = *index as u32 };
            }
        }
        unsafe { *count_inout = hits.len() as u32 };
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn vault_change_master_password(
    session: *mut vault_session,
    current_password: *const u8,
    current_len: usize,
    new_password: *const u8,
    new_len: usize,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        let mut current = password_from(current_password, current_len)?;
        let mut new_password = password_from(new_password, new_len)?;
        let result = borrow_session_mut(session)?.change_master_password(&current, &new_password);
        vault::zero_string(&mut current);
        vault::zero_string(&mut new_password);
        result
    })
}

#[no_mangle]
pub extern "C" fn vault_change_keyfile(
    session: *mut vault_session,
    current_password: *const u8,
    current_len: usize,
    new_keyfile_path: *const c_char,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        let mut current = password_from(current_password, current_len)?;
        let path = path_from(new_keyfile_path)?;
        let result = borrow_session_mut(session)?.change_keyfile(&current, &path);
        vault::zero_string(&mut current);
        result
    })
}

#[no_mangle]
pub extern "C" fn vault_disable_keyfile(
    session: *mut vault_session,
    current_password: *const u8,
    current_len: usize,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        let mut current = password_from(current_password, current_len)?;
        let result = borrow_session_mut(session)?.disable_keyfile(&current);
        vault::zero_string(&mut current);
        result
    })
}

#[no_mangle]
pub extern "C" fn vault_backup_copy(
    session: *const vault_session,
    dest_path: *const c_char,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        let dest = path_from(dest_path)?;
        borrow_session(session)?.backup_copy(&dest)
    })
}

#[no_mangle]
pub extern "C" fn vault_generate_password(
    length: usize,
    use_lower: i32,
    use_upper: i32,
    use_digits: i32,
    use_symbols: i32,
    out: *mut c_char,
    out_cap: usize,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    guard(err_buf, err_buf_len, || {
        let mut password = generate_password(&Generator {
            length,
            lower: use_lower != 0,
            upper: use_upper != 0,
            digits: use_digits != 0,
            symbols: use_symbols != 0,
        })?;
        let result = write_text(out, out_cap, &password);
        vault::zero_string(&mut password);
        result
    })
}

#[no_mangle]
pub extern "C" fn vault_clipboard_still_ours(written: *const c_char, current: *const c_char) -> i32 {
    if written.is_null() || current.is_null() {
        return 0;
    }
    let Ok(written) = (unsafe { CStr::from_ptr(written) }).to_str() else {
        return 0;
    };
    let Ok(current) = (unsafe { CStr::from_ptr(current) }).to_str() else {
        return 0;
    };
    i32::from(vault::clipboard_still_ours(written, current))
}

#[no_mangle]
pub extern "C" fn vault_failure_delay_ms(consecutive_failures: u32) -> u32 {
    vault::failure_delay_ms(consecutive_failures)
}

#[no_mangle]
pub extern "C" fn vault_memzero(ptr: *mut c_void, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    unsafe { sodium::sodium_memzero(ptr, len) };
}

#[no_mangle]
pub extern "C" fn vault_core_version() -> *const c_char {
    use std::sync::OnceLock;
    static VERSION: OnceLock<CString> = OnceLock::new();
    VERSION
        .get_or_init(|| CString::new(core_version()).unwrap_or_else(|_| CString::new("mypassword-core").unwrap()))
        .as_ptr()
}
