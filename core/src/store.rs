//! 同一目录里先写临时文件并 fsync，再替换。替换前把上一份成功的文件留成 `.bak`。

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use crate::error::{self, VaultError};

#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;

pub fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".bak");
    PathBuf::from(name)
}

fn temp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}

pub fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = parent_dir(path)?;
    if !parent.is_dir() {
        return Err(error::io_err());
    }
    let dest_exists = match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || meta.is_dir() => {
            return Err(error::io_err());
        }
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err(error::io_err()),
    };
    let tmp = temp_path(path);
    write_new_file(&tmp, bytes, true)?;
    if dest_exists {
        let previous = fs::read(path).map_err(|_| error::io_err())?;
        let bak = backup_path(path);
        let bak_tmp = temp_path(&bak);
        write_new_file(&bak_tmp, &previous, true)?;
        fs::rename(&bak_tmp, bak).map_err(|_| error::io_err())?;
    }
    if fs::rename(&tmp, path).is_err() {
        remove_if_exists(&tmp);
        return Err(error::io_err());
    }
    fsync_dir(parent)?;
    Ok(())
}

/// 用 `.bak` 盖回原路径，且不再把失败的那一版写成新的备份。
pub fn restore_backup(path: &Path) -> Result<(), VaultError> {
    let bak = backup_path(path);
    let bytes = fs::read(&bak).map_err(|_| error::io_err())?;
    let tmp = temp_path(path);
    write_new_file(&tmp, &bytes, true)?;
    if fs::rename(&tmp, path).is_err() {
        remove_if_exists(&tmp);
        return Err(error::io_err());
    }
    fsync_dir(parent_dir(path)?)?;
    Ok(())
}

pub fn write_new_secret_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if path.exists() {
        return Err(error::exists_err());
    }
    write_new_file(path, bytes, false)?;
    fsync_dir(parent_dir(path)?)?;
    Ok(())
}

pub fn read_exact_file(path: &Path, expected: u64) -> Result<Vec<u8>, VaultError> {
    let meta = fs::symlink_metadata(path).map_err(|_| error::keyfile_err())?;
    if !meta.file_type().is_file() || meta.len() != expected {
        return Err(error::keyfile_err());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|_| error::keyfile_err())?;
    let mut buf = vec![0u8; expected as usize];
    file.read_exact(&mut buf).map_err(|_| error::keyfile_err())?;
    Ok(buf)
}

pub fn read_vault_file(path: &Path, max: u64) -> Result<Vec<u8>, VaultError> {
    let meta = fs::symlink_metadata(path).map_err(|_| error::open_err())?;
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > max {
        return Err(error::open_err());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|_| error::open_err())?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|_| error::open_err())?;
    if buf.len() as u64 != meta.len() {
        return Err(error::open_err());
    }
    Ok(buf)
}

pub fn copy_file_exclusive(src: &Path, dest: &Path) -> Result<(), VaultError> {
    if dest.exists() {
        return Err(error::exists_err());
    }
    let bytes = read_vault_file(src, crate::format::MAX_FILE)?;
    write_new_secret_file(dest, &bytes)?;
    Ok(())
}

pub fn normalized_path(path: &Path) -> Result<PathBuf, VaultError> {
    let name = path.file_name().ok_or_else(error::args_err)?;
    let parent = parent_dir(path)?;
    if !parent.is_dir() {
        return Err(error::io_err());
    }
    let canonical = fs::canonicalize(parent).map_err(|_| error::io_err())?;
    Ok(canonical.join(name))
}

fn parent_dir(path: &Path) -> Result<&Path, VaultError> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(error::args_err)
}

fn write_new_file(path: &Path, bytes: &[u8], replace_existing: bool) -> Result<(), VaultError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(error::io_err());
        }
        if !replace_existing {
            return Err(error::exists_err());
        }
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    options.mode(0o600);
    options.custom_flags(O_NOFOLLOW);
    let mut file = options.open(path).map_err(|_| error::io_err())?;
    file.write_all(bytes).map_err(|_| error::io_err())?;
    file.sync_all().map_err(|_| error::io_err())?;
    let mut perms = file.metadata().map_err(|_| error::io_err())?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms).map_err(|_| error::io_err())?;
    Ok(())
}

fn fsync_dir(path: &Path) -> Result<(), VaultError> {
    let dir = File::open(path).map_err(|_| error::io_err())?;
    dir.sync_all().map_err(|_| error::io_err())?;
    Ok(())
}

pub fn remove_if_exists(path: &Path) {
    let _ = fs::remove_file(path);
}
