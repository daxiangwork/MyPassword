//! Argon2id 与 HKDF-SHA-256。只调用 libsodium 的 `crypto_pwhash` 和 `crypto_kdf_hkdf_sha256_*`。

use std::os::raw::{c_char, c_ulonglong};

use unicode_normalization::UnicodeNormalization;

use crate::error::{self, VaultError};
use crate::secret::SecretBuf;
use crate::sodium::{self, zeroize};

pub const MIN_MEMLIMIT: u64 = 256 * 1024 * 1024;
pub const MAX_MEMLIMIT: u64 = 1024 * 1024 * 1024;
/// 防止一份损坏的文件把头里的运算次数设到天文数字。这是拒绝服务上限，不是安全下限。
pub const MAX_OPSLIMIT: u64 = 128;

pub const INFO_WITH_KEYFILE: &[u8] = b"local-vault-kek-v1";
pub const INFO_PASSWORD_ONLY: &[u8] = b"local-vault-kek-password-only-v1";
pub const PASSWORD_ONLY_SALT: &[u8] = b"local-vault-no-keyfile-salt-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub opslimit: u64,
    pub memlimit: u64,
    pub alg: i32,
}

pub fn argon2id_alg() -> Result<i32, VaultError> {
    sodium::init()?;
    Ok(unsafe { sodium::crypto_pwhash_alg_argon2id13() })
}

pub fn moderate_opslimit() -> Result<u64, VaultError> {
    sodium::init()?;
    Ok(unsafe { sodium::crypto_pwhash_opslimit_moderate() } as u64)
}

pub fn moderate_memlimit() -> Result<u64, VaultError> {
    sodium::init()?;
    Ok(unsafe { sodium::crypto_pwhash_memlimit_moderate() } as u64)
}

/// 新库相对 MODERATE 运算次数的倍数。
///
/// 2026-12-01 在实现用的 Linux 上测得：libsodium 1.0.22 的 MODERATE
/// （opslimit 3，256 MiB）大约 0.29 到 0.35 秒，低于方案里 0.5 秒的产品目标。
/// 把运算次数乘以 3 之后大约 0.67 秒，仍低于 1 秒。内存保持 256 MiB。
/// 打开已有库时的下限仍是 MODERATE，这个倍数只用于新建。
pub const CREATION_OPS_FACTOR: u64 = 3;

pub fn default_params() -> Result<KdfParams, VaultError> {
    let moderate_ops = moderate_opslimit()?;
    let opslimit = moderate_ops
        .saturating_mul(CREATION_OPS_FACTOR)
        .clamp(moderate_ops, MAX_OPSLIMIT);
    let memlimit = moderate_memlimit()?.max(MIN_MEMLIMIT);
    let alg = argon2id_alg()?;
    let params = KdfParams {
        opslimit,
        memlimit,
        alg,
    };
    validate_params(params)?;
    Ok(params)
}

pub fn validate_params(params: KdfParams) -> Result<(), VaultError> {
    let ops_floor = moderate_opslimit()?;
    let alg = argon2id_alg()?;
    if params.alg != alg {
        return Err(error::kdf_err());
    }
    if params.opslimit < ops_floor || params.opslimit > MAX_OPSLIMIT {
        return Err(error::kdf_err());
    }
    if params.memlimit < MIN_MEMLIMIT || params.memlimit > MAX_MEMLIMIT {
        return Err(error::kdf_err());
    }
    if params.memlimit % 1024 != 0 {
        return Err(error::kdf_err());
    }
    Ok(())
}

/// 主密码先做 NFKD，再交给 Argon2id。返回的缓冲区可写。
/// libsodium 的 `crypto_pwhash` 会覆写调用者传入的口令缓冲，不能把只读字符串传进去。
pub fn normalize_password(password: &str) -> Result<SecretBuf, VaultError> {
    // 先收成码位，再按精确长度写成 UTF-8，避免字符串扩容留下一整份口令。
    let scalars: Vec<char> = password.nfkd().collect();
    let count = scalars.len();
    if !(8..=1024).contains(&count) {
        return Err(error::password_length_err());
    }
    let mut bytes = Vec::new();
    let size = scalars.iter().map(|scalar| scalar.len_utf8()).sum();
    bytes.reserve_exact(size);
    for scalar in scalars {
        let mut buf = [0u8; 4];
        let encoded = scalar.encode_utf8(&mut buf);
        bytes.extend_from_slice(encoded.as_bytes());
    }
    let secret = SecretBuf::from_slice(&bytes)?;
    zeroize(&mut bytes);
    Ok(secret)
}

pub fn derive_kek(
    mut password: SecretBuf,
    keyfile: Option<&[u8]>,
    salt: &[u8; 16],
    params: KdfParams,
) -> Result<SecretBuf, VaultError> {
    validate_params(params)?;
    if password.is_empty() {
        return Err(error::password_length_err());
    }
    let mut seed = SecretBuf::zeroed(32)?;
    let rc = unsafe {
        sodium::crypto_pwhash(
            seed.as_mut_ptr(),
            32,
            password.as_mut_ptr().cast(),
            password.len() as c_ulonglong,
            salt.as_ptr(),
            params.opslimit as c_ulonglong,
            params.memlimit as usize,
            params.alg,
        )
    };
    // crypto_pwhash 会把口令缓冲清掉。这里再丢掉这层外壳。
    drop(password);
    if rc != 0 {
        return Err(error::kdf_err());
    }
    hkdf_sha256(&seed, keyfile)
}

pub fn hkdf_sha256(ikm: &[u8], keyfile: Option<&[u8]>) -> Result<SecretBuf, VaultError> {
    let (salt, info): (&[u8], &[u8]) = match keyfile {
        Some(key) => {
            if key.len() != 32 {
                return Err(error::keyfile_err());
            }
            (key, INFO_WITH_KEYFILE)
        }
        None => (PASSWORD_ONLY_SALT, INFO_PASSWORD_ONLY),
    };
    let mut bytes = hkdf_sha256_raw(ikm, salt, info, 32)?;
    let kek = SecretBuf::from_slice(&bytes)?;
    zeroize(&mut bytes);
    Ok(kek)
}

/// 直接调用 libsodium 的 HKDF-SHA-256 extract/expand。测试用 RFC 5869 向量核对参数顺序。
pub fn hkdf_sha256_raw(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, VaultError> {
    sodium::init()?;
    if ikm.is_empty() || out_len == 0 || out_len > 255 * 32 {
        return Err(error::args_err());
    }
    let mut prk = SecretBuf::zeroed(32)?;
    let extract_rc = unsafe {
        sodium::crypto_kdf_hkdf_sha256_extract(
            prk.as_mut_ptr(),
            salt.as_ptr(),
            salt.len(),
            ikm.as_ptr(),
            ikm.len(),
        )
    };
    if extract_rc != 0 {
        return Err(error::open_err());
    }
    let mut out = vec![0u8; out_len];
    let expand_rc = unsafe {
        sodium::crypto_kdf_hkdf_sha256_expand(
            out.as_mut_ptr(),
            out.len(),
            info.as_ptr().cast::<c_char>(),
            info.len(),
            prk.as_ptr(),
        )
    };
    drop(prk);
    if expand_rc != 0 {
        zeroize(&mut out);
        return Err(error::open_err());
    }
    Ok(out)
}

pub fn keyfile_hash(keyfile: &[u8]) -> Result<[u8; 32], VaultError> {
    sodium::init()?;
    if keyfile.len() != 32 {
        return Err(error::keyfile_err());
    }
    let mut out = [0u8; 32];
    let rc = unsafe {
        sodium::crypto_generichash(
            out.as_mut_ptr(),
            out.len(),
            keyfile.as_ptr(),
            keyfile.len() as c_ulonglong,
            std::ptr::null(),
            0,
        )
    };
    if rc != 0 {
        return Err(error::keyfile_err());
    }
    Ok(out)
}
