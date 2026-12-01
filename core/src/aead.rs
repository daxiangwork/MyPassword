//! XChaCha20-Poly1305。每次调用者自己传入新的 24 字节随机 nonce。

use std::os::raw::c_ulonglong;

use crate::error::{self, VaultError};
use crate::secret::SecretBuf;
use crate::sodium::{self, zeroize};

pub fn seal(key: &[u8], nonce: &[u8; 24], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, VaultError> {
    sodium::init()?;
    if key.len() != 32 || aad.is_empty() {
        return Err(error::args_err());
    }
    let mut out = vec![0u8; plain.len().saturating_add(16)];
    let mut clen: c_ulonglong = 0;
    let rc = unsafe {
        sodium::crypto_aead_xchacha20poly1305_ietf_encrypt(
            out.as_mut_ptr(),
            &mut clen,
            plain.as_ptr(),
            plain.len() as c_ulonglong,
            aad.as_ptr(),
            aad.len() as c_ulonglong,
            std::ptr::null(),
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    if rc != 0 {
        zeroize(&mut out);
        return Err(error::open_err());
    }
    let clen = clen as usize;
    if clen > out.len() {
        zeroize(&mut out);
        return Err(error::open_err());
    }
    out.truncate(clen);
    Ok(out)
}

pub fn open(
    key: &[u8],
    nonce: &[u8; 24],
    aad: &[u8],
    cipher: &[u8],
) -> Result<SecretBuf, VaultError> {
    sodium::init()?;
    if key.len() != 32 || aad.is_empty() || cipher.len() < 16 {
        return Err(error::open_err());
    }
    let mut plain = SecretBuf::zeroed(cipher.len() - 16)?;
    let mut mlen: c_ulonglong = 0;
    let rc = unsafe {
        sodium::crypto_aead_xchacha20poly1305_ietf_decrypt(
            plain.as_mut_ptr(),
            &mut mlen,
            std::ptr::null_mut(),
            cipher.as_ptr(),
            cipher.len() as c_ulonglong,
            aad.as_ptr(),
            aad.len() as c_ulonglong,
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    if rc != 0 || mlen as usize != plain.len() {
        return Err(error::open_err());
    }
    Ok(plain)
}
