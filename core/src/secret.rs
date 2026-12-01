//! 秘密字节放在 `sodium_mlock` 过的页里。释放走 `sodium_munlock`，由库先覆写再解锁。

use std::ops::{Deref, DerefMut};

use crate::error::{self, VaultError};
use crate::sodium::{self, zeroize};

pub struct SecretBuf {
    buf: Vec<u8>,
    locked: bool,
}

impl SecretBuf {
    pub fn zeroed(len: usize) -> Result<Self, VaultError> {
        sodium::init()?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(len).map_err(|_| error::memory_lock_err())?;
        buf.resize(len, 0);
        let locked = if len == 0 {
            false
        } else {
            let rc = unsafe { sodium::sodium_mlock(buf.as_mut_ptr().cast(), buf.len()) };
            if rc != 0 {
                zeroize(&mut buf);
                return Err(error::memory_lock_err());
            }
            true
        };
        Ok(Self { buf, locked })
    }

    pub fn from_slice(data: &[u8]) -> Result<Self, VaultError> {
        let mut secret = Self::zeroed(data.len())?;
        if !data.is_empty() {
            secret.buf.copy_from_slice(data);
        }
        Ok(secret)
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.buf.as_mut_ptr()
    }
}

impl Deref for SecretBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl DerefMut for SecretBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        // 先盖住整个分配，再解锁。只盖住 len 的话，分配器回收时可能把没盖住的字节留在堆上。
        let cap = self.buf.capacity();
        unsafe {
            sodium::sodium_memzero(self.buf.as_mut_ptr().cast(), cap);
            if self.locked {
                sodium::sodium_munlock(self.buf.as_mut_ptr().cast(), self.buf.len());
            }
        }
    }
}

impl std::fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBuf([redacted])")
    }
}
