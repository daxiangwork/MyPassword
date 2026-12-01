//! 对 libsodium 公开符号的薄声明。这里不实现算法。
//!
//! 链接哪一版由 build.rs 通过 pkg-config 决定。尺寸和 MODERATE 参数在运行时向库询问。

use std::os::raw::{c_char, c_int, c_ulonglong, c_void};
use std::sync::OnceLock;

use crate::error::{self, VaultError};

#[repr(C)]
struct Rlimit {
    rlim_cur: u64,
    rlim_max: u64,
}

// Linux 与 macOS 的 RLIMIT_CORE 都是 4。只声明这两个目标。
#[cfg(any(target_os = "linux", target_os = "macos"))]
const RLIMIT_CORE: c_int = 4;

extern "C" {
    fn setrlimit(resource: c_int, rlim: *const Rlimit) -> c_int;
    fn getrlimit(resource: c_int, rlim: *mut Rlimit) -> c_int;

    pub fn sodium_init() -> c_int;
    pub fn sodium_mlock(addr: *mut c_void, len: usize) -> c_int;
    pub fn sodium_munlock(addr: *mut c_void, len: usize) -> c_int;
    pub fn sodium_memzero(pnt: *mut c_void, len: usize);
    pub fn sodium_memcmp(a: *const c_void, b: *const c_void, len: usize) -> c_int;
    pub fn randombytes_buf(buf: *mut c_void, size: usize);

    pub fn crypto_pwhash(
        out: *mut u8,
        outlen: c_ulonglong,
        passwd: *mut c_char,
        passwdlen: c_ulonglong,
        salt: *const u8,
        opslimit: c_ulonglong,
        memlimit: usize,
        alg: c_int,
    ) -> c_int;
    pub fn crypto_pwhash_alg_argon2id13() -> c_int;
    pub fn crypto_pwhash_opslimit_moderate() -> usize;
    pub fn crypto_pwhash_memlimit_moderate() -> usize;
    pub fn crypto_pwhash_saltbytes() -> usize;

    pub fn crypto_kdf_hkdf_sha256_keybytes() -> usize;
    pub fn crypto_kdf_hkdf_sha256_extract(
        prk: *mut u8,
        salt: *const u8,
        salt_len: usize,
        ikm: *const u8,
        ikm_len: usize,
    ) -> c_int;
    pub fn crypto_kdf_hkdf_sha256_expand(
        out: *mut u8,
        out_len: usize,
        ctx: *const c_char,
        ctx_len: usize,
        prk: *const u8,
    ) -> c_int;

    pub fn crypto_aead_xchacha20poly1305_ietf_keybytes() -> usize;
    pub fn crypto_aead_xchacha20poly1305_ietf_npubbytes() -> usize;
    pub fn crypto_aead_xchacha20poly1305_ietf_abytes() -> usize;
    pub fn crypto_aead_xchacha20poly1305_ietf_encrypt(
        c: *mut u8,
        clen: *mut c_ulonglong,
        m: *const u8,
        mlen: c_ulonglong,
        ad: *const u8,
        adlen: c_ulonglong,
        nsec: *const u8,
        npub: *const u8,
        k: *const u8,
    ) -> c_int;
    pub fn crypto_aead_xchacha20poly1305_ietf_decrypt(
        m: *mut u8,
        mlen: *mut c_ulonglong,
        nsec: *mut u8,
        c: *const u8,
        clen: c_ulonglong,
        ad: *const u8,
        adlen: c_ulonglong,
        npub: *const u8,
        k: *const u8,
    ) -> c_int;

    pub fn crypto_generichash(
        out: *mut u8,
        outlen: usize,
        input: *const u8,
        inlen: c_ulonglong,
        key: *const u8,
        keylen: usize,
    ) -> c_int;
    pub fn crypto_generichash_bytes() -> usize;
}

pub fn init() -> Result<(), VaultError> {
    static ONCE: OnceLock<Result<(), ()>> = OnceLock::new();
    match ONCE.get_or_init(init_inner) {
        Ok(()) => Ok(()),
        Err(()) => Err(error::init_err()),
    }
}

fn init_inner() -> Result<(), ()> {
    unsafe {
        if sodium_init() < 0 {
            return Err(());
        }
        if crypto_pwhash_saltbytes() != 16
            || crypto_aead_xchacha20poly1305_ietf_keybytes() != 32
            || crypto_aead_xchacha20poly1305_ietf_npubbytes() != 24
            || crypto_aead_xchacha20poly1305_ietf_abytes() != 16
            || crypto_kdf_hkdf_sha256_keybytes() != 32
            || crypto_generichash_bytes() != 32
        {
            return Err(());
        }
        let limit = Rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            if setrlimit(RLIMIT_CORE, &limit) != 0 {
                return Err(());
            }
            let mut got = Rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            if getrlimit(RLIMIT_CORE, &mut got) != 0 || got.rlim_cur != 0 {
                return Err(());
            }
        }
    }
    Ok(())
}

pub fn random_array<const N: usize>() -> Result<[u8; N], VaultError> {
    init()?;
    let mut out = [0u8; N];
    unsafe {
        randombytes_buf(out.as_mut_ptr().cast(), N);
    }
    Ok(out)
}

pub fn zeroize(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    unsafe {
        sodium_memzero(buf.as_mut_ptr().cast(), buf.len());
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.is_empty() {
        return true;
    }
    unsafe { sodium_memcmp(a.as_ptr().cast(), b.as_ptr().cast(), a.len()) == 0 }
}

pub fn core_dumps_disabled() -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let mut got = Rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        unsafe {
            if getrlimit(RLIMIT_CORE, &mut got) != 0 {
                return false;
            }
        }
        return got.rlim_cur == 0;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    false
}

pub fn core_version() -> &'static str {
    concat!(
        "mypassword-core 0.1.0 / libsodium ",
        env!("LIBSODIUM_VERSION")
    )
}
