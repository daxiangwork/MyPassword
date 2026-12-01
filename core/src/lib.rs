//! MyPassword 的密码学和库文件格式。
//!
//! 随机数、Argon2id、HKDF-SHA-256、XChaCha20-Poly1305、内存锁定和清零都调用 libsodium 的公开接口。
//! 这个 crate 不打开网络，也不写日志。

mod aead;
mod error;
mod ffi;
mod format;
mod generate;
mod kdf;
mod secret;
mod sodium;
mod store;
mod vault;

pub use error::{Kind, VaultError};
pub use generate::{generate_password, Generator};
pub use sodium::{core_dumps_disabled, core_version};
pub use vault::{
    clipboard_still_ours, create_vault, failure_delay_ms, requires_keyfile, unlock_vault,
    zero_string, EntryData, Summary, Vault,
};

#[cfg(test)]
mod tests;
