use std::fmt;

/// 对外只暴露固定中文句子。错误值里不放主密码、密钥或文件内容。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Init,
    MemoryLock,
    Password,
    PasswordLength,
    Keyfile,
    Open,
    KdfParams,
    Io,
    Locked,
    Args,
    NotFound,
    Exists,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VaultError {
    pub kind: Kind,
    message: &'static str,
}

impl VaultError {
    pub const fn new(kind: Kind, message: &'static str) -> Self {
        Self { kind, message }
    }

    pub fn message(self) -> &'static str {
        self.message
    }

    pub fn code(self) -> i32 {
        match self.kind {
            Kind::Password => 1,
            Kind::Keyfile => 2,
            Kind::Open => 3,
            Kind::KdfParams => 4,
            Kind::Io => 5,
            Kind::Locked => 6,
            Kind::Args | Kind::PasswordLength | Kind::Exists => 7,
            Kind::NotFound => 8,
            Kind::Init | Kind::MemoryLock => 10,
        }
    }
}

impl fmt::Debug for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultError({:?}: {})", self.kind, self.message)
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for VaultError {}

pub fn init_err() -> VaultError {
    VaultError::new(Kind::Init, "密码库核心初始化失败")
}

pub fn memory_lock_err() -> VaultError {
    VaultError::new(Kind::MemoryLock, "无法锁定内存页")
}

pub fn password_err() -> VaultError {
    VaultError::new(Kind::Password, "主密码不正确")
}

pub fn password_length_err() -> VaultError {
    VaultError::new(
        Kind::PasswordLength,
        "主密码至少 8 个字符，最多 1024 个字符",
    )
}

pub fn keyfile_err() -> VaultError {
    VaultError::new(Kind::Keyfile, "密钥文件不匹配或无法读取")
}

pub fn open_err() -> VaultError {
    VaultError::new(Kind::Open, "无法打开")
}

pub fn kdf_err() -> VaultError {
    VaultError::new(
        Kind::KdfParams,
        "这个库的密钥派生参数不在允许范围内，已拒绝",
    )
}

pub fn io_err() -> VaultError {
    VaultError::new(
        Kind::Io,
        "文件无法读写。如果是在保存，原库文件应仍是上次成功写入的内容",
    )
}

pub fn locked_err() -> VaultError {
    VaultError::new(Kind::Locked, "库已锁定")
}

pub fn args_err() -> VaultError {
    VaultError::new(Kind::Args, "参数无效")
}

pub fn not_found_err() -> VaultError {
    VaultError::new(Kind::NotFound, "找不到这条记录")
}

pub fn exists_err() -> VaultError {
    VaultError::new(Kind::Exists, "文件已存在，没有覆盖")
}

pub fn same_path_err() -> VaultError {
    VaultError::new(Kind::Args, "密钥文件不能和库文件是同一个路径")
}
