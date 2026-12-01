//! 用 `randombytes_buf` 生成口令。拒绝采样，避免对字符表长度取模带来的偏差。

use crate::error::{self, VaultError};
use crate::sodium::{self, zeroize};

const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?";

pub struct Generator {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for Generator {
    fn default() -> Self {
        Self {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
        }
    }
}

pub fn generate_password(spec: &Generator) -> Result<String, VaultError> {
    sodium::init()?;
    if !(8..=128).contains(&spec.length) {
        return Err(error::args_err());
    }
    let mut alphabet = Vec::new();
    let mut classes: Vec<&[u8]> = Vec::new();
    if spec.lower {
        alphabet.extend_from_slice(LOWER);
        classes.push(LOWER);
    }
    if spec.upper {
        alphabet.extend_from_slice(UPPER);
        classes.push(UPPER);
    }
    if spec.digits {
        alphabet.extend_from_slice(DIGITS);
        classes.push(DIGITS);
    }
    if spec.symbols {
        alphabet.extend_from_slice(SYMBOLS);
        classes.push(SYMBOLS);
    }
    if classes.is_empty() || spec.length < classes.len() {
        return Err(error::args_err());
    }

    let mut out = vec![0u8; spec.length];
    for slot in &mut out {
        *slot = pick(&alphabet)?;
    }
    // 每个选中的字符类至少出现一次。替换位置也来自随机数。
    let mut used = vec![false; spec.length];
    for class in &classes {
        let index = pick_index(spec.length, &mut used)?;
        out[index] = pick(class)?;
    }
    let password = String::from_utf8(out).map_err(|_| error::args_err())?;
    zeroize(&mut alphabet);
    Ok(password)
}

fn pick(alphabet: &[u8]) -> Result<u8, VaultError> {
    let n = alphabet.len();
    let max = 256 - (256 % n);
    let mut byte = [0u8; 1];
    loop {
        unsafe { sodium::randombytes_buf(byte.as_mut_ptr().cast(), 1) };
        if (byte[0] as usize) < max {
            return Ok(alphabet[(byte[0] as usize) % n]);
        }
    }
}

fn pick_index(length: usize, used: &mut [bool]) -> Result<usize, VaultError> {
    let max = 256 - (256 % length);
    let mut byte = [0u8; 1];
    loop {
        unsafe { sodium::randombytes_buf(byte.as_mut_ptr().cast(), 1) };
        if (byte[0] as usize) >= max {
            continue;
        }
        let index = (byte[0] as usize) % length;
        if !used[index] {
            used[index] = true;
            return Ok(index);
        }
    }
}
