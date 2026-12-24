//! 字节 → 字符映射。把 seed 当大端无符号整数，连除字符集长度取余。
//!
//! 必须用大数连除，**不能用 `seed[i] % alphabet.len()`**：70 不整除 256，取模会产生偏置。

use crate::error::FpError;

/// 把 `seed`（大端无符号整数）编码为 `length` 个字符。
pub fn encode(seed: &[u8], length: usize, alphabet: &str) -> Result<String, FpError> {
    if length == 0 {
        return Err(FpError::argument(format!("长度必须为正（当前为 {length}）")));
    }
    let chars: Vec<char> = alphabet.chars().collect();
    if chars.len() < 2 {
        return Err(FpError::argument("字符集至少需要 2 个字符"));
    }
    let base = chars.len() as u32;

    // 大端无符号整数：前导 0 不影响数值
    let mut digits: Vec<u8> = seed.iter().copied().skip_while(|&b| b == 0).collect();
    let mut out = vec![chars[0]; length];

    for i in (0..length).rev() {
        let rem = if digits.is_empty() {
            0
        } else {
            divmod(&mut digits, base)
        };
        out[i] = chars[rem as usize];
    }
    Ok(out.into_iter().collect())
}

/// 就地除以 `divisor`，返回余数；除完去掉前导 0。
fn divmod(digits: &mut Vec<u8>, divisor: u32) -> u32 {
    let mut rem: u32 = 0;
    for d in digits.iter_mut() {
        let cur = rem * 256 + u32::from(*d);
        *d = (cur / divisor) as u8;
        rem = cur % divisor;
    }
    let leading = digits.iter().take_while(|&&b| b == 0).count();
    if leading > 0 {
        digits.drain(..leading);
    }
    rem
}
