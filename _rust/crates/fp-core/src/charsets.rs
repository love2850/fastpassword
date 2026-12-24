//! 字符表。**顺序即语义**——调整顺序会改变所有输出密码。

use crate::params::Charset;

/// 62 档：a-z A-Z 0-9。
pub const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// 8 个经典符号。
pub const SYMBOLS: &str = "!@#$%^&*";

/// 70 档：62 + 8 符号。
pub const ALNUM_SYM: &str =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*";

/// 按档位取字符表。
pub fn for_charset(charset: Charset) -> &'static str {
    match charset {
        Charset::Alnum62 => ALNUM,
        Charset::AlnumSym70 => ALNUM_SYM,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alnum_sym_is_alnum_plus_symbols() {
        assert_eq!(ALNUM_SYM, format!("{ALNUM}{SYMBOLS}"));
        assert_eq!(ALNUM.len(), 62);
        assert_eq!(SYMBOLS.len(), 8);
        assert_eq!(ALNUM_SYM.len(), 70);
    }
}
