//! 派生参数与字符集档位。
//!
//! 编号会写入 salt，**不得重排或复用**。

/// 字符集档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Charset {
    /// 62 档：a-z A-Z 0-9。
    Alnum62 = 0,
    /// 70 档：62 档 + `!@#$%^&*`。默认。
    AlnumSym70 = 1,
}

impl Charset {
    /// 与 C# 的 `(int)Charset` 对应；未知编号返回 `None`。
    pub fn from_id(id: i32) -> Option<Self> {
        match id {
            0 => Some(Self::Alnum62),
            1 => Some(Self::AlnumSym70),
            _ => None,
        }
    }

    /// 写入 salt 的编号。
    pub fn id(self) -> i32 {
        self as i32
    }
}

/// 派生参数。**任何一个字段变化都会改变输出密码**，因为它们全部参与 salt 派生。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FpParams {
    /// 输出密码长度，12–32。
    pub length: i32,
    /// 字符集档位。
    pub charset: Charset,
    /// 保证至少 1 个小写、1 个大写、1 个数字（70 档还要求 1 个符号）。
    pub strict: bool,
}

impl FpParams {
    pub const MIN_LENGTH: i32 = 12;
    pub const MAX_LENGTH: i32 = 32;

    /// 16 位 / 70 档 / strict。约 98.1 bit。
    pub const DEFAULT: Self = Self {
        length: 16,
        charset: Charset::AlnumSym70,
        strict: true,
    };
}

impl Default for FpParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}
