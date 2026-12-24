//! Core 层错误。
//!
//! 对应 C# 的两类异常：
//! - [`FpError::Input`] ↔ `FpInputException`（用户输入不合法，文案可直接展示）
//! - [`FpError::Argument`] ↔ `ArgumentException`（调用方参数不合法）

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FpError {
    /// 用户输入不合法（宁可拒绝，也不静默修正）。
    Input(String),
    /// 调用方传入了非法参数。
    Argument(String),
}

impl FpError {
    pub fn input(msg: impl Into<String>) -> Self {
        Self::Input(msg.into())
    }

    pub fn argument(msg: impl Into<String>) -> Self {
        Self::Argument(msg.into())
    }

    /// 对应 C# 的 `ex.Message`。
    pub fn message(&self) -> &str {
        match self {
            Self::Input(m) | Self::Argument(m) => m,
        }
    }
}

impl fmt::Display for FpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for FpError {}
