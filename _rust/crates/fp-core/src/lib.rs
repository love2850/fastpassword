//! FastPassword Core（Rust 版）。
//!
//! 与 .NET 版 `FastPassword.Core` 逐字节兼容：同一套常量、同一套盐值布局、同一套 Base-N 编码、
//! 同一套保险库 AAD 与 HKDF info。验收方式是现有 C# 测试里的冻结向量（见 `tests/`）。
//!
//! 模块对应关系：
//! - [`params`] ↔ `FpParams` / `Charset`
//! - [`charsets`] ↔ `Charsets`
//! - [`salt`] ↔ `SaltBuilder`
//! - [`base_n`] ↔ `BaseNEncoder`
//! - [`text`] ↔ `TextEncoder`
//! - [`derive`] ↔ `FastPasswordV2`
//! - [`validation`] ↔ `InputValidation`
//! - [`strength`] ↔ `PasswordStrength`
//! - [`recovery`] ↔ `RecoveryKey`
//! - [`vault_crypto`] ↔ `VaultCrypto` / `VaultKeys` / `SealedBox` / `VaultAad`
//! - [`self_check`] ↔ `AlgorithmSelfCheck`
//! - [`error`] ↔ `FpInputException` / `ArgumentException`

pub mod base_n;
pub mod charsets;
pub mod derive;
pub mod error;
pub mod params;
pub mod recovery;
pub mod salt;
pub mod self_check;
pub mod strength;
pub mod text;
pub mod validation;
pub mod vault_crypto;

mod hex;
mod kdf;

pub use error::FpError;
pub use params::{Charset, FpParams};
pub use uuid::Uuid;
