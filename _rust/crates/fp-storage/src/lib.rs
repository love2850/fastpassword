//! FastPassword 存储层（Rust 版）：SQLite 保险库，与 .NET 版 `FastPassword.Storage` 文件格式互通。
//!
//! 库里有三种东西，**没有一处明文业务数据**：
//! - `meta`：KDF 盐、校验段、备份密钥盐与被包裹的记忆密码；
//! - `accounts`：每条记录一行，`nonce + cipher`；
//! - `PRAGMA user_version`：schema 版本，防降级。
//!
//! 逐行加密（而不是整块 JSON）的理由：单条增删只动一行。

pub mod entry;
pub mod store;

pub use entry::{AccountEntry, now_iso8601};
pub use store::{StoreError, VaultStore, WriteError};
