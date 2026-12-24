//! Argon2id 与 HKDF 的共用封装。
//!
//! 参数是硬编码常量，**不是配置项**：改动任意一个都会换掉所有已生成的密码 / 让旧保险库打不开。
//! - 内存 65536 KiB、t=3、p=1、输出 32 字节
//! - 版本必须 v19（`Version::V0x13`）；v16 输出不同

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::error::FpError;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Argon2idParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

/// 派生 32 字节（站点密码与保险库根密钥各用一组同名常量，值相同）。
pub(crate) fn argon2id_32(
    password: &[u8],
    salt: &[u8],
    params: Argon2idParams,
) -> Result<[u8; 32], FpError> {
    let params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| FpError::argument(format!("Argon2 参数无效: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| FpError::argument(format!("Argon2 派生失败: {e}")))?;
    Ok(out)
}

/// HKDF-SHA256：ikm = `input_key_material`，salt，info → 32 字节。
pub(crate) fn hkdf_sha256_32(
    input_key_material: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<[u8; 32], FpError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), input_key_material);
    let mut okm = [0u8; 32];
    hkdf.expand(info, &mut okm)
        .map_err(|_| FpError::argument("HKDF 输出长度非法"))?;
    Ok(okm)
}
