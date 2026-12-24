//! 文本 → 字节。顺序固定为 **NFC 归一化 → 严格 UTF-8**，不可调换、不可省略。

use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::error::FpError;
use crate::hex;

/// .NET 的 `string.Normalize` 会把 U+FFFE 当作非法 Unicode 拒绝（"无法归一化"）。
/// 实测（.NET 10 / Windows 10.0.26300）U+FFFF 不抛、归一化后原样保留，所以这里只拒 U+FFFE。
/// Rust 的 `&str` 天然是合法 UTF-8（不存在孤立代理项），无需处理代理项。
fn is_invalid_for_normalize(c: char) -> bool {
    c == '\u{FFFE}'
}

/// NFC 归一化后编码为 UTF-8。
///
/// `label` 只用于错误信息（"主密码" / "区分代号" / "账号" / "记忆密码"）。
pub fn encode(value: &str, label: &str) -> Result<Vec<u8>, FpError> {
    if let Some(c) = value.chars().find(|&c| is_invalid_for_normalize(c)) {
        return Err(FpError::input(format!(
            "{label}包含无法归一化的字符（Unicode 非字符，如 U+{:04X}）。请删除该字符后重试。",
            c as u32
        )));
    }
    let normalized: String = value.nfc().collect();
    Ok(normalized.into_bytes())
}

/// 只做 NFC 归一化并返回字符串（用于“代号 + 账号”的重复判定，与派生前的归一化保持一致）。
pub fn normalize_nfc(value: &str) -> String {
    value.nfc().collect()
}

/// 计算 BMP 全范围的 NFC 归一化指纹，用于检测运行环境漂移。
///
/// 逐码点与 .NET 10 / 本机 Windows ICU 实测完全一致（2026-12-20）：跳过代理区、跳过会抛异常的 U+FFFE。
/// 与 C# 版 `TextEncoder.ComputeNfcFingerprint` 输出同一条十六进制字符串。
pub fn compute_nfc_fingerprint() -> String {
    let mut hasher = Sha256::new();
    for cp in 0u32..=0xFFFF {
        if (0xD800..=0xDFFF).contains(&cp) {
            continue;
        }
        let Some(ch) = char::from_u32(cp) else {
            continue;
        };
        if is_invalid_for_normalize(ch) {
            continue;
        }
        let mut buf = [0u8; 4];
        let s = ch.encode_utf8(&mut buf);
        let normalized: String = s.nfc().collect();
        hasher.update(normalized.as_bytes());
    }
    hex::lower(&hasher.finalize())
}
