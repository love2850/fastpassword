//! FastPassword v2 派生算法。规范见 docs/FastPassword-v2-算法规范.md。

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::FpError;
use crate::kdf::{self, Argon2idParams};
use crate::params::{Charset, FpParams};
use crate::{base_n, charsets, salt, text, validation};

/// Argon2 内存 64 MiB（KiB 单位），与 libargon2 交叉验证确认。
pub const MEMORY_KIB: u32 = 65536;
/// Argon2 迭代次数。
pub const ITERATIONS: u32 = 3;
/// Argon2 并行度（p 会进 H0，p=1 与 p=4 输出不同）。
pub const PARALLELISM: u32 = 1;
/// Argon2 原始输出字节数。
pub const RAW_LENGTH: usize = 32;
/// strict 模式下最多尝试次数（含第 1 次）。
pub const MAX_ATTEMPTS: u32 = 17;

/// 派生结果。`attempts` 是 strict 模式下用掉的尝试次数（从 1 起）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivationResult {
    pub password: String,
    pub attempts: u32,
}

impl DerivationResult {
    /// 尝试次数（C# 里 `Attempts` 是 int）。
    pub fn attempts(&self) -> u32 {
        self.attempts
    }
}

/// 生成站点密码。`account` 参与派生，可以传空串（空账号也是一个明确的输入）。
///
/// 输入不合法时返回 [`FpError::Input`]。
pub fn generate(
    master: &str,
    site: &str,
    account: &str,
    parameters: &FpParams,
) -> Result<DerivationResult, FpError> {
    validation::validate(master, site, account, parameters)?;

    // Zeroizing：无论中途哪个 `?` 提前返回，密钥材料离开作用域时都会被清零
    let master_key = Zeroizing::new(text::encode(master, "主密码")?);
    let site_key = Zeroizing::new(text::encode(site, "区分代号")?);
    let account_key = Zeroizing::new(text::encode(account, "账号")?);
    let salt_bytes = salt::derive(&site_key, &account_key, parameters);

    let raw = Zeroizing::new(argon2id(&master_key, &salt_bytes)?);
    encode_with_strict_retry(&raw, parameters)
}

fn argon2id(master_key: &[u8], salt: &[u8; 32]) -> Result<[u8; 32], FpError> {
    kdf::argon2id_32(
        master_key,
        salt,
        Argon2idParams {
            memory_kib: MEMORY_KIB,
            iterations: ITERATIONS,
            parallelism: PARALLELISM,
        },
    )
}

fn encode_with_strict_retry(raw: &[u8; 32], p: &FpParams) -> Result<DerivationResult, FpError> {
    let alphabet = charsets::for_charset(p.charset);

    for attempt in 0..MAX_ATTEMPTS {
        // attempt 0 直接用 raw；之后每次都是 SHA256(raw || LE32(attempt))
        let seed: Zeroizing<[u8; 32]> = if attempt == 0 {
            Zeroizing::new(*raw)
        } else {
            Zeroizing::new(derive_attempt_seed(raw, attempt))
        };

        let candidate = base_n::encode(&seed[..], p.length as usize, alphabet)?;
        let exhausted = attempt == MAX_ATTEMPTS - 1;

        if !p.strict || exhausted || is_satisfied(&candidate, p.charset) {
            return Ok(DerivationResult {
                password: candidate,
                attempts: attempt + 1,
            });
        }
    }

    // 逻辑上不可达：exhausted 分支必定返回。
    Err(FpError::argument("strict 重试循环未返回结果。"))
}

fn derive_attempt_seed(raw: &[u8; 32], attempt: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(raw);
    hasher.update(attempt.to_le_bytes());
    hasher.finalize().into()
}

fn is_satisfied(candidate: &str, charset: Charset) -> bool {
    let (mut lower, mut upper, mut digit, mut symbol) = (false, false, false, false);

    for b in candidate.bytes() {
        match b {
            b'a'..=b'z' => lower = true,
            b'A'..=b'Z' => upper = true,
            b'0'..=b'9' => digit = true,
            _ => symbol = true,
        }
    }

    lower && upper && digit && (charset == Charset::Alnum62 || symbol)
}
