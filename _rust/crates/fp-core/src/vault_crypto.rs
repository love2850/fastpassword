//! 保险库的密钥派生与加密封装。
//!
//! 与站点密码派生**正交**：另一套常量、另一个 salt 域。
//! Argon2id（64 MiB / t=3 / p=1）→ 32 字节根密钥 → HKDF-SHA256 分离出「校验钥匙」与「清单钥匙」。
//! AES-256-GCM，AAD 绑定用途（记录类还绑定记录 id）。

use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use aes_gcm::{Aes256Gcm, Key};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::FpError;
use crate::kdf::{self, Argon2idParams};
use crate::{recovery, text, validation};

pub const SALT_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
pub const KEY_BYTES: usize = 32;

/// Argon2 参数。**改动会让已有保险库永远打不开**，升级必须走版本号。
pub const MEMORY_KIB: u32 = 65536;
pub const ITERATIONS: u32 = 3;
pub const PARALLELISM: u32 = 1;

/// 校验段的已知明文。解出来必须与它逐字节相同，否则视为密码错误。
const CHECK_PLAINTEXT: &[u8] = b"FastPassword vault check v1";

const AAD_ROOT: &str = "FastPassword/vault/v1";

/// 校验用途的 AAD。
pub const AAD_CHECK: &str = "FastPassword/vault/v1/check-aad";

/// 备份恢复用途的 AAD。
pub const AAD_RECOVERY: &str = "FastPassword/vault/v1/recovery-aad";

/// 每条账号记录绑定自己的 id（32 位无连字符小写十六进制，同 C# `Guid.ToString("N")`），防止行间搬移。
pub fn account_aad(id: Uuid) -> String {
    format!("{AAD_ROOT}/account-aad/{}", id.simple())
}

/// 密封盒：随机 nonce + 密文（末尾 16 字节是 GCM tag）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBox {
    pub nonce: [u8; NONCE_BYTES],
    pub cipher: Vec<u8>,
}

impl SealedBox {
    pub fn new(nonce: [u8; NONCE_BYTES], cipher: Vec<u8>) -> Self {
        Self { nonce, cipher }
    }
}

/// 保险库的两把钥匙。用途隔离：校验钥匙只能过校验，清单钥匙只能开清单。
///
/// 离开作用域（Drop）或调用 [`VaultKeys::wipe`] 时两把钥匙都会被清零。
pub struct VaultKeys {
    check_key: [u8; KEY_BYTES],
    items_key: [u8; KEY_BYTES],
}

/// 手写 Debug：绝不把钥匙字节打进日志或 panic 信息（默认派生会原样输出字节数组）。
impl std::fmt::Debug for VaultKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKeys")
            .field("check_key", &"<redacted>")
            .field("items_key", &"<redacted>")
            .finish()
    }
}

impl VaultKeys {
    pub fn check_key(&self) -> &[u8; KEY_BYTES] {
        &self.check_key
    }

    pub fn items_key(&self) -> &[u8; KEY_BYTES] {
        &self.items_key
    }

    /// 主动清零两把钥匙（对应 C# 的 `Dispose`）。
    pub fn wipe(&mut self) {
        self.check_key.zeroize();
        self.items_key.zeroize();
    }
}

impl Drop for VaultKeys {
    fn drop(&mut self) {
        self.check_key.zeroize();
        self.items_key.zeroize();
    }
}

fn cipher(key: &[u8; KEY_BYTES]) -> Aes256Gcm {
    let key = Key::<Aes256Gcm>::from(*key);
    Aes256Gcm::new(&key)
}

/// 16 字节随机 salt。
pub fn new_salt() -> [u8; SALT_BYTES] {
    let mut salt = [0u8; SALT_BYTES];
    getrandom::fill(&mut salt).expect("系统随机源不可用");
    salt
}

/// 派生校验钥匙与清单钥匙。
///
/// 记忆密码为空、超长（>1024 UTF-16 码元）、含 NUL 或含无法归一化字符时返回 [`FpError::Input`]。
pub fn derive_keys(master: &str, salt: &[u8; SALT_BYTES]) -> Result<VaultKeys, FpError> {
    // 与派生层共用同一条主密码合法性底线：杜绝“能建库但算不出站点密码”的死库
    validation::validate_vault_master(master)?;

    // 与密码派生共用同一套文本编码规则（NFC → 严格 UTF-8）
    let master_key = Zeroizing::new(text::encode(master, "记忆密码")?);
    let root = Zeroizing::new(kdf::argon2id_32(
        &master_key,
        salt,
        Argon2idParams {
            memory_kib: MEMORY_KIB,
            iterations: ITERATIONS,
            parallelism: PARALLELISM,
        },
    )?);

    let check_key = kdf::hkdf_sha256_32(&root[..], salt, b"FastPassword/vault/v1/check-key")?;
    let items_key = kdf::hkdf_sha256_32(&root[..], salt, b"FastPassword/vault/v1/items-key")?;
    Ok(VaultKeys {
        check_key,
        items_key,
    })
}

/// 用校验钥匙封装已知明文。
pub fn seal_check(check_key: &[u8; KEY_BYTES]) -> SealedBox {
    seal(check_key, CHECK_PLAINTEXT, AAD_CHECK)
}

/// 校验密码是否正确。**只有这里返回 true，才说明解出来的清单可信。**
pub fn verify_check(check_key: &[u8; KEY_BYTES], sealed: &SealedBox) -> bool {
    match open(check_key, sealed, AAD_CHECK) {
        Some(plain) => {
            let plain = Zeroizing::new(plain);
            plain.as_slice() == CHECK_PLAINTEXT
        }
        None => false,
    }
}

/// 加密一条账号记录。**AAD 绑定记录 id**，把 A 行的密文挪到 B 行会直接解不开。
pub fn seal_account(items_key: &[u8; KEY_BYTES], id: Uuid, utf8_json: &[u8]) -> SealedBox {
    seal(items_key, utf8_json, &account_aad(id))
}

/// 解一条账号记录。**返回 `None` 表示密文被改过**（或钥匙/记录 id 不对），不是"记录为空"。
pub fn open_account(items_key: &[u8; KEY_BYTES], id: Uuid, sealed: &SealedBox) -> Option<Vec<u8>> {
    open(items_key, sealed, &account_aad(id))
}

/// 从备份密钥派生 KEK。**不跑 Argon2**：备份密钥是 160 bit 均匀随机数。
pub fn derive_recovery_kek(
    recovery_key_bytes: &[u8; recovery::ENTROPY_BYTES],
    salt: &[u8],
) -> Result<Zeroizing<[u8; KEY_BYTES]>, FpError> {
    if salt.is_empty() {
        return Err(FpError::argument("salt 不能为空。"));
    }
    let kek = kdf::hkdf_sha256_32(
        recovery_key_bytes,
        salt,
        b"FastPassword/vault/v1/recovery-key",
    )?;
    Ok(Zeroizing::new(kek))
}

/// 用备份密钥的 KEK 包裹记忆密码。
pub fn seal_recovery(kek: &[u8; KEY_BYTES], master_bytes: &[u8]) -> SealedBox {
    seal(kek, master_bytes, AAD_RECOVERY)
}

/// 解开记忆密码。**返回 `None` 即"备份密钥不正确或数据被改"。**
pub fn open_recovery(kek: &[u8; KEY_BYTES], sealed: &SealedBox) -> Option<Vec<u8>> {
    open(kek, sealed, AAD_RECOVERY)
}

fn seal(key: &[u8; KEY_BYTES], plaintext: &[u8], aad: &str) -> SealedBox {
    let cipher = cipher(key);
    let mut nonce = [0u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).expect("系统随机源不可用");
    let nonce_arr = Nonce::<Aes256Gcm>::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &nonce_arr,
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .expect("AES-256-GCM 加密失败");
    SealedBox {
        nonce,
        cipher: ciphertext,
    }
}

fn open(key: &[u8; KEY_BYTES], sealed: &SealedBox, aad: &str) -> Option<Vec<u8>> {
    if sealed.cipher.len() < TAG_BYTES {
        return None;
    }
    let cipher = cipher(key);
    let nonce_arr = Nonce::<Aes256Gcm>::from(sealed.nonce);
    cipher
        .decrypt(
            &nonce_arr,
            Payload {
                msg: &sealed.cipher,
                aad: aad.as_bytes(),
            },
        )
        .ok()
}
