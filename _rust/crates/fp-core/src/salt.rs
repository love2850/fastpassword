//! 参数即身份：盐值由全部派生参数 + 站点 + 账号决定。
//!
//! 曾出过的事故：最初没把 `length` 放进 salt，导致 16 位输出是 20 位输出的后缀。

use sha2::{Digest, Sha256};

use crate::params::FpParams;

/// 版本前缀。升级到 v3 时必须新增分支，不得修改 v2 的任何字节。
pub const VERSION_TAG: &str = "FastPassword/v2";

/// 构造参与哈希的明文字节序列：
/// `"FastPassword/v2"\0 "site"\0 siteKey\0 "account"\0 accountKey\0 "len"\0 LE32(length) "cs"\0 LE32(charsetId) "strict"\0 byte`
///
/// 账号为空时照样写 `"account"\0` 与结尾的 `0x00`。
pub fn build_info(site_key: &[u8], account_key: &[u8], parameters: &FpParams) -> Vec<u8> {
    fn tag(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }

    let mut out = Vec::with_capacity(64);
    tag(&mut out, VERSION_TAG);
    tag(&mut out, "site");
    out.extend_from_slice(site_key);
    out.push(0);
    tag(&mut out, "account");
    out.extend_from_slice(account_key);
    out.push(0);
    tag(&mut out, "len");
    out.extend_from_slice(&parameters.length.to_le_bytes());
    tag(&mut out, "cs");
    out.extend_from_slice(&parameters.charset.id().to_le_bytes());
    tag(&mut out, "strict");
    out.push(u8::from(parameters.strict));
    out
}

/// 32 字节 salt。
pub fn derive(site_key: &[u8], account_key: &[u8], parameters: &FpParams) -> [u8; 32] {
    let info = build_info(site_key, account_key, parameters);
    let mut hasher = Sha256::new();
    hasher.update(&info);
    hasher.finalize().into()
}
