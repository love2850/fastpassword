//! 输入校验。**只拒绝，不修正**——不 trim、不折叠空格、不转换全角半角。

use crate::error::FpError;
use crate::params::FpParams;

/// Argon2 对超长 key 是线性的，限制长度防止滥用。
pub const MAX_MASTER_CHARS: usize = 1024;

pub const MAX_SITE_CHARS: usize = 256;

pub const MAX_ACCOUNT_CHARS: usize = 256;

/// 低于此长度给提示。
pub const SHORT_MASTER_THRESHOLD: usize = 12;

/// C# 的 `string.Length` 是 UTF-16 码元个数。为了边界行为一致，长度上限也按它来数。
pub(crate) fn utf16_len(s: &str) -> usize {
    s.chars().map(|c| c.len_utf16()).sum()
}

/// 拒绝落在必须拒绝范围的输入。
pub fn validate(
    master: &str,
    site: &str,
    account: &str,
    parameters: &FpParams,
) -> Result<(), FpError> {
    if master.is_empty() {
        return Err(FpError::input("主密码不能为空。"));
    }

    let master_len = utf16_len(master);
    if master_len > MAX_MASTER_CHARS {
        return Err(FpError::input(format!(
            "主密码过长（{master_len} 字符，上限 {MAX_MASTER_CHARS}）。"
        )));
    }

    let site_len = utf16_len(site);
    if site_len > MAX_SITE_CHARS {
        return Err(FpError::input(format!(
            "区分代号过长（{site_len} 字符，上限 {MAX_SITE_CHARS}）。"
        )));
    }

    let account_len = utf16_len(account);
    if account_len > MAX_ACCOUNT_CHARS {
        return Err(FpError::input(format!(
            "账号过长（{account_len} 字符，上限 {MAX_ACCOUNT_CHARS}）。"
        )));
    }

    reject_nul(master, "主密码")?;
    reject_nul(site, "区分代号")?;
    reject_nul(account, "账号")?;

    if parameters.length < FpParams::MIN_LENGTH || parameters.length > FpParams::MAX_LENGTH {
        return Err(FpError::input(format!(
            "密码长度必须在 {}–{} 之间，当前为 {}。",
            FpParams::MIN_LENGTH,
            FpParams::MAX_LENGTH,
            parameters.length
        )));
    }

    // 字符集在 Rust 里是枚举，非法档位在类型层面就不存在（C# 版的 Enum.IsDefined 检查不需要）。
    Ok(())
}

/// 校验记忆密码本身（建库、解锁、恢复、轮换备份密钥共用）。
///
/// 必须与站点密码派生对主密码的要求保持一致（非空、UTF-16 码元 ≤ 1024、不含 NUL），
/// 否则会出现“能建库/能解锁，但所有站点密码都因输入非法算不出来”的死库。
pub fn validate_vault_master(master: &str) -> Result<(), FpError> {
    if master.is_empty() {
        return Err(FpError::input("记忆密码不能为空。"));
    }
    let master_len = utf16_len(master);
    if master_len > MAX_MASTER_CHARS {
        return Err(FpError::input(format!(
            "记忆密码过长（{master_len} 字符，上限 {MAX_MASTER_CHARS}）。"
        )));
    }
    reject_nul(master, "记忆密码")
}

/// 收集非阻断性警告：只管输入卫生（首尾空白、不可见字符、空代号）。
///
/// 只拒绝 U+0000：salt 的明文序列用「tag + 内容 + 0x00」拼接，没有长度前缀，
/// 含 NUL 的代号/账号会让两组不同输入拼出完全相同的字节。
fn reject_nul(value: &str, label: &str) -> Result<(), FpError> {
    if value.contains('\0') {
        return Err(FpError::input(format!(
            "{label}包含 U+0000（空字符）。它会与其它输入拼出相同的派生结果，请删除后重试。"
        )));
    }
    Ok(())
}

fn is_whitespace(c: char) -> bool {
    c.is_whitespace()
}

fn contains_invisible(value: &str) -> bool {
    value.chars().any(|c| {
        let u = c as u32;
        // C0 / C1 控制字符
        if u < 0x20 || (0x7F..=0x9F).contains(&u) {
            return true;
        }
        // 零宽 / 方向控制 / BOM
        matches!(
            u,
            0x200B
                | 0x200C
                | 0x200D
                | 0x200E
                | 0x200F
                | 0x2060
                | 0xFEFF
                | 0x202A
                | 0x202B
                | 0x202C
                | 0x202D
                | 0x202E
        )
    })
}

fn first_last_is_whitespace(s: &str) -> bool {
    match (s.chars().next(), s.chars().next_back()) {
        (Some(a), Some(b)) => is_whitespace(a) || is_whitespace(b),
        _ => false,
    }
}

/// 返回空列表表示没问题。
pub fn collect_warnings(master: &str, site: &str, account: &str) -> Vec<String> {
    let mut warnings = Vec::new();

    if !master.is_empty() && first_last_is_whitespace(master) {
        warnings.push("主密码首尾包含空白字符，它们会被计入密码。如果不是故意的，请删除。".to_string());
    }

    if !master.is_empty() && contains_invisible(master) {
        warnings.push("主密码包含零宽字符或控制字符，肉眼不可见但会被计入密码。".to_string());
    }

    if !site.is_empty() && first_last_is_whitespace(site) {
        warnings.push("区分代号首尾包含空白字符，它们会被计入高度敏感的派生结果。".to_string());
    }

    if site.is_empty() {
        warnings.push("区分代号为空。虽然合法，但所有空代号的站点会共用同一个密码。".to_string());
    }

    // 账号也进 salt 了，所以它的空白同样会改变密码——这条提示不能省。
    if !account.is_empty() && first_last_is_whitespace(account) {
        warnings.push("账号首尾包含空白字符，它们同样会被计入派生结果。".to_string());
    }

    warnings
}
