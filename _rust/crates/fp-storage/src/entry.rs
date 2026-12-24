//! 账号记录与它的线上 JSON 形状（与 C# 版 `AccountEntry` 加密后落盘的 JSON 完全互通）。

use fp_core::{Charset, Uuid};
use serde::{Deserialize, Serialize};

/// 一条账号记录。
///
/// **账号参与派生**：本程序用「记忆密码 + 代号 + 账号」算密码。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountEntry {
    pub id: Uuid,
    /// 显示名，如「GitHub 工作账号」。**不参与派生**，只是标签。
    pub name: String,
    /// 登录名 / 邮箱。**参与派生**。
    pub account: String,
    /// 区分代号，参与派生。
    pub site: String,
    /// 该站点当年用的长度。**必须原样保存**，否则下次算出来的密码不一样。
    pub length: i32,
    pub charset: Charset,
    pub note: String,
    /// ISO 8601 字符串（与 C# `DateTimeOffset` 的 JSON 形状一致，原样保存不重排）。
    pub saved_utc: String,
}

impl Default for AccountEntry {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            account: String::new(),
            site: String::new(),
            length: 16,
            charset: Charset::AlnumSym70,
            note: String::new(),
            saved_utc: now_iso8601(),
        }
    }
}

fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

impl AccountEntry {
    /// 搜索匹配：逐字段比较（名称 / 账号 / 代号 / 备注），忽略大小写。
    pub fn matches(&self, query: &str) -> bool {
        contains_ignore_case(&self.name, query)
            || contains_ignore_case(&self.account, query)
            || contains_ignore_case(&self.site, query)
            || contains_ignore_case(&self.note, query)
    }

    /// 列表第一行：名称（没填名称就退回代号，免得首行空白）。
    pub fn display_title(&self) -> &str {
        if self.name.is_empty() {
            &self.site
        } else {
            &self.name
        }
    }

    /// 列表第二行：账号（没填账号就退回代号）。
    pub fn display_subtitle(&self) -> &str {
        if self.account.is_empty() {
            &self.site
        } else {
            &self.account
        }
    }
}

impl std::fmt::Display for AccountEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.account.is_empty() {
            f.write_str(self.display_title())
        } else {
            write!(f, "{} · {}", self.display_title(), self.account)
        }
    }
}

fn default_length() -> i32 {
    16
}

fn default_charset_id() -> i32 {
    Charset::AlnumSym70.id()
}

/// 落盘 JSON 的线上结构。字段顺序与 C# `AccountEntry` 的声明顺序一致，`charset` 存数字（0/1）。
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntryWire {
    #[serde(default)]
    id: Uuid,
    #[serde(default)]
    name: String,
    #[serde(default)]
    account: String,
    #[serde(default)]
    site: String,
    #[serde(default = "default_length")]
    length: i32,
    #[serde(default = "default_charset_id")]
    charset: i32,
    #[serde(default)]
    note: String,
    #[serde(default = "now_iso8601")]
    saved_utc: String,
}

/// 序列化成 C# 可读的 UTF-8 JSON。未知/非法的字符集编号在写入侧不会出现（类型是枚举）。
pub(crate) fn to_json(entry: &AccountEntry) -> Result<Vec<u8>, String> {
    let wire = EntryWire {
        id: entry.id,
        name: entry.name.clone(),
        account: entry.account.clone(),
        site: entry.site.clone(),
        length: entry.length,
        charset: entry.charset.id(),
        note: entry.note.clone(),
        saved_utc: entry.saved_utc.clone(),
    };
    serde_json::to_vec(&wire).map_err(|e| e.to_string())
}

/// 从 C# 写的 JSON 反序列化。字段缺失用默认值（与 C# 的 `record` 默认值一致）；
/// `null` 或类型不符视为坏行（与 C# `RespectNullableAnnotations` 的效果一致）。
pub(crate) fn from_json(bytes: &[u8]) -> Result<AccountEntry, String> {
    let wire: EntryWire = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let charset = Charset::from_id(wire.charset)
        .ok_or_else(|| format!("未知的字符集档位：{}", wire.charset))?;
    Ok(AccountEntry {
        id: wire.id,
        name: wire.name,
        account: wire.account,
        site: wire.site,
        length: wire.length,
        charset,
        note: wire.note,
        saved_utc: wire.saved_utc,
    })
}

/// 当前 UTC 时间，形如 `2026-12-20T04:30:00.1234567+00:00`（与 C# `DateTimeOffset.UtcNow` 的 JSON 形状一致）。
pub fn now_iso8601() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let nanos = dur.subsec_nanos();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.{:07}+00:00",
        nanos / 100
    )
}

/// Howard Hinnant 的 civil_from_days：1970-01-01 起的天数 → (年, 月, 日)。
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
