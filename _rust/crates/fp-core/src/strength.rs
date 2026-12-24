//! 主密码强度估算。**评的是用户输入的主密码，不是派生结果。**
//!
//! 刻意做成轻量启发式：只给方向性判断，挡住 `123456`、`password`、`aaaaaaaa` 这类。

use crate::validation::SHORT_MASTER_THRESHOLD;

/// 主密码强度分级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StrengthLevel {
    VeryWeak = 0,
    Weak = 1,
    Fair = 2,
    Strong = 3,
    VeryStrong = 4,
}

/// 强度评估结果。
#[derive(Debug, Clone, PartialEq)]
pub struct StrengthResult {
    /// 估算熵（bit）。启发式结果，不是严格证明。
    pub entropy_bits: f64,
    pub level: StrengthLevel,
    /// 给用户的一句话建议。
    pub advice: String,
}

/// 常见弱口令。命中即判定为极弱，不做熵计算。
const COMMON_PASSWORDS: &[&str] = &[
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "111111",
    "000000",
    "123123",
    "password",
    "passwd",
    "qwerty",
    "qwerty123",
    "abc123",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "iloveyou",
    "admin",
    "root",
    "test",
    "guest",
    "master",
    "changeme",
    "secret",
    "flower",
    "flowerpassword",
    "huami",
    "woaini",
    "5201314",
    "a123456",
    "123qwe",
    "qwe123",
    "zxcvbnm",
    "asdfgh",
    "1qaz2wsx",
    "p@ssw0rd",
];

const KEYBOARD_RUNS: &[&str] = &[
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "qazwsx",
    "wsxedc",
    "edcrfv",
    "1qaz",
    "2wsx",
    "3edc",
];

/// 评估主密码强度。
pub fn evaluate(password: &str) -> StrengthResult {
    if password.is_empty() {
        return StrengthResult {
            entropy_bits: 0.0,
            level: StrengthLevel::VeryWeak,
            advice: "请输入主密码".to_string(),
        };
    }

    // C# 的 HashSet(StringComparer.OrdinalIgnoreCase)：对 ASCII 弱口令即大小写不敏感
    if COMMON_PASSWORDS
        .iter()
        .any(|c| password.eq_ignore_ascii_case(c))
    {
        return StrengthResult {
            entropy_bits: 4.0,
            level: StrengthLevel::VeryWeak,
            advice: "这是最常见的弱口令之一，可在几秒内被字典攻击命中。".to_string(),
        };
    }

    // 与 C# 的 string 索引方式一致：按 UTF-16 码元处理（纯 ASCII 与按字节等价）
    let units: Vec<u16> = password.encode_utf16().collect();
    let pool = estimate_pool_size(&units);
    let base = units.len() as f64 * (pool.max(2) as f64).log2();
    let mut entropy = base;

    entropy -= repeated_run_penalty(&units);
    entropy -= sequential_run_penalty(&units);
    entropy -= keyboard_pattern_penalty(password);

    if units.len() < SHORT_MASTER_THRESHOLD {
        // 短密码无论字符多复杂，熵上限都很低，额外压一档
        entropy = entropy.min(base);
    }

    entropy = entropy.max(0.0);

    let level = if entropy < 28.0 {
        StrengthLevel::VeryWeak
    } else if entropy < 40.0 {
        StrengthLevel::Weak
    } else if entropy < 60.0 {
        StrengthLevel::Fair
    } else if entropy < 80.0 {
        StrengthLevel::Strong
    } else {
        StrengthLevel::VeryStrong
    };

    StrengthResult {
        entropy_bits: entropy,
        level,
        advice: advice(level, units.len(), entropy),
    }
}

/// 0–100，用于把输入框填充成背景强度条。
///
/// 只有"很强"才允许到 100（填满整个输入框），其余档位封顶 99——
/// 否则 79.8 bit 的"强"取整后也会满格，"填满"就不再唯一指向"很强"。
pub fn to_percent(result: &StrengthResult) -> i32 {
    match result.level {
        StrengthLevel::VeryStrong => 100,
        _ => {
            // C# 的 Math.Round 默认是银行家舍入（中点取偶），f64::round_ties_even 与之一致
            let scaled = (result.entropy_bits / 80.0).clamp(0.0, 1.0) * 100.0;
            (scaled.round_ties_even() as i32).min(99)
        }
    }
}

fn is_lower(u: u16) -> bool {
    (b'a' as u16..=b'z' as u16).contains(&u)
}
fn is_upper(u: u16) -> bool {
    (b'A' as u16..=b'Z' as u16).contains(&u)
}
fn is_digit(u: u16) -> bool {
    (b'0' as u16..=b'9' as u16).contains(&u)
}

fn estimate_pool_size(units: &[u16]) -> i32 {
    let (mut lower, mut upper, mut digit, mut other) = (false, false, false, false);
    for &u in units {
        if is_lower(u) {
            lower = true;
        } else if is_upper(u) {
            upper = true;
        } else if is_digit(u) {
            digit = true;
        } else {
            other = true;
        }
    }
    let mut pool = 0;
    if lower {
        pool += 26;
    }
    if upper {
        pool += 26;
    }
    if digit {
        pool += 10;
    }
    if other {
        pool += 33; // ASCII 符号 + 空格，粗略值
    }
    pool
}

/// 连续重复：`aaaa`、`1111`。
fn repeated_run_penalty(units: &[u16]) -> f64 {
    let mut penalty = 0.0;
    let mut run = 1usize;
    for i in 1..units.len() {
        if units[i] == units[i - 1] {
            run += 1;
            if run >= 3 {
                penalty += 1.5;
            }
        } else {
            run = 1;
        }
    }
    penalty
}

/// 连续递增/递减：`1234`、`abcd`。
fn sequential_run_penalty(units: &[u16]) -> f64 {
    let mut penalty = 0.0;
    let mut run = 1usize;
    let mut direction: i32 = 0;

    for i in 1..units.len() {
        let delta = i32::from(units[i]) - i32::from(units[i - 1]);
        if delta == 1 || delta == -1 {
            if delta == direction || run == 1 {
                direction = delta;
                run += 1;
            } else {
                run = 2;
                direction = delta;
            }
            if run >= 3 {
                penalty += 1.5;
            }
        } else {
            run = 1;
            direction = 0;
        }
    }
    penalty
}

/// 键盘走位：`qwerty`、`asdf`。
fn keyboard_pattern_penalty(password: &str) -> f64 {
    let lowered = password.to_lowercase();
    for run in KEYBOARD_RUNS {
        // 运行里的窗口按 C# 的 Substring 语义（UTF-16 码元）；键盘运行表全是 ASCII
        let units: Vec<u16> = run.encode_utf16().collect();
        if units.len() < 4 {
            continue;
        }
        for start in 0..=(units.len() - 4) {
            let window = String::from_utf16_lossy(&units[start..start + 4]);
            if lowered.contains(&window) {
                return 12.0;
            }
        }
    }
    0.0
}

fn advice(level: StrengthLevel, length: usize, entropy: f64) -> String {
    match level {
        StrengthLevel::VeryWeak => {
            format!("太弱（约 {entropy:.0} bit）。{length} 个字符的组合空间太小，会被离线爆破。")
        }
        StrengthLevel::Weak => {
            format!("偏弱（约 {entropy:.0} bit）。建议 12 个字符以上，且不是常见词。")
        }
        StrengthLevel::Fair => format!("一般（约 {entropy:.0} bit）。可用，但再长一点更稳。"),
        StrengthLevel::Strong => format!(
            "强（约 {entropy:.0} bit）。配合 64 MiB / 3 轮的 Argon2，成本足够高。"
        ),
        StrengthLevel::VeryStrong => format!("很强（约 {entropy:.0} bit）。"),
    }
}
