//! 备份密钥（恢复密钥）的生成与解析。形状参考 BitLocker：分组显示、便于抄写。
//!
//! 20 字节随机 = 160 bit，用 Crockford Base32 编码正好 32 个字符，按 8 组 × 4 位显示。
//! 字母表去掉 I L O U；解析时把 O→0、I/L→1 归一化。**没有校验位**。

/// 随机部分 20 字节 = 160 bit。
pub const ENTROPY_BYTES: usize = 20;

/// 编码后 32 个字符。
pub const CHARS_LENGTH: usize = 32;

pub const GROUP_SIZE: usize = 4;

/// Crockford Base32：0-9 + 22 个字母，去掉 I L O U。
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const SEPARATOR: char = '-';

/// 生成一个可直接展示给用户的备份密钥（形如 `ABCD-EFGH-…`，8 组）。
pub fn generate() -> String {
    let mut bytes = [0u8; ENTROPY_BYTES];
    getrandom::fill(&mut bytes).expect("系统随机源不可用");
    format_key(&encode(&bytes))
}

/// 把用户输入归一化后重新分组，返回可直接展示的格式；不合法返回 `None`。
pub fn try_normalize(input: &str) -> Option<String> {
    let bytes = parse(input)?;
    Some(format_key(&encode(&bytes)))
}

/// 解析用户输入（容忍空格、分隔符、大小写与 O/I/L 混淆）。
pub fn parse(input: &str) -> Option<[u8; ENTROPY_BYTES]> {
    if input.trim().is_empty() {
        return None;
    }

    let mut normalized = Vec::with_capacity(CHARS_LENGTH);
    for raw in input.chars() {
        if matches!(raw, ' ' | '-' | '\t' | '\r' | '\n' | '_') {
            continue;
        }
        // C# 的 char.ToUpperInvariant：字母表只含 ASCII 大写字母与数字
        let mut c = raw.to_ascii_uppercase();
        // Crockford 的容错映射：O→0、I→1、L→1 是 0/1 的手写变体
        c = match c {
            'O' => '0',
            'I' | 'L' => '1',
            _ => c,
        };
        if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) || normalized.len() == CHARS_LENGTH {
            return None;
        }
        normalized.push(c as u8);
    }

    if normalized.len() != CHARS_LENGTH {
        return None;
    }
    decode(&normalized)
}

/// 按 4 位一组加分隔符，便于抄写与核对。
pub fn format_key(chars: &str) -> String {
    let mut out = String::with_capacity(chars.len() + 8);
    for (i, c) in chars.chars().enumerate() {
        if i > 0 && i % GROUP_SIZE == 0 {
            out.push(SEPARATOR);
        }
        out.push(c);
    }
    out
}

fn encode(bytes: &[u8]) -> String {
    // 160 bit 恰好 32 × 5 bit，不需要填充处理。
    let mut chars = vec![b'0'; CHARS_LENGTH];
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut index = 0usize;

    for &b in bytes {
        // 只用到低 bits 位（bits ≤ 12），wrapping_shl 与 C# 的 int 截断行为一致
        buffer = buffer.wrapping_shl(8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            chars[index] = ALPHABET[((buffer >> (bits - 5)) & 0x1F) as usize];
            index += 1;
            bits -= 5;
        }
    }
    // 编码表全为 ASCII，直接转字符串
    String::from_utf8(chars).expect("Crockford 字母表是 ASCII")
}

fn decode(chars: &[u8]) -> Option<[u8; ENTROPY_BYTES]> {
    let mut bytes = [0u8; ENTROPY_BYTES];
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut index = 0usize;

    for &c in chars {
        let value = ALPHABET.iter().position(|&a| a == c)? as u32;
        // buffer 只保留低 bits 位参与后续计算，wrapping_shl 同 C# int 溢出截断
        buffer = buffer.wrapping_shl(5) | value;
        bits += 5;
        if bits >= 8 {
            if index == ENTROPY_BYTES {
                return None;
            }
            bytes[index] = ((buffer >> (bits - 8)) & 0xFF) as u8;
            index += 1;
            bits -= 8;
        }
    }

    if index != ENTROPY_BYTES {
        return None;
    }
    Some(bytes)
}
