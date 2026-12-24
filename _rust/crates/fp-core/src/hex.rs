//! 十六进制小工具（不引入依赖）。

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

pub(crate) fn lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(LOWER[(b >> 4) as usize] as char);
        s.push(LOWER[(b & 0x0f) as usize] as char);
    }
    s
}

pub(crate) fn upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(UPPER[(b >> 4) as usize] as char);
        s.push(UPPER[(b & 0x0f) as usize] as char);
    }
    s
}
