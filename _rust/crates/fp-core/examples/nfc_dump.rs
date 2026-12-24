//! 开发用：导出 BMP 每个码点的 NFC 结果（仅列出发生变化的与 .NET 拒绝的），
//! 用于与 .NET `TextEncoder.ComputeNfcFingerprint` 逐码点比对。

use unicode_normalization::UnicodeNormalization;

fn main() {
    for cp in 0u32..=0xFFFF {
        if (0xD800..=0xDFFF).contains(&cp) {
            continue;
        }
        let Some(ch) = char::from_u32(cp) else { continue };
        if matches!(ch, '\u{FFFE}') {
            println!("{cp:04X} SKIP");
            continue;
        }
        let mut buf = [0u8; 4];
        let s: &str = ch.encode_utf8(&mut buf);
        let n: String = s.nfc().collect();
        if n != s {
            let hex: String = n.as_bytes().iter().map(|b| format!("{b:02X}")).collect();
            println!("{cp:04X} {hex}");
        }
    }
    eprintln!("rust fingerprint = {}", fp_core::text::compute_nfc_fingerprint());
}
