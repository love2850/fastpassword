//! 开发用：与 .NET 版 `VaultCrypto` 做跨语言互通验证。
//!
//! 用法：`cargo run -p fp-core --example interop -- <交换目录>`
//! 先由 Rust 写出 `rust_*.txt`，再由 C# 版（_interop_oracle）读入验证并写出 `cs_*.txt`，
//! 最后再跑一次 Rust 读入 `cs_*.txt` 验证。

use std::fs;
use std::path::PathBuf;

use fp_core::Uuid;
use fp_core::vault_crypto::{self as vc, SealedBox};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn parse_seal(text: &str) -> ([u8; 12], Vec<u8>) {
    let mut nonce = [0u8; 12];
    let mut cipher = Vec::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("nonce=") {
            let b = unhex(v.trim());
            nonce.copy_from_slice(&b);
        }
        if let Some(v) = line.strip_prefix("cipher=") {
            cipher = unhex(v.trim());
        }
    }
    (nonce, cipher)
}

fn main() {
    let dir = PathBuf::from(std::env::args().nth(1).expect("用法: interop <dir>"));
    let salt: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let master = "正确的记忆密码-2026";
    let keys = vc::derive_keys(master, &salt).expect("派生钥匙");

    fs::write(
        dir.join("rust_keys.txt"),
        format!(
            "check={}\nitems={}\n",
            hex(keys.check_key()),
            hex(keys.items_key())
        ),
    )
    .unwrap();

    let check_box = vc::seal_check(keys.check_key());
    fs::write(
        dir.join("rust_check.txt"),
        format!(
            "nonce={}\ncipher={}\n",
            hex(&check_box.nonce),
            hex(&check_box.cipher)
        ),
    )
    .unwrap();

    let id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let json = br#"{"account":"me@example.com","site":"github.com"}"#;
    let acct_box = vc::seal_account(keys.items_key(), id, json);
    fs::write(
        dir.join("rust_account.txt"),
        format!(
            "nonce={}\ncipher={}\n",
            hex(&acct_box.nonce),
            hex(&acct_box.cipher)
        ),
    )
    .unwrap();

    if let Ok(text) = fs::read_to_string(dir.join("cs_check.txt")) {
        let (nonce, cipher) = parse_seal(&text);
        let boxed = SealedBox::new(nonce, cipher);
        println!(
            "rust verifies cs_check: {}",
            vc::verify_check(keys.check_key(), &boxed)
        );
    }
    if let Ok(text) = fs::read_to_string(dir.join("cs_account.txt")) {
        let (nonce, cipher) = parse_seal(&text);
        let boxed = SealedBox::new(nonce, cipher);
        match vc::open_account(keys.items_key(), id, &boxed) {
            Some(plain) => println!("rust opens cs_account: {}", String::from_utf8_lossy(&plain)),
            None => println!("rust opens cs_account: FAILED"),
        }
    }
}
