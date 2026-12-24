//! 开发用：与 .NET 版 `FastPassword.Storage` 做数据库文件互通验证。
//!
//! 用法：
//!   cargo run -p fp-storage --example interop -- create  <dir>
//!   cargo run -p fp-storage --example interop -- list    <dir>
//!   cargo run -p fp-storage --example interop -- mutate  <dir>
//!   cargo run -p fp-storage --example interop -- recover <dir> <recovery-key>

use std::path::PathBuf;

use fp_core::{Charset, Uuid};
use fp_storage::{AccountEntry, VaultStore};

const MASTER: &str = "正确的记忆密码-2026";

fn print_items(store: &VaultStore) {
    println!(
        "UNLOCKED count={} damaged={}",
        store.items().len(),
        store.damaged_row_count()
    );
    for i in store.items() {
        println!(
            "ITEM|{}|{}|{}|{}|{}|{}|{}|{}",
            i.id.simple(),
            i.name,
            i.account,
            i.site,
            i.length,
            i.charset.id(),
            i.note,
            i.saved_utc
        );
    }
}

fn entry_c() -> AccountEntry {
    AccountEntry {
        id: Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap(),
        name: "微博 记录".to_string(),
        account: "me@example.com".to_string(),
        site: "weibo.com".to_string(),
        length: 20,
        charset: Charset::Alnum62,
        note: "中文备注".to_string(),
        saved_utc: "2026-02-03T04:05:06.0000000+00:00".to_string(),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    let dir = PathBuf::from(args.get(2).map(String::as_str).unwrap_or(""));

    match mode {
        "create" => {
            let (store, recovery_key) = VaultStore::create(&dir, MASTER)?;
            println!("RECOVERY={recovery_key}");
            store.try_add(entry_c())?;
            print_items(&store);
        }
        "list" => {
            let store = VaultStore::try_unlock(&dir, MASTER)?;
            print_items(&store);
        }
        "mutate" => {
            let store = VaultStore::try_unlock(&dir, MASTER)?;
            // 新增 D（中文名/备注），改 B 的备注，删 A
            store.try_add(AccountEntry {
                id: Uuid::parse_str("44444444-4444-4444-4444-444444444444").unwrap(),
                name: "Rust 新增记录".to_string(),
                account: "rust@example.com".to_string(),
                site: "rust-lang.org".to_string(),
                length: 24,
                charset: Charset::AlnumSym70,
                note: "由 Rust 写入".to_string(),
                saved_utc: "2026-03-04T05:06:07.1234567+00:00".to_string(),
            })?;

            let items = store.items();
            let mut b = items
                .iter()
                .find(|x| x.id.simple().to_string() == "22222222222222222222222222222222")
                .cloned()
                .ok_or("B 不存在")?;
            b.note = "由 Rust 修改".to_string();
            store.try_update(b)?;

            let a = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
            store.try_remove(a)?;

            print_items(&store);
        }
        "recover" => {
            let key = args.get(3).ok_or("缺少备份密钥")?;
            let (recovered, store) = VaultStore::try_recover(&dir, key)?;
            println!("MASTER={recovered} items={}", store.items().len());
        }
        _ => {
            eprintln!("用法: interop <create|list|mutate|recover> <dir> [key]");
            std::process::exit(2);
        }
    }
    Ok(())
}
