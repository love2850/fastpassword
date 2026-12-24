//! 账号记录的展示与搜索行为（对应 `AccountEntryTests.cs`）。

use fp_core::Charset;
use fp_storage::AccountEntry;

fn entry() -> AccountEntry {
    AccountEntry {
        name: "GitHub 工作账号".to_string(),
        account: "me@example.com".to_string(),
        site: "github.com".to_string(),
        note: "备用邮箱已绑定".to_string(),
        length: 16,
        charset: Charset::AlnumSym70,
        ..Default::default()
    }
}

#[test]
fn matches_finds_every_field() {
    let e = entry();
    assert!(e.matches("工作"));
    assert!(e.matches("GitHub 工作账号"));
    assert!(e.matches("example"));
    assert!(e.matches("@example.com"));
    assert!(e.matches("github"));
    assert!(e.matches("备用邮箱"));
}

#[test]
fn matches_ignores_case_and_handles_empty_and_unrelated() {
    let e = entry();
    assert!(e.matches("GITHUB"));
    assert!(e.matches("Me@Example.COM"));
    assert!(e.matches(""));
    assert!(!e.matches("gitlab"));
    assert!(!e.matches("不存在的站点"));
}

#[test]
fn display_title_and_subtitle_fallback_to_site() {
    let e = entry();
    assert_eq!("GitHub 工作账号", e.display_title());
    assert_eq!("me@example.com", e.display_subtitle());

    let no_name = AccountEntry {
        name: String::new(),
        ..entry()
    };
    assert_eq!("github.com", no_name.display_title());

    let no_account = AccountEntry {
        account: String::new(),
        ..entry()
    };
    assert_eq!("github.com", no_account.display_subtitle());
}

#[test]
fn to_string_joins_title_and_account_and_falls_back() {
    let e = entry();
    assert_eq!("GitHub 工作账号 · me@example.com", e.to_string());

    let no_account = AccountEntry {
        account: String::new(),
        ..entry()
    };
    assert_eq!(no_account.display_title(), no_account.to_string());

    let bare = AccountEntry {
        name: String::new(),
        account: String::new(),
        ..entry()
    };
    assert_eq!("github.com", bare.to_string());
}
