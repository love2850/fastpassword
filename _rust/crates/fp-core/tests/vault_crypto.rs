//! 保险库加密层（对应 `VaultCryptoTests.cs`）。
//!
//! 这些测试保护的是"打不开"而不是"算错"。

use std::sync::LazyLock;

use fp_core::vault_crypto::{self as vc, SealedBox};
use fp_core::{Uuid, recovery};

const MASTER: &str = "正确的记忆密码-2026";
const WRONG_MASTER: &str = "正确的记忆密码-2027";

static SALT: LazyLock<[u8; 16]> = LazyLock::new(vc::new_salt);
static KEYS: LazyLock<vc::VaultKeys> =
    LazyLock::new(|| vc::derive_keys(MASTER, &SALT).expect("派生钥匙"));

fn row_a() -> Uuid {
    Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap()
}

fn row_b() -> Uuid {
    Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap()
}

#[test]
fn new_salt_is_random_and_16_bytes() {
    let a = vc::new_salt();
    let b = vc::new_salt();
    assert_eq!(vc::SALT_BYTES, a.len());
    assert_ne!(a, b);
}

#[test]
fn correct_password_passes_check() {
    let keys = vc::derive_keys(MASTER, &SALT).unwrap();
    let sealed = vc::seal_check(keys.check_key());
    assert!(vc::verify_check(keys.check_key(), &sealed));
}

#[test]
fn wrong_password_fails_check() {
    let right = vc::derive_keys(MASTER, &SALT).unwrap();
    let wrong = vc::derive_keys(WRONG_MASTER, &SALT).unwrap();
    let sealed = vc::seal_check(right.check_key());
    assert!(!vc::verify_check(wrong.check_key(), &sealed));
}

#[test]
fn different_salt_with_same_password_fails() {
    let a = vc::derive_keys(MASTER, &vc::new_salt()).unwrap();
    let b = vc::derive_keys(MASTER, &SALT).unwrap();
    let sealed = vc::seal_check(a.check_key());
    assert!(!vc::verify_check(b.check_key(), &sealed));
}

#[test]
fn account_record_roundtrips() {
    let json = br#"{"account":"me@example.com","site":"github.com"}"#;
    let sealed = vc::seal_account(KEYS.items_key(), row_a(), json);
    let opened = vc::open_account(KEYS.items_key(), row_a(), &sealed).expect("能解开");
    assert_eq!(json.as_slice(), opened.as_slice());
}

#[test]
fn tampered_cipher_or_nonce_fails() {
    let sealed = vc::seal_account(KEYS.items_key(), row_a(), b"{}");

    let mut tampered = sealed.clone();
    tampered.cipher[0] ^= 0x01;
    assert!(vc::open_account(KEYS.items_key(), row_a(), &tampered).is_none());

    let mut wrong_nonce = sealed.clone();
    wrong_nonce.nonce[0] ^= 0x01;
    assert!(vc::open_account(KEYS.items_key(), row_a(), &wrong_nonce).is_none());
}

#[test]
fn record_cannot_be_moved_to_another_id() {
    let sealed = vc::seal_account(KEYS.items_key(), row_a(), b"{}");
    assert!(vc::open_account(KEYS.items_key(), row_b(), &sealed).is_none());
}

#[test]
fn keys_are_purpose_isolated() {
    let sealed = vc::seal_account(KEYS.items_key(), row_a(), b"{}");
    // 用途隔离：两把钥匙都由 HKDF 分离，AAD 也不同，互换一定失败。
    assert!(vc::open_account(KEYS.check_key(), row_a(), &sealed).is_none());
    let check_box = vc::seal_check(KEYS.check_key());
    assert!(!vc::verify_check(KEYS.items_key(), &check_box));
}

#[test]
fn each_seal_has_fresh_nonce() {
    let a = vc::seal_account(KEYS.items_key(), row_a(), b"{}");
    let b = vc::seal_account(KEYS.items_key(), row_a(), b"{}");
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.cipher, b.cipher);
}

#[test]
fn wipe_zeroizes_keys() {
    let mut keys = vc::derive_keys(MASTER, &SALT).unwrap();
    keys.wipe();
    assert!(keys.check_key().iter().all(|&b| b == 0));
    assert!(keys.items_key().iter().all(|&b| b == 0));
}

#[test]
fn empty_master_is_input_error() {
    let err = vc::derive_keys("", &SALT).unwrap_err();
    assert!(err.message().contains("记忆密码不能为空"));
}

#[test]
fn derive_keys_rejects_nul_and_overlong_master() {
    // 这些输入在派生层会被拒：建库侧也必须拒，不能造出算不出站点密码的库
    assert!(vc::derive_keys("ab\0cd", &SALT).is_err());
    let too_long = "a".repeat(1025);
    let err = vc::derive_keys(&too_long, &SALT).unwrap_err();
    assert!(err.message().contains("过长"), "{}", err.message());

    // 恰好 1024 个 UTF-16 码元（含 BMP 外字符按 2 码元计）仍然合法
    let boundary = "😀".repeat(512);
    assert_eq!(1024, boundary.encode_utf16().count());
    assert!(vc::derive_keys(&boundary, &SALT).is_ok());
}

#[test]
fn vault_keys_debug_never_prints_key_bytes() {
    let keys = vc::derive_keys(MASTER, &SALT).unwrap();
    let debug = format!("{keys:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains(&format!("{:?}", keys.items_key())));
}

#[test]
fn aad_format_is_frozen() {
    // 与 C# 的 $"{Root}/account-aad/{id:N}" 一致（32 位小写无连字符）
    assert_eq!("FastPassword/vault/v1/check-aad", vc::AAD_CHECK);
    assert_eq!("FastPassword/vault/v1/recovery-aad", vc::AAD_RECOVERY);
    assert_eq!(
        "FastPassword/vault/v1/account-aad/11111111111111111111111111111111",
        vc::account_aad(row_a())
    );
}

#[test]
fn short_cipher_is_rejected_without_panic() {
    let sealed = SealedBox::new([0u8; 12], vec![0u8; 5]);
    assert!(vc::open_account(KEYS.items_key(), row_a(), &sealed).is_none());
    assert!(!vc::verify_check(KEYS.check_key(), &sealed));
}

// ---------------- 备份密钥 ----------------

fn recovery_key_bytes() -> [u8; recovery::ENTROPY_BYTES] {
    recovery::parse(&recovery::generate()).unwrap()
}

#[test]
fn recovery_key_roundtrips() {
    let key = recovery::generate();
    let bytes = recovery::parse(&key).unwrap();
    assert_eq!(recovery::ENTROPY_BYTES, bytes.len());
    assert_eq!(key, recovery::try_normalize(&key).unwrap());
}

#[test]
fn recovery_key_format_is_8_groups_of_4() {
    let key = recovery::generate();
    assert_eq!(32 + 7, key.len());
    let parts: Vec<&str> = key.split('-').collect();
    assert_eq!(8, parts.len());
    for part in parts {
        assert_eq!(4, part.len());
        assert!(part
            .chars()
            .all(|c| c.is_ascii_digit() || ('A'..='Z').contains(&c)));
    }
}

#[test]
fn recovery_key_tolerates_case_space_and_confusable_letters() {
    let key = recovery::generate();
    let mangled = format!(" {} ", key.to_lowercase().replace('-', " "));
    assert_eq!(recovery::parse(&key).unwrap(), recovery::parse(&mangled).unwrap());

    // O→0、I→1、L→1 是手写体最常见的三种崩坏
    let zeros = "0".repeat(32);
    assert!(recovery::parse(&zeros.replace('0', "O")).is_some());
    assert_eq!(
        recovery::parse(&zeros).unwrap(),
        recovery::parse(&zeros.replace('0', "O")).unwrap()
    );
    let ones = "1".repeat(32);
    assert_eq!(
        recovery::parse(&ones).unwrap(),
        recovery::parse(&ones.replace('1', "I")).unwrap()
    );
    assert_eq!(
        recovery::parse(&ones).unwrap(),
        recovery::parse(&ones.replace('1', "L")).unwrap()
    );
}

#[test]
fn invalid_recovery_keys_are_rejected() {
    for input in [
        "",
        "ABCD",
        "ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789-ABCD",
        "ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-678!",
        "ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-678U", // U 不在字母表
    ] {
        assert!(recovery::parse(input).is_none(), "{input:?}");
    }
}

#[test]
fn two_generated_recovery_keys_differ() {
    assert_ne!(recovery::generate(), recovery::generate());
}

#[test]
fn recovery_key_wraps_and_recovers_master() {
    let salt = vc::new_salt();
    let key_bytes = recovery_key_bytes();

    let kek = vc::derive_recovery_kek(&key_bytes, &salt).unwrap();
    let master = MASTER.as_bytes();

    let sealed = vc::seal_recovery(&kek, master);
    let opened = vc::open_recovery(&kek, &sealed).unwrap();
    assert_eq!(master, opened.as_slice());
}

#[test]
fn wrong_recovery_key_or_salt_cannot_open() {
    let salt = vc::new_salt();
    let right = recovery_key_bytes();
    let sealed = vc::seal_recovery(
        &vc::derive_recovery_kek(&right, &salt).unwrap(),
        MASTER.as_bytes(),
    );

    let other = recovery_key_bytes();
    assert_ne!(right, other);
    assert!(vc::open_recovery(&vc::derive_recovery_kek(&other, &salt).unwrap(), &sealed).is_none());

    let other_salt = vc::new_salt();
    assert!(
        vc::open_recovery(&vc::derive_recovery_kek(&right, &other_salt).unwrap(), &sealed).is_none()
    );

    assert!(vc::derive_recovery_kek(&right, &[]).is_err());
}
