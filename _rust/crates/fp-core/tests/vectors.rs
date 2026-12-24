//! 黄金向量（与 C# 版 `VectorTests.cs` 对应）。
//!
//! 这些值由 C#(Konscious) 与 libargon2（官方 C 实现）双向验证过。
//! **任何一条变化都意味着兼容性被破坏。**

mod common;

use common::hex;
use fp_core::{Charset, FpParams, base_n, charsets, derive, salt, validation};

const MASTER: &str = "correct horse battery staple";

fn params(length: i32, charset: Charset, strict: bool) -> FpParams {
    FpParams {
        length,
        charset,
        strict,
    }
}

#[test]
fn vector_github_com() {
    let cases: &[(i32, Charset, bool, &str)] = &[
        (16, Charset::AlnumSym70, true, "6^!SqgGqlSPAkG8*"),
        (16, Charset::Alnum62, true, "8A7AGdKpWSvHE9zk"),
        (16, Charset::Alnum62, false, "o2duFc8DNif364B7"),
        (20, Charset::Alnum62, true, "on4utwrNciqIXZq6XH4F"),
        (32, Charset::AlnumSym70, true, "0fEBDXiJDWz7SrdMDYjaAK&&J2%K8BZr"),
        (12, Charset::AlnumSym70, true, "N!0bO$Z%oWml"),
    ];
    for &(length, charset, strict, expected) in cases {
        let p = params(length, charset, strict);
        let result = derive::generate(MASTER, "github.com", "", &p).unwrap();
        assert_eq!(
            expected, result.password,
            "length={length} charset={charset:?} strict={strict}"
        );
        assert_eq!(expected.len(), result.password.len());
    }
}

#[test]
fn vector_case_and_space_are_significant() {
    let p = params(16, Charset::Alnum62, true);
    let cases = [
        ("GitHub.com", "CLv6kDF2Vtt07SaX"),
        ("github.com ", "cWhCGXccY2JPgcoO"),
        ("", "X6fzEDIS0K8c1Lou"),
    ];
    for (site, expected) in cases {
        let result = derive::generate(MASTER, site, "", &p).unwrap();
        assert_eq!(expected, result.password, "site={site:?}");
    }
}

#[test]
fn vector_cjk_site() {
    let result = derive::generate(MASTER, "记忆密码·微博", "", &FpParams::DEFAULT).unwrap();
    assert_eq!("STCAxuoo6WY6p^CH", result.password);
}

#[test]
fn vector_emoji_site() {
    let result = derive::generate(MASTER, "😀emoji", "", &FpParams::DEFAULT).unwrap();
    assert_eq!("tjRT^zMu5gMr1FZp", result.password);
}

#[test]
fn vector_other_masters() {
    let cases: &[(&str, &str, Charset, &str)] = &[
        ("password", "code", Charset::Alnum62, "WwF36W1x46JU3qcv"),
        ("123456", "qq", Charset::Alnum62, "IhAhJIv02QIAGzuQ"),
        ("!@#$%^&*()", "a", Charset::AlnumSym70, "3p7S7poDElZkpb5*"),
    ];
    for &(master, site, charset, expected) in cases {
        let result = derive::generate(master, site, "", &params(16, charset, true)).unwrap();
        assert_eq!(expected, result.password, "master={master:?} site={site:?}");
    }
}

#[test]
fn vector_long_master_1000_chars() {
    let master = "a".repeat(1000);
    let p = params(16, Charset::Alnum62, true);
    let result = derive::generate(&master, "long", "", &p).unwrap();
    assert_eq!("XXnetojva5KPK4wF", result.password);
}

#[test]
fn intermediates_are_stable() {
    let p = params(16, Charset::Alnum62, true);
    let site_key = b"github.com";

    let info = salt::build_info(site_key, b"", &p);
    let derived = salt::derive(site_key, b"", &p);

    assert_eq!(64, info.len());
    assert_eq!(
        "C4373706727EE4B437C9CA2A9AD0445E5E96D51C2ECA0AB91A1F030DBDB73E6A",
        hex(&derived)
    );
}

#[test]
fn nfc_normalization_makes_both_e_forms_identical() {
    let p = params(16, Charset::Alnum62, true);
    let composed = "\u{00E9}"; // é
    let decomposed = "e\u{0301}"; // e + 组合尖音符

    let a = derive::generate(composed, "x", "", &p).unwrap().password;
    let b = derive::generate(decomposed, "x", "", &p).unwrap().password;

    assert_eq!("S3djwssC1D2QqQgT", a);
    assert_eq!(a, b);
}

#[test]
fn derivation_is_repeatable() {
    let p = params(16, Charset::Alnum62, true);
    let first = derive::generate(MASTER, "repeat", "", &p).unwrap().password;
    let second = derive::generate(MASTER, "repeat", "", &p).unwrap().password;
    assert_eq!(first, second);
}

#[test]
fn strict_mode_reports_attempts() {
    let result = derive::generate(MASTER, "github.com", "", &FpParams::DEFAULT).unwrap();
    assert!(
        (1..=derive::MAX_ATTEMPTS).contains(&result.attempts),
        "attempts={}",
        result.attempts
    );
}

// ---------------- 账号参与派生（对应 AccountDerivationTests.cs） ----------------

const SITE: &str = "github.com";

#[test]
fn vector_account_participates() {
    let cases = [
        (Charset::AlnumSym70, "1AB$%77ceZo7epS0"),
        (Charset::Alnum62, "mo00EsGjKCOcynvE"),
    ];
    for (charset, expected) in cases {
        let p = params(16, charset, true);
        let result = derive::generate(MASTER, SITE, "me@example.com", &p).unwrap();
        assert_eq!(expected, result.password, "charset={charset:?}");
    }
}

#[test]
fn empty_account_and_with_account_differ() {
    let without = derive::generate(MASTER, SITE, "", &FpParams::DEFAULT).unwrap();
    let with = derive::generate(MASTER, SITE, "me@example.com", &FpParams::DEFAULT).unwrap();
    assert_ne!(without.password, with.password);
}

#[test]
fn different_accounts_differ() {
    let a = derive::generate(MASTER, SITE, "me@example.com", &FpParams::DEFAULT).unwrap();
    let b = derive::generate(MASTER, SITE, "work@example.com", &FpParams::DEFAULT).unwrap();
    assert_ne!(a.password, b.password);
}

#[test]
fn account_section_really_in_salt() {
    let info = salt::build_info(SITE.as_bytes(), b"", &FpParams::DEFAULT);
    // 账号段固定占 9 字节："account"\0 + 空账号 + \0
    assert_eq!(55 + 9, info.len());

    let with_empty = salt::derive(SITE.as_bytes(), b"", &FpParams::DEFAULT);
    let with_account = salt::derive(SITE.as_bytes(), b"me", &FpParams::DEFAULT);
    assert_ne!(hex(&with_empty), hex(&with_account));
}

#[test]
fn account_case_and_whitespace_change_password() {
    let cases = [
        ("me@example.com", "Me@example.com"),
        ("me@example.com", "me@example.com "),
        ("me@example.com", "me@example.com\n"),
    ];
    for (first, second) in cases {
        let a = derive::generate(MASTER, SITE, first, &FpParams::DEFAULT).unwrap();
        let b = derive::generate(MASTER, SITE, second, &FpParams::DEFAULT).unwrap();
        assert_ne!(a.password, b.password, "{first:?} vs {second:?}");
    }
}

#[test]
fn account_in_salt_still_keeps_length_sensitivity() {
    let shorter = derive::generate(MASTER, SITE, "me", &params(16, Charset::AlnumSym70, true))
        .unwrap()
        .password;
    let longer = derive::generate(MASTER, SITE, "me", &params(20, Charset::AlnumSym70, true))
        .unwrap()
        .password;

    assert_ne!(shorter, longer[..16]);
    assert_ne!(shorter, longer[longer.len() - 16..]);
}

#[test]
fn overlong_account_is_rejected() {
    let too_long = "a".repeat(validation::MAX_ACCOUNT_CHARS + 1);
    let err = derive::generate(MASTER, SITE, &too_long, &FpParams::DEFAULT).unwrap_err();
    assert_eq!(err, fp_core::FpError::Input("账号过长（257 字符，上限 256）。".into()));
}

#[test]
fn account_whitespace_produces_warning() {
    let warnings = validation::collect_warnings(MASTER, SITE, " me ");
    assert!(warnings.iter().any(|w| w.contains("账号首尾")));
}

// ---------------- Base-N 与字符表边界（对应 StabilityTests.cs 部分） ----------------

#[test]
fn base_n_is_deterministic_at_boundaries() {
    assert_eq!(
        "a".repeat(16),
        base_n::encode(&[0u8; 32], 16, charsets::ALNUM).unwrap()
    );
    assert_eq!(
        format!("{}b", "a".repeat(15)),
        base_n::encode(&[0x01], 16, charsets::ALNUM).unwrap()
    );
}
