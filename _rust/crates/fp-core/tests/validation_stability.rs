//! 拒绝/告警与参数敏感性（对应 `ValidationTests.cs` 与 `StabilityTests.cs`）。

use fp_core::strength::StrengthLevel;
use fp_core::{Charset, FpError, FpParams, derive, text, validation};

const MASTER: &str = "correct horse battery staple";

fn params(length: i32, charset: Charset, strict: bool) -> FpParams {
    FpParams {
        length,
        charset,
        strict,
    }
}

// ---------------- 拒绝 ----------------

#[test]
fn empty_master_is_rejected() {
    assert!(matches!(
        derive::generate("", "github.com", "", &FpParams::DEFAULT),
        Err(FpError::Input(_))
    ));
}

#[test]
fn noncharacter_u_fffe_is_rejected() {
    let err = derive::generate("a\u{FFFE}b", "github.com", "", &FpParams::DEFAULT).unwrap_err();
    assert!(err.message().contains("无法归一化"), "{err}");
}

#[test]
fn out_of_range_length_is_rejected() {
    for length in [11, 33, 0] {
        let err = derive::generate("master-password", "site", "", &params(length, Charset::AlnumSym70, true))
            .unwrap_err();
        assert!(matches!(err, FpError::Input(_)), "length={length}");
    }
}

#[test]
fn overlong_master_and_site_are_rejected() {
    let long_master = "a".repeat(validation::MAX_MASTER_CHARS + 1);
    assert!(derive::generate(&long_master, "site", "", &FpParams::DEFAULT).is_err());

    let long_site = "a".repeat(validation::MAX_SITE_CHARS + 1);
    assert!(derive::generate("master", &long_site, "", &FpParams::DEFAULT).is_err());
}

#[test]
fn max_lengths_are_accepted() {
    let master = "a".repeat(validation::MAX_MASTER_CHARS);
    let site = "b".repeat(validation::MAX_SITE_CHARS);
    let result = derive::generate(&master, &site, "", &params(32, Charset::AlnumSym70, true)).unwrap();
    assert_eq!(FpParams::MAX_LENGTH as usize, result.password.len());
}

#[test]
fn empty_site_is_allowed_but_warned() {
    let result = derive::generate("master-password", "", "", &FpParams::DEFAULT).unwrap();
    assert_eq!(16, result.password.len());

    let warnings = validation::collect_warnings("master-password", "", "");
    assert!(warnings.iter().any(|w| w.contains("区分代号为空")));
}

#[test]
fn weak_master_is_accepted_and_not_warned() {
    let result = derive::generate("123456", "github.com", "", &FpParams::DEFAULT).unwrap();
    assert_eq!(16, result.password.len());
    assert!(validation::collect_warnings("123456", "github.com", "").is_empty());
}

#[test]
fn leading_trailing_space_produces_warning() {
    let warnings = validation::collect_warnings(" master ", "github.com", "");
    assert!(warnings.iter().any(|w| w.contains("首尾包含空白")));
}

#[test]
fn invisible_character_produces_warning() {
    let warnings = validation::collect_warnings("master\u{200B}password", "github.com", "");
    assert!(warnings.iter().any(|w| w.contains("零宽字符")));
}

#[test]
fn nul_in_site_is_rejected() {
    let err = derive::generate("master-password", "x\0account", "foo", &FpParams::DEFAULT).unwrap_err();
    assert!(err.message().contains("U+0000"), "{err}");
}

#[test]
fn nul_in_master_or_account_is_rejected() {
    assert!(derive::generate("master\0password", "site", "", &FpParams::DEFAULT).is_err());
    assert!(derive::generate("master", "site", "me\0@example.com", &FpParams::DEFAULT).is_err());
}

#[test]
fn healthy_input_has_no_warnings() {
    assert!(validation::collect_warnings(MASTER, "github.com", "").is_empty());
}

// ---------------- 参数敏感性 ----------------

#[test]
fn length_change_fully_changes_output() {
    let at16 = derive::generate(MASTER, "github.com", "", &params(16, Charset::Alnum62, true))
        .unwrap()
        .password;
    let at20 = derive::generate(MASTER, "github.com", "", &params(20, Charset::Alnum62, true))
        .unwrap()
        .password;

    assert!(
        !at20.ends_with(&at16),
        "16 位输出不得是 20 位输出的后缀"
    );
    assert_ne!(at16, at20[..16]);
}

#[test]
fn charset_and_strict_flags_change_output() {
    let narrow = derive::generate(MASTER, "github.com", "", &params(16, Charset::Alnum62, true)).unwrap();
    let wide = derive::generate(MASTER, "github.com", "", &params(16, Charset::AlnumSym70, true)).unwrap();
    assert_ne!(narrow.password, wide.password);

    let strict = derive::generate(MASTER, "github.com", "", &params(16, Charset::Alnum62, true)).unwrap();
    let loose = derive::generate(MASTER, "github.com", "", &params(16, Charset::Alnum62, false)).unwrap();
    assert_ne!(strict.password, loose.password);
}

#[test]
fn site_and_master_changes_change_output() {
    let p = params(16, Charset::Alnum62, true);
    let a = derive::generate(MASTER, "github.com", "", &p).unwrap();
    let b = derive::generate(MASTER, "gitlab.com", "", &p).unwrap();
    assert_ne!(a.password, b.password);

    let c = derive::generate("master-one", "github.com", "", &p).unwrap();
    let d = derive::generate("master-two", "github.com", "", &p).unwrap();
    assert_ne!(c.password, d.password);
}

#[test]
fn strict_retry_path_is_deterministic() {
    // 这一组在 C# 测试里注释说"要重试到第 3 次"，但实测第一次就满足类别要求（attempts = 1），
    // 重试路径的确定性由下面的"结果一致"断言保证；C# 原测试也只断言确定性与密码本身。
    let p = params(16, Charset::AlnumSym70, true);
    let results: Vec<_> = (0..3)
        .map(|_| derive::generate("!@#$%^&*()", "a", "", &p).unwrap())
        .collect();
    for r in &results {
        assert_eq!(results[0].password, r.password);
        assert_eq!(results[0].attempts, r.attempts);
    }
    assert_eq!("3p7S7poDElZkpb5*", results[0].password);
    assert_eq!(results[0].attempts, 1);
}

/// 真正走到重试路径的向量：找一个第一次不满足 strict 类别的输入，锁定"尝试次数 + 最终密码"。
#[test]
fn strict_retry_actually_retries() {
    let p = params(16, Charset::AlnumSym70, true);
    // 在 C# 测试的 8 个 site 之外找一条真实触发重试的输入
    let mut found = None;
    for i in 0..64 {
        let site = format!("retry-{i}");
        let r = derive::generate(MASTER, &site, "", &p).unwrap();
        if r.attempts > 1 {
            found = Some((site, r));
            break;
        }
    }
    let (site, first) = found.expect("64 个候选里应至少有一条触发重试");
    let again = derive::generate(MASTER, &site, "", &p).unwrap();
    assert_eq!(first, again);
    assert!(first.attempts >= 2);
    // strict 结果必须满足四类字符
    assert!(first.password.chars().any(|c| c.is_ascii_lowercase()));
    assert!(first.password.chars().any(|c| c.is_ascii_uppercase()));
    assert!(first.password.chars().any(|c| c.is_ascii_digit()));
    assert!(first.password.chars().any(|c| !c.is_ascii_alphanumeric()));
}

#[test]
fn strict_mode_satisfies_character_classes() {
    let p = params(16, Charset::AlnumSym70, true);
    for i in 0..8 {
        let site = format!("site-{i}");
        let pwd = derive::generate(MASTER, &site, "", &p).unwrap().password;
        let has_lower = pwd.chars().any(|c| c.is_ascii_lowercase());
        let has_upper = pwd.chars().any(|c| c.is_ascii_uppercase());
        let has_digit = pwd.chars().any(|c| c.is_ascii_digit());
        let has_symbol = pwd.chars().any(|c| !c.is_ascii_alphanumeric());
        assert!(has_lower && has_upper && has_digit && has_symbol, "{site}: {pwd}");
    }
}

#[test]
fn all_outputs_use_only_declared_alphabet() {
    for charset in [Charset::Alnum62, Charset::AlnumSym70] {
        let alphabet = fp_core::charsets::for_charset(charset);
        let p = params(16, charset, false);
        for i in 0..4 {
            let site = format!("alpha-{i}");
            let pwd = derive::generate(MASTER, &site, "", &p).unwrap().password;
            assert!(
                pwd.chars().all(|c| alphabet.contains(c)),
                "charset={charset:?} site={site}: {pwd}"
            );
        }
    }
}

#[test]
fn salt_includes_every_parameter() {
    let site_key = b"github.com";
    let baseline = salt_derive(site_key, FpParams::DEFAULT);
    let different_length = salt_derive(site_key, FpParams { length: 20, ..FpParams::DEFAULT });
    let different_charset = salt_derive(site_key, FpParams { charset: Charset::Alnum62, ..FpParams::DEFAULT });
    let different_strict = salt_derive(site_key, FpParams { strict: false, ..FpParams::DEFAULT });

    assert_ne!(baseline, different_length);
    assert_ne!(baseline, different_charset);
    assert_ne!(baseline, different_strict);
    assert_ne!(different_length, different_charset);
}

fn salt_derive(site_key: &[u8], p: FpParams) -> [u8; 32] {
    fp_core::salt::derive(site_key, b"", &p)
}

// ---------------- 强度（对应 PasswordStrengthTests.cs） ----------------

#[test]
fn strength_empty_is_very_weak() {
    let r = fp_core::strength::evaluate("");
    assert_eq!(StrengthLevel::VeryWeak, r.level);
    assert_eq!(0.0, r.entropy_bits);
}

#[test]
fn strength_common_passwords_are_very_weak() {
    for pwd in ["123456", "password", "PASSWORD", "qwerty", "changeme", "5201314"] {
        assert_eq!(StrengthLevel::VeryWeak, fp_core::strength::evaluate(pwd).level, "{pwd}");
    }
}

#[test]
fn strength_penalties_and_levels() {
    use fp_core::strength::evaluate;
    let varied = evaluate("k7Qm2Zx9Lp4Rt8Wn");
    assert!(evaluate("aaaaaaaaaaaaaaaa").entropy_bits < varied.entropy_bits);
    assert!(evaluate("abcdefghijklmnop").entropy_bits < varied.entropy_bits);
    assert!(evaluate("qwertyuiop1234").entropy_bits < varied.entropy_bits);
    assert!(evaluate("correct horse battery staple").level >= StrengthLevel::Strong);
    assert!(evaluate("aB3!xY7z").level <= StrengthLevel::Fair);
}

#[test]
fn strength_percent_clamp_and_only_very_strong_fills() {
    use fp_core::strength::{StrengthLevel, StrengthResult, to_percent};
    let mk = |e: f64, l: StrengthLevel| StrengthResult { entropy_bits: e, level: l, advice: String::new() };
    assert_eq!(0, to_percent(&mk(0.0, StrengthLevel::VeryWeak)));
    assert_eq!(100, to_percent(&mk(500.0, StrengthLevel::VeryStrong)));
    let mid = to_percent(&mk(40.0, StrengthLevel::Fair));
    assert!((1..=99).contains(&mid), "{mid}");
    assert_eq!(99, to_percent(&mk(79.8, StrengthLevel::Strong)));
    assert_eq!(100, to_percent(&mk(80.0, StrengthLevel::VeryStrong)));
}

#[test]
fn strength_trivial_inputs_are_very_weak_and_advice_never_empty() {
    use fp_core::strength::{StrengthLevel, evaluate};
    let strong = evaluate("k7Qm2Zx9Lp4Rt8Wn");
    for weak_pwd in ["", "a", "aaa", "aaaaaaa", "111111"] {
        let weak = evaluate(weak_pwd);
        assert_eq!(StrengthLevel::VeryWeak, weak.level, "{weak_pwd:?}");
        assert!(weak.entropy_bits < 28.0, "{weak_pwd:?}: {}", weak.entropy_bits);
        assert!(weak.entropy_bits < strong.entropy_bits, "{weak_pwd:?}");
    }
    for candidate in ["", "123456", "abc", "aB3!xY7z", "correct horse battery staple"] {
        assert!(!evaluate(candidate).advice.trim().is_empty());
    }
}

// ---------------- 文本层 ----------------

#[test]
fn text_encode_rejects_noncharacter_and_keeps_nfc() {
    // 与 .NET 实测一致：U+FFFE 被拒（"无法归一化"），U+FFFF 原样通过
    let err = text::encode("a\u{FFFE}b", "主密码").unwrap_err();
    assert!(err.message().contains("无法归一化"), "{err}");
    assert!(text::encode("a\u{FFFF}b", "主密码").is_ok());
    assert_eq!(text::encode("e\u{0301}", "x").unwrap(), text::encode("\u{00E9}", "x").unwrap());
}
