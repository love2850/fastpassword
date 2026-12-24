//! 环境自检（对应 `SelfCheckTests.cs`）。

use std::time::Duration;

use fp_core::self_check::{self, BASELINE_NFC_FINGERPRINT, SelfCheckReport};

#[test]
fn argon2_vector_matches_baseline() {
    let report = self_check::run(false);
    assert!(report.argon2_ok, "{:?}", report.problems);
    assert!(report.is_healthy(), "{:?}", report.problems);
    assert!(!report.nfc_fingerprint_checked);
}

#[test]
fn nfc_fingerprint_matches_baseline() {
    let report = self_check::run(true);
    assert!(report.nfc_fingerprint_checked);
    assert_eq!(
        Some(BASELINE_NFC_FINGERPRINT.to_string()),
        report.actual_nfc_fingerprint
    );
    assert!(report.nfc_fingerprint_ok);
    assert!(report.problems.is_empty(), "{:?}", report.problems);
}

#[test]
fn self_check_reports_actual_fingerprint() {
    let report = self_check::run(true);
    assert!(report.argon2_ok, "{:?}", report.problems);
    assert!(report.is_healthy());
    assert!(report.problems.is_empty());

    let fp = report.actual_nfc_fingerprint.expect("必须真的算了指纹");
    assert_eq!(64, fp.len());
    assert!(fp.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
}

#[test]
fn fingerprint_drift_does_not_block_health() {
    // 回归保障：指纹差异只能进 warnings。算进 is_healthy 的话，每次系统更新都会把用户挡在门外。
    let drifted = SelfCheckReport {
        argon2_ok: true,
        nfc_fingerprint_checked: true,
        nfc_fingerprint_ok: false,
        actual_nfc_fingerprint: Some("a".repeat(64)),
        problems: Vec::new(),
        warnings: vec!["Unicode 归一化指纹与冻结基线不同（多半是系统 ICU 更新）。".to_string()],
        elapsed: Duration::from_millis(1),
    };
    assert!(drifted.is_healthy());
    assert!(drifted.problems.is_empty());
    assert!(!drifted.warnings.is_empty());
}
