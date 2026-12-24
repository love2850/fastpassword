//! 环境自检：把「算法/环境静默漂移」变成「启动即报错」。
//!
//! 自检基线是**冻结**的。若 v2 参数发生任何变更，这里必然失败——这正是设计意图。

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::derive;
use crate::hex;
use crate::params::FpParams;
use crate::text;

/// BMP 全范围 NFC 指纹基线（与 C# 版在同一台 Windows / ICU 上建立）。
pub const BASELINE_NFC_FINGERPRINT: &str =
    "4d567449ccaabbaf53b9a09bcedf508203c5438edfc80936cbe8e2d5a86bf945";

/// `SHA256("6^!SqgGqlSPAkG8*")`，即默认参数下的基准密码。存哈希而非明文。
const EXPECTED_VECTOR_HASH: &str =
    "2A56A13AF5A54303E772576D840DCE80244AD10B78D7C89D73121F5FFEA203AC";

const SELF_CHECK_MASTER: &str = "correct horse battery staple";
const SELF_CHECK_SITE: &str = "github.com";

/// 自检结果。`is_healthy()` 为 false 时不应让用户用此版本生成新密码。
#[derive(Debug, Clone)]
pub struct SelfCheckReport {
    /// Argon2 派生是否与基线一致。**这是唯一阻断项**。
    pub argon2_ok: bool,
    /// 本次是否真的扫了 BMP 算归一化指纹。
    pub nfc_fingerprint_checked: bool,
    /// 归一化指纹是否与冻结基线一致（未检查时为 true）。
    pub nfc_fingerprint_ok: bool,
    /// 实际指纹，便于排查。
    pub actual_nfc_fingerprint: Option<String>,
    /// 阻断级问题：算法真的不对了，健康时为空。
    pub problems: Vec<String>,
    /// 提示级问题：环境差异（如 ICU 更新导致指纹变化），不阻断使用。
    pub warnings: Vec<String>,
    /// 自检耗时。
    pub elapsed: Duration,
}

impl SelfCheckReport {
    /// **只由 Argon2 向量决定。** 指纹差异走 warnings，不阻断使用。
    pub fn is_healthy(&self) -> bool {
        self.argon2_ok
    }
}

/// 运行自检。`include_nfc_fingerprint` 为 true 时额外扫描 BMP 计算归一化指纹（约 200 ms）。
pub fn run(include_nfc_fingerprint: bool) -> SelfCheckReport {
    let start = Instant::now();
    let mut problems = Vec::new();
    let mut warnings = Vec::new();

    let argon2_ok = match derive::generate(SELF_CHECK_MASTER, SELF_CHECK_SITE, "", &FpParams::DEFAULT)
    {
        Ok(result) => {
            let mut hasher = Sha256::new();
            hasher.update(result.password.as_bytes());
            let actual = hex::upper(&hasher.finalize());
            let ok = actual == EXPECTED_VECTOR_HASH;
            if !ok {
                problems.push(
                    "Argon2 派生结果与基线不符。运行环境（Argon2 库 / Unicode 数据版本）可能已变化，本程序可能生成与你以往不同的密码。"
                        .to_string(),
                );
            }
            ok
        }
        Err(e) => {
            problems.push(format!("Argon2 自检失败：{e}"));
            false
        }
    };

    let mut nfc_ok = true;
    let mut actual_fingerprint = None;

    if include_nfc_fingerprint {
        let fp = text::compute_nfc_fingerprint();
        nfc_ok = fp == BASELINE_NFC_FINGERPRINT;
        actual_fingerprint = Some(fp);
        if !nfc_ok {
            // 刻意只进 warnings：系统 ICU/Unicode 数据版本变化是正常的，
            // 受影响的是含组合字符的主密码/代号，纯 ASCII 输入完全不受影响。
            warnings.push(
                "Unicode 归一化指纹与冻结基线不同（多半是系统 ICU 更新）。纯 ASCII 的主密码与代号不受影响；含组合字符/罕用字符的输入建议核对一次。"
                    .to_string(),
            );
        }
    }

    SelfCheckReport {
        argon2_ok,
        nfc_fingerprint_checked: include_nfc_fingerprint,
        nfc_fingerprint_ok: nfc_ok,
        actual_nfc_fingerprint: actual_fingerprint,
        problems,
        warnings,
        elapsed: start.elapsed(),
    }
}
