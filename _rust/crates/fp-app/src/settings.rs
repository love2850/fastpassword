//! 应用配置（data/settings.json）与数据目录、日志。
//!
//! 与 C# 版同一份 JSON 形状（camelCase，theme 存数字 0/1/2）：**不保存任何秘密**。
//! 数据全部在 `<exe 目录>\data\`，整个程序文件夹即一份可带走的实例。

use std::fs;
use std::path::PathBuf;

pub const THEME_SYSTEM: i32 = 0;
pub const THEME_LIGHT: i32 = 1;
pub const THEME_DARK: i32 = 2;

/// 应用配置。字段与 C# 版 `AppSettings` 一一对应。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppSettings {
    /// 剪贴板自动清除秒数，0 表示不清除。
    pub clipboard_clear_seconds: i32,
    /// 窗口内快捷键：Ctrl+C 复制密码、Ctrl+B 复制账号（仅本窗口生效）。
    pub enable_shortcuts: bool,
    /// 外观：0 跟随系统 / 1 浅色 / 2 深色（数字形式，与 C# 版 settings.json 互通）。
    pub theme: i32,
    /// 防截屏（Win10 2004+）。
    pub exclude_from_capture: bool,
    /// 失焦自动隐藏（默认关，避免误触）。
    pub hide_on_deactivate: bool,
    /// 隐藏到托盘 10 秒后自动锁定。
    pub auto_lock_on_hide: bool,
    /// 点关闭按钮收进托盘而不是退出。
    pub minimize_to_tray_on_close: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            clipboard_clear_seconds: 30,
            enable_shortcuts: true,
            theme: THEME_SYSTEM,
            exclude_from_capture: true,
            hide_on_deactivate: false,
            auto_lock_on_hide: true,
            minimize_to_tray_on_close: true,
        }
    }
}

/// 数据目录：`<exe 目录>\data`。
pub fn data_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("data")
}

pub fn settings_path() -> PathBuf {
    data_dir().join("settings.json")
}

/// 读取配置。任何错误都退化为默认值——配置文件坏了不该让程序打不开。
pub fn load_settings() -> AppSettings {
    let path = settings_path();
    let Ok(text) = fs::read_to_string(&path) else {
        return AppSettings::default();
    };
    match serde_json::from_str::<AppSettings>(&text) {
        Ok(mut settings) => {
            // 清理手改出来的越界值，免得下拉框选不中
            if !matches!(settings.clipboard_clear_seconds, 0 | 10 | 15 | 30) {
                settings.clipboard_clear_seconds = 30;
            }
            if !matches!(settings.theme, THEME_SYSTEM | THEME_LIGHT | THEME_DARK) {
                settings.theme = THEME_SYSTEM;
            }
            settings
        }
        Err(e) => {
            log(&format!("设置文件内容损坏，已回退到默认设置（{e}）"));
            // 保留坏文件副本，方便用户排查
            let _ = fs::rename(&path, path.with_extension("json.broken"));
            AppSettings::default()
        }
    }
}

/// 写配置：临时文件 + 原子替换，避免写到一半断电留下半个 JSON。
pub fn save_settings(settings: &AppSettings) -> Result<(), String> {
    let dir = data_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("无法创建数据目录：{e}"))?;
    let path = settings_path();
    let temp = path.with_extension("json.tmp");
    let text = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    {
        use std::io::Write as _;
        let mut f = fs::File::create(&temp).map_err(|e| format!("写入设置失败：{e}"))?;
        f.write_all(text.as_bytes()).map_err(|e| format!("写入设置失败：{e}"))?;
        let _ = f.sync_all();
    }
    // Rust std 在 Windows 的 fs::rename 使用 MOVEFILE_REPLACE_EXISTING，可直接原子覆盖目标。
    // 之前先 remove_file 再 rename 会在两步之间留出"配置凭空消失"的非原子窗口。
    fs::rename(&temp, &path).map_err(|e| format!("替换设置文件失败：{e}"))?;
    Ok(())
}

const MAX_LOG_BYTES: u64 = 1024 * 1024;

fn rotate_if_oversized(path: &std::path::Path, max_bytes: u64) {
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size < max_bytes {
        return;
    }
    let rotated = path.with_extension("log.1");
    let _ = fs::remove_file(&rotated);
    let _ = fs::rename(path, &rotated);
}

/// 追加一行日志到 `data/logs/app.log`。**绝不写入任何密码或密钥**。超过 1 MiB 滚动一份备份。
pub fn log(msg: &str) {
    let dir = data_dir().join("logs");
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("app.log");
    rotate_if_oversized(&path, MAX_LOG_BYTES);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write as _;
        let _ = writeln!(f, "{} {msg}", fp_storage::now_iso8601());
    }
}

#[cfg(test)]
mod tests {
    use super::rotate_if_oversized;

    #[test]
    fn oversized_log_is_rotated() {
        let dir = std::env::temp_dir().join(format!("fp-log-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("app.log");
        std::fs::write(&p, b"1234567890").unwrap();
        rotate_if_oversized(&p, 5);
        assert!(!p.exists());
        assert_eq!(b"1234567890", std::fs::read(p.with_extension("log.1")).unwrap().as_slice());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_replaces_existing_destination_atomically() {
        let dir = std::env::temp_dir().join(format!("fp-rename-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let target = dir.join("settings.json");
        let temp = dir.join("settings.json.tmp");
        std::fs::write(&target, b"{\"old\":true}").unwrap();
        std::fs::write(&temp, b"{\"new\":true}").unwrap();
        std::fs::rename(&temp, &target).unwrap();
        assert_eq!(b"{\"new\":true}", std::fs::read(&target).unwrap().as_slice());
        assert!(!temp.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SelfCheckState {
    environment_key: Option<String>,
    nfc_fingerprint: Option<String>,
    notified_fingerprint: Option<String>,
    checked_utc: Option<String>,
}

fn selfcheck_path() -> PathBuf {
    data_dir().join("selfcheck.json")
}

/// 归一化指纹偏离冻结基线时，是否应当提示（同一指纹只提示一次）。
pub fn selfcheck_should_notify(fingerprint: &str) -> bool {
    let state: SelfCheckState = fs::read_to_string(selfcheck_path())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    state.notified_fingerprint.as_deref() != Some(fingerprint)
}

pub fn selfcheck_mark_notified(fingerprint: &str) {
    let state = SelfCheckState {
        environment_key: Some("rust|cpui".to_string()),
        nfc_fingerprint: Some(fingerprint.to_string()),
        notified_fingerprint: Some(fingerprint.to_string()),
        checked_utc: Some(fp_storage::now_iso8601()),
    };
    if fs::create_dir_all(data_dir()).is_ok()
        && let Ok(text) = serde_json::to_string_pretty(&state)
    {
        let _ = fs::write(selfcheck_path(), text);
    }
}
