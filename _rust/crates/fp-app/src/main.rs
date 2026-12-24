//! FastPassword 桌面版（Rust + CPUI 重写）。
//!
//! 与 .NET + WinUI 版功能对应：锁定/解锁/建库、备份密钥与恢复、账号清单与增改删（冲突确认）、
//! 密码派生（防抖 + 串行 + 版本号）、强度评估、剪贴板（不进 Win+V 历史 + 倒计时自动清除）、
//! 托盘、全局热键 Ctrl+Alt+P、单实例、失焦隐藏、隐藏 10 秒自动锁定、防截屏、关闭收进托盘。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod icon;
mod settings;
mod win32;
mod worker;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cpui::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use cpui::{App, AppControl, Appearance, Bitmap, Key, Options, Shortcut, Theme, Ui, Waker, Window};
use cpui_desktop::{
    Event as ShortcutEvent, GlobalShortcuts, SingleInstance, Tray, TrayEvent, TrayItem, TrayMenu,
};
use fp_core::{Charset, FpError, FpParams, Uuid, strength, validation};
use fp_storage::{AccountEntry, VaultStore, WriteError};
use zeroize::{Zeroize, Zeroizing};

use settings::{AppSettings, THEME_DARK, THEME_LIGHT};
use worker::{Job, Worker, WorkerEvent};

const APP_ID: &str = "com.fastpassword.app";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const HOTKEY_TOGGLE: &str = "mod-alt-p";
const MIN_MASTER_LEN: usize = 6;
const AUTO_LOCK_DELAY: Duration = Duration::from_secs(10);
const DERIVE_DEBOUNCE: Duration = Duration::from_millis(500);
/// 剪贴板倒计时进度条的逐帧重绘间隔（约 30 帧/秒）。
/// 软件渲染每帧都要整窗重画，16ms 太费 CPU，200ms 又一跳一跳明显发顿，32ms 是兼顾顺滑与开销的折中。
const COUNTDOWN_FRAME: Duration = Duration::from_millis(32);

const LENGTH_OPTIONS: [(i32, &str); 5] = [
    (12, "12"),
    (16, "16"),
    (20, "20"),
    (24, "24"),
    (32, "32"),
];
const CHARSET_OPTIONS: [(i32, &str); 2] = [(0, "字母数字"), (1, "字母数字符号")];
const CHARSET2_OPTIONS: [(i32, &str); 2] = [(0, "字母数字 (62)"), (1, "字母数字+符号 (70)")];
const CLEAR_OPTIONS: [(i32, &str); 4] = [(0, "不清除"), (10, "10 秒"), (15, "15 秒"), (30, "30 秒")];
const THEME_OPTIONS: [(i32, &str); 3] = [(0, "跟随系统"), (1, "浅色"), (2, "深色")];

#[derive(Clone)]
enum Screen {
    Lock,
    RecoveryKey,
    Main,
    Settings,
    Tips,
    About,
    AccountForm,
    Message {
        title: &'static str,
        text: String,
        back: Box<Screen>,
    },
    Confirm {
        text: String,
        action: ConfirmAction,
        back: Box<Screen>,
    },
}

#[derive(Clone)]
enum ConfirmAction {
    OverwriteAccount(AccountEntry),
    DeleteAccount(Uuid),
    ResetVault,
}

struct PendingSecret {
    secret: String,
    deadline: Option<Instant>,
    total: Duration,
    tag: u32,
}

impl Drop for PendingSecret {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

struct FpApp {
    // ---- 桌面集成 ----
    worker: Option<Worker>,
    waker: Option<Waker>,
    hwnd: Option<isize>,
    capture_applied: Option<bool>,
    tray: Option<Tray>,
    tray_tried: bool,
    shortcuts: Option<GlobalShortcuts>,
    toggle_key: Option<Shortcut>,
    instance: Option<SingleInstance>,
    exiting: bool,
    pending_close_hide: bool,

    // ---- 配置 / 自检 ----
    settings: AppSettings,
    settings_draft: AppSettings,
    settings_recovery_key: Option<String>,
    settings_recovery_error: Option<String>,
    settings_regenerating: bool,
    self_check_done: bool,
    self_check_ok: bool,
    pending_notice: Option<String>,
    toast: Option<String>,

    // ---- 导航与锁定页 ----
    screen: Screen,
    first_run: bool,
    tips_auto_shown: bool,
    lock_input: String,
    lock_confirm: String,
    lock_error: String,
    lock_busy: bool,
    recover_mode: bool,
    recovery_input: String,
    recovery_error: String,
    recovery_busy: bool,
    recovery_key_text: String,

    // ---- 会话 ----
    vault: Option<Arc<VaultStore>>,
    master: String,
    /// 会话代次（与 worker 共享）：锁定、重置库或发起新解锁时 +1，作废旧后台任务
    session_gen: Arc<AtomicU64>,

    // ---- 主界面 ----
    accounts: Vec<AccountEntry>,
    search: String,
    selected_id: Option<Uuid>,
    editing: bool,
    form_name: String,
    form_account: String,
    form_site: String,
    form_note: String,
    form_length: i32,
    form_charset: i32,
    password: String,
    revealed: bool,
    deriving: bool,
    derive_seq: u64,
    derive_due: Option<Instant>,
    /// 用户在后台派生完成前点了「复制密码」：结果一到就自动复制（走受保护的剪贴板通道）
    copy_when_derived: bool,
    /// 进入锁定页 / 解锁失败后把键盘焦点放回记忆密码输入框
    lock_focus_pending: bool,

    // ---- 新增账号表单 ----
    new_name: String,
    new_account: String,
    new_site: String,
    new_note: String,
    new_length: i32,
    new_charset: i32,
    new_error: String,

    // ---- 剪贴板 ----
    clip_pending: Option<PendingSecret>,
    clip_tag: u32,

    // ---- 焦点 / 隐藏 ----
    last_focused: Option<bool>,
    armed: bool,
    hidden_since: Option<Instant>,
    /// 上一轮 update 读到的窗口可见状态（用于决定倒计时是否值得逐帧重绘）
    window_visible: bool,
}

impl FpApp {
    fn new(settings: AppSettings, instance: Option<SingleInstance>) -> Self {
        let toggle_key = Shortcut::parse(HOTKEY_TOGGLE);
        let mut pending_notice = None;
        let shortcuts = match GlobalShortcuts::new(APP_ID) {
            Ok(s) => {
                if let Some(k) = toggle_key
                    && let Err(e) = s.register(k, "显示或隐藏 FastPassword")
                {
                    pending_notice = Some(
                        "全局热键 Ctrl+Alt+P 注册失败，可能已被其他程序占用。窗口内功能不受影响。"
                            .to_string(),
                    );
                    settings::log(&format!("热键注册失败: {e}"));
                }
                Some(s)
            }
            Err(e) => {
                pending_notice = Some(
                    "全局热键不可用（GlobalShortcuts 初始化失败），窗口内功能不受影响。".to_string(),
                );
                settings::log(&format!("GlobalShortcuts 不可用: {e}"));
                None
            }
        };

        let app = Self {
            worker: None,
            waker: None,
            hwnd: None,
            capture_applied: None,
            tray: None,
            tray_tried: false,
            shortcuts,
            toggle_key,
            instance,
            exiting: false,
            pending_close_hide: false,

            settings_draft: settings.clone(),
            settings_recovery_key: None,
            settings_recovery_error: None,
            settings_regenerating: false,
            self_check_done: false,
            self_check_ok: false,
            pending_notice,
            toast: None,
            settings,

            screen: Screen::Lock,
            first_run: !VaultStore::exists_in(&settings::data_dir()),
            tips_auto_shown: false,
            lock_input: String::new(),
            lock_confirm: String::new(),
            lock_error: String::new(),
            lock_busy: false,
            recover_mode: false,
            recovery_input: String::new(),
            recovery_error: String::new(),
            recovery_busy: false,
            recovery_key_text: String::new(),

            vault: None,
            master: String::new(),
            session_gen: Arc::new(AtomicU64::new(1)),

            accounts: Vec::new(),
            search: String::new(),
            selected_id: None,
            editing: false,
            form_name: String::new(),
            form_account: String::new(),
            form_site: String::new(),
            form_note: String::new(),
            form_length: 16,
            form_charset: 0,
            password: String::new(),
            revealed: false,
            deriving: false,
            derive_seq: 0,
            derive_due: None,
            copy_when_derived: false,
            lock_focus_pending: true,

            new_name: String::new(),
            new_account: String::new(),
            new_site: String::new(),
            new_note: String::new(),
            new_length: 16,
            new_charset: 0,
            new_error: String::new(),

            clip_pending: None,
            clip_tag: 0,

            last_focused: None,
            armed: false,
            hidden_since: None,
            window_visible: true,
        };
        settings::log(&format!(
            "启动 FastPassword {APP_VERSION}（数据目录 {}，库存在={}）",
            settings::data_dir().display(),
            !app.first_run
        ));
        app
    }

    // ------------------------------------------------------------ 通用小工具

    fn message(&mut self, text: impl Into<String>) {
        let text = text.into();
        let back = match &self.screen {
            Screen::Message { back, .. } => (**back).clone(),
            other => other.clone(),
        };
        self.screen = Screen::Message {
            title: "提示",
            text,
            back: Box::new(back),
        };
    }

    fn confirm(&mut self, text: impl Into<String>, action: ConfirmAction) {
        let back = match &self.screen {
            Screen::Confirm { back, .. } => (**back).clone(),
            other => other.clone(),
        };
        self.screen = Screen::Confirm {
            text: text.into(),
            action,
            back: Box::new(back),
        };
    }

    fn effective_theme(&self) -> i32 {
        if matches!(self.screen, Screen::Settings) {
            self.settings_draft.theme
        } else {
            self.settings.theme
        }
    }

    fn apply_capture(&mut self, enabled: bool) {
        let Some(hwnd) = self.hwnd else { return };
        if self.capture_applied == Some(enabled) {
            return;
        }
        match win32::set_capture_protection(hwnd as win32::HWND, enabled) {
            Ok(()) => self.capture_applied = Some(enabled),
            Err(e) => settings::log(&format!("防截屏设置失败: {e}")),
        }
    }

    // ------------------------------------------------------------ 剪贴板

    fn copy_secret(&mut self, text: String) {
        if text.is_empty() {
            return;
        }
        self.clip_tag = self.clip_tag.wrapping_add(1).max(1);
        let tag = self.clip_tag;
        match win32::set_secret_text(&text, tag) {
            Ok(excluded) => {
                let secs = self.settings.clipboard_clear_seconds;
                if secs > 0 {
                    let total = Duration::from_secs(secs as u64);
                    self.clip_pending = Some(PendingSecret {
                        secret: text,
                        deadline: Some(Instant::now() + total),
                        total,
                        tag,
                    });
                    // 隐藏窗口时 CPUI 不再调用 ui()，定时重绘也随之停摆；
                    // 这里额外排一次到点唤醒，保证窗口收进托盘/失焦隐藏后剪贴板照样按时清掉。
                    // 多睡 30ms：sleep 可能比时限早一丝醒来
                    self.schedule_wake(total + Duration::from_millis(30));
                    if excluded {
                        self.toast = Some(format!("已复制，{secs} 秒后自动清除"));
                    } else {
                        self.toast = Some(format!(
                            "已复制（历史排除标记未写全），{secs} 秒后仅清除当前剪贴板"
                        ));
                    }
                } else {
                    self.clip_pending = Some(PendingSecret {
                        secret: text,
                        deadline: None,
                        total: Duration::ZERO,
                        tag,
                    });
                    if excluded {
                        self.toast = Some("已复制".to_string());
                    } else {
                        // 0 秒不清除 + 排除格式写失败 = 秘密可能长期留在 Win+V，必须明确告知
                        self.message(
                            "密码已复制，但系统的剪贴板历史排除标记未能写入，可能已进入 Win+V 历史；当前设置又是「不清除」。\n\n建议立即按 Win+V 手动删除这条记录，或在设置里开启自动清除。",
                        );
                    }
                }
            }
            Err(e) => self.message(format!("复制失败：{e}")),
        }
    }

    fn copy_plain(&mut self, ui: &mut Ui<'_>, text: String) {
        if text.is_empty() {
            return;
        }
        ui.copy_text(text);
        self.toast = Some("账号已复制".to_string());
    }

    fn clear_pending_secret_now(&mut self) {
        let Some(p) = self.clip_pending.take() else {
            return;
        };
        if win32::clipboard_is_ours(&p.secret, p.tag) {
            win32::clear_clipboard();
        }
    }

    /// 剪贴板倒计时进度条此刻是否真的画在窗口上（主界面 + 选中了账号 + 窗口可见）。
    /// 只有画出来的时候才值得逐帧重绘，别的页面/隐藏时不必白烧 CPU。
    fn countdown_on_screen(&self) -> bool {
        self.window_visible && matches!(self.screen, Screen::Main) && self.selected_id.is_some()
    }

    fn tick(&mut self) {
        if let Some(due) = self.derive_due
            && Instant::now() >= due
        {
            self.derive_due = None;
            self.fire_derive();
        }
        if let Some(p) = &self.clip_pending
            && let Some(deadline) = p.deadline
            && Instant::now() >= deadline
        {
            let p = self.clip_pending.take().expect("刚检查过存在");
            if win32::clipboard_is_ours(&p.secret, p.tag) {
                win32::clear_clipboard();
                settings::log("剪贴板到期，已清除");
                self.toast = Some("剪贴板已清除".to_string());
            }
        }
    }

    // ------------------------------------------------------------ 解锁 / 锁定 / 恢复

    fn current_session(&self) -> u64 {
        self.session_gen.load(Ordering::SeqCst)
    }

    fn bump_session(&self) {
        self.session_gen.fetch_add(1, Ordering::SeqCst);
    }

    fn current_length_supported(&self) -> bool {
        LENGTH_OPTIONS.iter().any(|(l, _)| *l == self.form_length)
    }

    fn length_unsupported(&self) -> bool {
        !self.current_length_supported()
    }

    fn submit_unlock(&mut self) {
        if self.lock_busy {
            return;
        }
        self.lock_error.clear();
        if !self.self_check_ok {
            self.lock_error = if self.self_check_done {
                "环境自检未通过（派生基线不符），为防止算出错误密码，已禁止解锁与派生。"
                    .to_string()
            } else {
                "正在执行启动环境自检，请稍候再试。".to_string()
            };
            return;
        }
        let input = Zeroizing::new(self.lock_input.clone());
        if input.is_empty() {
            self.lock_error = "请输入记忆密码。".to_string();
            return;
        }
        if self.first_run {
            let len = input.encode_utf16().count();
            if len < MIN_MASTER_LEN {
                self.lock_error = format!("记忆密码至少 {MIN_MASTER_LEN} 位。");
                return;
            }
            if input.as_str() != self.lock_confirm {
                self.lock_error = "两次输入不一致。".to_string();
                return;
            }
        }
        self.lock_busy = true;
        self.bump_session();
        let session = self.current_session();
        if let Some(w) = &self.worker {
            w.send(Job::Unlock {
                session,
                first_run: self.first_run,
                master: input,
            });
        }
    }

    fn submit_recover(&mut self) {
        if self.recovery_busy {
            return;
        }
        self.recovery_error.clear();
        if !self.self_check_ok {
            self.recovery_error = if self.self_check_done {
                "环境自检未通过，已禁用恢复与派生。".to_string()
            } else {
                "正在执行启动环境自检，请稍候再试。".to_string()
            };
            return;
        }
        let input = Zeroizing::new(self.recovery_input.clone());
        if input.trim().is_empty() {
            self.recovery_error = "请输入备份密钥。".to_string();
            return;
        }
        self.recovery_busy = true;
        self.bump_session();
        let session = self.current_session();
        if let Some(w) = &self.worker {
            w.send(Job::Recover {
                session,
                key: input,
            });
        }
    }

    fn refresh_accounts(&mut self) {
        self.accounts = self.vault.as_ref().map(|v| v.items()).unwrap_or_default();
    }

    /// 回到锁定页并把会话里的东西全部清掉。
    fn go_locked(&mut self, first_run: bool) {
        self.bump_session();
        self.clear_pending_secret_now();
        if let Some(v) = self.vault.take() {
            // 立刻关闭连接并清零钥匙：后台若还持有 Arc 克隆，也立即变成已锁定空壳
            v.close();
        }
        self.master.zeroize();
        self.accounts.clear();
        self.selected_id = None;
        self.editing = false;
        self.search.clear();
        self.password.zeroize();
        self.revealed = false;
        self.deriving = false;
        self.derive_seq += 1;
        self.derive_due = None;
        self.copy_when_derived = false;
        self.lock_focus_pending = true;
        self.clear_form();
        self.new_name.clear();
        self.new_account.clear();
        self.new_site.clear();
        self.new_note.clear();
        self.new_error.clear();
        self.recovery_key_text.zeroize();
        self.lock_input.zeroize();
        self.lock_confirm.zeroize();
        self.lock_error.clear();
        self.lock_busy = false;
        self.recover_mode = false;
        self.recovery_input.zeroize();
        self.recovery_error.clear();
        self.recovery_busy = false;
        if let Some(mut key) = self.settings_recovery_key.take() {
            key.zeroize();
        }
        self.settings_recovery_error = None;
        self.settings_regenerating = false;
        self.first_run = first_run;
        self.screen = Screen::Lock;
        self.hidden_since = None;
    }

    fn lock_now(&mut self) {
        let first_run = !VaultStore::exists_in(&settings::data_dir());
        self.go_locked(first_run);
        settings::log("已锁定");
    }

    fn enter_main_after_unlock(&mut self, store: VaultStore) {
        let warning = store.load_warning().map(str::to_string);
        self.vault = Some(Arc::new(store));
        self.first_run = false;
        self.refresh_accounts();
        self.selected_id = None;
        self.editing = false;
        self.clear_form();
        self.screen = Screen::Main;
        if let Some(w) = warning {
            self.message(w);
        }
    }

    fn clear_form(&mut self) {
        self.form_name.clear();
        self.form_account.clear();
        self.form_site.clear();
        self.form_note.clear();
        self.password.zeroize();
        self.revealed = false;
        self.deriving = false;
        self.derive_seq += 1;
        self.derive_due = None;
        self.copy_when_derived = false;
    }

    // ------------------------------------------------------------ 主界面动作

    fn select_account(&mut self, entry: Option<AccountEntry>) {
        self.selected_id = entry.as_ref().map(|e| e.id);
        self.editing = false;
        self.password.zeroize();
        self.revealed = false;
        self.derive_seq += 1;
        self.deriving = false;
        self.derive_due = None;
        self.copy_when_derived = false;

        match entry {
            Some(e) => {
                let known = LENGTH_OPTIONS.iter().any(|(l, _)| *l == e.length);
                // 保留真实长度供界面显示；非档位长度绝不偷换成 16 去算另一条密码
                self.form_length = e.length;
                self.form_charset = e.charset.id();
                self.form_name = e.name.clone();
                self.form_account = e.account.clone();
                self.form_site = e.site.clone();
                self.form_note = e.note.clone();
                if !known {
                    self.message(format!(
                        "这条记录用的是 {} 位长度，不在界面支持的档位里，无法可靠重现。\n\n已停止自动计算并清空密码，避免展示另一条密码导致误用。若确实需要该长度，可在编辑中改选档位后明确保存新参数，或换用支持任意长度的工具。",
                        e.length
                    ));
                } else {
                    self.fire_derive();
                }
            }
            None => {
                self.clear_form();
                self.form_length = 16;
                self.form_charset = 0;
            }
        }
    }

    fn on_form_changed(&mut self) {
        self.derive_due = Some(Instant::now() + DERIVE_DEBOUNCE);
        self.deriving = true;
        self.copy_when_derived = false;
    }

    fn generate_now(&mut self) {
        self.derive_due = None;
        self.fire_derive();
    }

    fn fire_derive(&mut self) {
        if self.editing {
            // 编辑态下改参数不自动重算（保存后再算），避免把「改了没保存」的内容当成记录密码展示
            self.deriving = false;
            self.derive_due = None;
            return;
        }
        if !self.self_check_ok || !self.current_length_supported() {
            self.password.zeroize();
            self.deriving = false;
            self.derive_due = None;
            return;
        }
        if self.vault.is_none() || self.master.is_empty() || self.form_site.trim().is_empty() {
            self.password.zeroize();
            self.deriving = false;
            return;
        }
        self.derive_seq += 1;
        self.deriving = true;
        self.copy_when_derived = false;
        let params = FpParams {
            length: self.form_length,
            charset: self.form_charset_enum(),
            strict: true,
        };
        let session = self.current_session();
        if let Some(w) = &self.worker {
            w.send(Job::Derive {
                session,
                seq: self.derive_seq,
                master: Zeroizing::new(self.master.clone()),
                site: self.form_site.clone(),
                account: self.form_account.clone(),
                params,
            });
        } else {
            self.deriving = false;
        }
    }

    fn form_charset_enum(&self) -> Charset {
        if self.form_charset == 0 {
            Charset::Alnum62
        } else {
            Charset::AlnumSym70
        }
    }

    fn new_charset_enum(&self) -> Charset {
        if self.new_charset == 0 {
            Charset::Alnum62
        } else {
            Charset::AlnumSym70
        }
    }

    fn open_account_form(&mut self) {
        self.new_name.clear();
        self.new_account.clear();
        self.new_site.clear();
        self.new_note.clear();
        self.new_error.clear();
        self.new_length = 16;
        self.new_charset = 0;
        self.screen = Screen::AccountForm;
    }

    fn submit_new_account(&mut self) {
        self.new_error.clear();
        if self.new_site.trim().is_empty() {
            self.new_error = "区分代号不能为空。".to_string();
            return;
        }
        let Some(vault) = self.vault.clone() else {
            self.message("保险库已锁定，这条记录没有保存。请重新解锁后再录入。");
            return;
        };
        let entry = AccountEntry {
            id: Uuid::new_v4(),
            name: self.new_name.clone(),
            account: self.new_account.clone(),
            site: self.new_site.clone(),
            length: self.new_length,
            charset: self.new_charset_enum(),
            note: self.new_note.clone(),
            saved_utc: fp_storage::now_iso8601(),
        };
        let session = self.current_session();
        if let Some(w) = &self.worker {
            w.send(Job::Add {
                session,
                vault,
                entry,
            });
        }
    }

    fn submit_update(&mut self) {
        let Some(id) = self.selected_id else { return };
        let Some(vault) = self.vault.clone() else {
            self.message("保险库已锁定，修改没有保存。");
            return;
        };
        if self.form_site.trim().is_empty() {
            self.message("区分代号不能为空。");
            return;
        }
        let updated = AccountEntry {
            id,
            name: self.form_name.clone(),
            account: self.form_account.clone(),
            site: self.form_site.clone(),
            length: self.form_length,
            charset: self.form_charset_enum(),
            note: self.form_note.clone(),
            saved_utc: fp_storage::now_iso8601(),
        };
        let session = self.current_session();
        if let Some(w) = &self.worker {
            w.send(Job::Update {
                session,
                vault,
                entry: updated,
            });
        }
    }

    fn execute_confirm(&mut self, action: ConfirmAction) {
        match action {
            ConfirmAction::OverwriteAccount(entry) => {
                let session = self.current_session();
                if let (Some(w), Some(vault)) = (&self.worker, self.vault.clone()) {
                    w.send(Job::Overwrite {
                        session,
                        vault,
                        entry,
                    });
                }
            }
            ConfirmAction::DeleteAccount(id) => {
                let session = self.current_session();
                if let (Some(w), Some(vault)) = (&self.worker, self.vault.clone()) {
                    w.send(Job::Remove {
                        session,
                        vault,
                        id,
                    });
                }
            }
            ConfirmAction::ResetVault => {
                self.bump_session();
                self.clear_pending_secret_now();
                if let Some(v) = self.vault.take() {
                    // 先关闭底层连接，确保 worker 持有的 Arc 也不再占用数据库文件
                    v.close();
                }
                match VaultStore::try_reset(&settings::data_dir()) {
                    Ok(()) => {
                        settings::log("保险库已删除");
                        self.go_locked(true);
                    }
                    Err(e) => {
                        settings::log(&format!("删除保险库失败：{e}"));
                        let first_run = !VaultStore::exists_in(&settings::data_dir());
                        self.go_locked(first_run);
                        self.message(format!("{e}\n\n保险库文件仍在磁盘上，已回到锁定页。"));
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------ 隐藏 / 自动锁定

    /// 安排一次"到点唤醒"：线程睡 `after` 后调用 waker.wake()，让 update 再检查一次。
    fn schedule_wake(&self, after: Duration) {
        if let Some(w) = &self.waker {
            let w = w.clone();
            let _ = std::thread::Builder::new()
                .name("fp-autolock".into())
                .spawn(move || {
                    std::thread::sleep(after);
                    w.wake();
                });
        }
    }

    fn begin_hide(&mut self) {
        self.hidden_since = Some(Instant::now());
        settings::log("窗口隐藏到托盘");
        if self.settings.auto_lock_on_hide && self.vault.is_some() {
            // 多睡 30ms：sleep 可能比 10 秒早一丝醒来，到点的判断必须真的成立
            self.schedule_wake(AUTO_LOCK_DELAY + Duration::from_millis(30));
        }
    }

    fn show_from_tray(&mut self, app: &mut AppControl<'_>) {
        self.hidden_since = None;
        app.focus_window(Window::MAIN);
        settings::log("显示窗口");
    }

    fn exit_app(&mut self, app: &mut AppControl<'_>) {
        if self.exiting {
            return;
        }
        self.exiting = true;
        self.clear_pending_secret_now();
        settings::log("退出");
        app.quit();
    }

    fn handle_event(&mut self, ev: WorkerEvent) {
        match ev {
            WorkerEvent::SelfCheck(report) => {
                settings::log(&format!(
                    "自检完成：argon2={} nfcChecked={} nfcOk={} 耗时={}ms",
                    report.argon2_ok,
                    report.nfc_fingerprint_checked,
                    report.nfc_fingerprint_ok,
                    report.elapsed.as_millis()
                ));
                self.self_check_done = true;
                self.self_check_ok = report.is_healthy();
                if !self.self_check_ok {
                    // 自检基线失败属于阻断级：持久红字提示 + 禁用解锁/派生，不能只弹个能关掉的框
                    self.lock_error = format!(
                        "环境自检未通过，为防止生成错误密码，已禁用解锁与派生。\n\n{}",
                        report.problems.join("\n")
                    );
                    if self.vault.is_some() {
                        self.lock_now();
                        self.message(
                            "运行环境自检发现派生结果与基线不符，已立即锁定保险库并禁用密码生成。",
                        );
                    }
                } else if report.nfc_fingerprint_checked
                    && !report.nfc_fingerprint_ok
                    && let Some(fp) = &report.actual_nfc_fingerprint
                    && settings::selfcheck_should_notify(fp)
                {
                    let fp = fp.clone();
                    settings::selfcheck_mark_notified(&fp);
                    self.message(
                        "Unicode 归一化指纹与冻结基线不同（多半是系统 ICU 更新）。纯 ASCII 的主密码与代号不受影响；含组合字符/罕用字符的输入建议核对一次。",
                    );
                }
            }
            WorkerEvent::Derived {
                session,
                seq,
                result,
            } => {
                if session != self.current_session() || seq != self.derive_seq {
                    return;
                }
                self.deriving = false;
                match result {
                    Ok(r) => {
                        self.password = r.password;
                        // 用户在计算过程中点了「复制密码」：算好后直接走受保护的剪贴板复制
                        if std::mem::take(&mut self.copy_when_derived) && !self.password.is_empty() {
                            let pwd = self.password.clone();
                            self.copy_secret(pwd);
                        }
                    }
                    Err(FpError::Input(m)) => {
                        self.copy_when_derived = false;
                        self.password.zeroize();
                        self.message(m);
                    }
                    Err(other) => {
                        self.copy_when_derived = false;
                        self.password.zeroize();
                        settings::log(&format!("派生失败: {}", other.message()));
                        self.message(format!("生成失败：{}", other.message()));
                    }
                }
            }
            WorkerEvent::Unlocked {
                session,
                master,
                result,
            } => {
                if session != self.current_session() {
                    // 旧会话的结果（含刚打开的 VaultStore 与 master）直接丢弃并释放清零
                    return;
                }
                self.lock_busy = false;
                match result {
                    Ok((store, recovery_key)) => {
                        self.master = master.to_string();
                        self.lock_input.zeroize();
                        self.lock_confirm.zeroize();
                        self.lock_error.clear();
                        self.enter_main_after_unlock(store);
                        settings::log("解锁成功");
                        if let Some(key) = recovery_key {
                            self.recovery_key_text = key;
                            self.screen = Screen::RecoveryKey;
                        }
                    }
                    Err(e) => {
                        self.lock_error = if e.is_empty() { "解锁失败。".to_string() } else { e };
                        // 解锁失败后焦点回到记忆密码框，直接重新输入
                        self.lock_focus_pending = true;
                    }
                }
            }
            WorkerEvent::Recovered { session, result } => {
                if session != self.current_session() {
                    return;
                }
                self.recovery_busy = false;
                match result {
                    Ok((master, store)) => {
                        self.master = master.to_string();
                        self.lock_input.zeroize();
                        self.lock_confirm.zeroize();
                        self.lock_error.clear();
                        self.recover_mode = false;
                        self.recovery_input.zeroize();
                        self.recovery_error.clear();
                        self.first_run = false;
                        self.enter_main_after_unlock(store);
                        settings::log("用备份密钥解锁成功");
                        let master_text = master.as_str();
                        self.message(format!(
                            "已用备份密钥解锁。\n\n你的记忆密码是：\n{master_text}\n\n请重新记下它——所有站点的密码都是用它推导出来的，备份密钥只能救这一次。"
                        ));
                    }
                    Err(e) => {
                        self.recovery_error = if e.is_empty() { "恢复失败。".to_string() } else { e };
                    }
                }
            }
            WorkerEvent::Added {
                session,
                entry,
                result,
            } => {
                if session != self.current_session() {
                    return;
                }
                match result {
                    Ok(()) => {
                        self.refresh_accounts();
                        self.screen = Screen::Main;
                        self.select_account(Some(entry));
                        settings::log("新增账号记录并自动选中该条");
                        self.toast = Some("已保存".to_string());
                    }
                    Err(WriteError::Conflict { existing, .. }) => {
                        self.confirm(
                            format!(
                                "已经有一条「{}」+「{}」的记录（{}）。\n\n覆盖它会把它的长度 / 字符集一起换成这次的参数——对同一条记录来说，这等于换掉它的密码。\n\n确定覆盖吗？",
                                existing.site,
                                existing.account,
                                existing.display_title()
                            ),
                            ConfirmAction::OverwriteAccount(AccountEntry {
                                id: existing.id,
                                ..entry
                            }),
                        );
                    }
                    Err(WriteError::Failed(msg)) => self.message(msg),
                }
            }
            WorkerEvent::Overwritten {
                session,
                entry,
                result,
            } => {
                if session != self.current_session() {
                    return;
                }
                match result {
                    Ok(()) => {
                        self.refresh_accounts();
                        self.screen = Screen::Main;
                        self.select_account(Some(entry));
                        settings::log("覆盖记录成功");
                        self.toast = Some("已保存".to_string());
                    }
                    Err(e) => self.message(e.message().to_string()),
                }
            }
            WorkerEvent::Updated {
                session,
                entry,
                result,
            } => {
                if session != self.current_session() {
                    return;
                }
                match result {
                    Ok(()) => {
                        self.refresh_accounts();
                        self.screen = Screen::Main;
                        self.select_account(Some(entry));
                        settings::log("修改记录成功");
                        self.toast = Some("已保存".to_string());
                    }
                    Err(WriteError::Conflict { existing, .. }) => self.message(format!(
                        "另一条记录已经在用「{}」+「{}」（{}）。\n\n两条记录不能共用同一组「代号 + 账号」——请先改掉其中一条，或删掉多余的那条。",
                        existing.site,
                        existing.account,
                        existing.display_title()
                    )),
                    Err(WriteError::Failed(msg)) => self.message(msg),
                }
            }
            WorkerEvent::Removed {
                session,
                id,
                result,
            } => {
                if session != self.current_session() {
                    return;
                }
                match result {
                    Ok(()) => {
                        self.refresh_accounts();
                        if self.selected_id == Some(id) {
                            self.select_account(None);
                        }
                        settings::log("删除记录成功");
                        self.toast = Some("已删除".to_string());
                    }
                    Err(msg) => self.message(msg),
                }
            }
            WorkerEvent::Regenerated { session, result } => {
                if session != self.current_session() {
                    return;
                }
                self.settings_regenerating = false;
                match result {
                    Ok(key) => {
                        self.settings_recovery_error = None;
                        self.settings_recovery_key = Some(key);
                        settings::log("备份密钥已重新生成");
                    }
                    Err(e) => {
                        if let Some(mut k) = self.settings_recovery_key.take() {
                            k.zeroize();
                        }
                        self.settings_recovery_error = Some(e);
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------ 界面绘制

    fn draw_lock(&mut self, ui: &mut Ui<'_>) {
        ui.column().w_fill().h_fill().p(36).gap(10).children(|ui| {
            if self.self_check_done && !self.self_check_ok {
                ui.alert("启动环境自检未通过（派生基线不符），为防止算错密码，解锁、恢复与生成已全部禁用。")
                    .danger();
            }
            if self.recover_mode {
                ui.heading("用备份密钥解锁");
                ui.text("输入首次设置记忆密码时保存的那串密钥（8 组 × 4 位）。解锁后你会看到自己的记忆密码。")
                    .text_sm()
                    .muted();
                ui.text("备份密钥").text_sm().muted();
                let submitted = ui
                    .text_input(&mut self.recovery_input)
                    .placeholder("XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX")
                    .mono()
                    .w_fill()
                    .autofocus()
                    .response()
                    .submitted();
                if !self.recovery_error.is_empty() {
                    ui.alert(&self.recovery_error).danger();
                }
                if ui
                    .button(if self.recovery_busy { "解锁中…" } else { "解锁" })
                    .primary()
                    .w_fill()
                    .disabled(self.recovery_busy || !self.self_check_ok)
                    .clicked()
                    || (submitted && !self.recovery_busy && self.self_check_ok)
                {
                    self.submit_recover();
                }
                ui.row().gap(8).children(|ui| {
                    if ui.button("返回").link().clicked() {
                        self.recover_mode = false;
                        self.recovery_input.clear();
                        self.recovery_error.clear();
                    }
                    if ui.button("备份密钥也丢了？清空重来").link().danger().clicked() {
                        self.confirm(
                            "确定删除整个保险库吗？\n\n所有账号记录都会永久消失，无法恢复。",
                            ConfirmAction::ResetVault,
                        );
                    }
                });
            } else {
                ui.heading(if self.first_run { "设置记忆密码" } else { "已锁定" });
                ui.text(if self.first_run {
                    "这个密码既用来解锁程序，也用来推导所有站点密码。设好之后程序会给你一串备份密钥，忘记密码时靠它找回——请务必抄下来。"
                } else {
                    "输入记忆密码继续。忘了的话，点下面的「忘记记忆密码？」用备份密钥进入。"
                })
                .text_sm()
                .muted();

                ui.text("记忆密码").text_sm().muted();
                let lock_input_resp = ui
                    .text_input(&mut self.lock_input)
                    .password()
                    .revealable()
                    .placeholder("只存在于内存中，不会写入磁盘")
                    .w_fill()
                    .autofocus()
                    .response();
                if self.lock_focus_pending && !self.lock_busy {
                    ui.focus(&lock_input_resp);
                    self.lock_focus_pending = false;
                }
                let submitted = lock_input_resp.submitted();

                // 强度条（首次设置时给建议）
                if self.first_run && !self.lock_input.is_empty() {
                    let result = strength::evaluate(&self.lock_input);
                    let percent = strength::to_percent(&result);
                    ui.progress(f64::from(percent) / 100.0);
                    ui.text(format_args!("强度：{}", result.advice)).text_sm().muted();
                }

                let mut confirm_submitted = false;
                if self.first_run {
                    ui.text("再输一次").text_sm().muted();
                    confirm_submitted = ui
                        .text_input(&mut self.lock_confirm)
                        .password()
                        .revealable()
                        .placeholder("确认没有打错")
                        .w_fill()
                        .submitted();
                }

                if !self.lock_error.is_empty() {
                    ui.alert(&self.lock_error).danger();
                }

                let label = if !self.self_check_ok {
                    if self.self_check_done {
                        "自检未通过，已禁用"
                    } else {
                        "正在自检…"
                    }
                } else if self.lock_busy {
                    "处理中…"
                } else if self.first_run {
                    "设置并进入"
                } else {
                    "解锁"
                };
                if ui
                    .button(label)
                    .primary()
                    .w_fill()
                    .disabled(self.lock_busy || !self.self_check_ok)
                    .clicked()
                    || ((submitted || confirm_submitted) && !self.lock_busy && self.self_check_ok)
                {
                    self.submit_unlock();
                }

                if !self.first_run {
                    if ui.button("忘记记忆密码？").link().clicked() {
                        self.recover_mode = true;
                        self.recovery_input.clear();
                        self.recovery_error.clear();
                    }
                }
            }

            ui.spacer();
            ui.row().w_fill().gap(12).children(|ui| {
                if ui
                    .button(format_args!("v{APP_VERSION} · 关于"))
                    .link()
                    .clicked()
                {
                    self.screen = Screen::About;
                }
                if ui.button("使用须知").link().clicked() {
                    self.screen = Screen::Tips;
                }
            });
        });
    }

    fn draw_recovery_key(&mut self, ui: &mut Ui<'_>) {
        ui.column().w_fill().h_fill().p(36).gap(12).children(|ui| {
            ui.heading("备份密钥（只显示这一次）");
            ui.text("忘记记忆密码时，用它可以把记忆密码找回来。请抄到纸上，或存进你自己的密码管理器。程序不会保存明文，关掉这个页面就再也看不到它了。")
                .text_sm()
                .muted();
            ui.card().children(|ui| {
                // 不开 .selectable()：CPUI 文本选择的复制会直接写普通剪贴板，绕过排除历史与倒计时
                ui.text(&self.recovery_key_text)
                    .mono()
                    .text_size(19.0)
                    .w_fill();
            });
            ui.row().gap(8).children(|ui| {
                if ui.button("复制").clicked() {
                    let key = self.recovery_key_text.clone();
                    self.copy_secret(key);
                }
                if ui.button("我已抄下，继续").primary().clicked() {
                    self.recovery_key_text.zeroize();
                    self.screen = Screen::Main;
                }
            });
        });
    }

    fn draw_tips(&mut self, ui: &mut Ui<'_>) {
        const ITEMS: [(&str, &str); 7] = [
            (
                "记忆密码没有找回手段",
                "忘了就等于所有站点密码作废。设置前先确认你能记住它——它不写在任何地方，也没有客服。",
            ),
            (
                "密码不存储，随时可以算回来",
                "同一个记忆密码 + 区分代号 + 账号，永远得到同一个密码。清单只是便利贴，拷走也打不开。",
            ),
            (
                "备份密钥只显示一次",
                "首次设置后会显示一串 8 组密钥，立刻抄下来。忘了记忆密码时，解锁页「忘记记忆密码？」凭它恢复。",
            ),
            (
                "数据在程序目录的 data\\ 里",
                "整个文件夹拷走就是一份完整实例，换台机器仍需同一个记忆密码。删掉它是不可恢复的。",
            ),
            (
                "主密码别将就",
                "8 位随手想的密码，在显卡面前撑不过一周。宁可长一点、怪一点。",
            ),
            (
                "快捷键",
                "Ctrl+C 复制所选条目的密码，Ctrl+B 复制账号——只在本窗口内生效，不会抢你在别处的 Ctrl+C。Ctrl+Alt+P 才是全局呼出窗口的热键。",
            ),
            (
                "剪贴板",
                "密码默认 30 秒后自动清除，且不进入 Win+V 历史；可在设置里改成 10 / 15 秒或不清除。",
            ),
        ];
        ui.column().w_fill().h_fill().p(26).gap(10).children(|ui| {
            ui.heading("使用须知");
            ui.scroll().w_fill().h_fill().children(|ui| {
                ui.column().w_fill().gap(10).children(|ui| {
                    for (title, desc) in ITEMS {
                        ui.text(title).text_sm().font_medium();
                        ui.text(desc).text_sm().muted();
                    }
                });
            });
            ui.row().w_fill().children(|ui| {
                ui.spacer();
                if ui.button("确定").primary().clicked() || ui.take_key(Key::Escape) {
                    self.screen = if self.vault.is_some() {
                        Screen::Main
                    } else {
                        Screen::Lock
                    };
                }
            });
        });
    }

    fn draw_about(&mut self, ui: &mut Ui<'_>) {
        ui.column().w_fill().h_fill().p(36).gap(10).children(|ui| {
            ui.heading(format_args!("FastPassword v{APP_VERSION}（Rust + CPUI 版）"));
            ui.text("可推导、不存储的密码生成器。").muted();
            ui.separator();
            ui.text(format_args!(
                "派生算法：{}（Argon2id / 64 MiB / t=3 / p=1）",
                fp_core::salt::VERSION_TAG
            ));
            ui.text("界面框架：CPUI 0.4（CPU 渲染，无 WebView、无 .NET 运行时）");
            ui.text(format_args!("数据目录：{}", settings::data_dir().display()));
            ui.text("与 .NET 10 + WinUI 版共用同一套算法、同一份 data 目录（保险库与设置互通）。")
                .text_sm()
                .muted();
            ui.spacer();
            ui.row().w_fill().children(|ui| {
                ui.spacer();
                if ui.button("确定").primary().clicked() || ui.take_key(Key::Escape) {
                    self.screen = if self.vault.is_some() {
                        Screen::Main
                    } else {
                        Screen::Lock
                    };
                }
            });
        });
    }

    fn draw_settings(&mut self, ui: &mut Ui<'_>) {
        let mut clear_secs = self.settings_draft.clipboard_clear_seconds;
        let mut theme = self.settings_draft.theme;

        let mut save_clicked = false;
        let mut cancel_clicked = false;

        ui.column().w_fill().h_fill().p(24).gap(10).children(|ui| {
            ui.heading("设置");
            ui.scroll().w_fill().h_fill().children(|ui| {
                ui.column().w_fill().gap(8).children(|ui| {
                    ui.row().w_fill().gap(8).children(|ui| {
                        ui.text("复制后自动清除剪贴板");
                        ui.spacer();
                        ui.select(&mut clear_secs, &CLEAR_OPTIONS).w(150);
                    });
                    ui.switch(
                        &mut self.settings_draft.enable_shortcuts,
                        "启用快捷键（Ctrl+C 复制密码，Ctrl+B 复制账号）",
                    );
                    ui.switch(&mut self.settings_draft.auto_lock_on_hide, "隐藏 10 秒后自动锁定");
                    ui.switch(&mut self.settings_draft.exclude_from_capture, "防截屏");
                    ui.switch(&mut self.settings_draft.hide_on_deactivate, "失焦自动隐藏");
                    ui.switch(&mut self.settings_draft.minimize_to_tray_on_close, "关闭按钮收进托盘");

                    ui.row().w_fill().gap(8).children(|ui| {
                        ui.text("外观");
                        ui.spacer();
                        ui.select(&mut theme, &THEME_OPTIONS).w(150);
                    });

                    ui.separator();
                    ui.text("备份密钥").text_sm().muted();
                    if let Some(key) = self.settings_recovery_key.clone() {
                        ui.text("新的备份密钥（旧密钥已作废，只显示这一次）")
                            .text_sm()
                            .muted();
                        ui.card().children(|ui| {
                            // 不启用文本选择复制，必须走下方「复制」按钮（带历史排除和倒计时）
                            ui.text(&key).mono().text_size(16.0).w_fill();
                        });
                        if ui.button("复制").clicked() {
                            self.copy_secret(key);
                        }
                    } else if ui
                        .button(if self.settings_regenerating {
                            "正在重新生成…"
                        } else {
                            "重新生成…"
                        })
                        .disabled(self.settings_regenerating || self.vault.is_none())
                        .clicked()
                        && let (Some(w), Some(vault)) = (&self.worker, self.vault.clone())
                    {
                        self.settings_regenerating = true;
                        self.settings_recovery_error = None;
                        let session = self.current_session();
                        w.send(Job::RegenerateRecovery {
                            session,
                            vault,
                            master: Zeroizing::new(self.master.clone()),
                        });
                    }
                    if let Some(err) = &self.settings_recovery_error {
                        ui.alert(err).danger();
                    }

                    ui.separator();
                    ui.text("配置位置").text_sm().muted();
                    ui.text(settings::settings_path().display().to_string())
                        .text_sm()
                        .muted();
                });
            });

            ui.row().w_fill().gap(8).children(|ui| {
                ui.spacer();
                if ui.button("取消").clicked() || ui.take_key(Key::Escape) {
                    cancel_clicked = true;
                }
                if ui.button("保存").primary().clicked() {
                    save_clicked = true;
                }
            });
        });

        // 把下拉框的临时值写回草稿（实时预览用）
        self.settings_draft.clipboard_clear_seconds = clear_secs;
        self.settings_draft.theme = theme;

        if cancel_clicked {
            self.screen = Screen::Main;
        }
        if save_clicked {
            self.settings = self.settings_draft.clone();
            if self.settings.clipboard_clear_seconds <= 0
                && let Some(p) = &mut self.clip_pending
            {
                p.deadline = None;
            }
            self.capture_applied = None; // 强制下一帧重新套用防截屏
            let enabled = self.settings.exclude_from_capture;
            self.apply_capture(enabled);
            match settings::save_settings(&self.settings) {
                Ok(()) => {
                    settings::log("设置已保存");
                    self.screen = Screen::Main;
                }
                Err(e) => self.message(e),
            }
        }
    }

    fn draw_account_form(&mut self, ui: &mut Ui<'_>) {
        ui.column().w_fill().h_fill().p(26).gap(8).children(|ui| {
            ui.heading("新增账号");
            ui.text("名称").text_sm().muted();
            ui.text_input(&mut self.new_name)
                .placeholder("例如 GitHub 工作账号（只作标签，不影响密码）")
                .w_fill();
            ui.text("账号").text_sm().muted();
            ui.text_input(&mut self.new_account)
                .placeholder("登录名或邮箱（参与密码计算）")
                .w_fill();
            ui.text("区分代号").text_sm().muted();
            ui.text_input(&mut self.new_site)
                .placeholder("例如 github.com、招商银行")
                .w_fill();
            ui.row().gap(12).children(|ui| {
                ui.column().gap(4).children(|ui| {
                    ui.text("长度").text_sm().muted();
                    ui.select(&mut self.new_length, &LENGTH_OPTIONS).w(150);
                });
                ui.column().gap(4).children(|ui| {
                    ui.text("字符集").text_sm().muted();
                    ui.select(&mut self.new_charset, &CHARSET2_OPTIONS).w(170);
                });
            });
            ui.text("备注").text_sm().muted();
            ui.text_input(&mut self.new_note)
                .placeholder("可选，例如「二次验证在手机」")
                .w_fill();
            if !self.new_error.is_empty() {
                ui.alert(&self.new_error).danger();
            }
            ui.spacer();
            ui.row().w_fill().gap(8).children(|ui| {
                ui.spacer();
                if ui.button("取消").clicked() || ui.take_key(Key::Escape) {
                    self.screen = Screen::Main;
                }
                if ui.button("保存").primary().clicked() {
                    self.submit_new_account();
                }
            });
        });
    }

    fn draw_message(&mut self, ui: &mut Ui<'_>, title: &str, text: String, back: Box<Screen>) {
        ui.column().w_fill().h_fill().p(36).gap(12).children(|ui| {
            ui.heading(title);
            ui.scroll().w_fill().h_fill().children(|ui| {
                // 消息里可能包含恢复出的主密码明文：禁用选择复制，防绕过剪贴板保护
                ui.text(&text).w_fill();
            });
            ui.row().w_fill().children(|ui| {
                ui.spacer();
                if ui.button("确定").primary().clicked() || ui.take_key(Key::Escape) || ui.take_key(Key::Enter) {
                    self.screen = *back.clone();
                }
            });
        });
    }

    fn draw_confirm(&mut self, ui: &mut Ui<'_>, text: String, action: ConfirmAction, back: Box<Screen>) {
        let danger = matches!(
            action,
            ConfirmAction::DeleteAccount(_) | ConfirmAction::ResetVault
        );
        ui.column().w_fill().h_fill().p(36).gap(12).children(|ui| {
            ui.heading("请确认");
            ui.scroll().w_fill().h_fill().children(|ui| {
                ui.text(&text).w_fill();
            });
            ui.row().w_fill().gap(8).children(|ui| {
                ui.spacer();
                if ui.button("取消").clicked() || ui.take_key(Key::Escape) {
                    self.screen = *back.clone();
                }
                let confirm_btn = ui.button("确定");
                let confirm_btn = if danger {
                    confirm_btn.danger()
                } else {
                    confirm_btn.primary()
                };
                if confirm_btn.clicked() {
                    self.screen = *back.clone();
                    self.execute_confirm(action.clone());
                }
            });
        });
    }

    fn draw_main(&mut self, ui: &mut Ui<'_>) {
        ui.column().w_fill().h_fill().p(16).gap(8).children(|ui| {
            // 顶栏
            ui.row().w_fill().gap(8).children(|ui| {
                ui.heading("FastPassword");
                ui.text(format_args!("v{APP_VERSION}")).text_sm().muted();
                ui.spacer();
                if ui.button("使用须知").small().outline().clicked() {
                    self.screen = Screen::Tips;
                }
                if ui.button("设置").small().outline().clicked() {
                    self.settings_draft = self.settings.clone();
                    if let Some(mut k) = self.settings_recovery_key.take() {
                        k.zeroize();
                    }
                    self.settings_recovery_error = None;
                    self.settings_regenerating = false;
                    self.screen = Screen::Settings;
                }
                if ui.button("锁定").small().outline().clicked() {
                    self.lock_now();
                    return;
                }
            });
            if matches!(self.screen, Screen::Main) {
                ui.separator();
                ui.row().w_fill().h_fill().gap(16).children(|ui| {
                    self.draw_account_list(ui);
                    self.draw_detail(ui);
                });
            }
        });
    }

    fn draw_account_list(&mut self, ui: &mut Ui<'_>) {
        ui.column().w(230).h_fill().gap(8).children(|ui| {
            ui.text_input(&mut self.search)
                .placeholder("搜索名称 / 账号 / 代号 / 备注")
                .w_fill();

            let query = self.search.trim().to_string();
            let filtered: Vec<AccountEntry> = self
                .accounts
                .iter()
                .filter(|e| query.is_empty() || e.matches(&query))
                .cloned()
                .collect();
            let has_any = !self.accounts.is_empty();

            ui.scroll().w_fill().h_fill().children(|ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    if filtered.is_empty() {
                        ui.text(if has_any {
                            "没有匹配的记录。"
                        } else {
                            "还没有记录。点「新增」录入第一条。"
                        })
                        .text_sm()
                        .muted();
                    }
                    // 左侧只显示名称（名称为空时回退到代号），行高 38、间距 4。
                    // 选中态：左侧蓝色竖条 + 淡蓝底 + 蓝字加粗，醒目但不像实心按钮那样重。
                    let t = ui.theme();
                    let mut next_selected = self.selected_id;
                    for entry in &filtered {
                        let selected = self.selected_id == Some(entry.id);
                        let label = entry.display_title().to_string();
                        let id = entry.id;
                        let bg = if selected { t.accent.alpha(0.14) } else { t.muted.alpha(0.0) };
                        let text_color = if selected { t.accent } else { t.foreground };
                        let bar_color = if selected { t.accent } else { t.accent.alpha(0.0) };
                        let row = ui
                            .row()
                            .w_fill()
                            .h(38)
                            .px(10)
                            .gap(8)
                            .items_center()
                            .rounded(t.radius_sm)
                            .bg(bg)
                            .text_color(text_color)
                            .when(selected, |r| r.font_semibold())
                            .hover(|s| if selected { s } else { s.bg(t.muted) });
                        let (_, resp) = row.children_with_response(|ui| {
                            ui.row().w(3).h(18).rounded(2).bg(bar_color).children(|_| {});
                            ui.text(label).truncate();
                        });
                        if resp.hovered() {
                            ui.set_cursor(cpui::CursorIcon::Pointer);
                        }
                        if resp.clicked() {
                            next_selected = Some(id);
                        }
                    }
                    if next_selected != self.selected_id {
                        let target = next_selected
                            .and_then(|id| self.accounts.iter().find(|a| a.id == id).cloned());
                        self.select_account(target);
                    }
                });
            });

            ui.row().w_fill().gap(8).children(|ui| {
                if ui.button("新增").primary().w_fill().clicked() {
                    self.open_account_form();
                }
                if ui
                    .button("删除所选")
                    .w_fill()
                    .disabled(self.selected_id.is_none())
                    .clicked()
                    && let Some(id) = self.selected_id
                    && let Some(entry) = self.accounts.iter().find(|a| a.id == id)
                {
                    let title = entry.display_title().to_string();
                    self.confirm(
                        format!("确定删除「{title}」这条记录吗？\n\n删除后无法恢复（除非你有数据库备份）。"),
                        ConfirmAction::DeleteAccount(id),
                    );
                }
            });
        });
    }

    fn draw_detail(&mut self, ui: &mut Ui<'_>) {
        let selected = self
            .selected_id
            .and_then(|id| self.accounts.iter().find(|a| a.id == id).cloned());
        let editable = selected.is_none() || self.editing;

        let before = (
            self.form_account.clone(),
            self.form_site.clone(),
            self.form_length,
            self.form_charset,
        );

        ui.column().w_fill().h_fill().gap(6).children(|ui| {
            ui.scroll().w_fill().h_fill().children(|ui| {
                ui.column().w_fill().gap(6).children(|ui| {
                    ui.text("名称").text_sm().muted();
                    if editable {
                        ui.text_input(&mut self.form_name)
                            .placeholder("例如 GitHub 工作账号（只作标签，不影响密码）")
                            .w_fill();
                    } else {
                        ui.text_input(&mut self.form_name)
                            .placeholder("例如 GitHub 工作账号（只作标签，不影响密码）")
                            .w_fill()
                            .read_only();
                    }

                    ui.text("账号（参与派生）").text_sm().muted();
                    ui.row().w_fill().gap(8).children(|ui| {
                        if editable {
                            ui.text_input(&mut self.form_account)
                                .placeholder("登录名或邮箱（参与密码计算）")
                                .w_fill();
                        } else {
                            ui.text_input(&mut self.form_account)
                                .placeholder("登录名或邮箱（参与密码计算）")
                                .w_fill()
                                .read_only();
                        }
                        if ui
                            .button("复制账号")
                            .disabled(self.form_account.is_empty())
                            .clicked()
                        {
                            let account = self.form_account.clone();
                            self.copy_plain(ui, account);
                        }
                    });

                    ui.text("区分代号（参与派生）").text_sm().muted();
                    if editable {
                        ui.text_input(&mut self.form_site)
                            .placeholder("例如 github.com、招商银行、公司 VPN")
                            .w_fill();
                    } else {
                        ui.text_input(&mut self.form_site)
                            .placeholder("例如 github.com、招商银行、公司 VPN")
                            .w_fill()
                            .read_only();
                    }

                    ui.row().gap(16).children(|ui| {
                        ui.column().gap(4).children(|ui| {
                            ui.text("长度").text_sm().muted();
                            if editable {
                                ui.select(&mut self.form_length, &LENGTH_OPTIONS).w(140);
                            } else {
                                ui.text(format_args!("{} 位", self.form_length));
                            }
                        });
                        ui.column().gap(4).children(|ui| {
                            ui.text("字符集").text_sm().muted();
                            if editable {
                                ui.select(&mut self.form_charset, &CHARSET_OPTIONS).w(160);
                            } else {
                                ui.text(if self.form_charset == 0 {
                                    "字母数字"
                                } else {
                                    "字母数字符号"
                                });
                            }
                        });
                    });

                    // 只有手动编辑参数时才显示「生成密码」按钮；
                    // 切换条目是后台自动派生，不再闪「计算中…」按钮和提示导致布局跳动。
                    if editable {
                        ui.row().gap(10).children(|ui| {
                            if ui
                                .button(if self.deriving { "计算中…" } else { "生成密码" })
                                .primary()
                                .disabled(
                                    self.length_unsupported() || self.form_site.trim().is_empty(),
                                )
                                .clicked()
                            {
                                self.generate_now();
                            }
                            if self.deriving {
                                ui.text("Argon2id 计算中…").text_sm().muted();
                            }
                        });
                    }

                    // 结果卡片
                    ui.card().w_fill().p(12).gap(6).children(|ui| {
                        ui.column().w_fill().gap(6).children(|ui| {
                            ui.text("密码").text_sm().muted();
                            let available = self.selected_id.is_some() && !self.length_unsupported();
                            let shown = password_card_text(
                                &self.password,
                                self.revealed,
                                self.form_length,
                                available,
                            );
                            if self.length_unsupported() {
                                ui.alert(format!(
                                    "该记录长度为 {} 位（不在支持档位），已停止派生以防给错密码。请勿把它当作原密码使用。",
                                    self.form_length
                                ))
                                .danger();
                            }
                            ui.text(&shown)
                                .mono()
                                .text_size(24.0)
                                .w_fill();
                            ui.row().gap(8).children(|ui| {
                                if ui
                                    .button(if self.revealed { "隐藏" } else { "显示" })
                                    .small()
                                    .disabled(!available)
                                    .clicked()
                                {
                                    // 若后台还在算，先记住「想显示」；算完回来直接出明文
                                    self.revealed = !self.revealed;
                                }
                                if ui
                                    .button("复制密码")
                                    .small()
                                    .primary()
                                    .disabled(!available)
                                    .clicked()
                                {
                                    if self.password.is_empty() {
                                        // 计算还没回来：保持按钮可用且文字不变，算好后自动复制；再点一次取消
                                        self.copy_when_derived = !self.copy_when_derived;
                                        self.toast = Some(if self.copy_when_derived {
                                            "计算完成后自动复制".to_string()
                                        } else {
                                            "已取消待复制".to_string()
                                        });
                                    } else {
                                        self.copy_when_derived = false;
                                        let pwd = self.password.clone();
                                        self.copy_secret(pwd);
                                    }
                                }
                                if let Some(p) = &self.clip_pending
                                    && let Some(deadline) = p.deadline
                                {
                                    let remaining =
                                        deadline.saturating_duration_since(Instant::now());
                                    let secs =
                                        remaining.as_secs() + u64::from(!remaining.is_zero());
                                    ui.text(format_args!("{secs} 秒后清除")).text_sm().muted();
                                }
                            });
                            if let Some(p) = &self.clip_pending
                                && let Some(deadline) = p.deadline
                            {
                                let remaining =
                                    deadline.saturating_duration_since(Instant::now());
                                let frac = (remaining.as_secs_f64()
                                    / p.total.as_secs_f64().max(0.001))
                                    .clamp(0.0, 1.0);
                                ui.progress(frac);
                            }
                        });
                    });

                    ui.text("备注").text_sm().muted();
                    if editable {
                        ui.text_input(&mut self.form_note)
                            .placeholder("可选，例如「工作邮箱，二次验证在手机」")
                            .w_fill();
                    } else {
                        ui.text_input(&mut self.form_note)
                            .placeholder("可选，例如「工作邮箱，二次验证在手机」")
                            .w_fill()
                            .read_only();
                    }

                    if editable {
                        let warnings = validation::collect_warnings(
                            &self.master,
                            &self.form_site,
                            &self.form_account,
                        );
                        for w in warnings {
                            ui.text(format_args!("· {w}")).text_sm().muted();
                        }
                    }
                });
            });

            // 底部操作
            if selected.is_some() {
                ui.row().w_fill().gap(8).children(|ui| {
                    ui.spacer();
                    if self.editing {
                        if ui.button("取消").clicked() || ui.take_key(Key::Escape) {
                            let target = self.selected_id.and_then(|id| {
                                self.accounts.iter().find(|a| a.id == id).cloned()
                            });
                            self.editing = false;
                            self.select_account(target);
                        }
                        if ui
                            .button("保存")
                            .primary()
                            .disabled(self.form_site.is_empty())
                            .clicked()
                        {
                            self.submit_update();
                        }
                    } else {
                        if ui.button("取消").clicked() || ui.take_key(Key::Escape) {
                            self.select_account(None);
                        }
                        if ui.button("修改").primary().clicked() {
                            self.editing = true;
                            self.password.zeroize();
                            self.derive_seq += 1;
                            self.deriving = false;
                            self.derive_due = None;
                            self.copy_when_derived = false;
                        }
                    }
                });
            }
        });

        // 参数变化 → 防抖重算
        let after = (
            self.form_account.clone(),
            self.form_site.clone(),
            self.form_length,
            self.form_charset,
        );
        if editable && before != after {
            self.on_form_changed();
        }

        // 窗口内快捷键（文本框聚焦时由控件自己消费 Ctrl+C）
        if self.settings.enable_shortcuts && matches!(self.screen, Screen::Main) && !self.editing {
            if let Some(sc) = Shortcut::parse("mod-c")
                && ui.shortcut_pressed(sc)
                && !self.password.is_empty()
            {
                let pwd = self.password.clone();
                self.copy_secret(pwd);
            }
            if let Some(sc) = Shortcut::parse("mod-b")
                && ui.shortcut_pressed(sc)
                && !self.form_account.is_empty()
            {
                let account = self.form_account.clone();
                self.copy_plain(ui, account);
            }
        }
    }
}

/// 密码卡片的展示文本：派生尚未返回时先画等长圆点占位，避免「旧密码 → — → 圆点」闪烁。
fn password_card_text(
    password: &str,
    revealed: bool,
    placeholder_len: i32,
    available: bool,
) -> String {
    if password.is_empty() {
        if available {
            "•".repeat(placeholder_len.clamp(1, 64) as usize)
        } else {
            "—".to_string()
        }
    } else if revealed {
        password.to_string()
    } else {
        "•".repeat(password.chars().count())
    }
}

fn appearance_of(theme: i32) -> Appearance {
    match theme {
        THEME_LIGHT => Appearance::Light,
        THEME_DARK => Appearance::Dark,
        _ => Appearance::System,
    }
}

impl App for FpApp {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        ui.set_appearance(appearance_of(self.effective_theme()));

        // 首帧拿 HWND，套用防截屏设置
        if self.hwnd.is_none()
            && let Ok(handle) = ui.window_handle()
            && let RawWindowHandle::Win32(w) = handle.as_raw()
        {
            self.hwnd = Some(w.hwnd.get());
        }
        let capture = self.settings.exclude_from_capture;
        self.apply_capture(capture);

        // 重绘定时：防抖 / 剪贴板倒计时
        if let Some(due) = self.derive_due {
            let rem = due.saturating_duration_since(Instant::now());
            if !rem.is_zero() {
                ui.request_repaint_after(rem.min(Duration::from_millis(500)));
            }
        }
        if let Some(p) = &self.clip_pending
            && let Some(deadline) = p.deadline
        {
            let rem = deadline.saturating_duration_since(Instant::now());
            if !rem.is_zero() {
                // 进度条画在屏幕上时按 COUNTDOWN_FRAME 逐帧重绘才顺滑；
                // 不在主界面/窗口被隐藏时用慢节拍（到点清理由 tick + schedule_wake 保证）。
                let step = if self.countdown_on_screen() {
                    COUNTDOWN_FRAME
                } else {
                    Duration::from_millis(500)
                };
                ui.request_repaint_after(rem.min(step));
            }
        }
        self.tick();

        // 焦点与失焦隐藏（armed 规则见探针：必须先真正见过 focused=true 才武装；隐藏那一帧不再武装）
        let focused = ui.window_focused();
        let prev_focused = self.last_focused;
        self.last_focused = Some(focused);
        let mut hiding_this_frame = false;

        if self.pending_close_hide {
            self.pending_close_hide = false;
            self.armed = false;
            self.begin_hide();
            ui.hide_window();
            hiding_this_frame = true;
        }

        if !hiding_this_frame {
            if focused {
                self.armed = true;
            }
            let just_lost = prev_focused == Some(true) && !focused;
            if just_lost
                && self.armed
                && self.settings.hide_on_deactivate
                && matches!(self.screen, Screen::Main)
                && self.vault.is_some()
                && !self.exiting
            {
                self.armed = false;
                self.begin_hide();
                ui.hide_window();
            }
        }

        // 页面分发
        let screen = self.screen.clone();
        match screen {
            Screen::Lock => self.draw_lock(ui),
            Screen::RecoveryKey => self.draw_recovery_key(ui),
            Screen::Main => self.draw_main(ui),
            Screen::Settings => self.draw_settings(ui),
            Screen::Tips => self.draw_tips(ui),
            Screen::About => self.draw_about(ui),
            Screen::AccountForm => self.draw_account_form(ui),
            Screen::Message { title, text, back } => self.draw_message(ui, title, text, back),
            Screen::Confirm { text, action, back } => self.draw_confirm(ui, text, action, back),
        }

        if let Some(t) = self.toast.take() {
            ui.toast(t);
        }
    }

    fn update(&mut self, app: &mut AppControl<'_>) {
        // 所有窗口都关了：收尾退出
        if app.windows().is_empty() {
            self.exiting = true;
            self.clear_pending_secret_now();
            app.quit();
            return;
        }

        if self.waker.is_none() {
            self.waker = Some(app.waker());
        }
        if self.worker.is_none() {
            if let Some(w) = &self.waker {
                self.worker = Some(Worker::spawn(w.clone(), Arc::clone(&self.session_gen)));
            }
            if let Some(w) = &self.worker {
                w.send(Job::SelfCheck);
            }
            // 首次启动（还没建过库）：把须知摆到眼前，而不是指望用户自己发现
            if self.first_run && matches!(self.screen, Screen::Lock) && !self.tips_auto_shown {
                self.tips_auto_shown = true;
                self.screen = Screen::Tips;
            }
        }

        // 托盘：在事件循环里创建一次
        if !self.tray_tried {
            self.tray_tried = true;
            let icon = Bitmap::from_rgba(32, 32, icon::app_icon_pixels()).expect("32×32 RGBA");
            match Tray::new(APP_ID, &icon) {
                Ok(tray) => {
                    tray.wake_with(app.waker());
                    tray.set_tooltip("FastPassword · Ctrl+Alt+P");
                    tray.set_menu(
                        &TrayMenu::new()
                            .item(TrayItem::new("open", "显示主界面"))
                            .item(TrayItem::new("lock", "锁定"))
                            .separator()
                            .item(TrayItem::new("quit", "退出")),
                    );
                    self.tray = Some(tray);
                    settings::log("托盘图标已创建");
                }
                Err(e) => {
                    settings::log(&format!("托盘创建失败: {e}"));
                }
            }
        }

        // 托盘事件
        if let Some(tray) = &self.tray {
            tray.wake_with(app.waker());
        }
        let tray_events: Vec<TrayEvent> = self.tray.iter().flat_map(Tray::events).collect();
        for ev in tray_events {
            match ev {
                TrayEvent::Clicked => self.show_from_tray(app),
                TrayEvent::Menu(id) if id == "open" => self.show_from_tray(app),
                TrayEvent::Menu(id) if id == "lock" => {
                    self.lock_now();
                    self.show_from_tray(app);
                }
                TrayEvent::Menu(id) if id == "quit" => {
                    self.exit_app(app);
                    return;
                }
                other => settings::log(&format!("托盘事件: {other:?}")),
            }
        }
        if self.exiting {
            return;
        }

        // 全局热键
        if let Some(sc) = &self.shortcuts {
            sc.wake_with(app.waker());
        }
        let key_events: Vec<ShortcutEvent> = self
            .shortcuts
            .iter()
            .flat_map(GlobalShortcuts::events)
            .collect();
        for ev in key_events {
            match ev {
                ShortcutEvent::Pressed(k) if Some(k) == self.toggle_key => {
                    if app.is_window_visible(Window::MAIN) {
                        self.armed = false;
                        self.begin_hide();
                        app.hide_window(Window::MAIN);
                    } else {
                        self.show_from_tray(app);
                    }
                }
                ShortcutEvent::Pressed(_) => {}
                ShortcutEvent::Rejected(k) => settings::log(&format!(
                    "热键被系统拒绝: {}",
                    k.to_text().unwrap_or_default()
                )),
                _ => {}
            }
        }

        // 单实例：第二次启动 → 唤出已有窗口
        if let Some(inst) = &self.instance {
            inst.wake_with(app.waker());
            let mut any = false;
            for _ in inst.activations() {
                any = true;
            }
            if any {
                self.show_from_tray(app);
            }
        }

        // 自动锁定：只在实际已不可见时计时。
        // 注意不能因为「这一帧 is_window_visible 还是 true」就清掉 hidden_since——
        // 刚发出的隐藏请求要等 update 返回后才生效。解除计时统一放在 show_from_tray。
        let visible = app.is_window_visible(Window::MAIN);
        self.window_visible = visible;
        if !visible
            && let Some(t) = self.hidden_since
            && self.settings.auto_lock_on_hide
            && self.vault.is_some()
        {
            let elapsed = t.elapsed();
            if elapsed >= AUTO_LOCK_DELAY {
                self.hidden_since = None;
                self.lock_now();
                return;
            }
            // 醒得早了点：按剩余时间再排一次唤醒，保证到点必锁
            self.schedule_wake(AUTO_LOCK_DELAY - elapsed + Duration::from_millis(30));
        }

        // 后台事件
        let events = self.worker.as_ref().map(Worker::drain).unwrap_or_default();
        for ev in events {
            self.handle_event(ev);
        }

        if let Some(notice) = self.pending_notice.take() {
            self.message(notice);
        }

        self.tick();
    }

    fn close_requested(&mut self, _window: Window) -> bool {
        if self.exiting {
            return true;
        }
        if self.settings.minimize_to_tray_on_close && self.tray.is_some() {
            self.pending_close_hide = true;
            return false;
        }
        // 没有托盘可回：直接退出，退出前清掉剪贴板里的待清除密码
        self.exiting = true;
        self.clear_pending_secret_now();
        settings::log("关闭窗口并退出");
        true
    }
}

impl Drop for FpApp {
    fn drop(&mut self) {
        self.clear_pending_secret_now();
    }
}

fn main() -> Result<(), cpui::Error> {
    use cpui_desktop::Acquired;

    let instance = match SingleInstance::acquire(APP_ID) {
        Ok(Acquired::Held(instance)) => Some(instance),
        // 已有实例在运行并拿到了这次启动：这边什么都不用做
        Ok(Acquired::Forwarded) => return Ok(()),
        Err(e) => {
            settings::log(&format!("单实例检测失败，继续启动: {e}"));
            None
        }
    };

    let loaded = settings::load_settings();
    let appearance = appearance_of(loaded.theme);
    let options = Options::new("FastPassword")
        .size(720, 600)
        .zoom(1.0)
        // 正文 15px：字号与控件高度一起放大（输入框 34px、小按钮 26px），
        // 依然跟随系统的文字缩放与浅色/深色主题。
        .themes(
            Theme::light().with_font_size(15.0),
            Theme::dark().with_font_size(15.0),
        )
        .app_id(APP_ID)
        .appearance(appearance)
        .centered();
    cpui::run(options, FpApp::new(loaded, instance))
}

#[cfg(test)]
mod tests {
    use super::password_card_text;

    #[test]
    fn pending_derivation_shows_length_placeholder_without_dash() {
        // 切换条目后密码暂未算好：直接占位圆点，不出现 "—"
        let placeholder = password_card_text("", false, 20, true);
        assert_eq!(placeholder, "•".repeat(20));
        // 算完后仍是同样的圆点，视觉宽度不变、不闪
        assert_eq!(password_card_text("a".repeat(20).as_str(), false, 20, true), placeholder);
    }

    #[test]
    fn reveal_clicked_during_pending_shows_plaintext_once_ready() {
        // 用户在后台算完前点了「显示」：占位仍是圆点，结果一到直接出明文
        assert_eq!(password_card_text("", true, 16, true), "•".repeat(16));
        assert_eq!(password_card_text("Ab3#xY9kLm2pQ7rs", true, 16, true), "Ab3#xY9kLm2pQ7rs");
    }

    #[test]
    fn unavailable_entry_never_shows_fake_placeholder_as_password() {
        assert_eq!(password_card_text("", false, 18, false), "—");
        assert_eq!(password_card_text("", true, 18, false), "—");
    }
}
