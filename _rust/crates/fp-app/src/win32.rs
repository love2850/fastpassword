//! 探针验证过的 Win32 胶水：剪贴板（含 Win+V 历史排除）与防截屏。
//! 不引入额外 crate，直接声明 FFI。

#![allow(non_snake_case, dead_code)]

use std::ffi::c_void;
use std::ptr;
use std::time::Duration;

pub type HWND = *mut c_void;
pub type HANDLE = *mut c_void;
pub type BOOL = i32;
pub type UINT = u32;
pub type DWORD = u32;
pub type LPCWSTR = *const u16;

pub const CF_UNICODETEXT: u32 = 13;
pub const GMEM_MOVEABLE: u32 = 0x0002;
pub const WDA_NONE: u32 = 0x0000_0000;
pub const WDA_MONITOR: u32 = 0x0000_0001;
pub const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

/// Windows 用来判断“是否允许进剪贴板历史 / 云同步 / 被剪贴板监视器处理”的注册格式名。
const EXCLUDE_FORMATS: [&str; 4] = [
    "CanIncludeInClipboardHistory",
    "CanUploadToCloudClipboard",
    "ExcludeClipboardContentFromMonitorProcessing",
    "ExcludeClipboardContentFromHistory",
];

/// 应用私有归属标记：每次复制写入一个随机/递增令牌，清除时校验标记仍在。
/// 这样即使别的程序恰好复制了**完全相同的字符串**，也不会被我们的倒计时误清。
const OWNER_TAG_FORMAT: &str = "FastPassword.SecretCopyTag";

#[link(name = "user32")]
unsafe extern "system" {
    fn OpenClipboard(hWndNewOwner: HWND) -> BOOL;
    fn EmptyClipboard() -> BOOL;
    fn CloseClipboard() -> BOOL;
    fn SetClipboardData(uFormat: UINT, hMem: HANDLE) -> HANDLE;
    fn GetClipboardData(uFormat: UINT) -> HANDLE;
    fn RegisterClipboardFormatW(lpszFormat: LPCWSTR) -> UINT;
    fn IsClipboardFormatAvailable(format: UINT) -> BOOL;
    fn SetWindowDisplayAffinity(hWnd: HWND, dwAffinity: DWORD) -> BOOL;
    fn GetWindowDisplayAffinity(hWnd: HWND, pdwAffinity: *mut DWORD) -> BOOL;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalAlloc(uFlags: UINT, dwBytes: usize) -> HANDLE;
    fn GlobalLock(hMem: HANDLE) -> *mut c_void;
    fn GlobalUnlock(hMem: HANDLE) -> BOOL;
    fn GlobalSize(hMem: HANDLE) -> usize;
    fn GlobalFree(hMem: HANDLE) -> HANDLE;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 打开剪贴板；别的程序可能正占用，重试约 0.5 秒。
fn open_with_retry() -> bool {
    for _ in 0..20 {
        if unsafe { OpenClipboard(ptr::null_mut()) } != 0 {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
}

struct ClipboardGuard;

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        unsafe { CloseClipboard() };
    }
}

fn put_bytes(format: u32, bytes: &[u8]) -> bool {
    unsafe {
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1));
        if h.is_null() {
            return false;
        }
        let p = GlobalLock(h);
        if p.is_null() {
            GlobalFree(h);
            return false;
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, bytes.len());
        GlobalUnlock(h);
        if SetClipboardData(format, h).is_null() {
            GlobalFree(h);
            return false;
        }
        true
    }
}

/// 把密码 / 备份密钥写成 CF_UNICODETEXT，并附带 4 个“排除”格式（不进 Win+V 历史、不上云）与归属标记。
///
/// 返回 `Ok(true)` 表示排除格式全部写入成功；`Ok(false)` 表示文本已写入但部分排除格式没写上，
/// 调用方必须显式提醒用户（不能再静默当成“已保护”）。
pub fn set_secret_text(text: &str, tag: u32) -> Result<bool, String> {
    if !open_with_retry() {
        return Err("剪贴板被其他程序占用".into());
    }
    let _guard = ClipboardGuard;
    if unsafe { EmptyClipboard() } == 0 {
        return Err("清空原剪贴板失败".into());
    }

    let units: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_ne_bytes()).collect();
    if !put_bytes(CF_UNICODETEXT, &bytes) {
        return Err("写入剪贴板失败".into());
    }

    let zero = 0u32.to_ne_bytes();
    let mut missing = Vec::new();
    for name in EXCLUDE_FORMATS {
        let fmt = unsafe { RegisterClipboardFormatW(wide(name).as_ptr()) };
        if fmt == 0 || !put_bytes(fmt, &zero) {
            missing.push(name);
        }
    }
    let tag_fmt = unsafe { RegisterClipboardFormatW(wide(OWNER_TAG_FORMAT).as_ptr()) };
    if tag_fmt == 0 || !put_bytes(tag_fmt, &tag.to_le_bytes()) {
        crate::settings::log("剪贴板归属标记写入失败");
    }

    if missing.is_empty() {
        Ok(true)
    } else {
        crate::settings::log(&format!("剪贴板排除格式未写全: {}", missing.join(",")));
        Ok(false)
    }
}

/// 在**同一次打开剪贴板**内校验文本与归属标记都没变，避免跨两次读取之间被替换（TOCTOU）。
pub fn clipboard_is_ours(text: &str, tag: u32) -> bool {
    if !open_with_retry() {
        return false;
    }
    let _guard = ClipboardGuard;
    unsafe {
        let tag_fmt = RegisterClipboardFormatW(wide(OWNER_TAG_FORMAT).as_ptr());
        if tag_fmt == 0 {
            return false;
        }
        let th = GetClipboardData(tag_fmt);
        if th.is_null() || GlobalSize(th) < 4 {
            return false;
        }
        let tp = GlobalLock(th) as *const u8;
        if tp.is_null() {
            return false;
        }
        let tag_bytes = std::slice::from_raw_parts(tp, 4);
        let tag_ok = tag_bytes == tag.to_le_bytes();
        GlobalUnlock(th);
        if !tag_ok {
            return false;
        }

        let h = GetClipboardData(CF_UNICODETEXT);
        if h.is_null() {
            return false;
        }
        let units = GlobalSize(h) / 2;
        let p = GlobalLock(h) as *const u16;
        if p.is_null() {
            return false;
        }
        let all = std::slice::from_raw_parts(p, units);
        let len = all.iter().position(|&c| c == 0).unwrap_or(units);
        let same = String::from_utf16_lossy(&all[..len]) == text;
        GlobalUnlock(h);
        same
    }
}

/// 清空剪贴板。
pub fn clear_clipboard() -> bool {
    if !open_with_retry() {
        return false;
    }
    let _guard = ClipboardGuard;
    unsafe { EmptyClipboard() != 0 }
}

/// 剪贴板上是否带着 4 个排除格式（诊断用）。
pub fn exclusion_formats_present() -> [(&'static str, bool); 4] {
    EXCLUDE_FORMATS.map(|name| {
        let fmt = unsafe { RegisterClipboardFormatW(wide(name).as_ptr()) };
        let present = fmt != 0 && unsafe { IsClipboardFormatAvailable(fmt) } != 0;
        (name, present)
    })
}

/// 防截屏：优先 WDA_EXCLUDEFROMCAPTURE；失败退回 WDA_MONITOR（截出来是黑块）；关掉则清 0。
pub fn set_capture_protection(hwnd: HWND, enabled: bool) -> Result<(), String> {
    if !enabled {
        let ok = unsafe { SetWindowDisplayAffinity(hwnd, WDA_NONE) };
        return if ok != 0 {
            Ok(())
        } else {
            Err("关闭防截屏失败".into())
        };
    }
    if unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) } != 0 {
        return Ok(());
    }
    if unsafe { SetWindowDisplayAffinity(hwnd, WDA_MONITOR) } != 0 {
        return Ok(());
    }
    let mut cur: DWORD = 0;
    unsafe { GetWindowDisplayAffinity(hwnd, &mut cur) };
    Err(format!("SetWindowDisplayAffinity 失败（当前 0x{cur:X}）"))
}
