//! System tray: a hidden window with a notification icon and a context menu.
//!
//! The tray owns the process lifetime. "打开设置" opens the local control page
//! in the default browser; "退出" ends the message loop so the caller can shut
//! the control host down and delete anything the engine created.

#![cfg(windows)]

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, ShellExecuteW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW,
    GetCursorPos, GetMessageW, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW,
    CreateIconFromResourceEx, DestroyIcon, GetSystemMetrics, HICON, LR_DEFAULTCOLOR, SM_CXSMICON,
    SM_CYSMICON,
    SetForegroundWindow,
    TrackPopupMenu, TranslateMessage, CreateWindowExW, IDI_APPLICATION, MF_STRING, MSG, TPM_RIGHTBUTTON,
    WM_APP, WM_COMMAND, WM_DESTROY, WM_NULL, WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPED,
};

const WM_TRAY: u32 = WM_APP + 1;
const ID_OPEN: usize = 1;
const ID_QUIT: usize = 2;

static URL: OnceLock<String> = OnceLock::new();
static TRAY_ICON: AtomicIsize = AtomicIsize::new(0);
const TRAY_ICO: &[u8] = include_bytes!("../../../assets/icons/smartvpn-tray.ico");
/// The tray window, so another thread can ask the loop to end (POST /api/quit).
static HWND_CELL: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

/// Ends the message loop from outside the UI thread. Closing the window the
/// same way the 退出 menu item does keeps one shutdown path.
pub fn request_close() {
    let h = HWND_CELL.load(std::sync::atomic::Ordering::Relaxed);
    if h != 0 {
        unsafe {
            PostMessageW(h as HWND, WM_DESTROY, 0, 0);
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn run(url: String, tip: String) {
    let _ = URL.set(url);
    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class = wide("SmartVPNTray");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinstance,
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);
        let title = wide("SmartVPN");
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null_mut(),
        );
        HWND_CELL.store(hwnd as isize, std::sync::atomic::Ordering::Relaxed);
        if hwnd.is_null() {
            eprintln!("tray: CreateWindowExW failed");
            return;
        }
        let added = add_icon(hwnd, &tip);
        eprintln!(
            "tray: icon added={} (err={})",
            added,
            windows_sys::Win32::Foundation::GetLastError()
        );

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        remove_icon(hwnd);
    }
}

unsafe fn add_icon(hwnd: HWND, tip: &str) -> bool {
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = tray_icon();
    let t = wide(tip);
    let n = t.len().min(128);
    nid.szTip[..n].copy_from_slice(&t[..n]);
    Shell_NotifyIconW(NIM_ADD, &nid) != 0
}

unsafe fn remove_icon(hwnd: HWND) {
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    let icon = TRAY_ICON.swap(0, Ordering::Relaxed) as HICON;
    if !icon.is_null() {
        DestroyIcon(icon);
    }
}

/// Load the smallest embedded ICO frame that matches the current DPI. Keeping
/// the bytes in the exe avoids depending on an external .ico next to it.
unsafe fn tray_icon() -> HICON {
    let cx = GetSystemMetrics(SM_CXSMICON);
    let cy = GetSystemMetrics(SM_CYSMICON);
    if TRAY_ICO.len() >= 6 {
        let count = u16::from_le_bytes([TRAY_ICO[4], TRAY_ICO[5]]) as usize;
        let mut best: Option<(i32, usize, u32, u32)> = None;
        for i in 0..count {
            let at = 6 + i * 16;
            if at + 16 > TRAY_ICO.len() {
                break;
            }
            let w = if TRAY_ICO[at] == 0 { 256 } else { TRAY_ICO[at] as i32 };
            let h = if TRAY_ICO[at + 1] == 0 { 256 } else { TRAY_ICO[at + 1] as i32 };
            let len = u32::from_le_bytes(TRAY_ICO[at + 8..at + 12].try_into().unwrap());
            let off = u32::from_le_bytes(TRAY_ICO[at + 12..at + 16].try_into().unwrap());
            if len == 0 || off as usize + len as usize > TRAY_ICO.len() {
                continue;
            }
            let score = (w - cx).abs() + (h - cy).abs();
            if best.map_or(true, |(best_score, _, _, _)| score < best_score) {
                best = Some((score, i, len, off));
            }
        }
        if let Some((_, _, len, off)) = best {
            let icon = CreateIconFromResourceEx(
                TRAY_ICO.as_ptr().add(off as usize),
                len,
                1,
                0x0003_0000,
                cx,
                cy,
                LR_DEFAULTCOLOR,
            );
            if !icon.is_null() {
                TRAY_ICON.store(icon as isize, Ordering::Relaxed);
                return icon;
            }
        }
    }
    LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
}

unsafe fn show_menu(hwnd: HWND) {
    let menu = CreatePopupMenu();
    let open = wide("打开设置");
    let quit = wide("退出");
    AppendMenuW(menu, MF_STRING, ID_OPEN, open.as_ptr());
    AppendMenuW(menu, MF_STRING, ID_QUIT, quit.as_ptr());

    let mut pt: POINT = std::mem::zeroed();
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    // Required so the menu closes when the user clicks elsewhere.
    let _ = TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, std::ptr::null());
    DestroyMenu(menu);
    // Without this the menu can stay on screen when the user clicks elsewhere.
    PostMessageW(hwnd, WM_NULL, 0, 0);
}

unsafe fn open_browser() {
    if let Some(url) = URL.get() {
        let op = wide("open");
        let target = wide(url);
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        );
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            if lparam as u32 == WM_RBUTTONUP {
                show_menu(hwnd);
            }
            0
        }
        WM_COMMAND => {
            match wparam {
                ID_OPEN => open_browser(),
                ID_QUIT => {
                    DestroyWindow(hwnd);
                    PostQuitMessage(0);
                }
                _ => {}
            }
            0
        }
        WM_DESTROY => {
            remove_icon(hwnd);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_tray_icon_loads() {
        unsafe {
            let icon = tray_icon();
            assert!(!icon.is_null(), "embedded ICO frame must create an HICON");
            TRAY_ICON.store(0, Ordering::Relaxed);
            DestroyIcon(icon);
        }
    }
}
