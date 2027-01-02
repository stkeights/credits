// SPDX-License-Identifier: AGPL-3.0-only
//! Native Win32 Desktop Application Container & System Tray ("Hidden Icons") host for
//! Credits Console (`CreateWindowExW` + ClearType double-buffered GDI + `Shell_NotifyIconW`).
//!
//! Zero third-party crates; links only built-in Win32 system libraries (`kernel32`, `user32`,
//! `gdi32`, `shell32`) and loads optional Windows 10/11 dark-titlebar / Per-Monitor-V2 DPI APIs
//! dynamically via `LoadLibraryW`/`GetProcAddress`.

#![deny(unsafe_op_in_unsafe_fn)]

use std::cell::RefCell;
use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use crate::desktop::icon::render_credits_icon_bgra;
use crate::desktop::{FrameCell, MouseButton, TrayCommand, TrayStatus, truncate_utf16_units};
use crate::{
    Event, EventRing, Key, MIN_COLS, MIN_ROWS, ShutdownSignal, clamp_terminal_size,
    push_coalesced_resize, record_shutdown_signal, shutdown_requested, wipe_option_u16,
};

// ── Win32 Constants ────────────────────────────────────────────────────────────────────────────

const WINDOW_CLASS_NAME: &str = "XcrCreditsConsoleWindowV1";

const CS_VREDRAW: u32 = 0x0001;
const CS_HREDRAW: u32 = 0x0002;
const CS_OWNDC: u32 = 0x0020;

const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_EX_APPWINDOW: u32 = 0x0004_0000;

const SW_HIDE: i32 = 0;
const SW_SHOWNORMAL: i32 = 1;
const SW_SHOW: i32 = 5;
const SW_RESTORE: i32 = 9;

const WM_NULL: u32 = 0x0000;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_ENDSESSION: u32 = 0x0016;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_DPICHANGED: u32 = 0x02E0;
const WM_KEYDOWN: u32 = 0x0100;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_CHAR: u32 = 0x0102;
const WM_CONTEXTMENU: u32 = 0x007B;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MOUSEWHEEL: u32 = 0x020A;

const WM_APP: u32 = 0x8000;
const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_ACTIVATE: u32 = WM_APP + 2;

const GWLP_USERDATA: i32 = -21;
const GWL_STYLE: i32 = -16;
const GWL_EXSTYLE: i32 = -20;

const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;
const WM_SETICON: u32 = 0x0080;

const IDC_ARROW: usize = 32512;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SPI_GETWORKAREA: u32 = 0x0030;

const PM_REMOVE: u32 = 0x0001;
const QS_ALLINPUT: u32 = 0x04FF;

const LOGPIXELSY: i32 = 90;
const FW_NORMAL: i32 = 400;
const FW_BOLD: i32 = 700;
const DEFAULT_CHARSET: u32 = 1;
const OUT_TT_PRECIS: u32 = 4;
const CLIP_DEFAULT_PRECIS: u32 = 0;
const CLEARTYPE_QUALITY: u32 = 5;
const FIXED_PITCH: u32 = 1;
const FF_MODERN: u32 = 3 << 4;

const TRANSPARENT: i32 = 1;
const ETO_OPAQUE: u32 = 0x0002;
const SRCCOPY: u32 = 0x00CC_0020;
const DIB_RGB_COLORS: u32 = 0;
const BI_RGB: u32 = 0;

// Shell_NotifyIconW constants
const TRAY_ICON_ID: u32 = 1;
const NIM_ADD: u32 = 0x0000_0000;
const NIM_MODIFY: u32 = 0x0000_0001;
const NIM_DELETE: u32 = 0x0000_0002;

const NIF_MESSAGE: u32 = 0x0000_0001;
const NIF_ICON: u32 = 0x0000_0002;
const NIF_TIP: u32 = 0x0000_0004;
const NIF_INFO: u32 = 0x0000_0010;

const NIIF_INFO: u32 = 0x0000_0001;
const NIIF_NOSOUND: u32 = 0x0000_0010;

// Popup menu constants
const MF_STRING: u32 = 0x0000_0000;
const MF_GRAYED: u32 = 0x0000_0001;
const MF_DISABLED: u32 = 0x0000_0002;
const MF_SEPARATOR: u32 = 0x0000_0800;
const TPM_RIGHTBUTTON: u32 = 0x0002;
const TPM_BOTTOMALIGN: u32 = 0x0020;
const TPM_NONOTIFY: u32 = 0x0080;
const TPM_RETURNCMD: u32 = 0x0100;

const IDM_OPEN: usize = 1001;
const IDM_STATUS: usize = 1002;
const IDM_TOGGLE_MINER: usize = 1003;
const IDM_QUIT: usize = 1004;

// Virtual key codes
const VK_BACK: u16 = 0x08;
const VK_TAB: u16 = 0x09;
const VK_RETURN: u16 = 0x0D;
const VK_CONTROL: i32 = 0x11;
const VK_MENU: i32 = 0x12;
const VK_ESCAPE: u16 = 0x1B;
const VK_PRIOR: u16 = 0x21;
const VK_NEXT: u16 = 0x22;
const VK_END: u16 = 0x23;
const VK_HOME: u16 = 0x24;
const VK_LEFT: u16 = 0x25;
const VK_UP: u16 = 0x26;
const VK_RIGHT: u16 = 0x27;
const VK_DOWN: u16 = 0x28;
const VK_DELETE: u16 = 0x2E;

// ── Win32 Structs ──────────────────────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MinMaxInfo {
    pt_reserved: Point,
    pt_max_size: Point,
    pt_max_position: Point,
    pt_min_track_size: Point,
    pt_max_track_size: Point,
}

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: WndProc,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: isize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Msg {
    hwnd: isize,
    message: u32,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt: Point,
}

#[repr(C)]
struct PaintStruct {
    hdc: isize,
    f_erase: i32,
    rc_paint: Rect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TextMetricW {
    tm_height: i32,
    tm_ascent: i32,
    tm_descent: i32,
    tm_internal_leading: i32,
    tm_external_leading: i32,
    tm_ave_char_width: i32,
    tm_max_char_width: i32,
    tm_weight: i32,
    tm_overhang: i32,
    tm_digitized_aspect_x: i32,
    tm_digitized_aspect_y: i32,
    tm_first_char: u16,
    tm_last_char: u16,
    tm_default_char: u16,
    tm_break_char: u16,
    tm_italic: u8,
    tm_underlined: u8,
    tm_struck_out: u8,
    tm_pitch_and_family: u8,
    tm_char_set: u8,
}

impl Default for TextMetricW {
    fn default() -> Self {
        Self {
            tm_height: 16,
            tm_ascent: 13,
            tm_descent: 3,
            tm_internal_leading: 0,
            tm_external_leading: 0,
            tm_ave_char_width: 8,
            tm_max_char_width: 8,
            tm_weight: FW_NORMAL,
            tm_overhang: 0,
            tm_digitized_aspect_x: 96,
            tm_digitized_aspect_y: 96,
            tm_first_char: 0,
            tm_last_char: 0,
            tm_default_char: 0,
            tm_break_char: 0,
            tm_italic: 0,
            tm_underlined: 0,
            tm_struck_out: 0,
            tm_pitch_and_family: 0,
            tm_char_set: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BitmapInfoHeader {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BitmapInfo {
    bmi_header: BitmapInfoHeader,
    bmi_colors: [u32; 1],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IconInfo {
    f_icon: i32,
    x_hotspot: u32,
    y_hotspot: u32,
    hbm_mask: isize,
    hbm_color: isize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct NotifyIconDataW {
    cb_size: u32,
    h_wnd: isize,
    u_id: u32,
    u_flags: u32,
    u_callback_message: u32,
    h_icon: isize,
    sz_tip: [u16; 128],
    dw_state: u32,
    dw_state_mask: u32,
    sz_info: [u16; 256],
    u_timeout_or_version: u32,
    sz_info_title: [u16; 64],
    dw_info_flags: u32,
    guid_item: Guid,
    h_balloon_icon: isize,
}

impl Default for NotifyIconDataW {
    fn default() -> Self {
        Self {
            cb_size: core::mem::size_of::<Self>() as u32,
            h_wnd: 0,
            u_id: TRAY_ICON_ID,
            u_flags: 0,
            u_callback_message: 0,
            h_icon: 0,
            sz_tip: [0; 128],
            dw_state: 0,
            dw_state_mask: 0,
            sz_info: [0; 256],
            u_timeout_or_version: 0,
            sz_info_title: [0; 64],
            dw_info_flags: 0,
            guid_item: Guid::default(),
            h_balloon_icon: 0,
        }
    }
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<NotifyIconDataW>() == 976);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(core::mem::size_of::<NotifyIconDataW>() == 956);

type WndProc = unsafe extern "system" fn(isize, u32, usize, isize) -> isize;
type DwmSetWindowAttributeFn =
    unsafe extern "system" fn(isize, u32, *const c_void, u32) -> i32;
type SetProcessDpiAwarenessContextFn = unsafe extern "system" fn(isize) -> i32;
type GetDpiForWindowFn = unsafe extern "system" fn(isize) -> u32;

// ── Win32 FFI Declarations ─────────────────────────────────────────────────────────────────────

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
    fn LoadLibraryW(lpLibFileName: *const u16) -> isize;
    fn FreeLibrary(hLibModule: isize) -> i32;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const c_void;
    fn GetConsoleProcessList(lpdwProcessList: *mut u32, dwProcessCount: u32) -> u32;
    fn FreeConsole() -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn UnregisterClassW(lpClassName: *const u16, hInstance: isize) -> i32;
    fn CreateWindowExW(
        dwExStyle: u32,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: u32,
        x: i32,
        y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: isize,
        hMenu: isize,
        hInstance: isize,
        lpParam: *mut c_void,
    ) -> isize;
    fn DestroyWindow(hWnd: isize) -> i32;
    fn DefWindowProcW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn UpdateWindow(hWnd: isize) -> i32;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn AllowSetForegroundWindow(dwProcessId: u32) -> i32;
    fn IsIconic(hWnd: isize) -> i32;
    fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> isize;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn GetDesktopWindow() -> isize;
    fn PostMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn SendMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
    fn PeekMessageW(
        lpMsg: *mut Msg,
        hWnd: isize,
        wMsgFilterMin: u32,
        wMsgFilterMax: u32,
        wRemoveMsg: u32,
    ) -> i32;
    fn TranslateMessage(lpMsg: *const Msg) -> i32;
    fn DispatchMessageW(lpMsg: *const Msg) -> isize;
    fn MsgWaitForMultipleObjects(
        nCount: u32,
        pHandles: *const isize,
        fWaitAll: i32,
        dwMilliseconds: u32,
        dwWakeMask: u32,
    ) -> u32;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn GetClientRect(hWnd: isize, lpRect: *mut Rect) -> i32;
    fn AdjustWindowRectEx(lpRect: *mut Rect, dwStyle: u32, bMenu: i32, dwExStyle: u32) -> i32;
    fn GetSystemMetrics(nIndex: i32) -> i32;
    fn SystemParametersInfoW(
        uiAction: u32,
        uiParam: u32,
        pvParam: *mut c_void,
        fWinIni: u32,
    ) -> i32;
    fn LoadCursorW(hInstance: isize, lpCursorName: *const u16) -> isize;
    fn GetDC(hWnd: isize) -> isize;
    fn ReleaseDC(hWnd: isize, hDC: isize) -> i32;
    fn BeginPaint(hWnd: isize, lpPaint: *mut PaintStruct) -> isize;
    fn EndPaint(hWnd: isize, lpPaint: *const PaintStruct) -> i32;
    fn FillRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn GetKeyState(nVirtKey: i32) -> i16;
    fn GetCursorPos(lpPoint: *mut Point) -> i32;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(hMenu: isize, uFlags: u32, uIDNewItem: usize, lpNewItem: *const u16) -> i32;
    fn SetMenuDefaultItem(hMenu: isize, uItem: u32, fByPos: u32) -> i32;
    fn TrackPopupMenuEx(
        hMenu: isize,
        uFlags: u32,
        x: i32,
        y: i32,
        hwnd: isize,
        lptpm: *const c_void,
    ) -> i32;
    fn DestroyMenu(hMenu: isize) -> i32;
    fn CreateIconIndirect(piconinfo: *const IconInfo) -> isize;
    fn DestroyIcon(hIcon: isize) -> i32;
    fn RegisterWindowMessageW(lpString: *const u16) -> u32;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
    fn CreateBitmap(
        nWidth: i32,
        nHeight: i32,
        nPlanes: u32,
        nBitCount: u32,
        lpBits: *const c_void,
    ) -> isize;
    fn CreateDIBSection(
        hdc: isize,
        lpbmi: *const BitmapInfo,
        usage: u32,
        ppvBits: *mut *mut c_void,
        hSection: isize,
        offset: u32,
    ) -> isize;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn BitBlt(
        hdc: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdcSrc: isize,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> i32;
    fn CreateSolidBrush(color: u32) -> isize;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn SetBkColor(hdc: isize, color: u32) -> u32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn ExtTextOutW(
        hdc: isize,
        x: i32,
        y: i32,
        options: u32,
        lprect: *const Rect,
        lpString: *const u16,
        c: u32,
        lpDx: *const i32,
    ) -> i32;
    fn CreateFontW(
        cHeight: i32,
        cWidth: i32,
        cEscapement: i32,
        cOrientation: i32,
        cWeight: i32,
        bItalic: u32,
        bUnderline: u32,
        bStrikeOut: u32,
        iCharSet: u32,
        iOutPrecision: u32,
        iClipPrecision: u32,
        iQuality: u32,
        iPitchAndFamily: u32,
        pszFaceName: *const u16,
    ) -> isize;
    fn GetTextMetricsW(hdc: isize, lptm: *mut TextMetricW) -> i32;
    fn GetDeviceCaps(hdc: isize, index: i32) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn Shell_NotifyIconW(dwMessage: u32, lpData: *const NotifyIconDataW) -> i32;
}

// ── Helper Utilities ───────────────────────────────────────────────────────────────────────────

#[inline]
const fn rgb_colorref(rgb: [u8; 3]) -> u32 {
    (rgb[0] as u32) | ((rgb[1] as u32) << 8) | ((rgb[2] as u32) << 16)
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut out: Vec<u16> = s.encode_utf16().collect();
    out.push(0);
    out
}

fn write_wide_fixed<const N: usize>(dst: &mut [u16; N], text: &str) {
    dst.fill(0);
    if N <= 1 {
        return;
    }
    let clean = truncate_utf16_units(text, N - 1);
    for (slot, unit) in dst.iter_mut().zip(clean.encode_utf16()) {
        *slot = unit;
    }
}

/// Returns `true` when Windows provides an interactive desktop window station.
pub(crate) fn desktop_display_available() -> bool {
    // SAFETY: `GetDesktopWindow` is a read-only Win32 query returning 0 in non-GUI sessions.
    unsafe { GetDesktopWindow() != 0 }
}

/// Returns `true` if this process owns a standalone temporary console (count `<= 1`, e.g.,
/// launched via Explorer double-click or Start Menu shortcut) rather than inheriting a parent
/// interactive shell (`PowerShell` / `cmd.exe` / Windows Terminal, count `>= 2`).
pub(crate) fn launched_without_parent_terminal() -> bool {
    let mut pids = [0u32; 4];
    // SAFETY: `pids` is a valid 4-element mutable buffer.
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    count <= 1
}

/// Activates an already-running Credits Console desktop window (even if hidden in the system tray).
pub(crate) fn try_activate_existing() -> bool {
    let class_w = to_wide_nul(WINDOW_CLASS_NAME);
    // SAFETY: `class_w` is NUL-terminated UTF-16; `FindWindowW` locates top-level windows even
    // when hidden (`SW_HIDE`).
    let hwnd = unsafe { FindWindowW(class_w.as_ptr(), null()) };
    if hwnd == 0 {
        return false;
    }
    let mut pid: u32 = 0;
    // SAFETY: `hwnd` is a valid window handle returned by `FindWindowW`.
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, &raw mut pid);
        if pid != 0 {
            let _ = AllowSetForegroundWindow(pid);
        }
        PostMessageW(hwnd, WM_APP_ACTIVATE, 0, 0) != 0
    }
}

fn enable_dpi_awareness() {
    let user32_w = to_wide_nul("user32.dll");
    // SAFETY: Dynamically queries optional Windows 10 1703+ Per-Monitor-V2 DPI awareness API.
    unsafe {
        let hmod = GetModuleHandleW(user32_w.as_ptr());
        if hmod == 0 {
            return;
        }
        let proc = GetProcAddress(hmod, c"SetProcessDpiAwarenessContext".as_ptr().cast::<u8>());
        if !proc.is_null() {
            let f: SetProcessDpiAwarenessContextFn = core::mem::transmute(proc);
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
            let _ = f(-4isize);
        }
    }
}

fn query_window_dpi(hwnd: isize) -> u32 {
    let user32_w = to_wide_nul("user32.dll");
    // SAFETY: Dynamically queries `GetDpiForWindow` (Win10 1607+), falling back to GDI `LOGPIXELSY`.
    unsafe {
        let hmod = GetModuleHandleW(user32_w.as_ptr());
        if hmod != 0 {
            let proc = GetProcAddress(hmod, c"GetDpiForWindow".as_ptr().cast::<u8>());
            if !proc.is_null() {
                let f: GetDpiForWindowFn = core::mem::transmute(proc);
                let dpi = f(hwnd);
                if (72..=480).contains(&dpi) {
                    return dpi;
                }
            }
        }
        let hdc = GetDC(hwnd);
        let dpi = if hdc != 0 {
            let d = GetDeviceCaps(hdc, LOGPIXELSY);
            let _ = ReleaseDC(hwnd, hdc);
            d
        } else {
            96
        };
        if (72..=480).contains(&dpi) {
            dpi as u32
        } else {
            96
        }
    }
}

fn enable_dark_title_bar(hwnd: isize) {
    let dwm_w = to_wide_nul("dwmapi.dll");
    // SAFETY: Dynamically loads `dwmapi.dll` and invokes `DwmSetWindowAttribute` with a stack
    // `BOOL` (`i32`) of size 4 bytes; frees module immediately afterward.
    unsafe {
        let hmod = LoadLibraryW(dwm_w.as_ptr());
        if hmod == 0 {
            return;
        }
        let proc = GetProcAddress(hmod, c"DwmSetWindowAttribute".as_ptr().cast::<u8>());
        if !proc.is_null() {
            let f: DwmSetWindowAttributeFn = core::mem::transmute(proc);
            let enabled: i32 = 1;
            // DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win10 20H1+/Win11), fallback 19 (Win10 1903).
            let hr = f(hwnd, 20, (&raw const enabled).cast::<c_void>(), 4);
            if hr != 0 {
                let _ = f(hwnd, 19, (&raw const enabled).cast::<c_void>(), 4);
            }
        }
        let _ = FreeLibrary(hmod);
    }
}

/// Creates a Win32 `HICON` from programmatic BGRA pixels rendered by `icon::render_credits_icon_bgra`.
fn create_credits_hicon(size: u32, mining: bool) -> isize {
    let bgra = render_credits_icon_bgra(size, mining);
    let n = size as i32;
    let bmi = BitmapInfo {
        bmi_header: BitmapInfoHeader {
            bi_size: core::mem::size_of::<BitmapInfoHeader>() as u32,
            bi_width: n,
            bi_height: -n, // top-down DIB
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: BI_RGB,
            bi_size_image: (bgra.len()) as u32,
            ..BitmapInfoHeader::default()
        },
        bmi_colors: [0],
    };
    // SAFETY: Allocates a 32-bit DIB section, copies exact `bgra.len()` bytes into `bits`, creates
    // a matching monochrome mask bitmap, builds an `HICON`, and deletes both temporary bitmaps.
    unsafe {
        let hdc = GetDC(0);
        let mut bits: *mut c_void = null_mut();
        let hbm_color = CreateDIBSection(
            hdc,
            &raw const bmi,
            DIB_RGB_COLORS,
            &raw mut bits,
            0,
            0,
        );
        if hdc != 0 {
            let _ = ReleaseDC(0, hdc);
        }
        if hbm_color == 0 || bits.is_null() {
            if hbm_color != 0 {
                let _ = DeleteObject(hbm_color);
            }
            return 0;
        }
        core::ptr::copy_nonoverlapping(bgra.as_ptr(), bits.cast::<u8>(), bgra.len());
        let hbm_mask = CreateBitmap(n, n, 1, 1, null());
        let info = IconInfo {
            f_icon: 1,
            x_hotspot: 0,
            y_hotspot: 0,
            hbm_mask,
            hbm_color,
        };
        let hicon = CreateIconIndirect(&raw const info);
        if hbm_mask != 0 {
            let _ = DeleteObject(hbm_mask);
        }
        let _ = DeleteObject(hbm_color);
        hicon
    }
}

fn create_mono_font_pair(dpi: u32) -> (isize, isize, i32, i32) {
    // Target crisp 10.5pt monospace scaled cleanly by window DPI.
    let height = -(((11 * dpi as i32) + 36) / 72).max(13);
    let families = ["Cascadia Mono", "Consolas", "Lucida Console", "Courier New"];
    let mut font_normal = 0isize;
    let mut font_bold = 0isize;
    for family in families {
        let wide = to_wide_nul(family);
        // SAFETY: `wide` is NUL-terminated UTF-16; `CreateFontW` returns 0 on failure.
        let h = unsafe {
            CreateFontW(
                height,
                0,
                0,
                0,
                FW_NORMAL,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_TT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                FIXED_PITCH | FF_MODERN,
                wide.as_ptr(),
            )
        };
        if h != 0 {
            // SAFETY: Matching bold weight for the selected monospace face.
            let hb = unsafe {
                CreateFontW(
                    height,
                    0,
                    0,
                    0,
                    FW_BOLD,
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET,
                    OUT_TT_PRECIS,
                    CLIP_DEFAULT_PRECIS,
                    CLEARTYPE_QUALITY,
                    FIXED_PITCH | FF_MODERN,
                    wide.as_ptr(),
                )
            };
            font_normal = h;
            font_bold = if hb != 0 { hb } else { h };
            break;
        }
    }

    let mut cell_w = 9i32;
    let mut cell_h = 18i32;
    // SAFETY: Measures exact font cell metrics in a temporary screen DC.
    unsafe {
        let hdc = GetDC(0);
        if hdc != 0 {
            let prev = if font_normal != 0 {
                SelectObject(hdc, font_normal)
            } else {
                0
            };
            let mut tm = TextMetricW::default();
            if GetTextMetricsW(hdc, &raw mut tm) != 0 {
                cell_w = tm.tm_ave_char_width.max(6);
                cell_h = (tm.tm_height + tm.tm_external_leading).max(12);
            }
            if prev != 0 {
                let _ = SelectObject(hdc, prev);
            }
            let _ = ReleaseDC(0, hdc);
        }
    }
    (font_normal, font_bold, cell_w, cell_h)
}

// ── Shared Window State (owned on main UI thread via Box<RefCell<WindowState>>) ────────────────

struct WindowState {
    hwnd: isize,
    cols: usize,
    rows: usize,
    cell_w: i32,
    cell_h: i32,
    client_w: i32,
    client_h: i32,
    visible: bool,
    taskbar_created_msg: u32,
    tray_registered: bool,
    tray_status: TrayStatus,
    icon_idle_sm: isize,
    icon_mining_sm: isize,
    icon_idle_lg: isize,
    icon_mining_lg: isize,
    font_normal: isize,
    font_bold: isize,
    mem_dc: isize,
    mem_bmp: isize,
    mem_bmp_w: i32,
    mem_bmp_h: i32,
    prev_cells: Vec<FrameCell>,
    prev_cols: usize,
    prev_rows: usize,
    prev_cursor: Option<(usize, usize)>,
    force_full_redraw: bool,
    high_surrogate: Option<u16>,
    suppress_next_char: bool,
    events: EventRing,
}

impl WindowState {
    fn active_tray_icon(&self) -> isize {
        if self.tray_status.miner_running {
            if self.icon_mining_sm != 0 {
                self.icon_mining_sm
            } else {
                self.icon_idle_sm
            }
        } else {
            self.icon_idle_sm
        }
    }

    fn active_window_big_icon(&self) -> isize {
        if self.tray_status.miner_running {
            if self.icon_mining_lg != 0 {
                self.icon_mining_lg
            } else {
                self.icon_idle_lg
            }
        } else {
            self.icon_idle_lg
        }
    }

    fn register_or_update_tray(&mut self, add: bool) {
        if self.hwnd == 0 {
            return;
        }
        let mut nid = NotifyIconDataW {
            h_wnd: self.hwnd,
            u_id: TRAY_ICON_ID,
            u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            u_callback_message: WM_APP_TRAY,
            h_icon: self.active_tray_icon(),
            ..NotifyIconDataW::default()
        };
        let tip = self.tray_status.tooltip_text();
        write_wide_fixed(&mut nid.sz_tip, &tip);
        let msg = if add || !self.tray_registered {
            NIM_ADD
        } else {
            NIM_MODIFY
        };
        // SAFETY: `nid` is properly initialized with exact `cb_size` and valid `hwnd`/`h_icon`.
        let ok = unsafe { Shell_NotifyIconW(msg, &raw const nid) != 0 };
        if ok {
            self.tray_registered = true;
        } else if msg == NIM_MODIFY {
            // Re-add if shell dropped the icon.
            // SAFETY: Fallback `NIM_ADD` with identical valid struct.
            if unsafe { Shell_NotifyIconW(NIM_ADD, &raw const nid) != 0 } {
                self.tray_registered = true;
            }
        }
    }

    fn show_balloon(&mut self, title: &str, body: &str) {
        if self.hwnd == 0 || !self.tray_registered {
            return;
        }
        let mut nid = NotifyIconDataW {
            h_wnd: self.hwnd,
            u_id: TRAY_ICON_ID,
            u_flags: NIF_INFO | NIF_ICON | NIF_TIP,
            h_icon: self.active_tray_icon(),
            dw_info_flags: NIIF_INFO | NIIF_NOSOUND,
            ..NotifyIconDataW::default()
        };
        write_wide_fixed(&mut nid.sz_tip, &self.tray_status.tooltip_text());
        write_wide_fixed(&mut nid.sz_info_title, title);
        write_wide_fixed(&mut nid.sz_info, body);
        // SAFETY: `nid` has valid `cb_size`, NUL-terminated UTF-16 buffers, and registered tray ID.
        let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &raw const nid) };
    }

    fn show_tray_context_menu(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        // SAFETY: Standard Win32 popup menu lifecycle; every menu string is NUL-terminated UTF-16
        // and the menu is always destroyed before returning.
        unsafe {
            let menu = CreatePopupMenu();
            if menu == 0 {
                return;
            }
            let open_w = to_wide_nul("Open Credits Console");
            let status_w = to_wide_nul(&self.tray_status.menu_status_label());
            let toggle_w = to_wide_nul(self.tray_status.menu_toggle_label());
            let quit_w = to_wide_nul("Quit (Stop Miner && Exit)");

            let _ = AppendMenuW(menu, MF_STRING, IDM_OPEN, open_w.as_ptr());
            let _ = SetMenuDefaultItem(menu, IDM_OPEN as u32, 0);
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, null());
            let _ = AppendMenuW(
                menu,
                MF_STRING | MF_GRAYED | MF_DISABLED,
                IDM_STATUS,
                status_w.as_ptr(),
            );
            let _ = AppendMenuW(menu, MF_STRING, IDM_TOGGLE_MINER, toggle_w.as_ptr());
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, null());
            let _ = AppendMenuW(menu, MF_STRING, IDM_QUIT, quit_w.as_ptr());

            let mut pt = Point::default();
            let _ = GetCursorPos(&raw mut pt);
            let _ = SetForegroundWindow(self.hwnd);
            let cmd = TrackPopupMenuEx(
                menu,
                TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_NONOTIFY | TPM_RETURNCMD,
                pt.x,
                pt.y,
                self.hwnd,
                null(),
            );
            let _ = PostMessageW(self.hwnd, WM_NULL, 0, 0);
            let _ = DestroyMenu(menu);

            match cmd as usize {
                IDM_OPEN => {
                    self.restore_window_from_tray();
                    let _ = self
                        .events
                        .push_back(Event::TrayCommand(TrayCommand::ShowWindow));
                }
                IDM_TOGGLE_MINER => {
                    let _ = self
                        .events
                        .push_back(Event::TrayCommand(TrayCommand::ToggleMiner));
                }
                IDM_QUIT => {
                    let _ = self
                        .events
                        .push_back(Event::TrayCommand(TrayCommand::QuitAndStopMiner));
                }
                _ => {}
            }
        }
    }

    fn hide_window_to_tray(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        // SAFETY: Hides top-level window without destroying it.
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_HIDE);
        }
        if self.visible {
            self.visible = false;
            let _ = self.events.push_back(Event::WindowHidden);
        }
    }

    fn restore_window_from_tray(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        // SAFETY: Restores and focuses the Credits Console window cleanly.
        unsafe {
            let cmd = if IsIconic(self.hwnd) != 0 {
                SW_RESTORE
            } else {
                SW_SHOW
            };
            let _ = ShowWindow(self.hwnd, cmd);
            let _ = SetForegroundWindow(self.hwnd);
            let _ = UpdateWindow(self.hwnd);
        }
        self.force_full_redraw = true;
        if !self.visible {
            self.visible = true;
            let _ = self.events.push_back(Event::WindowShown);
        }
    }

    fn ensure_backbuffer(&mut self, hdc_screen: isize) -> bool {
        let w = self.client_w.max(1);
        let h = self.client_h.max(1);
        if self.mem_dc != 0 && self.mem_bmp != 0 && self.mem_bmp_w == w && self.mem_bmp_h == h {
            return true;
        }
        // SAFETY: Allocates/resizes the offscreen double-buffer compatible DC and bitmap,
        // filling it with midnight `#0B0F19` and freeing the previous bitmap cleanly.
        unsafe {
            if self.mem_dc == 0 {
                self.mem_dc = CreateCompatibleDC(hdc_screen);
                if self.mem_dc == 0 {
                    return false;
                }
            }
            let new_bmp = CreateCompatibleBitmap(hdc_screen, w, h);
            if new_bmp == 0 {
                return false;
            }
            let old = SelectObject(self.mem_dc, new_bmp);
            if self.mem_bmp != 0 && old != 0 {
                let _ = DeleteObject(self.mem_bmp);
            }
            self.mem_bmp = new_bmp;
            self.mem_bmp_w = w;
            self.mem_bmp_h = h;
            let brush = CreateSolidBrush(rgb_colorref([11, 15, 25]));
            let rc = Rect {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };
            let _ = FillRect(self.mem_dc, &raw const rc, brush);
            let _ = DeleteObject(brush);
            self.force_full_redraw = true;
            true
        }
    }

    fn update_grid_from_client_rect(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        let mut rc = Rect::default();
        // SAFETY: Queries client pixel rectangle of our valid window handle.
        unsafe {
            let _ = GetClientRect(self.hwnd, &raw mut rc);
        }
        self.client_w = (rc.right - rc.left).max(1);
        self.client_h = (rc.bottom - rc.top).max(1);
        let cw = self.cell_w.max(1);
        let ch = self.cell_h.max(1);
        let raw_cols = (self.client_w / cw).max(1) as usize;
        let raw_rows = (self.client_h / ch).max(1) as usize;
        let (new_cols, new_rows) = clamp_terminal_size(raw_cols, raw_rows);
        if new_cols != self.cols || new_rows != self.rows {
            self.cols = new_cols;
            self.rows = new_rows;
            self.force_full_redraw = true;
            push_coalesced_resize(&mut self.events, new_cols, new_rows);
        }
    }

    fn rebuild_fonts_for_dpi(&mut self, dpi: u32) {
        let (n, b, cw, ch) = create_mono_font_pair(dpi);
        // SAFETY: Frees old GDI font handles after replacing them.
        unsafe {
            if self.font_bold != 0 && self.font_bold != self.font_normal {
                let _ = DeleteObject(self.font_bold);
            }
            if self.font_normal != 0 {
                let _ = DeleteObject(self.font_normal);
            }
        }
        self.font_normal = n;
        self.font_bold = b;
        self.cell_w = cw;
        self.cell_h = ch;
        self.force_full_redraw = true;
    }

    fn wipe_buffers(&mut self) {
        xcr_secrets::zeroize_slice(&mut self.prev_cells);
        self.prev_cells.clear();
        self.prev_cols = 0;
        self.prev_rows = 0;
        self.prev_cursor = None;
        self.force_full_redraw = true;
        self.events.wipe();
        wipe_option_u16(&mut self.high_surrogate);

        if self.mem_dc != 0 && self.mem_bmp_w > 0 && self.mem_bmp_h > 0 {
            // SAFETY: Overwrites offscreen backbuffer pixels with solid midnight `#0B0F19`.
            unsafe {
                let brush = CreateSolidBrush(rgb_colorref([11, 15, 25]));
                let rc = Rect {
                    left: 0,
                    top: 0,
                    right: self.mem_bmp_w,
                    bottom: self.mem_bmp_h,
                };
                let _ = FillRect(self.mem_dc, &raw const rc, brush);
                let _ = DeleteObject(brush);
            }
        }
    }
}

/// Draws pixel-exact GDI rectangles for box-drawing borders, fractional gauge blocks, and
/// sparkline bars so cards and gauges are seamless across all Windows font metrics.
/// Returns `true` if `ch` was drawn geometrically.
unsafe fn draw_structural_cell_gdi(
    hdc: isize,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    ch: char,
    fg_rgb: [u8; 3],
) -> bool {
    let mid_x = x + w / 2;
    let mid_y = y + h / 2;
    let lw = (w / 7).max(1);
    let lh = (h / 12).max(1);

    let fill = |left: i32, top: i32, right: i32, bottom: i32, brush: isize| {
        if right > left && bottom > top {
            let rc = Rect {
                left,
                top,
                right,
                bottom,
            };
            // SAFETY: `hdc` and `brush` are valid GDI handles for the current paint call.
            unsafe {
                let _ = FillRect(hdc, &raw const rc, brush);
            }
        }
    };

    match ch {
        '─' | '│' | '┌' | '┐' | '└' | '┘' | '╭' | '╮' | '╰' | '╯' | '├' | '┤' | '┬' | '┴' | '┼'
        | '═' | '║' | '▏' | '▎' | '▍' | '▌' | '▋' | '▊' | '▉' | '█' | '▁' | '▂' | '▃' | '▄'
        | '▅' | '▆' | '▇' | '▀' => {}
        _ => return false,
    }

    // SAFETY: Creates a temporary solid brush for the cell foreground and deletes it before return.
    let brush = unsafe { CreateSolidBrush(rgb_colorref(fg_rgb)) };
    if brush == 0 {
        return false;
    }

    match ch {
        '─' => fill(x, mid_y, x + w, mid_y + lh, brush),
        '│' => fill(mid_x, y, mid_x + lw, y + h, brush),
        '┌' | '╭' => {
            fill(mid_x, mid_y, x + w, mid_y + lh, brush);
            fill(mid_x, mid_y, mid_x + lw, y + h, brush);
        }
        '┐' | '╮' => {
            fill(x, mid_y, mid_x + lw, mid_y + lh, brush);
            fill(mid_x, mid_y, mid_x + lw, y + h, brush);
        }
        '└' | '╰' => {
            fill(mid_x, y, mid_x + lw, mid_y + lh, brush);
            fill(mid_x, mid_y, x + w, mid_y + lh, brush);
        }
        '┘' | '╯' => {
            fill(mid_x, y, mid_x + lw, mid_y + lh, brush);
            fill(x, mid_y, mid_x + lw, mid_y + lh, brush);
        }
        '├' => {
            fill(mid_x, y, mid_x + lw, y + h, brush);
            fill(mid_x, mid_y, x + w, mid_y + lh, brush);
        }
        '┤' => {
            fill(mid_x, y, mid_x + lw, y + h, brush);
            fill(x, mid_y, mid_x + lw, mid_y + lh, brush);
        }
        '┬' => {
            fill(x, mid_y, x + w, mid_y + lh, brush);
            fill(mid_x, mid_y, mid_x + lw, y + h, brush);
        }
        '┴' => {
            fill(mid_x, y, mid_x + lw, mid_y + lh, brush);
            fill(x, mid_y, x + w, mid_y + lh, brush);
        }
        '┼' => {
            fill(mid_x, y, mid_x + lw, y + h, brush);
            fill(x, mid_y, x + w, mid_y + lh, brush);
        }
        '═' => {
            fill(x, mid_y - lh.max(1), x + w, mid_y, brush);
            fill(x, mid_y + lh.max(1), x + w, mid_y + 2 * lh.max(1), brush);
        }
        '║' => {
            fill(mid_x - lw.max(1), y, mid_x, y + h, brush);
            fill(mid_x + lw.max(1), y, mid_x + 2 * lw.max(1), y + h, brush);
        }
        '▏' => fill(x, y, x + (w / 8).max(1), y + h, brush),
        '▎' => fill(x, y, x + (w * 2 / 8).max(1), y + h, brush),
        '▍' => fill(x, y, x + (w * 3 / 8).max(1), y + h, brush),
        '▌' => fill(x, y, x + (w * 4 / 8).max(1), y + h, brush),
        '▋' => fill(x, y, x + (w * 5 / 8).max(1), y + h, brush),
        '▊' => fill(x, y, x + (w * 6 / 8).max(1), y + h, brush),
        '▉' => fill(x, y, x + (w * 7 / 8).max(1), y + h, brush),
        '█' => fill(x, y, x + w, y + h, brush),
        '▁' => fill(x, y + h - (h / 8).max(1), x + w, y + h, brush),
        '▂' => fill(x, y + h - (h * 2 / 8).max(2), x + w, y + h, brush),
        '▃' => fill(x, y + h - (h * 3 / 8).max(2), x + w, y + h, brush),
        '▄' => fill(x, y + h - (h * 4 / 8).max(3), x + w, y + h, brush),
        '▅' => fill(x, y + h - (h * 5 / 8).max(3), x + w, y + h, brush),
        '▆' => fill(x, y + h - (h * 6 / 8).max(4), x + w, y + h, brush),
        '▇' => fill(x, y + h - (h * 7 / 8).max(4), x + w, y + h, brush),
        '▀' => fill(x, y, x + w, y + h / 2, brush),
        _ => {}
    }

    // SAFETY: Frees temporary GDI brush.
    unsafe {
        let _ = DeleteObject(brush);
    }
    true
}

// ── Window Procedure ───────────────────────────────────────────────────────────────────────────

unsafe extern "system" fn wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    // SAFETY: `GWLP_USERDATA` stores a `*const RefCell<WindowState>` pinned for the lifetime of
    // `WinDesktopHost` and cleared to `0` before `DestroyWindow`.
    let state_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<WindowState>;
    if state_ptr.is_null() {
        // SAFETY: Delegates messages received before `GWLP_USERDATA` is attached to Win32 default.
        return unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) };
    }
    // SAFETY: Non-null pointer to live `RefCell<WindowState>` on the same UI thread.
    let cell = unsafe { &*state_ptr };

    // Handle TaskbarCreated (Explorer restart) to restore the tray icon automatically.
    let taskbar_msg = cell.try_borrow().map(|s| s.taskbar_created_msg).unwrap_or(0);
    if taskbar_msg != 0 && msg == taskbar_msg {
        if let Ok(mut st) = cell.try_borrow_mut() {
            st.tray_registered = false;
            st.register_or_update_tray(true);
        }
        return 0;
    }

    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            let mut ps = PaintStruct {
                hdc: 0,
                f_erase: 0,
                rc_paint: Rect::default(),
                f_restore: 0,
                f_inc_update: 0,
                rgb_reserved: [0; 32],
            };
            // SAFETY: Standard Win32 `BeginPaint`/`EndPaint` pair blitting our double buffer.
            unsafe {
                let hdc = BeginPaint(hwnd, &raw mut ps);
                if let Ok(st) = cell.try_borrow()
                    && st.mem_dc != 0
                    && st.mem_bmp_w > 0
                    && st.mem_bmp_h > 0
                {
                    let _ = BitBlt(
                        hdc,
                        0,
                        0,
                        st.mem_bmp_w,
                        st.mem_bmp_h,
                        st.mem_dc,
                        0,
                        0,
                        SRCCOPY,
                    );
                }
                let _ = EndPaint(hwnd, &raw const ps);
            }
            0
        }
        WM_GETMINMAXINFO => {
            if l_param != 0
                && let Ok(st) = cell.try_borrow()
            {
                let mut rc = Rect {
                    left: 0,
                    top: 0,
                    right: (MIN_COLS as i32) * st.cell_w.max(6),
                    bottom: (MIN_ROWS as i32) * st.cell_h.max(12),
                };
                // SAFETY: `l_param` is a valid `*mut MinMaxInfo` provided by Win32.
                unsafe {
                    let style = GetWindowLongPtrW(hwnd, GWL_STYLE) as u32;
                    let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
                    let _ = AdjustWindowRectEx(&raw mut rc, style, 0, ex);
                    let mmi = &mut *(l_param as *mut MinMaxInfo);
                    mmi.pt_min_track_size.x = (rc.right - rc.left).max(480);
                    mmi.pt_min_track_size.y = (rc.bottom - rc.top).max(320);
                }
            }
            0
        }
        WM_SIZE => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.update_grid_from_client_rect();
            }
            0
        }
        WM_DPICHANGED => {
            let new_dpi = (w_param & 0xFFFF) as u32;
            if let Ok(mut st) = cell.try_borrow_mut() {
                if (72..=480).contains(&new_dpi) {
                    st.rebuild_fonts_for_dpi(new_dpi);
                }
                if l_param != 0 {
                    // SAFETY: `l_param` points to Windows' suggested DPI-scaled window `Rect`.
                    unsafe {
                        let suggested = &*(l_param as *const Rect);
                        let _ = SetWindowPos(
                            hwnd,
                            0,
                            suggested.left,
                            suggested.top,
                            suggested.right - suggested.left,
                            suggested.bottom - suggested.top,
                            0x0004 | 0x0010, // SWP_NOZORDER | SWP_NOACTIVATE
                        );
                    }
                }
                st.update_grid_from_client_rect();
            }
            0
        }
        WM_CLOSE => {
            // Clicking the window `X` hides Credits Console to the system tray ("Hidden Icons")
            // while keeping the local background miner running cleanly.
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.hide_window_to_tray();
            }
            0
        }
        WM_QUERYENDSESSION | WM_ENDSESSION => {
            record_shutdown_signal(ShutdownSignal::Terminate);
            1
        }
        WM_APP_ACTIVATE => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.restore_window_from_tray();
            }
            0
        }
        WM_APP_TRAY => {
            let tray_ev = (l_param as u32) & 0xFFFF;
            match tray_ev {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    if let Ok(mut st) = cell.try_borrow_mut() {
                        st.restore_window_from_tray();
                        let _ = st
                            .events
                            .push_back(Event::TrayCommand(TrayCommand::ShowWindow));
                    }
                }
                WM_RBUTTONUP | WM_CONTEXTMENU => {
                    if let Ok(mut st) = cell.try_borrow_mut() {
                        st.show_tray_context_menu();
                    }
                }
                _ => {}
            }
            0
        }
        WM_KEYDOWN | WM_SYSKEYDOWN => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                // SAFETY: `GetKeyState` queries virtual modifier key state on the UI thread.
                let (ctrl, alt) = unsafe {
                    (
                        (GetKeyState(VK_CONTROL) as u16 & 0x8000) != 0,
                        (GetKeyState(VK_MENU) as u16 & 0x8000) != 0,
                    )
                };
                let vk = (w_param & 0xFFFF) as u16;
                st.suppress_next_char = false;

                if ctrl && !alt {
                    let mapped = match vk {
                        0x43 => Some(Key::CtrlC),
                        0x51 => Some(Key::CtrlQ),
                        0x52 => Some(Key::CtrlR),
                        0x55 => Some(Key::CtrlU),
                        0x56 => Some(Key::CtrlV),
                        0x57 => Some(Key::CtrlW),
                        _ => None,
                    };
                    if let Some(key) = mapped {
                        st.suppress_next_char = true;
                        let _ = st.events.push_back(Event::Key(key));
                        return 0;
                    }
                }

                let special = match vk {
                    VK_RETURN => Some(Key::Enter),
                    VK_ESCAPE => Some(Key::Esc),
                    VK_BACK => Some(Key::Backspace),
                    VK_DELETE => Some(Key::Delete),
                    VK_TAB => Some(Key::Tab),
                    VK_LEFT => Some(Key::Left),
                    VK_RIGHT => Some(Key::Right),
                    VK_UP => Some(Key::Up),
                    VK_DOWN => Some(Key::Down),
                    VK_HOME => Some(Key::Home),
                    VK_END => Some(Key::End),
                    VK_PRIOR => Some(Key::PageUp),
                    VK_NEXT => Some(Key::PageDown),
                    _ => None,
                };
                if let Some(key) = special {
                    st.suppress_next_char = matches!(
                        key,
                        Key::Enter | Key::Esc | Key::Backspace | Key::Tab
                    );
                    let _ = st.events.push_back(Event::Key(key));
                    return 0;
                }
            }
            // SAFETY: Let `DefWindowProcW` handle system keys such as Alt+F4 -> WM_CLOSE.
            unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
        }
        WM_CHAR => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                if st.suppress_next_char {
                    st.suppress_next_char = false;
                    return 0;
                }
                let unit = (w_param & 0xFFFF) as u16;
                if (0xD800..=0xDBFF).contains(&unit) {
                    st.high_surrogate = Some(unit);
                } else if (0xDC00..=0xDFFF).contains(&unit) {
                    let hi = st.high_surrogate;
                    wipe_option_u16(&mut st.high_surrogate);
                    if let Some(hi) = hi
                        && let Some(Ok(ch)) = char::decode_utf16([hi, unit]).next()
                        && !ch.is_control()
                    {
                        let _ = st.events.push_back(Event::Key(Key::Char(ch)));
                    }
                } else {
                    wipe_option_u16(&mut st.high_surrogate);
                    if unit >= 0x20
                        && unit != 0x7F
                        && let Some(ch) = char::from_u32(u32::from(unit))
                    {
                        let _ = st.events.push_back(Event::Key(Key::Char(ch)));
                    }
                }
            }
            0
        }
        WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                let x = ((l_param & 0xFFFF) as i16) as i32;
                let y = (((l_param >> 16) & 0xFFFF) as i16) as i32;
                let col = (x.max(0) / st.cell_w.max(1)) as usize;
                let row = (y.max(0) / st.cell_h.max(1)) as usize;
                let button = match msg {
                    WM_RBUTTONDOWN => MouseButton::Right,
                    WM_MBUTTONDOWN => MouseButton::Middle,
                    _ => MouseButton::Left,
                };
                if col < st.cols && row < st.rows {
                    let _ = st.events.push_back(Event::MouseClick { col, row, button });
                }
            }
            0
        }
        WM_MOUSEWHEEL => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                let raw_delta = ((w_param >> 16) & 0xFFFF) as i16;
                let steps = raw_delta / 120;
                if steps != 0 {
                    let _ = st.events.push_back(Event::MouseScroll { delta: steps });
                }
            }
            0
        }
        WM_DESTROY => 0,
        _ => {
            // SAFETY: Default Win32 message processing for unhandled window messages.
            unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
        }
    }
}

// ── Public Platform Host ───────────────────────────────────────────────────────────────────────

pub(crate) struct WinDesktopHost {
    state: Box<RefCell<WindowState>>,
    h_instance: isize,
    class_registered: bool,
    bg_brush: isize,
}

impl WinDesktopHost {
    pub(crate) fn open(
        title: &str,
        initial_cols: usize,
        initial_rows: usize,
        initial_status: &TrayStatus,
    ) -> io::Result<Self> {
        if !desktop_display_available() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows desktop window station is unavailable",
            ));
        }

        // If double-clicked from Explorer / Start Menu (no parent terminal shell), detach the
        // temporary black console window so only the native Credits Console desktop app appears.
        if launched_without_parent_terminal() {
            // SAFETY: Detaches only a standalone temporary console owned solely by this process.
            unsafe {
                let _ = FreeConsole();
            }
        }

        enable_dpi_awareness();

        let (cols, rows) = clamp_terminal_size(initial_cols, initial_rows);
        // SAFETY: Queries current process executable instance handle.
        let h_instance = unsafe { GetModuleHandleW(null()) };

        let icon_idle_sm = create_credits_hicon(16, false);
        let icon_mining_sm = create_credits_hicon(16, true);
        let icon_idle_lg = create_credits_hicon(32, false);
        let icon_mining_lg = create_credits_hicon(32, true);
        // SAFETY: Creates solid midnight background brush (`#0B0F19`).
        let bg_brush = unsafe { CreateSolidBrush(rgb_colorref([11, 15, 25])) };

        let class_w = to_wide_nul(WINDOW_CLASS_NAME);
        // SAFETY: Registers top-level Credits Console Win32 window class.
        let class_atom = unsafe {
            let wc = WndClassExW {
                cb_size: core::mem::size_of::<WndClassExW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW | CS_OWNDC,
                lpfn_wnd_proc: wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance,
                h_icon: if initial_status.miner_running && icon_mining_lg != 0 {
                    icon_mining_lg
                } else {
                    icon_idle_lg
                },
                h_cursor: LoadCursorW(0, IDC_ARROW as *const u16),
                hbr_background: bg_brush,
                lpsz_menu_name: null(),
                lpsz_class_name: class_w.as_ptr(),
                h_icon_sm: if initial_status.miner_running && icon_mining_sm != 0 {
                    icon_mining_sm
                } else {
                    icon_idle_sm
                },
            };
            RegisterClassExW(&raw const wc)
        };
        if class_atom == 0 {
            // SAFETY: Cleans up allocated icons/brush if class registration fails.
            unsafe {
                for h in [icon_idle_sm, icon_mining_sm, icon_idle_lg, icon_mining_lg] {
                    if h != 0 {
                        let _ = DestroyIcon(h);
                    }
                }
                if bg_brush != 0 {
                    let _ = DeleteObject(bg_brush);
                }
            }
            return Err(io::Error::last_os_error());
        }

        let (font_normal, font_bold, cell_w, cell_h) = create_mono_font_pair(96);

        // Compute centered outer window bounds capped to 92% of primary monitor work area.
        let mut work = Rect::default();
        // SAFETY: Queries desktop work area excluding taskbar.
        let got_work = unsafe {
            SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                (&raw mut work).cast::<c_void>(),
                0,
            ) != 0
        };
        let (work_x, work_y, work_w, work_h) = if got_work && work.right > work.left {
            (
                work.left,
                work.top,
                work.right - work.left,
                work.bottom - work.top,
            )
        } else {
            // SAFETY: Fallback screen dimensions query.
            unsafe {
                (
                    0,
                    0,
                    GetSystemMetrics(SM_CXSCREEN).max(1024),
                    GetSystemMetrics(SM_CYSCREEN).max(720),
                )
            }
        };

        let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
        let ex_style = WS_EX_APPWINDOW;
        let desired_client_w = ((cols as i32) * cell_w).min((work_w * 92) / 100);
        let desired_client_h = ((rows as i32) * cell_h).min((work_h * 90) / 100);
        let mut outer = Rect {
            left: 0,
            top: 0,
            right: desired_client_w,
            bottom: desired_client_h,
        };
        // SAFETY: Adjusts desired client area to include standard Win32 title bar & borders.
        unsafe {
            let _ = AdjustWindowRectEx(&raw mut outer, style, 0, ex_style);
        }
        let win_w = (outer.right - outer.left).min(work_w);
        let win_h = (outer.bottom - outer.top).min(work_h);
        let win_x = work_x + ((work_w - win_w) / 2).max(0);
        let win_y = work_y + ((work_h - win_h) / 2).max(0);

        let title_w = to_wide_nul(title);
        // SAFETY: Creates the top-level native desktop window.
        let hwnd = unsafe {
            CreateWindowExW(
                ex_style,
                class_w.as_ptr(),
                title_w.as_ptr(),
                style,
                win_x,
                win_y,
                win_w,
                win_h,
                0,
                0,
                h_instance,
                null_mut(),
            )
        };
        if hwnd == 0 {
            let err = io::Error::last_os_error();
            // SAFETY: Releases all GDI/icon resources and unregisters class on creation failure.
            unsafe {
                if font_bold != 0 && font_bold != font_normal {
                    let _ = DeleteObject(font_bold);
                }
                if font_normal != 0 {
                    let _ = DeleteObject(font_normal);
                }
                for h in [icon_idle_sm, icon_mining_sm, icon_idle_lg, icon_mining_lg] {
                    if h != 0 {
                        let _ = DestroyIcon(h);
                    }
                }
                if bg_brush != 0 {
                    let _ = DeleteObject(bg_brush);
                }
                let _ = UnregisterClassW(class_w.as_ptr(), h_instance);
            }
            return Err(err);
        }

        enable_dark_title_bar(hwnd);

        let taskbar_w = to_wide_nul("TaskbarCreated");
        // SAFETY: Queries the shell's TaskbarCreated broadcast message ID.
        let taskbar_created_msg = unsafe { RegisterWindowMessageW(taskbar_w.as_ptr()) };

        let state = Box::new(RefCell::new(WindowState {
            hwnd,
            cols,
            rows,
            cell_w,
            cell_h,
            client_w: desired_client_w,
            client_h: desired_client_h,
            visible: true,
            taskbar_created_msg,
            tray_registered: false,
            tray_status: initial_status.clone(),
            icon_idle_sm,
            icon_mining_sm,
            icon_idle_lg,
            icon_mining_lg,
            font_normal,
            font_bold,
            mem_dc: 0,
            mem_bmp: 0,
            mem_bmp_w: 0,
            mem_bmp_h: 0,
            prev_cells: Vec::new(),
            prev_cols: 0,
            prev_rows: 0,
            prev_cursor: None,
            force_full_redraw: true,
            high_surrogate: None,
            suppress_next_char: false,
            events: EventRing::new(),
        }));

        // Attach stable heap pointer to `WindowState` before showing window.
        let state_ptr = (&*state) as *const RefCell<WindowState> as isize;
        // SAFETY: `state` is heap-allocated in a `Box` owned by `WinDesktopHost` and cleared from
        // `GWLP_USERDATA` in `Drop` before `DestroyWindow`.
        unsafe {
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr);
        }

        // Rebuild fonts at actual per-monitor DPI if != 96, sync client grid, register tray icon,
        // and display the native window.
        let dpi = query_window_dpi(hwnd);
        {
            let mut st = state.borrow_mut();
            if dpi != 96 {
                st.rebuild_fonts_for_dpi(dpi);
            }
            st.update_grid_from_client_rect();
            st.register_or_update_tray(true);
        }

        // SAFETY: First `ShowWindow` consumes `STARTUPINFO.wShowWindow` (e.g. `WindowStyle = 7` on
        // Windows Start Menu `.lnk` shortcuts or `Start-Process -WindowStyle Hidden`); the second
        // `SW_SHOWNORMAL` call guarantees the native Credits Console window is always visible,
        // restored, and focused on startup.
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
            let _ = SetForegroundWindow(hwnd);
            let _ = UpdateWindow(hwnd);
        }

        Ok(Self {
            state,
            h_instance,
            class_registered: true,
            bg_brush,
        })
    }

    pub(crate) fn size(&self) -> (usize, usize) {
        let st = self.state.borrow();
        (st.cols, st.rows)
    }

    pub(crate) fn is_visible(&self) -> bool {
        self.state.borrow().visible
    }

    pub(crate) fn hide_to_tray(&mut self) {
        self.state.borrow_mut().hide_window_to_tray();
    }

    pub(crate) fn show_window(&mut self) {
        self.state.borrow_mut().restore_window_from_tray();
    }

    pub(crate) fn wipe_framebuffer(&mut self) {
        self.state.borrow_mut().wipe_buffers();
    }

    pub(crate) fn update_tray_status(&mut self, status: &TrayStatus) {
        let mut st = self.state.borrow_mut();
        if st.tray_status == *status {
            return;
        }
        let mining_changed = st.tray_status.miner_running != status.miner_running;
        st.tray_status = status.clone();
        st.register_or_update_tray(false);
        if mining_changed && st.hwnd != 0 {
            let sm = st.active_tray_icon();
            let lg = st.active_window_big_icon();
            // SAFETY: Updates taskbar/title-bar icon to reflect live mining indicator.
            unsafe {
                if sm != 0 {
                    let _ = SendMessageW(st.hwnd, WM_SETICON, ICON_SMALL, sm);
                }
                if lg != 0 {
                    let _ = SendMessageW(st.hwnd, WM_SETICON, ICON_BIG, lg);
                }
            }
        }
    }

    pub(crate) fn show_tray_balloon(&mut self, title: &str, body: &str) {
        self.state.borrow_mut().show_balloon(title, body);
    }

    pub(crate) fn present_cells(
        &mut self,
        cols: usize,
        rows: usize,
        cells: &[FrameCell],
        cursor: Option<(usize, usize)>,
    ) {
        let mut st = self.state.borrow_mut();
        if !st.visible || st.hwnd == 0 || cols == 0 || rows == 0 {
            return;
        }
        let needed = cols.saturating_mul(rows);
        if cells.len() < needed {
            return;
        }

        // SAFETY: Acquires window DC, ensures double-buffer bitmap, paints changed cells into
        // `mem_dc`, and performs one atomic `BitBlt` to the visible window.
        unsafe {
            let hdc_screen = GetDC(st.hwnd);
            if hdc_screen == 0 {
                return;
            }
            if !st.ensure_backbuffer(hdc_screen) {
                let _ = ReleaseDC(st.hwnd, hdc_screen);
                return;
            }

            let full = st.force_full_redraw
                || st.prev_cols != cols
                || st.prev_rows != rows
                || st.prev_cells.len() != needed;

            let cw = st.cell_w.max(1);
            let ch = st.cell_h.max(1);
            let mem_dc = st.mem_dc;
            let font_normal = st.font_normal;
            let font_bold = st.font_bold;

            let _ = SetBkMode(mem_dc, TRANSPARENT);
            let mut active_bold: Option<bool> = None;
            let mut any_drawn = false;

            if full {
                // Fill any right/bottom slack margin beyond `cols * cw × rows * ch`.
                let used_w = (cols as i32) * cw;
                let used_h = (rows as i32) * ch;
                let bg = cells.first().map_or([11, 15, 25], |c| c.bg);
                let brush = CreateSolidBrush(rgb_colorref(bg));
                if used_w < st.mem_bmp_w {
                    let rc = Rect {
                        left: used_w,
                        top: 0,
                        right: st.mem_bmp_w,
                        bottom: st.mem_bmp_h,
                    };
                    let _ = FillRect(mem_dc, &raw const rc, brush);
                }
                if used_h < st.mem_bmp_h {
                    let rc = Rect {
                        left: 0,
                        top: used_h,
                        right: st.mem_bmp_w,
                        bottom: st.mem_bmp_h,
                    };
                    let _ = FillRect(mem_dc, &raw const rc, brush);
                }
                let _ = DeleteObject(brush);
            }

            let prev_cursor = st.prev_cursor;
            let mut utf16_buf = [0u16; 2];

            for r in 0..rows {
                let row_off = r * cols;
                let py = (r as i32) * ch;
                if py >= st.mem_bmp_h {
                    break;
                }
                for c in 0..cols {
                    let idx = row_off + c;
                    let cell = cells[idx];
                    let is_cur = cursor == Some((c, r));
                    let was_cur = prev_cursor == Some((c, r));
                    if !full && !is_cur && !was_cur && st.prev_cells[idx] == cell {
                        continue;
                    }
                    let px = (c as i32) * cw;
                    if px >= st.mem_bmp_w {
                        break;
                    }
                    any_drawn = true;

                    let rc = Rect {
                        left: px,
                        top: py,
                        right: px + cw,
                        bottom: py + ch,
                    };
                    let _ = SetBkColor(mem_dc, rgb_colorref(cell.bg));
                    let _ = ExtTextOutW(mem_dc, px, py, ETO_OPAQUE, &raw const rc, null(), 0, null());

                    if cell.ch != ' ' && cell.ch != '\0' {
                        let drawn_struct =
                            draw_structural_cell_gdi(mem_dc, px, py, cw, ch, cell.ch, cell.fg);
                        if !drawn_struct {
                            if active_bold != Some(cell.bold) {
                                let hf = if cell.bold { font_bold } else { font_normal };
                                if hf != 0 {
                                    let _ = SelectObject(mem_dc, hf);
                                }
                                active_bold = Some(cell.bold);
                            }
                            let _ = SetTextColor(mem_dc, rgb_colorref(cell.fg));
                            let encoded = cell.ch.encode_utf16(&mut utf16_buf);
                            let _ = ExtTextOutW(
                                mem_dc,
                                px,
                                py,
                                0,
                                &raw const rc,
                                encoded.as_ptr(),
                                encoded.len() as u32,
                                null(),
                            );
                        }
                    }

                    if is_cur {
                        let cur_brush = CreateSolidBrush(rgb_colorref([56, 189, 248]));
                        let cur_rc = Rect {
                            left: px,
                            top: py + 1,
                            right: px + (cw / 4).max(2),
                            bottom: (py + ch - 1).max(py + 2),
                        };
                        let _ = FillRect(mem_dc, &raw const cur_rc, cur_brush);
                        let _ = DeleteObject(cur_brush);
                    }
                }
            }

            if any_drawn || full {
                let _ = BitBlt(
                    hdc_screen,
                    0,
                    0,
                    st.mem_bmp_w,
                    st.mem_bmp_h,
                    mem_dc,
                    0,
                    0,
                    SRCCOPY,
                );
            }
            let _ = ReleaseDC(st.hwnd, hdc_screen);
        }

        if st.prev_cells.len() != needed {
            st.prev_cells.resize(needed, FrameCell::default());
        }
        st.prev_cells.copy_from_slice(&cells[..needed]);
        st.prev_cols = cols;
        st.prev_rows = rows;
        st.prev_cursor = cursor;
        st.force_full_redraw = false;
    }

    fn pump_messages(&mut self) {
        let mut msg = Msg::default();
        // SAFETY: Standard Win32 non-blocking message pump on the window-owning UI thread.
        unsafe {
            while PeekMessageW(&raw mut msg, 0, 0, 0, PM_REMOVE) != 0 {
                let _ = TranslateMessage(&raw const msg);
                let _ = DispatchMessageW(&raw const msg);
            }
        }
    }

    pub(crate) fn poll_event(&mut self, timeout: Duration) -> Option<Event> {
        if let Some(ev) = self.state.borrow_mut().events.pop_front_wiping() {
            return Some(ev);
        }
        self.pump_messages();
        if let Some(ev) = self.state.borrow_mut().events.pop_front_wiping() {
            return Some(ev);
        }
        if timeout.is_zero() || shutdown_requested() {
            return None;
        }
        let deadline = Instant::now() + timeout;
        loop {
            if shutdown_requested() {
                return None;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let wait_ms = remaining.as_millis().min(50) as u32;
            // SAFETY: Zero kernel handles; sleeps efficiently until any Win32 input/tray/window
            // message arrives or `wait_ms` expires.
            unsafe {
                let _ = MsgWaitForMultipleObjects(0, null(), 0, wait_ms, QS_ALLINPUT);
            }
            self.pump_messages();
            if let Some(ev) = self.state.borrow_mut().events.pop_front_wiping() {
                return Some(ev);
            }
        }
    }
}

impl Drop for WinDesktopHost {
    fn drop(&mut self) {
        let (hwnd, tray_registered, mem_dc, mem_bmp, fn_h, fb_h, icons) = {
            let mut st = self.state.borrow_mut();
            st.wipe_buffers();
            let out = (
                st.hwnd,
                st.tray_registered,
                st.mem_dc,
                st.mem_bmp,
                st.font_normal,
                st.font_bold,
                [
                    st.icon_idle_sm,
                    st.icon_mining_sm,
                    st.icon_idle_lg,
                    st.icon_mining_lg,
                ],
            );
            st.hwnd = 0;
            st.tray_registered = false;
            st.mem_dc = 0;
            st.mem_bmp = 0;
            st.font_normal = 0;
            st.font_bold = 0;
            out
        };

        // SAFETY: Deterministic cleanup of tray icon, window, GDI backbuffer, fonts, icons, brush,
        // and window class registration in reverse initialization order.
        unsafe {
            if hwnd != 0 && tray_registered {
                let nid = NotifyIconDataW {
                    h_wnd: hwnd,
                    u_id: TRAY_ICON_ID,
                    ..NotifyIconDataW::default()
                };
                let _ = Shell_NotifyIconW(NIM_DELETE, &raw const nid);
            }
            if hwnd != 0 {
                let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let _ = DestroyWindow(hwnd);
            }
            if mem_dc != 0 {
                let _ = DeleteDC(mem_dc);
            }
            if mem_bmp != 0 {
                let _ = DeleteObject(mem_bmp);
            }
            if fb_h != 0 && fb_h != fn_h {
                let _ = DeleteObject(fb_h);
            }
            if fn_h != 0 {
                let _ = DeleteObject(fn_h);
            }
            for h in icons {
                if h != 0 {
                    let _ = DestroyIcon(h);
                }
            }
            if self.bg_brush != 0 {
                let _ = DeleteObject(self.bg_brush);
            }
            if self.class_registered {
                let class_w = to_wide_nul(WINDOW_CLASS_NAME);
                let _ = UnregisterClassW(class_w.as_ptr(), self.h_instance);
            }
        }
    }
}
