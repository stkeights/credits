// SPDX-License-Identifier: AGPL-3.0-only
//! Zero-dependency native Win32 desktop window, `StretchDIBits` top-down 32bpp presenter,
//! `dwmapi.dll` dark titlebar, DPI awareness, `Shell_NotifyIconW` Hidden Icons system tray,
//! single-instance activation, and Win32 UTF-16 clipboard backend.

#![deny(unsafe_op_in_unsafe_fn)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::time::Instant;

use crate::hal::icon::generate_credits_icon_rgba;
use crate::hal::window::{
    Modifiers, MouseButton, TrayAction, TrayMenuState, WindowConfig, WindowEvent, WindowHandle,
    WindowHostCallbacks, decode_wm_char, sanitize_app_id, translate_win32_vk,
    truncate_utf16_units,
};
use crate::rhi::SoftwareFramebuffer;

// ── Win32 Constants ────────────────────────────────────────────────────────────────────────────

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
const WM_SETFOCUS: u32 = 0x0007;
const WM_KILLFOCUS: u32 = 0x0008;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_QUIT: u32 = 0x0012;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_ENDSESSION: u32 = 0x0016;
const WM_SETCURSOR: u32 = 0x0020;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_CONTEXTMENU: u32 = 0x007B;
const WM_SETICON: u32 = 0x0080;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_SYSKEYUP: u32 = 0x0105;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_MOUSEHWHEEL: u32 = 0x020E;
const WM_DPICHANGED: u32 = 0x02E0;

const WM_USER: u32 = 0x0400;
const WM_TRAY_CALLBACK: u32 = WM_USER + 0x41;
const WM_RESTORE_INSTANCE: u32 = WM_USER + 0x42;

const SIZE_MINIMIZED: usize = 1;
const HTCLIENT: usize = 1;

const GWLP_USERDATA: i32 = -21;
const GWL_STYLE: i32 = -16;
const GWL_EXSTYLE: i32 = -20;

const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;

const IDC_ARROW: usize = 32512;
const IDC_HAND: usize = 32649;

const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SPI_GETWORKAREA: u32 = 0x0030;
const LOGPIXELSY: i32 = 90;

const PM_REMOVE: u32 = 0x0001;
const QS_ALLINPUT: u32 = 0x04FF;

const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SRCCOPY: u32 = 0x00CC_0020;

const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: i32 = 0x11;
const VK_MENU: i32 = 0x12;

const ERROR_CLASS_ALREADY_EXISTS: i32 = 1410;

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

// Clipboard constants
const CF_UNICODETEXT: u32 = 13;
const GMEM_MOVEABLE: u32 = 0x0002;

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

const _: () = assert!(size_of::<BitmapInfoHeader>() == 40);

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
            cb_size: size_of::<Self>() as u32,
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
const _: () = assert!(size_of::<NotifyIconDataW>() == 976);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(size_of::<NotifyIconDataW>() == 956);

type WndProc = unsafe extern "system" fn(isize, u32, usize, isize) -> isize;
type DwmSetWindowAttributeFn = unsafe extern "system" fn(isize, u32, *const c_void, u32) -> i32;
type SetProcessDpiAwarenessContextFn = unsafe extern "system" fn(isize) -> i32;
type SetProcessDpiAwareFn = unsafe extern "system" fn() -> i32;
type GetDpiForWindowFn = unsafe extern "system" fn(isize) -> u32;

// ── Win32 FFI Declarations ─────────────────────────────────────────────────────────────────────

// SAFETY: Matches the documented Win32 `kernel32.dll` ABI.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
    fn FreeLibrary(h_lib_module: isize) -> i32;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    fn GetConsoleProcessList(lpdw_process_list: *mut u32, dw_process_count: u32) -> u32;
    fn FreeConsole() -> i32;
    fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> isize;
    fn GlobalFree(h_mem: isize) -> isize;
    fn GlobalLock(h_mem: isize) -> *mut c_void;
    fn GlobalUnlock(h_mem: isize) -> i32;
    fn GlobalSize(h_mem: isize) -> usize;
}

// SAFETY: Matches the documented Win32 `user32.dll` ABI.
#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn UnregisterClassW(lp_class_name: *const u16, h_instance: isize) -> i32;
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: isize,
        h_menu: isize,
        h_instance: isize,
        lp_param: *mut c_void,
    ) -> isize;
    fn DestroyWindow(h_wnd: isize) -> i32;
    fn DefWindowProcW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn ShowWindow(h_wnd: isize, n_cmd_show: i32) -> i32;
    fn UpdateWindow(h_wnd: isize) -> i32;
    fn SetForegroundWindow(h_wnd: isize) -> i32;
    fn AllowSetForegroundWindow(dw_process_id: u32) -> i32;
    fn IsIconic(h_wnd: isize) -> i32;
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
    fn GetWindowThreadProcessId(h_wnd: isize, lpdw_process_id: *mut u32) -> u32;
    fn GetDesktopWindow() -> isize;
    fn PostMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
    fn SendMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn SetWindowTextW(h_wnd: isize, lp_string: *const u16) -> i32;
    fn PeekMessageW(
        lp_msg: *mut Msg,
        h_wnd: isize,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
        w_remove_msg: u32,
    ) -> i32;
    fn TranslateMessage(lp_msg: *const Msg) -> i32;
    fn DispatchMessageW(lp_msg: *const Msg) -> isize;
    fn MsgWaitForMultipleObjects(
        n_count: u32,
        p_handles: *const isize,
        f_wait_all: i32,
        dw_milliseconds: u32,
        dw_wake_mask: u32,
    ) -> u32;
    #[cfg(target_pointer_width = "64")]
    fn SetWindowLongPtrW(h_wnd: isize, n_index: i32, dw_new_long: isize) -> isize;
    #[cfg(target_pointer_width = "64")]
    fn GetWindowLongPtrW(h_wnd: isize, n_index: i32) -> isize;
    #[cfg(target_pointer_width = "32")]
    #[link_name = "SetWindowLongW"]
    fn SetWindowLongPtrW(h_wnd: isize, n_index: i32, dw_new_long: isize) -> isize;
    #[cfg(target_pointer_width = "32")]
    #[link_name = "GetWindowLongW"]
    fn GetWindowLongPtrW(h_wnd: isize, n_index: i32) -> isize;
    fn GetClientRect(h_wnd: isize, lp_rect: *mut Rect) -> i32;
    fn AdjustWindowRectEx(lp_rect: *mut Rect, dw_style: u32, b_menu: i32, dw_ex_style: u32) -> i32;
    fn GetSystemMetrics(n_index: i32) -> i32;
    fn SystemParametersInfoW(
        ui_action: u32,
        ui_param: u32,
        pv_param: *mut c_void,
        f_win_ini: u32,
    ) -> i32;
    fn LoadCursorW(h_instance: isize, lp_cursor_name: *const u16) -> isize;
    fn SetCursor(h_cursor: isize) -> isize;
    fn GetDC(h_wnd: isize) -> isize;
    fn ReleaseDC(h_wnd: isize, h_dc: isize) -> i32;
    fn ValidateRect(h_wnd: isize, lp_rect: *const Rect) -> i32;
    fn GetKeyState(n_virt_key: i32) -> i16;
    fn GetCursorPos(lp_point: *mut Point) -> i32;
    fn ScreenToClient(h_wnd: isize, lp_point: *mut Point) -> i32;
    fn SetCapture(h_wnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn SetFocus(h_wnd: isize) -> isize;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(h_menu: isize, u_flags: u32, u_id_new_item: usize, lp_new_item: *const u16) -> i32;
    fn SetMenuDefaultItem(h_menu: isize, u_item: u32, f_by_pos: u32) -> i32;
    fn TrackPopupMenuEx(
        h_menu: isize,
        u_flags: u32,
        x: i32,
        y: i32,
        hwnd: isize,
        lptpm: *const c_void,
    ) -> i32;
    fn DestroyMenu(h_menu: isize) -> i32;
    fn CreateIconIndirect(piconinfo: *const IconInfo) -> isize;
    fn DestroyIcon(h_icon: isize) -> i32;
    fn RegisterWindowMessageW(lp_string: *const u16) -> u32;
    fn SetWindowPos(
        h_wnd: isize,
        h_wnd_insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        u_flags: u32,
    ) -> i32;
    fn OpenClipboard(h_wnd_new_owner: isize) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn GetClipboardData(u_format: u32) -> isize;
    fn SetClipboardData(u_format: u32, h_mem: isize) -> isize;
}

// SAFETY: Matches the documented Win32 `gdi32.dll` ABI.
#[link(name = "gdi32")]
unsafe extern "system" {
    fn StretchDIBits(
        hdc: isize,
        x_dest: i32,
        y_dest: i32,
        dest_width: i32,
        dest_height: i32,
        x_src: i32,
        y_src: i32,
        src_width: i32,
        src_height: i32,
        lp_bits: *const c_void,
        lpbmi: *const BitmapInfo,
        i_usage: u32,
        rop: u32,
    ) -> i32;
    fn CreateDIBSection(
        hdc: isize,
        lpbmi: *const BitmapInfo,
        usage: u32,
        ppv_bits: *mut *mut c_void,
        h_section: isize,
        offset: u32,
    ) -> isize;
    fn CreateBitmap(
        n_width: i32,
        n_height: i32,
        n_planes: u32,
        n_bit_count: u32,
        lp_bits: *const c_void,
    ) -> isize;
    fn CreateSolidBrush(color: u32) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn GetDeviceCaps(hdc: isize, index: i32) -> i32;
}

// SAFETY: Matches the documented Win32 `shell32.dll` ABI.
#[link(name = "shell32")]
unsafe extern "system" {
    fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NotifyIconDataW) -> i32;
}

// ── Helper Utilities ───────────────────────────────────────────────────────────────────────────

fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut out: Vec<u16> = s.encode_utf16().filter(|&c| c != 0).collect();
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

fn dpi_to_scale(dpi: u32) -> f32 {
    if dpi == 0 {
        1.0
    } else {
        ((dpi as f32) / 96.0).clamp(0.5, 8.0)
    }
}

fn unpack_signed_xy(l_param: isize) -> (f32, f32) {
    let raw = l_param as u32;
    let x = ((raw & 0xFFFF) as u16) as i16;
    let y = (((raw >> 16) & 0xFFFF) as u16) as i16;
    (f32::from(x), f32::from(y))
}

fn read_modifiers() -> Modifiers {
    // SAFETY: `GetKeyState` reads thread message-synchronized virtual-key state in `user32.dll`.
    unsafe {
        let down = |vk: i32| (GetKeyState(vk) as u16 & 0x8000) != 0;
        Modifiers {
            shift: down(VK_SHIFT),
            ctrl: down(VK_CONTROL),
            alt: down(VK_MENU),
        }
    }
}

fn launched_without_parent_terminal() -> bool {
    let mut pids = [0u32; 4];
    // SAFETY: `pids` is a valid 4-element mutable buffer.
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    count <= 1
}

fn enable_dpi_awareness() {
    let user32_w = to_wide_nul("user32.dll");
    // SAFETY: Dynamically queries Windows 10 1703+ `SetProcessDpiAwarenessContext` and falls back
    // to `SetProcessDPIAware` on older Windows releases.
    unsafe {
        let hmod = GetModuleHandleW(user32_w.as_ptr());
        if hmod == 0 {
            return;
        }
        let proc = GetProcAddress(hmod, c"SetProcessDpiAwarenessContext".as_ptr().cast::<u8>());
        if !proc.is_null() {
            let f: SetProcessDpiAwarenessContextFn = core::mem::transmute(proc);
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
            if f(-4isize) != 0 {
                return;
            }
        }
        let fallback = GetProcAddress(hmod, c"SetProcessDPIAware".as_ptr().cast::<u8>());
        if !fallback.is_null() {
            let f: SetProcessDpiAwareFn = core::mem::transmute(fallback);
            let _ = f();
        }
    }
}

fn query_window_dpi(hwnd: isize) -> u32 {
    let user32_w = to_wide_nul("user32.dll");
    // SAFETY: Dynamically queries `GetDpiForWindow` (Win10 1607+), falling back to `LOGPIXELSY`.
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
    // SAFETY: Dynamically loads `dwmapi.dll`, invokes `DwmSetWindowAttribute` with a 4-byte stack
    // `BOOL` (`i32`) for attribute 20 (fallback 19), and frees the library immediately afterward.
    unsafe {
        let hmod = LoadLibraryW(dwm_w.as_ptr());
        if hmod == 0 {
            return;
        }
        let proc = GetProcAddress(hmod, c"DwmSetWindowAttribute".as_ptr().cast::<u8>());
        if !proc.is_null() {
            let f: DwmSetWindowAttributeFn = core::mem::transmute(proc);
            let enabled: i32 = 1;
            let hr = f(hwnd, 20, (&raw const enabled).cast::<c_void>(), 4);
            if hr != 0 {
                let _ = f(hwnd, 19, (&raw const enabled).cast::<c_void>(), 4);
            }
        }
        let _ = FreeLibrary(hmod);
    }
}

fn create_hicon_from_rgba(size: u32, rgba: &[u8]) -> isize {
    let expected = (size as usize).saturating_mul(size as usize).saturating_mul(4);
    if size == 0 || rgba.len() < expected {
        return 0;
    }
    let mut bgra = Vec::with_capacity(expected);
    for px in rgba[..expected].as_chunks::<4>().0 {
        bgra.push(px[2]);
        bgra.push(px[1]);
        bgra.push(px[0]);
        bgra.push(px[3]);
    }

    let n = size as i32;
    let bmi = BitmapInfo {
        bmi_header: BitmapInfoHeader {
            bi_size: size_of::<BitmapInfoHeader>() as u32,
            bi_width: n,
            bi_height: -n, // top-down DIB
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: BI_RGB,
            bi_size_image: bgra.len() as u32,
            ..BitmapInfoHeader::default()
        },
        bmi_colors: [0],
    };

    // SAFETY: Allocates a 32-bit DIB section, copies `bgra` into its pixel buffer, creates a
    // monochrome mask bitmap, builds an `HICON`, and frees both temporary GDI bitmaps.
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

fn create_credits_hicon(size: u32, mining_dot: bool) -> isize {
    let mut rgba = generate_credits_icon_rgba(size);
    if mining_dot && size >= 16 {
        // Subtle emerald indicator dot in the bottom-right corner when mining is active.
        let s = size as f32;
        let cx = s * 0.78;
        let cy = s * 0.78;
        let dot_r = s * 0.16;
        let ring_r = s * 0.22;
        for y in 0..size {
            for x in 0..size {
                let dx = (x as f32 + 0.5) - cx;
                let dy = (y as f32 + 0.5) - cy;
                let d = (dx * dx + dy * dy).sqrt();
                let off = ((y * size + x) * 4) as usize;
                if d <= dot_r {
                    rgba[off] = 0x34;
                    rgba[off + 1] = 0xD3;
                    rgba[off + 2] = 0x99;
                    rgba[off + 3] = 0xFF;
                } else if d <= ring_r {
                    rgba[off] = 0x0B;
                    rgba[off + 1] = 0x14;
                    rgba[off + 2] = 0x26;
                    rgba[off + 3] = 0xFF;
                }
            }
        }
    }
    create_hicon_from_rgba(size, &rgba)
}

fn escape_menu_ampersands(text: &str) -> String {
    text.replace('&', "&&")
}

// ── Public Clipboard & Single-Instance Functions ───────────────────────────────────────────────

pub(crate) fn focus_existing_instance(app_id: &str) -> bool {
    let class_name = sanitize_app_id(app_id);
    let class_w = to_wide_nul(&class_name);
    // SAFETY: `class_w` is NUL-terminated UTF-16; `FindWindowW` locates top-level windows even
    // when hidden in the system tray (`SW_HIDE`).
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
        PostMessageW(hwnd, WM_RESTORE_INSTANCE, 0, 0) != 0
    }
}

pub(crate) fn clipboard_get_text() -> Option<String> {
    // SAFETY: Standard Win32 `OpenClipboard` -> `GetClipboardData(CF_UNICODETEXT)` ->
    // `GlobalLock` -> bounded UTF-16 decode -> `GlobalUnlock` -> `CloseClipboard`.
    unsafe {
        if OpenClipboard(0) == 0 {
            return None;
        }
        let result = (|| -> Option<String> {
            let h_data = GetClipboardData(CF_UNICODETEXT);
            if h_data == 0 {
                return None;
            }
            let byte_len = GlobalSize(h_data);
            if byte_len < 2 {
                return None;
            }
            let ptr = GlobalLock(h_data).cast::<u16>();
            if ptr.is_null() {
                return None;
            }
            let max_units = byte_len / 2;
            let slice = core::slice::from_raw_parts(ptr, max_units);
            let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let text = String::from_utf16_lossy(&slice[..nul_pos]);
            let _ = GlobalUnlock(h_data);
            Some(text)
        })();
        let _ = CloseClipboard();
        result
    }
}

pub(crate) fn clipboard_set_text(text: &str) -> bool {
    let wide = to_wide_nul(text);
    let byte_len = wide.len().saturating_mul(2);
    // SAFETY: Allocates moveable global memory, copies NUL-terminated UTF-16 text into it, and
    // transfers ownership to the Win32 clipboard via `SetClipboardData` (freeing on failure).
    unsafe {
        if OpenClipboard(0) == 0 {
            return false;
        }
        let mut ok = false;
        if EmptyClipboard() != 0 {
            let h_mem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if h_mem != 0 {
                let dst = GlobalLock(h_mem).cast::<u16>();
                if !dst.is_null() {
                    core::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
                    let _ = GlobalUnlock(h_mem);
                    if SetClipboardData(CF_UNICODETEXT, h_mem) != 0 {
                        ok = true;
                    } else {
                        let _ = GlobalFree(h_mem);
                    }
                } else {
                    let _ = GlobalFree(h_mem);
                }
            }
        }
        let _ = CloseClipboard();
        ok
    }
}

// ── Shared Window State (owned on UI thread via Box<RefCell<Win32State>>) ─────────────────────

struct Win32State {
    hwnd: isize,
    client_w: u32,
    client_h: u32,
    min_w: i32,
    min_h: i32,
    scale: f32,
    visible: bool,
    enable_tray: bool,
    hide_to_tray_on_close: bool,
    taskbar_created_msg: u32,
    tray_registered: bool,
    shown_hide_balloon: bool,
    tray_state: TrayMenuState,
    icon_sm: isize,
    icon_mining_sm: isize,
    icon_lg: isize,
    icon_mining_lg: isize,
    h_cursor_arrow: isize,
    h_cursor_hand: isize,
    pointer_cursor: bool,
    pending_high_surrogate: Option<u16>,
    redraw_requested: bool,
    destroyed: bool,
    system_shutdown: bool,
    events: VecDeque<WindowEvent>,
}

impl Win32State {
    fn active_tray_icon(&self) -> isize {
        if self.tray_state.miner_running && self.icon_mining_sm != 0 {
            self.icon_mining_sm
        } else {
            self.icon_sm
        }
    }

    fn active_big_icon(&self) -> isize {
        if self.tray_state.miner_running && self.icon_mining_lg != 0 {
            self.icon_mining_lg
        } else {
            self.icon_lg
        }
    }

    fn register_or_update_tray(&mut self, add: bool) {
        if !self.enable_tray || self.hwnd == 0 {
            return;
        }
        let mut nid = NotifyIconDataW {
            h_wnd: self.hwnd,
            u_id: TRAY_ICON_ID,
            u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            u_callback_message: WM_TRAY_CALLBACK,
            h_icon: self.active_tray_icon(),
            ..NotifyIconDataW::default()
        };
        let tip = if self.tray_state.tooltip.is_empty() {
            "Credits Desktop"
        } else {
            self.tray_state.tooltip.as_str()
        };
        write_wide_fixed(&mut nid.sz_tip, tip);
        let msg = if add || !self.tray_registered {
            NIM_ADD
        } else {
            NIM_MODIFY
        };
        // SAFETY: `nid` has exact `cb_size`, NUL-terminated UTF-16 tip, and valid window/icon.
        let ok = unsafe { Shell_NotifyIconW(msg, &raw const nid) != 0 };
        if ok {
            self.tray_registered = true;
        } else if msg == NIM_MODIFY {
            // SAFETY: Re-registers tray icon if Windows Explorer dropped it.
            if unsafe { Shell_NotifyIconW(NIM_ADD, &raw const nid) != 0 } {
                self.tray_registered = true;
            }
        }
    }

    fn show_first_hide_balloon(&mut self) {
        if !self.enable_tray || !self.tray_registered || self.shown_hide_balloon || self.hwnd == 0 {
            return;
        }
        self.shown_hide_balloon = true;
        let mut nid = NotifyIconDataW {
            h_wnd: self.hwnd,
            u_id: TRAY_ICON_ID,
            u_flags: NIF_INFO | NIF_ICON | NIF_TIP,
            h_icon: self.active_tray_icon(),
            dw_info_flags: NIIF_INFO | NIIF_NOSOUND,
            ..NotifyIconDataW::default()
        };
        let tip = if self.tray_state.tooltip.is_empty() {
            "Credits Desktop"
        } else {
            self.tray_state.tooltip.as_str()
        };
        write_wide_fixed(&mut nid.sz_tip, tip);
        write_wide_fixed(&mut nid.sz_info_title, "Credits is running in the background");
        write_wide_fixed(
            &mut nid.sz_info,
            "Click the Credits icon in Hidden Icons to reopen, or right-click to stop and quit.",
        );
        // SAFETY: `nid` has valid `cb_size`, NUL-terminated UTF-16 strings, and registered tray ID.
        let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &raw const nid) };
    }

    fn hide_window_to_tray(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        // SAFETY: Hides top-level window without destroying it.
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_HIDE);
        }
        self.visible = false;
        self.show_first_hide_balloon();
    }

    fn restore_window(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        // SAFETY: Restores, shows, and brings the native window to the foreground cleanly.
        unsafe {
            let cmd = if IsIconic(self.hwnd) != 0 {
                SW_RESTORE
            } else {
                SW_SHOW
            };
            let _ = ShowWindow(self.hwnd, cmd);
            let _ = ShowWindow(self.hwnd, SW_SHOWNORMAL);
            let _ = SetForegroundWindow(self.hwnd);
            let _ = UpdateWindow(self.hwnd);
        }
        self.visible = true;
        self.redraw_requested = true;
    }

    fn show_tray_context_menu(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        let status_text = if self.tray_state.status_line.is_empty() {
            "Status: Ready".to_owned()
        } else {
            escape_menu_ampersands(&self.tray_state.status_line)
        };
        let miner_text = if self.tray_state.miner_label.is_empty() {
            if self.tray_state.miner_running {
                "Stop Miner".to_owned()
            } else {
                "Start Miner".to_owned()
            }
        } else {
            escape_menu_ampersands(&self.tray_state.miner_label)
        };

        // SAFETY: Standard Win32 popup menu lifecycle; every string is NUL-terminated UTF-16 and
        // the popup menu handle is always destroyed before returning.
        unsafe {
            let menu = CreatePopupMenu();
            if menu == 0 {
                return;
            }
            let open_w = to_wide_nul("Open Credits");
            let status_w = to_wide_nul(&status_text);
            let miner_w = to_wide_nul(&miner_text);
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
            let _ = AppendMenuW(menu, MF_STRING, IDM_TOGGLE_MINER, miner_w.as_ptr());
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
                    self.restore_window();
                    self.events
                        .push_back(WindowEvent::Tray(TrayAction::OpenWindow));
                }
                IDM_TOGGLE_MINER => {
                    self.events
                        .push_back(WindowEvent::Tray(TrayAction::ToggleMiner));
                }
                IDM_QUIT => {
                    self.events
                        .push_back(WindowEvent::Tray(TrayAction::QuitApp));
                }
                _ => {}
            }
        }
    }

    fn apply_tray_state(&mut self, next: TrayMenuState) {
        if self.tray_state == next {
            return;
        }
        let mining_changed = self.tray_state.miner_running != next.miner_running;
        self.tray_state = next;
        self.register_or_update_tray(false);
        if mining_changed && self.hwnd != 0 {
            let sm = self.active_tray_icon();
            let lg = self.active_big_icon();
            // SAFETY: Updates window small/large icons to match active mining indicator.
            unsafe {
                if sm != 0 {
                    let _ = SendMessageW(self.hwnd, WM_SETICON, ICON_SMALL, sm);
                }
                if lg != 0 {
                    let _ = SendMessageW(self.hwnd, WM_SETICON, ICON_BIG, lg);
                }
            }
        }
    }

    fn update_client_size(&mut self, w: u32, h: u32) {
        if w == 0 || h == 0 {
            return;
        }
        if w != self.client_w || h != self.client_h {
            self.client_w = w;
            self.client_h = h;
            self.events.push_back(WindowEvent::Resized {
                width: w,
                height: h,
                scale: self.scale,
            });
        }
        self.redraw_requested = true;
    }
}

// ── Window Procedure ───────────────────────────────────────────────────────────────────────────

unsafe extern "system" fn wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    if msg == WM_ERASEBKGND {
        return 1;
    }
    if msg == WM_PAINT {
        // SAFETY: Validates client update region so Win32 stops re-sending `WM_PAINT`.
        unsafe {
            let _ = ValidateRect(hwnd, null());
        }
    }

    // SAFETY: Queries `GWLP_USERDATA` holding a pinned `*const RefCell<Win32State>` (0 prior to
    // attachment or after teardown).
    let raw_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw_ptr == 0 {
        if msg == WM_PAINT {
            return 0;
        }
        // SAFETY: Delegates early/teardown messages to the default Win32 window procedure.
        return unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) };
    }

    let state_ptr = raw_ptr as *const RefCell<Win32State>;
    // SAFETY: `state_ptr` is non-null and owned on this UI thread for the lifetime of the guard,
    // which zeroes `GWLP_USERDATA` and calls `DestroyWindow` before dropping the `Box`.
    let cell = unsafe { &*state_ptr };

    // Handle `TaskbarCreated` broadcast (e.g., Explorer restart) to re-register tray icon.
    let taskbar_msg = cell.try_borrow().map(|s| s.taskbar_created_msg).unwrap_or(0);
    if taskbar_msg != 0 && msg == taskbar_msg {
        if let Ok(mut st) = cell.try_borrow_mut() {
            st.tray_registered = false;
            st.register_or_update_tray(true);
        }
        return 0;
    }

    match msg {
        WM_PAINT => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.redraw_requested = true;
            }
            0
        }
        WM_SETCURSOR => {
            if ((l_param as usize) & 0xFFFF) == HTCLIENT
                && let Ok(st) = cell.try_borrow()
            {
                let cursor = if st.pointer_cursor && st.h_cursor_hand != 0 {
                    st.h_cursor_hand
                } else {
                    st.h_cursor_arrow
                };
                if cursor != 0 {
                    // SAFETY: `cursor` is a valid standard system `HCURSOR` from `LoadCursorW`.
                    unsafe {
                        let _ = SetCursor(cursor);
                    }
                    return 1;
                }
            }
            // SAFETY: Let Win32 set resize/frame cursors outside the client area.
            unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
        }
        WM_GETMINMAXINFO => {
            if l_param != 0
                && let Ok(st) = cell.try_borrow()
            {
                let mut rc = Rect {
                    left: 0,
                    top: 0,
                    right: st.min_w.max(320),
                    bottom: st.min_h.max(240),
                };
                // SAFETY: `l_param` is a valid `*mut MinMaxInfo` passed by Win32.
                unsafe {
                    let style = GetWindowLongPtrW(hwnd, GWL_STYLE) as u32;
                    let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
                    let _ = AdjustWindowRectEx(&raw mut rc, style, 0, ex);
                    let mmi = &mut *(l_param as *mut MinMaxInfo);
                    mmi.pt_min_track_size.x = (rc.right - rc.left).max(320);
                    mmi.pt_min_track_size.y = (rc.bottom - rc.top).max(240);
                }
            }
            0
        }
        WM_SIZE => {
            if w_param != SIZE_MINIMIZED
                && let Ok(mut st) = cell.try_borrow_mut()
            {
                let raw = l_param as usize;
                let w = u32::from((raw & 0xFFFF) as u16);
                let h = u32::from(((raw >> 16) & 0xFFFF) as u16);
                st.update_client_size(w, h);
            }
            0
        }
        WM_DPICHANGED => {
            let new_dpi = u32::from((w_param & 0xFFFF) as u16);
            if let Ok(mut st) = cell.try_borrow_mut() {
                if (72..=480).contains(&new_dpi) {
                    st.scale = dpi_to_scale(new_dpi);
                }
                if l_param != 0 {
                    // SAFETY: `l_param` points to Windows' suggested DPI-scaled `RECT`.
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
                let mut rc = Rect::default();
                // SAFETY: Queries updated client area after DPI scaling.
                if unsafe { GetClientRect(hwnd, &raw mut rc) != 0 } {
                    let w = u32::try_from(rc.right.saturating_sub(rc.left)).unwrap_or(st.client_w);
                    let h = u32::try_from(rc.bottom.saturating_sub(rc.top)).unwrap_or(st.client_h);
                    if w > 0 && h > 0 {
                        st.client_w = w;
                        st.client_h = h;
                        let scale = st.scale;
                        st.events.push_back(WindowEvent::Resized {
                            width: w,
                            height: h,
                            scale,
                        });
                        st.redraw_requested = true;
                    }
                }
            }
            0
        }
        WM_MOUSEMOVE => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                let (x, y) = unpack_signed_xy(l_param);
                st.events.push_back(WindowEvent::MouseMove { x, y });
            }
            0
        }
        WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN => {
            // SAFETY: Focuses and captures mouse drag on the active window.
            unsafe {
                let _ = SetFocus(hwnd);
                let _ = SetCapture(hwnd);
            }
            if let Ok(mut st) = cell.try_borrow_mut() {
                let (x, y) = unpack_signed_xy(l_param);
                let button = match msg {
                    WM_RBUTTONDOWN => MouseButton::Right,
                    WM_MBUTTONDOWN => MouseButton::Middle,
                    _ => MouseButton::Left,
                };
                st.events.push_back(WindowEvent::MouseDown {
                    button,
                    x,
                    y,
                    modifiers: read_modifiers(),
                });
            }
            0
        }
        WM_LBUTTONUP | WM_RBUTTONUP | WM_MBUTTONUP => {
            // SAFETY: Releases mouse capture started on button press.
            unsafe {
                let _ = ReleaseCapture();
            }
            if let Ok(mut st) = cell.try_borrow_mut() {
                let (x, y) = unpack_signed_xy(l_param);
                let button = match msg {
                    WM_RBUTTONUP => MouseButton::Right,
                    WM_MBUTTONUP => MouseButton::Middle,
                    _ => MouseButton::Left,
                };
                st.events.push_back(WindowEvent::MouseUp {
                    button,
                    x,
                    y,
                    modifiers: read_modifiers(),
                });
            }
            0
        }
        WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                let (sx, sy) = unpack_signed_xy(l_param);
                let mut pt = Point {
                    x: sx as i32,
                    y: sy as i32,
                };
                // SAFETY: Converts screen wheel coordinates to window client coordinates.
                unsafe {
                    let _ = ScreenToClient(hwnd, &raw mut pt);
                }
                let raw_delta = (((w_param >> 16) & 0xFFFF) as u16) as i16;
                let lines = f32::from(raw_delta) / 120.0;
                let (dx, dy) = if msg == WM_MOUSEHWHEEL {
                    (lines, 0.0)
                } else {
                    (0.0, lines)
                };
                st.events.push_back(WindowEvent::MouseWheel {
                    dx,
                    dy,
                    x: pt.x as f32,
                    y: pt.y as f32,
                });
            }
            0
        }
        WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                let vk = (w_param & 0xFFFF) as u32;
                if let Some(key) = translate_win32_vk(vk) {
                    let modifiers = read_modifiers();
                    let ev = if matches!(msg, WM_KEYDOWN | WM_SYSKEYDOWN) {
                        WindowEvent::KeyDown { key, modifiers }
                    } else {
                        WindowEvent::KeyUp { key, modifiers }
                    };
                    st.events.push_back(ev);
                }
            }
            if matches!(msg, WM_KEYDOWN | WM_KEYUP) {
                0
            } else {
                // SAFETY: Forward `WM_SYSKEY*` (such as Alt+F4) to Win32 default handling.
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
        }
        WM_CHAR => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                let unit = (w_param & 0xFFFF) as u16;
                if let Some(ch) = decode_wm_char(unit, &mut st.pending_high_surrogate) {
                    st.events.push_back(WindowEvent::TextInput(ch.to_string()));
                }
            }
            0
        }
        WM_SETFOCUS => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.events.push_back(WindowEvent::FocusChanged(true));
                st.redraw_requested = true;
            }
            0
        }
        WM_KILLFOCUS => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.events.push_back(WindowEvent::FocusChanged(false));
            }
            0
        }
        WM_CLOSE => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                if st.hide_to_tray_on_close && st.enable_tray {
                    st.hide_window_to_tray();
                } else {
                    st.events.push_back(WindowEvent::CloseRequested);
                }
            }
            0
        }
        WM_QUERYENDSESSION | WM_ENDSESSION => {
            if let Ok(mut st) = cell.try_borrow_mut()
                && !st.system_shutdown
            {
                st.system_shutdown = true;
                st.events.push_back(WindowEvent::SystemShutdown);
            }
            1
        }
        WM_RESTORE_INSTANCE => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.restore_window();
                st.events.push_back(WindowEvent::ShowRequested);
            }
            0
        }
        WM_TRAY_CALLBACK => {
            let tray_ev = (l_param as u32) & 0xFFFF;
            match tray_ev {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    if let Ok(mut st) = cell.try_borrow_mut() {
                        st.restore_window();
                        st.events
                            .push_back(WindowEvent::Tray(TrayAction::OpenWindow));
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
        WM_DESTROY => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.destroyed = true;
            }
            0
        }
        _ => {
            // SAFETY: Default Win32 window procedure for unhandled messages.
            unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
        }
    }
}

// ── RAII Window Guard ──────────────────────────────────────────────────────────────────────────

struct Win32WindowGuard {
    state: Box<RefCell<Win32State>>,
    h_instance: isize,
    class_name_w: Vec<u16>,
    class_registered: bool,
    bg_brush: isize,
}

impl Win32WindowGuard {
    fn blit_framebuffer(&self, fb: &SoftwareFramebuffer) {
        let hwnd = self.state.borrow().hwnd;
        if hwnd == 0 || fb.width == 0 || fb.height == 0 {
            return;
        }
        let expected = (fb.width as usize).saturating_mul(fb.height as usize);
        if fb.pixels.len() < expected {
            return;
        }
        let w_i32 = i32::try_from(fb.width).unwrap_or(i32::MAX);
        let h_i32 = i32::try_from(fb.height).unwrap_or(i32::MAX);
        let bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: size_of::<BitmapInfoHeader>() as u32,
                bi_width: w_i32,
                bi_height: h_i32.saturating_neg(), // top-down DIB
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                ..BitmapInfoHeader::default()
            },
            bmi_colors: [0],
        };

        // SAFETY: `hwnd` is a live window on this thread, `fb.pixels` holds at least
        // `w_i32 * h_i32` little-endian `0xAARRGGBB` (`BGRA` in memory) 32-bit pixels matching
        // `BI_RGB` top-down 32bpp DIB layout, and `hdc` is released immediately afterward.
        unsafe {
            let hdc = GetDC(hwnd);
            if hdc != 0 {
                let _ = StretchDIBits(
                    hdc,
                    0,
                    0,
                    w_i32,
                    h_i32,
                    0,
                    0,
                    w_i32,
                    h_i32,
                    fb.pixels.as_ptr().cast::<c_void>(),
                    &raw const bmi,
                    DIB_RGB_COLORS,
                    SRCCOPY,
                );
                let _ = ReleaseDC(hwnd, hdc);
            }
        }
    }

    fn sync_from_handle(&self, handle: &mut WindowHandle) {
        let mut st = self.state.borrow_mut();

        if let Some(title) = handle.take_pending_title()
            && st.hwnd != 0
        {
            let wide = to_wide_nul(&title);
            // SAFETY: `st.hwnd` is valid and `wide` is NUL-terminated UTF-16.
            unsafe {
                let _ = SetWindowTextW(st.hwnd, wide.as_ptr());
            }
        }

        if let Some(tray) = handle.take_pending_tray_state() {
            st.apply_tray_state(tray);
        }

        if let Some(want_vis) = handle.take_pending_visibility() {
            if want_vis {
                st.restore_window();
            } else {
                st.hide_window_to_tray();
            }
        }

        let want_pointer = handle.wants_pointer_cursor();
        if st.pointer_cursor != want_pointer {
            st.pointer_cursor = want_pointer;
            if st.visible && st.hwnd != 0 {
                let mut pt = Point::default();
                let mut rc = Rect::default();
                // SAFETY: Checks whether the mouse is currently inside our client rect before
                // updating the live cursor immediately.
                unsafe {
                    if GetCursorPos(&raw mut pt) != 0
                        && ScreenToClient(st.hwnd, &raw mut pt) != 0
                        && GetClientRect(st.hwnd, &raw mut rc) != 0
                        && pt.x >= rc.left
                        && pt.x < rc.right
                        && pt.y >= rc.top
                        && pt.y < rc.bottom
                    {
                        let cursor = if want_pointer && st.h_cursor_hand != 0 {
                            st.h_cursor_hand
                        } else {
                            st.h_cursor_arrow
                        };
                        if cursor != 0 {
                            let _ = SetCursor(cursor);
                        }
                    }
                }
            }
        }

        if handle.take_redraw_requested() {
            st.redraw_requested = true;
        }
        handle.set_visible_actual(st.visible);
    }
}

impl Drop for Win32WindowGuard {
    fn drop(&mut self) {
        let (hwnd, tray_registered, destroyed, icons) = {
            let mut st = self.state.borrow_mut();
            let out = (
                st.hwnd,
                st.tray_registered,
                st.destroyed,
                [
                    st.icon_sm,
                    st.icon_mining_sm,
                    st.icon_lg,
                    st.icon_mining_lg,
                ],
            );
            st.hwnd = 0;
            st.tray_registered = false;
            out
        };

        // SAFETY: Deterministic cleanup of tray icon, window, icons, background brush, and class
        // registration in reverse initialization order; `GWLP_USERDATA` is cleared prior to
        // `DestroyWindow` so late teardown messages cannot dereference `self.state`.
        unsafe {
            if hwnd != 0 && tray_registered {
                let nid = NotifyIconDataW {
                    h_wnd: hwnd,
                    u_id: TRAY_ICON_ID,
                    ..NotifyIconDataW::default()
                };
                let _ = Shell_NotifyIconW(NIM_DELETE, &raw const nid);
            }
            if hwnd != 0 && !destroyed {
                let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let _ = DestroyWindow(hwnd);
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
                let _ = UnregisterClassW(self.class_name_w.as_ptr(), self.h_instance);
            }
        }
    }
}

// ── Native Win32 Event Loop Entrypoint ─────────────────────────────────────────────────────────

pub(crate) fn run_win32_window<C: WindowHostCallbacks>(
    config: WindowConfig,
    mut callbacks: C,
) -> Result<(), String> {
    // SAFETY: Read-only desktop window station availability check.
    if unsafe { GetDesktopWindow() == 0 } {
        return Err("Windows desktop window station is unavailable".to_owned());
    }

    if config.detach_console && launched_without_parent_terminal() {
        // SAFETY: Detaches only a standalone temporary console owned solely by this process.
        unsafe {
            let _ = FreeConsole();
        }
    }

    enable_dpi_awareness();

    // SAFETY: Queries current executable's base `HINSTANCE`.
    let h_instance = unsafe { GetModuleHandleW(null()) };

    let icon_sm = create_credits_hicon(16, false);
    let icon_mining_sm = create_credits_hicon(16, true);
    let icon_lg = create_credits_hicon(32, false);
    let icon_mining_lg = create_credits_hicon(32, true);

    // SAFETY: Standard system cursors (`IDC_ARROW`, `IDC_HAND`) and dark background brush.
    let (h_cursor_arrow, h_cursor_hand, bg_brush) = unsafe {
        (
            LoadCursorW(0, IDC_ARROW as *const u16),
            LoadCursorW(0, IDC_HAND as *const u16),
            CreateSolidBrush(0x0019_0F0B), // RGB(11, 15, 25)
        )
    };

    let class_name = sanitize_app_id(&config.app_id);
    let class_name_w = to_wide_nul(&class_name);

    let wc = WndClassExW {
        cb_size: size_of::<WndClassExW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW | CS_OWNDC,
        lpfn_wnd_proc: wnd_proc,
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance,
        h_icon: icon_lg,
        h_cursor: h_cursor_arrow,
        hbr_background: bg_brush,
        lpsz_menu_name: null(),
        lpsz_class_name: class_name_w.as_ptr(),
        h_icon_sm: icon_sm,
    };

    // SAFETY: `wc` is fully initialized with NUL-terminated UTF-16 `class_name_w`.
    let class_atom = unsafe { RegisterClassExW(&raw const wc) };
    let class_registered = if class_atom != 0 {
        true
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_CLASS_ALREADY_EXISTS) {
            false
        } else {
            // SAFETY: Clean up allocated GDI/icon resources on class registration failure.
            unsafe {
                for h in [icon_sm, icon_mining_sm, icon_lg, icon_mining_lg] {
                    if h != 0 {
                        let _ = DestroyIcon(h);
                    }
                }
                if bg_brush != 0 {
                    let _ = DeleteObject(bg_brush);
                }
            }
            return Err(format!("Win32 RegisterClassExW failed: {err}"));
        }
    };

    // Compute centered outer window bounds clamped within primary monitor work area.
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
        // SAFETY: Fallback screen size query.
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
    let desired_w = i32::try_from(config.width.max(320)).unwrap_or(1280);
    let desired_h = i32::try_from(config.height.max(240)).unwrap_or(820);
    let mut outer = Rect {
        left: 0,
        top: 0,
        right: desired_w,
        bottom: desired_h,
    };
    // SAFETY: Computes outer window dimensions from requested client size.
    unsafe {
        let _ = AdjustWindowRectEx(&raw mut outer, style, 0, ex_style);
    }
    let win_w = (outer.right - outer.left).min(work_w).max(320);
    let win_h = (outer.bottom - outer.top).min(work_h).max(240);
    let win_x = work_x + ((work_w - win_w) / 2).max(0);
    let win_y = work_y + ((work_h - win_h) / 2).max(0);

    let title_w = to_wide_nul(&config.title);
    // SAFETY: `class_name_w` is registered and NUL-terminated; `title_w` is NUL-terminated.
    let hwnd = unsafe {
        CreateWindowExW(
            ex_style,
            class_name_w.as_ptr(),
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
        // SAFETY: Releases all allocated handles on window creation failure.
        unsafe {
            for h in [icon_sm, icon_mining_sm, icon_lg, icon_mining_lg] {
                if h != 0 {
                    let _ = DestroyIcon(h);
                }
            }
            if bg_brush != 0 {
                let _ = DeleteObject(bg_brush);
            }
            if class_registered {
                let _ = UnregisterClassW(class_name_w.as_ptr(), h_instance);
            }
        }
        return Err(format!("Win32 CreateWindowExW failed: {err}"));
    }

    if config.dark_titlebar {
        enable_dark_title_bar(hwnd);
    }

    let taskbar_w = to_wide_nul("TaskbarCreated");
    // SAFETY: Registers the Windows Explorer taskbar creation broadcast message.
    let taskbar_created_msg = unsafe { RegisterWindowMessageW(taskbar_w.as_ptr()) };

    let dpi = query_window_dpi(hwnd);
    let scale = dpi_to_scale(dpi);

    let mut client_rc = Rect::default();
    // SAFETY: Queries actual initial client rectangle of the newly created window.
    let (client_w, client_h) = if unsafe { GetClientRect(hwnd, &raw mut client_rc) != 0 } {
        let cw = u32::try_from(client_rc.right.saturating_sub(client_rc.left)).unwrap_or(config.width);
        let ch = u32::try_from(client_rc.bottom.saturating_sub(client_rc.top)).unwrap_or(config.height);
        (cw.max(1), ch.max(1))
    } else {
        (config.width.max(1), config.height.max(1))
    };

    let initial_tray = TrayMenuState {
        tooltip: if config.tray_tooltip.is_empty() {
            config.title.clone()
        } else {
            config.tray_tooltip.clone()
        },
        ..TrayMenuState::default()
    };

    let guard = Win32WindowGuard {
        state: Box::new(RefCell::new(Win32State {
            hwnd,
            client_w,
            client_h,
            min_w: i32::try_from(config.min_width).unwrap_or(860),
            min_h: i32::try_from(config.min_height).unwrap_or(560),
            scale,
            visible: true,
            enable_tray: config.enable_tray,
            hide_to_tray_on_close: config.hide_to_tray_on_close,
            taskbar_created_msg,
            tray_registered: false,
            shown_hide_balloon: false,
            tray_state: initial_tray,
            icon_sm,
            icon_mining_sm,
            icon_lg,
            icon_mining_lg,
            h_cursor_arrow,
            h_cursor_hand,
            pointer_cursor: false,
            pending_high_surrogate: None,
            redraw_requested: true,
            destroyed: false,
            system_shutdown: false,
            events: VecDeque::with_capacity(32),
        })),
        h_instance,
        class_name_w,
        class_registered,
        bg_brush,
    };

    let state_ptr = (&*guard.state) as *const RefCell<Win32State> as isize;
    // SAFETY: `guard.state` is pinned in a `Box` owned by `guard`, whose `Drop` clears
    // `GWLP_USERDATA` and destroys `hwnd` before freeing `state`.
    unsafe {
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr);
    }

    if config.enable_tray {
        guard.state.borrow_mut().register_or_update_tray(true);
    }

    // SAFETY: Double-`ShowWindow` consumes any inherited `STARTUPINFO.wShowWindow` (such as
    // `SW_SHOWMINNOACTIVE` / `SW_HIDE` from Start Menu shortcuts), guaranteeing the native
    // window is shown, restored, and brought to the foreground on startup.
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
        let _ = SetForegroundWindow(hwnd);
        let _ = UpdateWindow(hwnd);
    }

    let mut fb = SoftwareFramebuffer::new(client_w, client_h);
    let mut handle = WindowHandle::new(true);

    callbacks.on_event(
        WindowEvent::Resized {
            width: client_w,
            height: client_h,
            scale,
        },
        &mut handle,
    );
    guard.sync_from_handle(&mut handle);

    let mut last_frame = Instant::now();
    let mut msg = Msg::default();

    loop {
        // 1. Drain all pending Win32 messages without blocking.
        let mut saw_wm_quit = false;
        // SAFETY: Non-blocking Win32 message pump on the window-owning UI thread.
        unsafe {
            while PeekMessageW(&raw mut msg, 0, 0, 0, PM_REMOVE) != 0 {
                if msg.message == WM_QUIT {
                    saw_wm_quit = true;
                } else {
                    let _ = TranslateMessage(&raw const msg);
                    let _ = DispatchMessageW(&raw const msg);
                }
            }
        }

        // 2. Dispatch queued normalized events to application callbacks.
        loop {
            let next_ev = guard.state.borrow_mut().events.pop_front();
            let Some(ev) = next_ev else {
                break;
            };
            if let WindowEvent::Resized { width, height, .. } = ev
                && width > 0
                && height > 0
                && (fb.width != width || fb.height != height)
            {
                fb.resize(width, height);
            }
            let is_shutdown = matches!(ev, WindowEvent::SystemShutdown);
            callbacks.on_event(ev, &mut handle);
            guard.sync_from_handle(&mut handle);
            if is_shutdown {
                handle.request_quit();
            }
            if handle.quit_requested() {
                break;
            }
        }

        if handle.quit_requested() || saw_wm_quit || guard.state.borrow().destroyed {
            break;
        }

        // 3. Render frame & present to screen when visible.
        let now = Instant::now();
        let dt_secs = now
            .duration_since(last_frame)
            .as_secs_f32()
            .clamp(0.0001, 0.25);
        last_frame = now;

        let visible = guard.state.borrow().visible;
        handle.set_visible_actual(visible);
        callbacks.on_frame(&mut fb, dt_secs, &mut handle);
        guard.sync_from_handle(&mut handle);

        if handle.quit_requested() {
            break;
        }

        if guard.state.borrow().visible {
            guard.state.borrow_mut().redraw_requested = false;
            guard.blit_framebuffer(&fb);
        }

        // 4. Sleep efficiently until the next Win32 message or frame budget expires.
        let wait_ms = if guard.state.borrow().visible { 16 } else { 100 };
        // SAFETY: Zero kernel handles; blocks efficiently in kernel until input/window message
        // arrives or `wait_ms` elapses.
        unsafe {
            let _ = MsgWaitForMultipleObjects(0, null(), 0, wait_ms, QS_ALLINPUT);
        }
    }

    Ok(())
}
