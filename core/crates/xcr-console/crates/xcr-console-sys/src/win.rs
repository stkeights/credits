// SPDX-License-Identifier: AGPL-3.0-only
//! Native Win32 `kernel32` Console & Process FFI (zero `powershell.exe` / `tasklist.exe` / `taskkill.exe`),
//! with pre-init code-page/mode snapshots, `SetConsoleCtrlHandler` restoration, and unbuffered secret reads.

use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crate::{Event, EventRing, Key, ShutdownSignal, push_coalesced_resize, size, wipe_option_u16};

const STD_INPUT_HANDLE: u32 = -10i32 as u32;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;

const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
const ENABLE_LINE_INPUT: u32 = 0x0002;
const ENABLE_ECHO_INPUT: u32 = 0x0004;
const ENABLE_WINDOW_INPUT: u32 = 0x0008;
const ENABLE_QUICK_EDIT_MODE: u32 = 0x0040;
const ENABLE_EXTENDED_FLAGS: u32 = 0x0080;

const ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
const CP_UTF8: u32 = 65001;

const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const KEY_EVENT: u16 = 0x0001;
const WINDOW_BUFFER_SIZE_EVENT: u16 = 0x0004;

const RIGHT_ALT_PRESSED: u32 = 0x0001;
const LEFT_ALT_PRESSED: u32 = 0x0002;
const RIGHT_CTRL_PRESSED: u32 = 0x0004;
const LEFT_CTRL_PRESSED: u32 = 0x0008;

const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const STILL_ACTIVE: u32 = 259;

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const CTRL_CLOSE_EVENT: u32 = 2;
const CTRL_LOGOFF_EVENT: u32 = 5;
const CTRL_SHUTDOWN_EVENT: u32 = 6;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Coord {
    x: i16,
    y: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmallRect {
    left: i16,
    top: i16,
    right: i16,
    bottom: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ConsoleScreenBufferInfo {
    size: Coord,
    cursor_position: Coord,
    attributes: u16,
    window: SmallRect,
    maximum_window_size: Coord,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KeyEventRecord {
    b_key_down: i32,
    w_repeat_count: u16,
    w_virtual_key_code: u16,
    w_virtual_scan_code: u16,
    u_char: u16,
    dw_control_key_state: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputRecord {
    event_type: u16,
    _pad: u16,
    event: KeyEventRecord,
}

const _: () = assert!(
    std::mem::size_of::<KeyEventRecord>() == 16
        && std::mem::size_of::<InputRecord>() == 20
        && std::mem::align_of::<InputRecord>() == 4
);

type ConsoleCtrlHandler = unsafe extern "system" fn(u32) -> i32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(nStdHandle: u32) -> isize;
    fn GetConsoleMode(hConsoleHandle: isize, lpMode: *mut u32) -> i32;
    fn SetConsoleMode(hConsoleHandle: isize, dwMode: u32) -> i32;
    fn GetConsoleScreenBufferInfo(
        hConsoleOutput: isize,
        lpConsoleScreenBufferInfo: *mut ConsoleScreenBufferInfo,
    ) -> i32;
    fn GetConsoleOutputCP() -> u32;
    fn GetConsoleCP() -> u32;
    fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
    fn SetConsoleCP(wCodePageID: u32) -> i32;
    fn SetConsoleCtrlHandler(handler_routine: Option<ConsoleCtrlHandler>, add: i32) -> i32;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn GetNumberOfConsoleInputEvents(hConsoleInput: isize, lpcNumberOfEvents: *mut u32) -> i32;
    fn ReadConsoleInputW(
        hConsoleInput: isize,
        lpBuffer: *mut InputRecord,
        nLength: u32,
        lpNumberOfEventsRead: *mut u32,
    ) -> i32;
    fn ReadConsoleW(
        hConsoleInput: isize,
        lpBuffer: *mut u16,
        nNumberOfCharsToRead: u32,
        lpNumberOfCharsRead: *mut u32,
        pInputControl: *mut core::ffi::c_void,
    ) -> i32;
    fn ReadFile(
        hFile: isize,
        lpBuffer: *mut u8,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut core::ffi::c_void,
    ) -> i32;
    fn WriteFile(
        hFile: isize,
        lpBuffer: *const u8,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut core::ffi::c_void,
    ) -> i32;
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn GetExitCodeProcess(hProcess: isize, lpExitCode: *mut u32) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
    fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
    fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> isize;
    fn GlobalLock(hMem: isize) -> *mut core::ffi::c_void;
    fn GlobalUnlock(hMem: isize) -> i32;
    fn GlobalFree(hMem: isize) -> isize;
    fn GlobalSize(hMem: isize) -> usize;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn OpenClipboard(hWndNewOwner: isize) -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(uFormat: u32, hMem: isize) -> isize;
    fn GetClipboardData(uFormat: u32) -> isize;
    fn CloseClipboard() -> i32;
}

static VT_OUTPUT_ENABLED: AtomicBool = AtomicBool::new(false);

pub(crate) fn vt_output_enabled() -> bool {
    VT_OUTPUT_ENABLED.load(Ordering::Relaxed)
}

const GMEM_MOVEABLE: u32 = 0x0002;
const CF_UNICODETEXT: u32 = 13;

#[derive(Clone, Copy)]
struct InitialConsole {
    orig_out_cp: u32,
    orig_in_cp: u32,
    orig_out_mode: Option<u32>,
}

static INITIAL_CONSOLE: OnceLock<InitialConsole> = OnceLock::new();

/// Captures and returns the untouched Windows console code pages and stdout mode BEFORE
/// `init_console()` mutates them to UTF-8 + virtual terminal processing (zero `.expect()`).
fn initial_console() -> InitialConsole {
    *INITIAL_CONSOLE.get_or_init(|| {
        // SAFETY: Read-only queries of process console code pages and stdout mode.
        unsafe {
            let orig_out_cp = GetConsoleOutputCP();
            let orig_in_cp = GetConsoleCP();
            let handle = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut mode: u32 = 0;
            let orig_out_mode =
                (handle != 0 && handle != -1 && GetConsoleMode(handle, &raw mut mode) != 0)
                    .then_some(mode);
            InitialConsole {
                orig_out_cp,
                orig_in_cp,
                orig_out_mode,
            }
        }
    })
}

/// Snapshots the initial Windows console code pages and stdout mode once per process.
pub(crate) fn snapshot_initial_console() {
    let _ = initial_console();
}

/// Atomic saved console state for `SetConsoleCtrlHandler` (`0 = idle`, `1 = updating`, `2 = active`).
static CTRL_STATE: AtomicU8 = AtomicU8::new(0);
static CTRL_STDIN_HANDLE: AtomicIsize = AtomicIsize::new(0);
static CTRL_STDOUT_HANDLE: AtomicIsize = AtomicIsize::new(0);
static CTRL_HAS_IN_MODE: AtomicBool = AtomicBool::new(false);
static CTRL_ORIG_IN_MODE: AtomicU32 = AtomicU32::new(0);
static CTRL_HAS_OUT_MODE: AtomicBool = AtomicBool::new(false);
static CTRL_ORIG_OUT_MODE: AtomicU32 = AtomicU32::new(0);
static CTRL_ORIG_OUT_CP: AtomicU32 = AtomicU32::new(0);
static CTRL_ORIG_IN_CP: AtomicU32 = AtomicU32::new(0);
static CTRL_ALT_SCREEN: AtomicBool = AtomicBool::new(false);

#[inline]
pub(crate) const fn map_win_ctrl_type(ctrl_type: u32) -> Option<ShutdownSignal> {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => Some(ShutdownSignal::Interrupt),
        CTRL_CLOSE_EVENT => Some(ShutdownSignal::ConsoleClose),
        CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => Some(ShutdownSignal::Terminate),
        _ => None,
    }
}

unsafe extern "system" fn graceful_shutdown_ctrl_handler(ctrl_type: u32) -> i32 {
    let Some(sig) = map_win_ctrl_type(ctrl_type) else {
        return 0;
    };
    crate::record_shutdown_signal(sig);
    // Return TRUE (1) so Windows grants the shutdown grace window instead of immediately
    // hard-killing the process mid-WAL-write (`S5-C5`).
    1
}

pub(crate) fn install_graceful_shutdown_handlers() -> io::Result<()> {
    // SAFETY: Registers `graceful_shutdown_ctrl_handler` once via Win32 `SetConsoleCtrlHandler`.
    let ok = unsafe { SetConsoleCtrlHandler(Some(graceful_shutdown_ctrl_handler), 1) != 0 };
    if ok {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    if crate::is_graceful_shutdown_installed() {
        if let Some(sig) = map_win_ctrl_type(ctrl_type) {
            crate::record_shutdown_signal(sig);
            // Let the cooperative TUI/daemon loop observe `shutdown_requested()`, flush WAL,
            // and restore console modes cleanly via RAII `Drop` without racing stdout.
            return 1;
        }
        return 0;
    }
    if CTRL_STATE.load(Ordering::Acquire) == 2 {
        let stdin_h = CTRL_STDIN_HANDLE.load(Ordering::Relaxed);
        let stdout_h = CTRL_STDOUT_HANDLE.load(Ordering::Relaxed);
        // SAFETY: Restores saved console echo/mode/code-pages on Ctrl-C / Ctrl-Break / Close.
        unsafe {
            if CTRL_ALT_SCREEN.load(Ordering::Relaxed) && stdout_h != 0 && stdout_h != -1 {
                let reset = b"\x1b[0m\x1b[?25h\x1b[?1049l";
                let mut written: u32 = 0;
                let _ = WriteFile(
                    stdout_h,
                    reset.as_ptr(),
                    reset.len() as u32,
                    &raw mut written,
                    core::ptr::null_mut(),
                );
            }
            if CTRL_HAS_IN_MODE.load(Ordering::Relaxed) && stdin_h != 0 && stdin_h != -1 {
                let _ = SetConsoleMode(stdin_h, CTRL_ORIG_IN_MODE.load(Ordering::Relaxed));
            }
            if CTRL_HAS_OUT_MODE.load(Ordering::Relaxed) && stdout_h != 0 && stdout_h != -1 {
                let _ = SetConsoleMode(stdout_h, CTRL_ORIG_OUT_MODE.load(Ordering::Relaxed));
            }
            let out_cp = CTRL_ORIG_OUT_CP.load(Ordering::Relaxed);
            if out_cp != 0 {
                let _ = SetConsoleOutputCP(out_cp);
            }
            let in_cp = CTRL_ORIG_IN_CP.load(Ordering::Relaxed);
            if in_cp != 0 {
                let _ = SetConsoleCP(in_cp);
            }
        }
    }
    // Return FALSE (0) so the OS runs default termination after restoring the console.
    0
}

struct CtrlHandlerGuard {
    installed: bool,
}

impl CtrlHandlerGuard {
    fn install(
        stdin_handle: isize,
        orig_in_mode: Option<u32>,
        stdout_handle: isize,
        orig_out_mode: Option<u32>,
        orig_out_cp: u32,
        orig_in_cp: u32,
        alt_screen: bool,
    ) -> Self {
        if CTRL_STATE
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Self { installed: false };
        }
        CTRL_STDIN_HANDLE.store(stdin_handle, Ordering::Relaxed);
        CTRL_STDOUT_HANDLE.store(stdout_handle, Ordering::Relaxed);
        CTRL_HAS_IN_MODE.store(orig_in_mode.is_some(), Ordering::Relaxed);
        CTRL_ORIG_IN_MODE.store(orig_in_mode.unwrap_or(0), Ordering::Relaxed);
        CTRL_HAS_OUT_MODE.store(orig_out_mode.is_some(), Ordering::Relaxed);
        CTRL_ORIG_OUT_MODE.store(orig_out_mode.unwrap_or(0), Ordering::Relaxed);
        CTRL_ORIG_OUT_CP.store(orig_out_cp, Ordering::Relaxed);
        CTRL_ORIG_IN_CP.store(orig_in_cp, Ordering::Relaxed);
        CTRL_ALT_SCREEN.store(alt_screen, Ordering::Relaxed);
        CTRL_STATE.store(2, Ordering::Release);
        // SAFETY: Registers `console_ctrl_handler` with Win32 console control dispatcher.
        let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) != 0 };
        if !ok {
            CTRL_STATE.store(0, Ordering::Release);
        }
        Self { installed: ok }
    }

    fn uninstall(&mut self) {
        if !self.installed {
            return;
        }
        self.installed = false;
        // SAFETY: Removes previously registered `console_ctrl_handler`.
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
        }
        CTRL_STATE.store(0, Ordering::Release);
    }
}

impl Drop for CtrlHandlerGuard {
    fn drop(&mut self) {
        self.uninstall();
    }
}

pub(crate) struct SavedConsole {
    pub(crate) stdin_handle: isize,
    orig_in_mode: Option<u32>,
    stdout_handle: isize,
    orig_out_mode: Option<u32>,
    orig_out_cp: u32,
    orig_in_cp: u32,
    ctrl_guard: CtrlHandlerGuard,
}

struct HandleGuard(isize);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != -1 {
            // SAFETY: `self.0` was returned by `OpenProcess` and has not been closed yet.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub(crate) fn enable_vt_and_utf8() {
    let _ = initial_console();
    // SAFETY: Standard Win32 console calls on process stdout handle; invalid handles are skipped.
    unsafe {
        let _ = SetConsoleOutputCP(CP_UTF8);
        let _ = SetConsoleCP(CP_UTF8);
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle != 0 && handle != -1 {
            let mut mode: u32 = 0;
            if GetConsoleMode(handle, &raw mut mode) != 0 {
                if SetConsoleMode(
                    handle,
                    mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING,
                ) != 0
                {
                    VT_OUTPUT_ENABLED.store(true, Ordering::Relaxed);
                } else {
                    let _ = SetConsoleMode(handle, mode | ENABLE_PROCESSED_OUTPUT);
                }
            }
        }
    }
}

pub(crate) fn query_size() -> Option<(usize, usize)> {
    // SAFETY: `info` is stack-allocated and zeroed; `GetConsoleScreenBufferInfo` writes to it
    // only when `handle` is a valid console screen buffer.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle == 0 || handle == -1 {
            return None;
        }
        let mut info = ConsoleScreenBufferInfo::default();
        if GetConsoleScreenBufferInfo(handle, &raw mut info) == 0 {
            return None;
        }
        let cols = (i32::from(info.window.right) - i32::from(info.window.left) + 1).max(0) as usize;
        let rows = (i32::from(info.window.bottom) - i32::from(info.window.top) + 1).max(0) as usize;
        (cols > 0 && rows > 0).then_some((cols, rows))
    }
}

pub(crate) fn enter_raw_mode() -> Option<SavedConsole> {
    let initial = initial_console();
    // SAFETY: Queries and updates console modes on valid standard handles, preserving the
    // original pre-init modes and code pages so `restore_raw_mode` and `CtrlHandlerGuard` restore them.
    unsafe {
        let stdin_handle = GetStdHandle(STD_INPUT_HANDLE);
        if stdin_handle == 0 || stdin_handle == -1 {
            return None;
        }
        let stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if stdout_handle == 0 || stdout_handle == -1 {
            return None;
        }
        let mut in_mode: u32 = 0;
        if GetConsoleMode(stdin_handle, &raw mut in_mode) == 0 {
            return None;
        }
        let orig_in_mode = Some(in_mode);
        let mut out_mode: u32 = 0;
        if GetConsoleMode(stdout_handle, &raw mut out_mode) == 0 {
            return None;
        }
        let orig_out_mode = initial.orig_out_mode.or(Some(out_mode));

        let mut ctrl_guard = CtrlHandlerGuard::install(
            stdin_handle,
            orig_in_mode,
            stdout_handle,
            orig_out_mode,
            initial.orig_out_cp,
            initial.orig_in_cp,
            true,
        );

        let raw_in = (in_mode
            & !(ENABLE_LINE_INPUT
                | ENABLE_ECHO_INPUT
                | ENABLE_PROCESSED_INPUT
                | ENABLE_QUICK_EDIT_MODE))
            | ENABLE_WINDOW_INPUT
            | ENABLE_EXTENDED_FLAGS;
        if SetConsoleMode(stdin_handle, raw_in) == 0 {
            ctrl_guard.uninstall();
            return None;
        }
        if SetConsoleMode(
            stdout_handle,
            out_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        ) != 0
        {
            VT_OUTPUT_ENABLED.store(true, Ordering::Relaxed);
        } else {
            let _ = SetConsoleMode(stdout_handle, out_mode | ENABLE_PROCESSED_OUTPUT);
        }
        Some(SavedConsole {
            stdin_handle,
            orig_in_mode,
            stdout_handle,
            orig_out_mode,
            orig_out_cp: initial.orig_out_cp,
            orig_in_cp: initial.orig_in_cp,
            ctrl_guard,
        })
    }
}

pub(crate) fn restore_raw_mode(mut saved: SavedConsole) {
    // SAFETY: Restores the exact pre-init modes and console code pages.
    unsafe {
        if let Some(mode) = saved.orig_in_mode
            && saved.stdin_handle != 0
            && saved.stdin_handle != -1
        {
            let _ = SetConsoleMode(saved.stdin_handle, mode);
        }
        if let Some(mode) = saved.orig_out_mode
            && saved.stdout_handle != 0
            && saved.stdout_handle != -1
        {
            let _ = SetConsoleMode(saved.stdout_handle, mode);
        }
        if saved.orig_out_cp != 0 {
            let _ = SetConsoleOutputCP(saved.orig_out_cp);
        }
        if saved.orig_in_cp != 0 {
            let _ = SetConsoleCP(saved.orig_in_cp);
        }
    }
    saved.ctrl_guard.uninstall();
}

pub(crate) fn poll_console_events(
    stdin_handle: isize,
    timeout: Duration,
    high_surrogate: &mut Option<u16>,
    queue: &mut EventRing,
) {
    if stdin_handle == 0 || stdin_handle == -1 {
        return;
    }
    struct WipeInputRecords([InputRecord; 32]);
    impl Drop for WipeInputRecords {
        fn drop(&mut self) {
            xcr_secrets::zeroize_slice(&mut self.0);
        }
    }

    let capped = timeout.min(Duration::from_millis(1000));
    let deadline = Instant::now() + capped;
    let mut first_pass = true;
    let mut buf = WipeInputRecords([InputRecord::default(); 32]);

    loop {
        if crate::shutdown_requested() {
            return;
        }
        let mut avail: u32 = 0;
        // SAFETY: `stdin_handle` is a valid console input handle checked in `enter_raw_mode`.
        let ok = unsafe { GetNumberOfConsoleInputEvents(stdin_handle, &raw mut avail) != 0 };
        if !ok {
            return;
        }
        if avail == 0 {
            let wait_ms = if capped.is_zero() {
                if !first_pass {
                    return;
                }
                0
            } else {
                let now = Instant::now();
                if now >= deadline {
                    return;
                }
                deadline
                    .saturating_duration_since(now)
                    .as_millis()
                    .min(1000) as u32
            };
            // SAFETY: Waits on the console input handle for up to `wait_ms` milliseconds.
            let rc = unsafe { WaitForSingleObject(stdin_handle, wait_ms) };
            if rc != WAIT_OBJECT_0 {
                return;
            }
            // SAFETY: `stdin_handle` is a valid console input handle checked in `enter_raw_mode`.
            let ok_after =
                unsafe { GetNumberOfConsoleInputEvents(stdin_handle, &raw mut avail) != 0 };
            if !ok_after || avail == 0 {
                return;
            }
        }
        first_pass = false;

        while avail > 0 {
            // Each KEY_EVENT expands to at most 64 repeated events; cap the Win32 read batch so
            // large pastes stay in the OS console input buffer across polls with zero drops and
            // zero heap reallocation of `EventRing`.
            let max_recs = (queue.remaining() / 64).min(buf.0.len());
            if max_recs == 0 {
                break;
            }
            let to_read = avail.min(max_recs as u32);
            let mut read_count: u32 = 0;
            // SAFETY: `buf.0` has capacity `buf.0.len() >= to_read` and `InputRecord` matches Win32 ABI.
            let ok_read = unsafe {
                ReadConsoleInputW(
                    stdin_handle,
                    buf.0.as_mut_ptr(),
                    to_read,
                    &raw mut read_count,
                ) != 0
            };
            if !ok_read || read_count == 0 {
                return;
            }
            avail = avail.saturating_sub(read_count);
            let count = (read_count as usize).min(buf.0.len());
            decode_record_batch(&buf.0[..count], high_surrogate, queue);
            xcr_secrets::zeroize_slice(&mut buf.0[..count]);
        }

        if !queue.is_empty() || capped.is_zero() || Instant::now() >= deadline {
            return;
        }
    }
}

/// Decodes a batch of Win32 `InputRecord`s, bracketing multi-event clipboard paste bursts
/// (`>= 4` key-down events arriving in one `ReadConsoleInputW` call alongside a newline or
/// multiple characters) with `Key::PasteStart` / `Key::PasteEnd` so multi-line pastes (such as
/// 24-word recovery phrases) collapse cleanly instead of prematurely submitting on line 1.
fn decode_record_batch(
    records: &[InputRecord],
    high_surrogate: &mut Option<u16>,
    queue: &mut EventRing,
) {
    let key_downs = records
        .iter()
        .filter(|r| r.event_type == KEY_EVENT && r.event.b_key_down != 0)
        .count();
    let has_newline = records.iter().any(|r| {
        r.event_type == KEY_EVENT
            && r.event.b_key_down != 0
            && (r.event.w_virtual_key_code == 0x0D || r.event.u_char == 0x0D || r.event.u_char == 0x0A)
    });
    let is_burst_paste = key_downs >= 4 && has_newline;
    if is_burst_paste {
        queue.push_back(Event::Key(Key::PasteStart));
    }
    for rec in records {
        decode_record(rec, high_surrogate, queue);
    }
    if is_burst_paste {
        queue.push_back(Event::Key(Key::PasteEnd));
    }
}

fn decode_record(rec: &InputRecord, high_surrogate: &mut Option<u16>, queue: &mut EventRing) {
    match rec.event_type {
        WINDOW_BUFFER_SIZE_EVENT => {
            let (c, r) = size();
            push_coalesced_resize(queue, c, r);
        }
        KEY_EVENT if rec.event.b_key_down != 0 => {
            let vk = rec.event.w_virtual_key_code;
            let u_char = rec.event.u_char;
            let ctrl = rec.event.dw_control_key_state;
            let repeat = usize::from(rec.event.w_repeat_count.max(1)).min(64);
            let ctrl_held = (ctrl & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
            let alt_held = (ctrl & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0;

            if u_char == 3 || (vk == 0x43 && ctrl_held && !alt_held) {
                wipe_option_u16(high_surrogate);
                queue.push_back(Event::Key(Key::CtrlC));
                return;
            }
            if ctrl_held && !alt_held {
                match vk {
                    0x51 => {
                        wipe_option_u16(high_surrogate);
                        queue.push_back(Event::Key(Key::CtrlQ));
                        return;
                    }
                    0x52 => {
                        wipe_option_u16(high_surrogate);
                        queue.push_back(Event::Key(Key::CtrlR));
                        return;
                    }
                    0x55 => {
                        wipe_option_u16(high_surrogate);
                        queue.push_back(Event::Key(Key::CtrlU));
                        return;
                    }
                    0x56 => {
                        wipe_option_u16(high_surrogate);
                        queue.push_back(Event::Key(Key::CtrlV));
                        return;
                    }
                    0x57 => {
                        wipe_option_u16(high_surrogate);
                        queue.push_back(Event::Key(Key::CtrlW));
                        return;
                    }
                    _ => {}
                }
            }

            match vk {
                0x0D => {
                    wipe_option_u16(high_surrogate);
                    queue.push_back(Event::Key(Key::Enter));
                    return;
                }
                _ if u_char == 0x0A || u_char == 0x0D => {
                    wipe_option_u16(high_surrogate);
                    queue.push_back(Event::Key(Key::Enter));
                    return;
                }
                0x1B => {
                    wipe_option_u16(high_surrogate);
                    queue.push_back(Event::Key(Key::Esc));
                    return;
                }
                0x08 => {
                    wipe_option_u16(high_surrogate);
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Backspace));
                    }
                    return;
                }
                0x2E => {
                    wipe_option_u16(high_surrogate);
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Delete));
                    }
                    return;
                }
                0x09 => {
                    wipe_option_u16(high_surrogate);
                    queue.push_back(Event::Key(Key::Tab));
                    return;
                }
                0x21 => {
                    wipe_option_u16(high_surrogate);
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::PageUp));
                    }
                    return;
                }
                0x22 => {
                    wipe_option_u16(high_surrogate);
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::PageDown));
                    }
                    return;
                }
                0x23 => {
                    wipe_option_u16(high_surrogate);
                    queue.push_back(Event::Key(Key::End));
                    return;
                }
                0x24 => {
                    wipe_option_u16(high_surrogate);
                    queue.push_back(Event::Key(Key::Home));
                    return;
                }
                0x25 => {
                    wipe_option_u16(high_surrogate);
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Left));
                    }
                    return;
                }
                0x26 => {
                    wipe_option_u16(high_surrogate);
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Up));
                    }
                    return;
                }
                0x27 => {
                    wipe_option_u16(high_surrogate);
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Right));
                    }
                    return;
                }
                0x28 => {
                    wipe_option_u16(high_surrogate);
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Down));
                    }
                    return;
                }
                _ => {}
            }

            if (0xD800..=0xDBFF).contains(&u_char) {
                *high_surrogate = Some(u_char);
            } else if (0xDC00..=0xDFFF).contains(&u_char) {
                let hi = *high_surrogate;
                wipe_option_u16(high_surrogate);
                if let Some(hi) = hi
                    && let Some(Ok(ch)) = char::decode_utf16([hi, u_char]).next()
                    && ch >= ' '
                    && !ch.is_control()
                {
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Char(ch)));
                    }
                }
            } else {
                wipe_option_u16(high_surrogate);
                if u_char >= 0x20
                    && u_char != 0x7F
                    && let Some(ch) = char::from_u32(u32::from(u_char))
                    && !ch.is_control()
                {
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Char(ch)));
                    }
                }
            }
        }
        _ => {}
    }
}

/// Reads a single line directly from the Windows stdin handle via `ReadFile` byte-by-byte into a
/// fixed pre-allocated zeroizing buffer (never reallocating and rejecting overflow, `18 M-02`).
pub(crate) fn read_stdin_line(max_bytes: usize) -> Option<Vec<u8>> {
    // SAFETY: Queries standard input handle and reads byte-by-byte until newline or EOF.
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle == 0 || handle == -1 {
        return None;
    }
    let mut raw = crate::SecretLineBuf::with_line_capacity(max_bytes);
    let mut byte = 0u8;
    let mut overflowed = false;
    loop {
        let mut read_bytes: u32 = 0;
        // SAFETY: `handle` is a valid non-null stdin handle and `byte` is stack-allocated.
        let ok = unsafe {
            ReadFile(
                handle,
                &raw mut byte,
                1,
                &raw mut read_bytes,
                core::ptr::null_mut(),
            ) != 0
        };
        if !ok {
            xcr_secrets::zeroize_bytes(core::slice::from_mut(&mut byte));
            return None;
        }
        if read_bytes == 0 {
            xcr_secrets::zeroize_bytes(core::slice::from_mut(&mut byte));
            if raw.is_empty() {
                return None;
            }
            return raw.finish_line(max_bytes, overflowed);
        }
        let b = byte;
        xcr_secrets::zeroize_bytes(core::slice::from_mut(&mut byte));
        if crate::push_secret_stream_byte(&mut raw, &mut overflowed, b) {
            return raw.finish_line(max_bytes, overflowed);
        }
    }
}

pub(crate) fn read_no_echo_line(max_bytes: usize) -> Option<Vec<u8>> {
    let initial = initial_console();

    struct EchoGuard {
        handle: isize,
        orig_mode: u32,
        ctrl_guard: CtrlHandlerGuard,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            // SAFETY: Restores original console input mode on scope exit and uninstalls ctrl handler.
            unsafe {
                let _ = SetConsoleMode(self.handle, self.orig_mode);
            }
            self.ctrl_guard.uninstall();
        }
    }

    // SAFETY: Reads and updates stdin console mode to suppress `ENABLE_ECHO_INPUT`, registering
    // `SetConsoleCtrlHandler` so Ctrl-C restores echo and original code pages before exit.
    let guard = unsafe {
        let handle = GetStdHandle(STD_INPUT_HANDLE);
        if handle == 0 || handle == -1 {
            return None;
        }
        let stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut orig_mode: u32 = 0;
        if GetConsoleMode(handle, &raw mut orig_mode) == 0 {
            return None;
        }
        let ctrl_guard = CtrlHandlerGuard::install(
            handle,
            Some(orig_mode),
            stdout_handle,
            initial.orig_out_mode,
            initial.orig_out_cp,
            initial.orig_in_cp,
            false,
        );
        let hidden_mode =
            (orig_mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & !ENABLE_ECHO_INPUT;
        if SetConsoleMode(handle, hidden_mode) == 0 {
            return None;
        }
        EchoGuard {
            handle,
            orig_mode,
            ctrl_guard,
        }
    };

    // Read directly via `ReadConsoleW` into a fixed pre-allocated zeroizing buffer sized for
    // `max_bytes + 2` (`\r\n`, `LO-11`), avoiding `StdinLock` and realloc heap leaks (`18 M-02`).
    let mut raw = crate::SecretLineBuf::with_line_capacity(max_bytes);
    let mut wbuf = [0u16; 256];
    let mut pending_hi: Option<u16> = None;
    let mut overflowed = false;

    loop {
        let mut chars_read: u32 = 0;
        // SAFETY: `guard.handle` is a valid console input handle and `wbuf` has capacity `wbuf.len()`.
        let ok = unsafe {
            ReadConsoleW(
                guard.handle,
                wbuf.as_mut_ptr(),
                wbuf.len() as u32,
                &raw mut chars_read,
                core::ptr::null_mut(),
            ) != 0
        };
        if !ok || chars_read == 0 {
            xcr_secrets::zeroize_slice(&mut wbuf);
            wipe_option_u16(&mut pending_hi);
            // Fail closed on Win32 error or Ctrl-C / shutdown interruption so a partial or
            // cancelled secret read is never returned as valid input.
            if !ok || crate::shutdown_requested() || raw.is_empty() {
                return None;
            }
            return raw.finish_line(max_bytes, overflowed);
        }
        let n = (chars_read as usize).min(wbuf.len());
        let saw_newline =
            crate::push_secret_utf16_chunk(&mut raw, &mut pending_hi, &mut overflowed, &wbuf[..n]);
        xcr_secrets::zeroize_slice(&mut wbuf[..n]);
        if saw_newline {
            wipe_option_u16(&mut pending_hi);
            return raw.finish_line(max_bytes, overflowed);
        }
    }
}

/// Checks whether the open process handle `h` is still alive (`18 M-04`).
/// Prefers `WaitForSingleObject(h, 0) == WAIT_TIMEOUT` when `SYNCHRONIZE` is granted so a process
/// exiting with code `259` (`STILL_ACTIVE`) is never misclassified as running.
///
/// # Safety
/// `h` must be an open Win32 process handle with `SYNCHRONIZE` (if `has_synchronize` is `true`)
/// or `PROCESS_QUERY_LIMITED_INFORMATION` access.
unsafe fn handle_is_running(h: isize, has_synchronize: bool) -> bool {
    if has_synchronize {
        // SAFETY: Caller guarantees `h` is a valid open process handle with `SYNCHRONIZE` access.
        return unsafe { WaitForSingleObject(h, 0) == WAIT_TIMEOUT };
    }
    let mut exit_code: u32 = 0;
    // SAFETY: Caller guarantees `h` is a valid open process handle with query access; `exit_code` is stack-allocated.
    unsafe { GetExitCodeProcess(h, &raw mut exit_code) != 0 && exit_code == STILL_ACTIVE }
}

/// Queries the base executable filename for an open Win32 process handle `h`.
///
/// # Safety
/// `h` must be an open Win32 process handle with `PROCESS_QUERY_LIMITED_INFORMATION` access.
unsafe fn query_image_base_name(h: isize) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut cap = buf.len() as u32;
    // SAFETY: Caller guarantees `h` is a valid open process handle and `buf` holds `cap` UTF-16 units.
    if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &raw mut cap) } == 0 || cap == 0
    {
        return None;
    }
    let used = (cap as usize).min(buf.len());
    let full = String::from_utf16_lossy(&buf[..used]);
    let base = full.rsplit(['/', '\\']).next().unwrap_or(&full).trim();
    (!base.is_empty()).then(|| base.to_owned())
}

pub(crate) fn process_image_name(pid: u32) -> Option<String> {
    // SAFETY: Opens `pid` with `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` (falling back to
    // `PROCESS_QUERY_LIMITED_INFORMATION`), verifies liveness via `WaitForSingleObject(h, 0)`,
    // queries the UTF-16 executable path into stack buffer `buf`, and closes `h` via `HandleGuard`.
    unsafe {
        let mut has_sync = true;
        let mut h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
        if h == 0 || h == -1 {
            has_sync = false;
            h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 || h == -1 {
                return None;
            }
        }
        let _guard = HandleGuard(h);
        if !handle_is_running(h, has_sync) {
            return None;
        }
        query_image_base_name(h)
    }
}

pub(crate) fn process_cmdline(pid: u32) -> Option<String> {
    // Only the current process's own command line can be queried safely without spawning
    // WMI/PowerShell or reading undocumented PEB structures in another process's address space.
    if pid == std::process::id() {
        let mut out = String::new();
        for arg in std::env::args_os() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&arg.to_string_lossy());
        }
        return (!out.is_empty()).then_some(out);
    }
    None
}

pub(crate) fn terminate_process(pid: u32) -> bool {
    // SAFETY: Opens `pid` with `PROCESS_TERMINATE`, requests termination, and closes `h`.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h == 0 || h == -1 {
            return false;
        }
        let _guard = HandleGuard(h);
        TerminateProcess(h, 0) != 0
    }
}

/// Atomically opens `pid` on a single handle with `PROCESS_QUERY_LIMITED_INFORMATION |
/// PROCESS_TERMINATE | SYNCHRONIZE`, verifies liveness and executable image name on that exact
/// handle (eliminating PID-reuse TOCTOU, `18 M-04`), and terminates only on a match.
pub(crate) fn terminate_process_if_image_matches(pid: u32, expected_images: &[&str]) -> bool {
    // SAFETY: Single `OpenProcess` handle verified via `WaitForSingleObject` +
    // `QueryFullProcessImageNameW` before calling `TerminateProcess` on the exact same handle.
    unsafe {
        let h = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
            0,
            pid,
        );
        if h == 0 || h == -1 {
            return false;
        }
        let _guard = HandleGuard(h);
        if !handle_is_running(h, true) {
            return false;
        }
        let Some(base) = query_image_base_name(h) else {
            return false;
        };
        let lower = base.to_ascii_lowercase();
        let matched = expected_images
            .iter()
            .any(|expected| lower == expected.to_ascii_lowercase());
        if !matched {
            return false;
        }
        TerminateProcess(h, 0) != 0
    }
}

/// Copies UTF-8 `text` onto the Windows clipboard as `CF_UNICODETEXT` without spawning any
/// subprocess. Returns `false` if the clipboard is busy or unavailable (never panics).
pub(crate) fn set_clipboard_text(text: &str) -> bool {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    let byte_len = match wide.len().checked_mul(core::mem::size_of::<u16>()) {
        Some(n) if n > 0 => n,
        _ => return false,
    };
    // SAFETY: Standard Win32 clipboard ownership sequence. `hmem` is freed if locking fails or
    // `SetClipboardData` rejects it; once `SetClipboardData` succeeds, Windows owns `hmem`.
    unsafe {
        if OpenClipboard(0) == 0 {
            return false;
        }
        if EmptyClipboard() == 0 {
            let _ = CloseClipboard();
            return false;
        }
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem == 0 {
            let _ = CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(hmem).cast::<u16>();
        if ptr.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return false;
        }
        core::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        let _ = GlobalUnlock(hmem);
        let ok = SetClipboardData(CF_UNICODETEXT, hmem) != 0;
        if !ok {
            let _ = GlobalFree(hmem);
        }
        let _ = CloseClipboard();
        ok
    }
}

/// Reads UTF-8 text from the Windows clipboard (`CF_UNICODETEXT`), bounded strictly to
/// `max_bytes` UTF-8 output bytes without spawning any subprocess.
pub(crate) fn get_clipboard_text(max_bytes: usize) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }
    // SAFETY: Standard Win32 `OpenClipboard` -> `GetClipboardData(CF_UNICODETEXT)` ->
    // `GlobalLock`/`GlobalSize` read within allocated bounds -> `GlobalUnlock` -> `CloseClipboard`.
    unsafe {
        if OpenClipboard(0) == 0 {
            return None;
        }
        let hmem = GetClipboardData(CF_UNICODETEXT);
        if hmem == 0 {
            let _ = CloseClipboard();
            return None;
        }
        let byte_size = GlobalSize(hmem);
        let max_u16 = (byte_size / core::mem::size_of::<u16>()).min(max_bytes.saturating_mul(2));
        if max_u16 == 0 {
            let _ = CloseClipboard();
            return None;
        }
        let ptr = GlobalLock(hmem).cast::<u16>();
        if ptr.is_null() {
            let _ = CloseClipboard();
            return None;
        }
        let slice = core::slice::from_raw_parts(ptr, max_u16);
        let nul_pos = slice.iter().position(|&u| u == 0).unwrap_or(slice.len());
        let mut out = String::new();
        for ch_res in char::decode_utf16(slice[..nul_pos].iter().copied()) {
            let Ok(ch) = ch_res else {
                continue;
            };
            if out.len().saturating_add(ch.len_utf8()) > max_bytes {
                break;
            }
            out.push(ch);
        }
        let _ = GlobalUnlock(hmem);
        let _ = CloseClipboard();
        (!out.is_empty()).then_some(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn poll_console_events_ignores_invalid_handles_safely() {
        let mut hi = None;
        let mut q = EventRing::new();
        poll_console_events(0, Duration::from_millis(1), &mut hi, &mut q);
        poll_console_events(-1, Duration::from_millis(1), &mut hi, &mut q);
        assert!(q.is_empty());
        assert_eq!(hi, None);
    }

    #[test]
    fn decode_record_handles_ctrl_c_arrows_and_utf16_surrogate_pairs() {
        let mut hi = None;
        let mut q = EventRing::new();

        // Ctrl-C via control state + 'C' virtual key:
        let ctrl_c = InputRecord {
            event_type: KEY_EVENT,
            _pad: 0,
            event: KeyEventRecord {
                b_key_down: 1,
                w_repeat_count: 1,
                w_virtual_key_code: 0x43,
                w_virtual_scan_code: 0,
                u_char: 0,
                dw_control_key_state: LEFT_CTRL_PRESSED,
            },
        };
        decode_record(&ctrl_c, &mut hi, &mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::CtrlC)));

        // Surrogate pair for `🚀` (U+1F680 = 0xD83D 0xDE80):
        let hi_rec = InputRecord {
            event_type: KEY_EVENT,
            _pad: 0,
            event: KeyEventRecord {
                b_key_down: 1,
                w_repeat_count: 1,
                w_virtual_key_code: 0,
                w_virtual_scan_code: 0,
                u_char: 0xD83D,
                dw_control_key_state: 0,
            },
        };
        let lo_rec = InputRecord {
            event_type: KEY_EVENT,
            _pad: 0,
            event: KeyEventRecord {
                b_key_down: 1,
                w_repeat_count: 1,
                w_virtual_key_code: 0,
                w_virtual_scan_code: 0,
                u_char: 0xDE80,
                dw_control_key_state: 0,
            },
        };
        decode_record(&hi_rec, &mut hi, &mut q);
        assert!(q.is_empty());
        assert_eq!(hi, Some(0xD83D));
        decode_record(&lo_rec, &mut hi, &mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('🚀'))));
        assert_eq!(hi, None);

        // Ctrl-V decodes to Key::CtrlV:
        let ctrl_v = InputRecord {
            event_type: KEY_EVENT,
            _pad: 0,
            event: KeyEventRecord {
                b_key_down: 1,
                w_repeat_count: 1,
                w_virtual_key_code: 0x56,
                w_virtual_scan_code: 0,
                u_char: 0,
                dw_control_key_state: LEFT_CTRL_PRESSED,
            },
        };
        decode_record(&ctrl_v, &mut hi, &mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::CtrlV)));

        // Multi-line paste burst wraps records in PasteStart / PasteEnd:
        let burst = [
            InputRecord {
                event_type: KEY_EVENT,
                _pad: 0,
                event: KeyEventRecord {
                    b_key_down: 1,
                    w_repeat_count: 1,
                    w_virtual_key_code: 0x41,
                    w_virtual_scan_code: 0,
                    u_char: u16::from(b'a'),
                    dw_control_key_state: 0,
                },
            },
            InputRecord {
                event_type: KEY_EVENT,
                _pad: 0,
                event: KeyEventRecord {
                    b_key_down: 1,
                    w_repeat_count: 1,
                    w_virtual_key_code: 0x0D,
                    w_virtual_scan_code: 0,
                    u_char: 0x0D,
                    dw_control_key_state: 0,
                },
            },
            InputRecord {
                event_type: KEY_EVENT,
                _pad: 0,
                event: KeyEventRecord {
                    b_key_down: 1,
                    w_repeat_count: 1,
                    w_virtual_key_code: 0x42,
                    w_virtual_scan_code: 0,
                    u_char: u16::from(b'b'),
                    dw_control_key_state: 0,
                },
            },
            InputRecord {
                event_type: KEY_EVENT,
                _pad: 0,
                event: KeyEventRecord {
                    b_key_down: 1,
                    w_repeat_count: 1,
                    w_virtual_key_code: 0x43,
                    w_virtual_scan_code: 0,
                    u_char: u16::from(b'c'),
                    dw_control_key_state: 0,
                },
            },
        ];
        decode_record_batch(&burst, &mut hi, &mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::PasteStart)));
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('a'))));
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Enter)));
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('b'))));
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('c'))));
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::PasteEnd)));
    }
}
