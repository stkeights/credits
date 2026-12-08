//! Native Win32 `kernel32` Console & Process FFI (zero `powershell.exe` / `tasklist.exe` / `taskkill.exe`).

use std::collections::VecDeque;
use std::io::{self, BufRead};
use std::time::{Duration, Instant};

use crate::{Event, Key, push_coalesced_resize, size};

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
const KEY_EVENT: u16 = 0x0001;
const WINDOW_BUFFER_SIZE_EVENT: u16 = 0x0004;

const RIGHT_ALT_PRESSED: u32 = 0x0001;
const LEFT_ALT_PRESSED: u32 = 0x0002;
const RIGHT_CTRL_PRESSED: u32 = 0x0004;
const LEFT_CTRL_PRESSED: u32 = 0x0008;

const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const STILL_ACTIVE: u32 = 259;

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

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(nStdHandle: u32) -> isize;
    fn GetConsoleMode(hConsoleHandle: isize, lpMode: *mut u32) -> i32;
    fn SetConsoleMode(hConsoleHandle: isize, dwMode: u32) -> i32;
    fn GetConsoleScreenBufferInfo(
        hConsoleOutput: isize,
        lpConsoleScreenBufferInfo: *mut ConsoleScreenBufferInfo,
    ) -> i32;
    fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
    fn SetConsoleCP(wCodePageID: u32) -> i32;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn GetNumberOfConsoleInputEvents(hConsoleInput: isize, lpcNumberOfEvents: *mut u32) -> i32;
    fn ReadConsoleInputW(
        hConsoleInput: isize,
        lpBuffer: *mut InputRecord,
        nLength: u32,
        lpNumberOfEventsRead: *mut u32,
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
}

pub(crate) struct SavedConsole {
    pub(crate) stdin_handle: isize,
    orig_in_mode: Option<u32>,
    stdout_handle: isize,
    orig_out_mode: Option<u32>,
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
    // SAFETY: Standard Win32 console calls on process stdout handle; invalid handles are skipped.
    unsafe {
        let _ = SetConsoleOutputCP(CP_UTF8);
        let _ = SetConsoleCP(CP_UTF8);
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle != 0 && handle != -1 {
            let mut mode: u32 = 0;
            if GetConsoleMode(handle, &raw mut mode) != 0 {
                let _ = SetConsoleMode(
                    handle,
                    mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING,
                );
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
    // SAFETY: Queries and updates console modes on valid standard handles, preserving the
    // original modes so `restore_raw_mode` restores them on drop.
    unsafe {
        let stdin_handle = GetStdHandle(STD_INPUT_HANDLE);
        if stdin_handle == 0 || stdin_handle == -1 {
            return None;
        }
        let stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut in_mode: u32 = 0;
        let orig_in_mode = (GetConsoleMode(stdin_handle, &raw mut in_mode) != 0).then_some(in_mode);
        let mut out_mode: u32 = 0;
        let orig_out_mode = (stdout_handle != 0
            && stdout_handle != -1
            && GetConsoleMode(stdout_handle, &raw mut out_mode) != 0)
            .then_some(out_mode);

        if let Some(orig_in) = orig_in_mode {
            let raw_in = (orig_in
                & !(ENABLE_LINE_INPUT
                    | ENABLE_ECHO_INPUT
                    | ENABLE_PROCESSED_INPUT
                    | ENABLE_QUICK_EDIT_MODE))
                | ENABLE_WINDOW_INPUT
                | ENABLE_EXTENDED_FLAGS;
            let _ = SetConsoleMode(stdin_handle, raw_in);
        }
        if let Some(orig_out) = orig_out_mode {
            let _ = SetConsoleMode(
                stdout_handle,
                orig_out | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING,
            );
        }
        Some(SavedConsole {
            stdin_handle,
            orig_in_mode,
            stdout_handle,
            orig_out_mode,
        })
    }
}

pub(crate) fn restore_raw_mode(saved: SavedConsole) {
    // SAFETY: Restores the exact modes previously read from `GetConsoleMode`.
    unsafe {
        if let Some(mode) = saved.orig_in_mode {
            let _ = SetConsoleMode(saved.stdin_handle, mode);
        }
        if let Some(mode) = saved.orig_out_mode {
            let _ = SetConsoleMode(saved.stdout_handle, mode);
        }
    }
}

pub(crate) fn poll_console_events(
    stdin_handle: isize,
    timeout: Duration,
    high_surrogate: &mut Option<u16>,
    queue: &mut VecDeque<Event>,
) {
    let capped = timeout.min(Duration::from_millis(1000));
    let deadline = Instant::now() + capped;
    let mut first_pass = true;
    let mut buf = [InputRecord::default(); 32];

    loop {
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
            let ok_after =
                unsafe { GetNumberOfConsoleInputEvents(stdin_handle, &raw mut avail) != 0 };
            if !ok_after || avail == 0 {
                return;
            }
        }
        first_pass = false;

        while avail > 0 {
            let to_read = avail.min(buf.len() as u32);
            let mut read_count: u32 = 0;
            // SAFETY: `buf` has capacity `buf.len() >= to_read` and `InputRecord` matches Win32 ABI.
            let ok_read = unsafe {
                ReadConsoleInputW(stdin_handle, buf.as_mut_ptr(), to_read, &raw mut read_count) != 0
            };
            if !ok_read || read_count == 0 {
                return;
            }
            avail = avail.saturating_sub(read_count);
            for rec in &buf[..read_count as usize] {
                decode_record(rec, high_surrogate, queue);
            }
        }

        if !queue.is_empty() || capped.is_zero() || Instant::now() >= deadline {
            return;
        }
    }
}

fn decode_record(rec: &InputRecord, high_surrogate: &mut Option<u16>, queue: &mut VecDeque<Event>) {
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
                *high_surrogate = None;
                queue.push_back(Event::Key(Key::CtrlC));
                return;
            }

            match vk {
                0x0D => {
                    *high_surrogate = None;
                    queue.push_back(Event::Key(Key::Enter));
                    return;
                }
                0x1B => {
                    *high_surrogate = None;
                    queue.push_back(Event::Key(Key::Esc));
                    return;
                }
                0x08 => {
                    *high_surrogate = None;
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Backspace));
                    }
                    return;
                }
                0x09 => {
                    *high_surrogate = None;
                    queue.push_back(Event::Key(Key::Tab));
                    return;
                }
                0x25 => {
                    *high_surrogate = None;
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Left));
                    }
                    return;
                }
                0x26 => {
                    *high_surrogate = None;
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Up));
                    }
                    return;
                }
                0x27 => {
                    *high_surrogate = None;
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Right));
                    }
                    return;
                }
                0x28 => {
                    *high_surrogate = None;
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
                if let Some(hi) = high_surrogate.take()
                    && let Some(Ok(ch)) = char::decode_utf16([hi, u_char]).next()
                    && ch >= ' '
                    && !ch.is_control()
                {
                    for _ in 0..repeat {
                        queue.push_back(Event::Key(Key::Char(ch)));
                    }
                }
            } else {
                *high_surrogate = None;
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

pub(crate) fn read_no_echo_line() -> Option<Vec<u8>> {
    struct EchoGuard {
        handle: isize,
        orig_mode: u32,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            // SAFETY: Restores original console input mode on scope exit.
            unsafe {
                let _ = SetConsoleMode(self.handle, self.orig_mode);
            }
        }
    }

    // SAFETY: Reads and updates stdin console mode to suppress `ENABLE_ECHO_INPUT`.
    let _guard = unsafe {
        let handle = GetStdHandle(STD_INPUT_HANDLE);
        if handle == 0 || handle == -1 {
            return None;
        }
        let mut orig_mode: u32 = 0;
        if GetConsoleMode(handle, &raw mut orig_mode) == 0 {
            return None;
        }
        let hidden_mode =
            (orig_mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & !ENABLE_ECHO_INPUT;
        if SetConsoleMode(handle, hidden_mode) == 0 {
            return None;
        }
        EchoGuard { handle, orig_mode }
    };

    let mut raw = Vec::new();
    match io::stdin().lock().read_until(b'\n', &mut raw) {
        Ok(0) | Err(_) => {
            xcr_secrets::wipe_vec(&mut raw);
            None
        }
        Ok(_) => Some(raw),
    }
}

pub(crate) fn process_image_name(pid: u32) -> Option<String> {
    // SAFETY: Opens `pid` with `PROCESS_QUERY_LIMITED_INFORMATION`, verifies `STILL_ACTIVE`,
    // queries the UTF-16 executable path into stack buffer `buf`, and closes `h` via `HandleGuard`.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h == 0 {
            return None;
        }
        let _guard = HandleGuard(h);
        let mut exit_code: u32 = 0;
        if GetExitCodeProcess(h, &raw mut exit_code) == 0 || exit_code != STILL_ACTIVE {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut cap = buf.len() as u32;
        if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &raw mut cap) == 0 || cap == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&buf[..cap as usize]);
        let base = full.rsplit(['/', '\\']).next().unwrap_or(&full).trim();
        (!base.is_empty()).then(|| base.to_owned())
    }
}

pub(crate) fn terminate_process(pid: u32) -> bool {
    // SAFETY: Opens `pid` with `PROCESS_TERMINATE`, requests termination, and closes `h`.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h == 0 {
            return false;
        }
        let _guard = HandleGuard(h);
        TerminateProcess(h, 0) != 0
    }
}
