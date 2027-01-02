// SPDX-License-Identifier: AGPL-3.0-only
//! Native OS console geometry, raw non-blocking input/resize polling, secret prompt,
//! and zero-subprocess process inspection/termination (`kernel32` on Windows, `libc` on Unix).
//!
//! This is the ONLY crate in the `xcr-console` workspace permitted to use `unsafe_code`,
//! keeping all higher-level rendering, node, wallet, and UI crates `#![forbid(unsafe_code)]`.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

mod ansi_input;
pub mod desktop;
pub mod sanitize;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod win;

pub use desktop::{DesktopHost, FrameCell, MouseButton, TrayCommand, TrayStatus};
pub use sanitize::{
    is_unsafe_terminal_char, sanitize_terminal_multiline, sanitize_terminal_preserve_spaces,
    sanitize_terminal_text,
};

/// Default fixed pre-allocated byte limit for interactive passphrase/PIN reads (`18 M-02`):
/// never reallocates on the heap (avoiding lingering secret chunks) and rejects overflow.
pub const DEFAULT_SECRET_LINE_CAPACITY: usize = 512;

/// Fixed pre-allocated byte limit (`256 KiB`) for reading large post-quantum pairing/watch/escrow
/// URIs (`SLH-DSA-256s` `0x07` scoped `xcrpaired2:<hex>` bundles ~182 KiB, `xcrwatch1:`,
/// `xcroffline1_`, `xcrsponsor1:`, and ~60 KiB `SLH-DSA-256s` hex co-signatures) without heap
/// reallocation (`18 M-02`).
pub const MAX_SECRET_BUNDLE_CAPACITY: usize = 256 * 1024;

/// Fixed-capacity RAII-zeroizing byte buffer used by secret line readers (`18 M-02`).
/// Never reallocates beyond its initial capacity; rejects overflow cleanly and wipes all bytes
/// (including spare capacity) on `Drop`.
pub(crate) struct SecretLineBuf {
    buf: Vec<u8>,
}

impl SecretLineBuf {
    #[cfg(test)]
    pub(crate) fn with_fixed_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap.max(1)),
        }
    }

    /// Allocates a fixed, non-reallocating buffer sized for `max_payload_bytes` plus up to 2 bytes
    /// of trailing CRLF (`\r\n`) line ending so valid `max_payload_bytes`-byte secrets are never
    /// rejected off-by-1/2 on Windows Console or piped CRLF stdin (`LO-11`).
    pub(crate) fn with_line_capacity(max_payload_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_payload_bytes.max(1).saturating_add(2)),
        }
    }

    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub(crate) fn try_push(&mut self, b: u8) -> bool {
        if self.buf.len() >= self.buf.capacity() {
            return false;
        }
        self.buf.push(b);
        true
    }

    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    #[inline]
    pub(crate) fn try_extend(&mut self, slice: &[u8]) -> bool {
        if self.buf.len().saturating_add(slice.len()) > self.buf.capacity() {
            return false;
        }
        self.buf.extend_from_slice(slice);
        true
    }

    /// Strips at most one trailing `\n` and one trailing `\r` (zeroizing removed line-ending
    /// bytes in place), enforces `payload_len <= max_payload_bytes`, and returns the inner buffer
    /// (or `None`, wiping all bytes on drop, if `overflowed` or payload exceeds `max_payload_bytes`).
    pub(crate) fn finish_line(
        mut self,
        max_payload_bytes: usize,
        overflowed: bool,
    ) -> Option<Vec<u8>> {
        if overflowed {
            return None;
        }
        if self.buf.last() == Some(&b'\n') {
            if let Some(last) = self.buf.last_mut() {
                xcr_secrets::zeroize_bytes(core::slice::from_mut(last));
            }
            self.buf.pop();
        }
        if self.buf.last() == Some(&b'\r') {
            if let Some(last) = self.buf.last_mut() {
                xcr_secrets::zeroize_bytes(core::slice::from_mut(last));
            }
            self.buf.pop();
        }
        if self.buf.len() > max_payload_bytes {
            return None;
        }
        Some(self.into_vec())
    }

    #[inline]
    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.buf)
    }
}

/// Feeds one byte from a byte-oriented stdin stream into `raw`, tracking line completion and
/// fixed-buffer overflow (`LO-11`). Returns `true` when `\n` terminates the line.
#[cfg_attr(not(any(windows, unix, test)), allow(dead_code))]
#[inline]
pub(crate) fn push_secret_stream_byte(
    raw: &mut SecretLineBuf,
    overflowed: &mut bool,
    b: u8,
) -> bool {
    if b == b'\n' {
        if !*overflowed && !raw.try_push(b) {
            *overflowed = true;
        }
        return true;
    }
    if !*overflowed && !raw.try_push(b) {
        *overflowed = true;
    }
    false
}

/// Feeds a UTF-16 slice (as returned by Windows `ReadConsoleW`) into `raw`, tracking surrogate
/// pairs, line completion (`\n`), and fixed-buffer overflow (`LO-11`). Returns `true` when `\n`
/// terminates the line.
#[cfg(any(windows, test))]
pub(crate) fn push_secret_utf16_chunk(
    raw: &mut SecretLineBuf,
    pending_hi: &mut Option<u16>,
    overflowed: &mut bool,
    units: &[u16],
) -> bool {
    let mut utf8_tmp = [0u8; 4];
    let mut saw_newline = false;
    for &unit in units {
        if unit == u16::from(b'\n') {
            if !*overflowed && !raw.try_push(b'\n') {
                *overflowed = true;
            }
            saw_newline = true;
            break;
        }
        if *overflowed {
            continue;
        }
        if (0xD800..=0xDBFF).contains(&unit) {
            *pending_hi = Some(unit);
        } else if (0xDC00..=0xDFFF).contains(&unit) {
            let hi = *pending_hi;
            wipe_option_u16(pending_hi);
            if let Some(hi) = hi
                && let Some(Ok(ch)) = char::decode_utf16([hi, unit]).next()
            {
                let encoded = ch.encode_utf8(&mut utf8_tmp);
                if !raw.try_extend(encoded.as_bytes()) {
                    *overflowed = true;
                }
            }
        } else {
            wipe_option_u16(pending_hi);
            if let Some(ch) = char::from_u32(u32::from(unit)) {
                let encoded = ch.encode_utf8(&mut utf8_tmp);
                if !raw.try_extend(encoded.as_bytes()) {
                    *overflowed = true;
                }
            }
        }
    }
    xcr_secrets::zeroize_bytes(&mut utf8_tmp);
    saw_newline
}

impl Drop for SecretLineBuf {
    fn drop(&mut self) {
        xcr_secrets::wipe_vec(&mut self.buf);
    }
}

use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, Once};
use std::thread::JoinHandle;
use std::time::Duration;

use xcr_secrets::ZeroizingPassphrase;

/// OS termination signal or cooperative shutdown reason recorded by the graceful shutdown
/// subsystem (`S5-C5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u8)]
pub enum ShutdownSignal {
    /// No shutdown request has been received.
    #[default]
    None = 0,
    /// Interactive interrupt (`SIGINT`, `CTRL_C_EVENT`, `CTRL_BREAK_EVENT`).
    Interrupt = 1,
    /// Service stop / termination / OS shutdown (`SIGTERM`, `CTRL_LOGOFF_EVENT`,
    /// `CTRL_SHUTDOWN_EVENT`, or programmatic [`request_shutdown`]).
    Terminate = 2,
    /// Controlling console / terminal closed (`CTRL_CLOSE_EVENT`, `SIGHUP`).
    ConsoleClose = 3,
}

impl ShutdownSignal {
    #[inline]
    pub(crate) const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Interrupt,
            2 => Self::Terminate,
            3 => Self::ConsoleClose,
            _ => Self::None,
        }
    }

    /// Stable lowercase identifier for logs and diagnostics.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Interrupt => "interrupt",
            Self::Terminate => "terminate",
            Self::ConsoleClose => "console-close",
        }
    }
}

impl core::fmt::Display for ShutdownSignal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_SIGNAL: AtomicU8 = AtomicU8::new(ShutdownSignal::None as u8);
static GRACEFUL_SHUTDOWN_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Async-signal-safe recorder invoked from OS signal / Win32 console-ctrl handlers and
/// cooperative shutdown entrypoints. Preserves the first signal reason and sets
/// `SHUTDOWN_REQUESTED` with `Ordering::SeqCst`.
#[inline]
pub(crate) fn record_shutdown_signal(signal: ShutdownSignal) {
    let code = match signal {
        ShutdownSignal::None => ShutdownSignal::Terminate as u8,
        other => other as u8,
    };
    let _ = SHUTDOWN_SIGNAL.compare_exchange(
        ShutdownSignal::None as u8,
        code,
        Ordering::SeqCst,
        Ordering::SeqCst,
    );
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

#[cfg(any(windows, unix))]
#[inline]
pub(crate) fn is_graceful_shutdown_installed() -> bool {
    GRACEFUL_SHUTDOWN_INSTALLED.load(Ordering::Acquire)
}

/// Installs process-wide, async-signal-safe OS graceful shutdown handlers (`S5-C5`) once per
/// process (idempotent [`Once`] guard):
/// - **Windows:** registers a `SetConsoleCtrlHandler` routine handling `CTRL_C_EVENT`,
///   `CTRL_BREAK_EVENT`, `CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`, and `CTRL_SHUTDOWN_EVENT`,
///   setting [`shutdown_requested`] cleanly and returning `TRUE` so daemons and TUI sessions
///   flush `credit.wal` before exiting.
/// - **Unix:** registers `SIGINT`, `SIGTERM`, and `SIGHUP` (respecting parent `SIG_IGN` such as
///   `nohup`) handlers setting [`shutdown_requested`] with `Ordering::SeqCst`.
pub fn install_graceful_shutdown_handlers() -> io::Result<()> {
    static INSTALL_ONCE: Once = Once::new();
    static INSTALL_FAILED: AtomicBool = AtomicBool::new(false);
    static INSTALL_ERR_OS: AtomicI32 = AtomicI32::new(0);

    INSTALL_ONCE.call_once(|| {
        let res = {
            #[cfg(windows)]
            {
                win::install_graceful_shutdown_handlers()
            }
            #[cfg(unix)]
            {
                unix::install_graceful_shutdown_handlers()
            }
            #[cfg(not(any(windows, unix)))]
            {
                Ok(())
            }
        };
        match res {
            Ok(()) => {
                GRACEFUL_SHUTDOWN_INSTALLED.store(true, Ordering::Release);
            }
            Err(err) => {
                INSTALL_ERR_OS.store(err.raw_os_error().unwrap_or(0), Ordering::Release);
                INSTALL_FAILED.store(true, Ordering::Release);
            }
        }
    });

    if INSTALL_FAILED.load(Ordering::Acquire) {
        let code = INSTALL_ERR_OS.load(Ordering::Acquire);
        return Err(if code != 0 {
            io::Error::from_raw_os_error(code)
        } else {
            io::Error::other("failed to install OS graceful shutdown signal handlers")
        });
    }
    Ok(())
}

/// Returns `true` once an OS termination signal (`SIGTERM`, `SIGINT`, `SIGHUP`, or Windows
/// `CTRL_*_EVENT`) or cooperative [`request_shutdown`] has been observed.
#[inline]
pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

/// Returns the first [`ShutdownSignal`] reason recorded for the active shutdown request, or
/// [`ShutdownSignal::None`] while running normally.
#[inline]
pub fn shutdown_signal() -> ShutdownSignal {
    ShutdownSignal::from_u8(SHUTDOWN_SIGNAL.load(Ordering::SeqCst))
}

/// Requests cooperative in-process graceful shutdown (`ShutdownSignal::Terminate`).
/// Safe to call from any thread or test harness.
#[inline]
pub fn request_shutdown() {
    record_shutdown_signal(ShutdownSignal::Terminate);
}

/// Requests cooperative in-process graceful shutdown with an explicit [`ShutdownSignal`] reason.
#[inline]
pub fn request_shutdown_with_signal(signal: ShutdownSignal) {
    record_shutdown_signal(signal);
}

/// Clears the global shutdown flag and recorded signal reason. Intended strictly for deterministic
/// unit and integration tests.
pub fn reset_shutdown_flag_for_test() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    SHUTDOWN_SIGNAL.store(ShutdownSignal::None as u8, Ordering::SeqCst);
}

/// Returns a `'static` reference to the process-wide atomic shutdown flag so polling loops can
/// inspect it directly without indirection.
#[inline]
pub fn shutdown_flag_arc() -> &'static AtomicBool {
    &SHUTDOWN_REQUESTED
}

/// Mirrors the global OS shutdown flag into a caller-owned stop flag (`Arc<AtomicBool>` /
/// `&AtomicBool`). Returns `true` if either the OS shutdown flag or `stop` is set.
#[inline]
pub fn sync_shutdown_into(stop: &AtomicBool) -> bool {
    if shutdown_requested() {
        stop.store(true, Ordering::SeqCst);
        return true;
    }
    stop.load(Ordering::SeqCst)
}

/// RAII handle returned by [`mirror_shutdown_into_arc`] that stops and joins the lightweight
/// signal-mirroring helper thread immediately on `Drop`.
pub struct ShutdownMirrorGuard {
    cancel: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for ShutdownMirrorGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.cancel;
        if let Ok(mut cancelled) = lock.lock() {
            *cancelled = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Spawns a lightweight background thread that mirrors [`shutdown_requested`] into a caller-owned
/// `Arc<AtomicBool>` stop flag (for blocking runners such as `xcr-node` that observe an
/// `Arc<AtomicBool>` stop token). The thread wakes immediately and joins on [`Drop`].
pub fn mirror_shutdown_into_arc(
    stop: Arc<AtomicBool>,
    poll_interval: Duration,
) -> io::Result<ShutdownMirrorGuard> {
    let interval = poll_interval.clamp(Duration::from_millis(5), Duration::from_secs(1));
    let cancel = Arc::new((Mutex::new(false), Condvar::new()));
    let cancel_bg = Arc::clone(&cancel);
    let thread = std::thread::Builder::new()
        .name("xcr-signal-mirror".to_owned())
        .spawn(move || {
            let (lock, cvar) = &*cancel_bg;
            let Ok(mut cancelled) = lock.lock() else {
                return;
            };
            while !*cancelled {
                if sync_shutdown_into(&stop) {
                    break;
                }
                match cvar.wait_timeout(cancelled, interval) {
                    Ok((guard, _)) => cancelled = guard,
                    Err(_) => break,
                }
            }
        })?;
    Ok(ShutdownMirrorGuard {
        cancel,
        thread: Some(thread),
    })
}

/// Minimum usable layout dimensions even if a terminal reports tiny numbers.
pub const MIN_COLS: usize = 60;
pub const MIN_ROWS: usize = 20;
/// Maximum terminal viewport dimensions to bound `Canvas` and backdrop allocations against
/// hostile environment variables (`CREDITS_TUI_SIZE=65535x65535`) or corrupt TTY ioctls.
pub const MAX_TUI_COLS: u16 = 512;
pub const MAX_TUI_ROWS: u16 = 256;
/// Fallback dimensions when stdout is not a live terminal (tests or pipes).
pub const DEFAULT_COLS: usize = 104;
pub const DEFAULT_ROWS: usize = 32;

/// Clamps raw surface dimensions to `[1..=MAX_TUI_COLS] × [1..=MAX_TUI_ROWS]`.
#[inline]
pub const fn clamp_canvas_size(cols: usize, rows: usize) -> (usize, usize) {
    let max_c = MAX_TUI_COLS as usize;
    let max_r = MAX_TUI_ROWS as usize;
    let c = if cols < 1 {
        1
    } else if cols > max_c {
        max_c
    } else {
        cols
    };
    let r = if rows < 1 {
        1
    } else if rows > max_r {
        max_r
    } else {
        rows
    };
    (c, r)
}

/// Clamps reported terminal dimensions to `[MIN_COLS..=MAX_TUI_COLS] × [MIN_ROWS..=MAX_TUI_ROWS]`
/// (always at least `1×1` and never larger than `MAX_TUI_COLS × MAX_TUI_ROWS`).
///
/// # Examples
///
/// ```
/// use xcr_console_sys::{MAX_TUI_COLS, MAX_TUI_ROWS, MIN_COLS, MIN_ROWS, clamp_terminal_size};
///
/// assert_eq!(clamp_terminal_size(0, 0), (MIN_COLS, MIN_ROWS));
/// assert_eq!(clamp_terminal_size(120, 40), (120, 40));
/// assert_eq!(
///     clamp_terminal_size(65_535, 65_535),
///     (usize::from(MAX_TUI_COLS), usize::from(MAX_TUI_ROWS))
/// );
/// ```
#[inline]
pub const fn clamp_terminal_size(cols: usize, rows: usize) -> (usize, usize) {
    let (c, r) = clamp_canvas_size(cols, rows);
    let c = if c < MIN_COLS { MIN_COLS } else { c };
    let r = if r < MIN_ROWS { MIN_ROWS } else { r };
    (c, r)
}

/// Normalized keyboard input keys delivered to the 60-FPS TUI event loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Delete,
    Tab,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    CtrlC,
    CtrlQ,
    CtrlR,
    CtrlU,
    CtrlV,
    CtrlW,
    PasteStart,
    PasteEnd,
}

/// Terminal or desktop-container input, resize, mouse, or tray event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    Key(Key),
    Resize(usize, usize),
    MouseClick {
        col: usize,
        row: usize,
        button: MouseButton,
    },
    MouseScroll {
        delta: i16,
    },
    TrayCommand(TrayCommand),
    WindowHidden,
    WindowShown,
}

/// Current terminal `(cols, rows)`.
///
/// Checks `CREDITS_TUI_SIZE` (`"COLSxROWS"` or `"COLS,ROWS"`), then native OS console window
/// dimensions, then `COLUMNS`/`LINES`, else `(104, 32)`, clamped to
/// `(MIN_COLS..=MAX_TUI_COLS, MIN_ROWS..=MAX_TUI_ROWS)`.
pub fn size() -> (usize, usize) {
    let tui_size = std::env::var("CREDITS_TUI_SIZE").ok();
    let cols_env = std::env::var("COLUMNS").ok();
    let rows_env = std::env::var("LINES").ok();
    resolve_size(
        tui_size.as_deref(),
        os_size(),
        cols_env.as_deref(),
        rows_env.as_deref(),
    )
}

fn resolve_size(
    tui_size_env: Option<&str>,
    os: Option<(usize, usize)>,
    columns_env: Option<&str>,
    lines_env: Option<&str>,
) -> (usize, usize) {
    if let Some((c, r)) = tui_size_env.and_then(parse_size_spec) {
        return (c, r);
    }
    if let Some((c, r)) = os
        && c > 0
        && r > 0
    {
        return clamp_terminal_size(c, r);
    }
    let cols = columns_env
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_COLS);
    let rows = lines_env
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_ROWS);
    clamp_terminal_size(cols, rows)
}

fn parse_size_spec(raw: &str) -> Option<(usize, usize)> {
    let (w, h) = raw.split_once(['x', 'X', ','])?;
    let cols = w.trim().parse::<usize>().ok()?;
    let rows = h.trim().parse::<usize>().ok()?;
    Some(clamp_terminal_size(cols, rows))
}

/// Switches on UTF-8 code pages and ANSI virtual-terminal output once per process.
pub fn init_console() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        #[cfg(windows)]
        win::enable_vt_and_utf8();
    });
}

/// Returns `true` when both `stdout` and `stdin` are attached to an interactive terminal.
pub fn is_interactive_tty() -> bool {
    io::stdout().is_terminal() && io::stdin().is_terminal()
}

/// Fixed capacity for [`RawSession`]'s non-reallocating [`EventRing`] so keystroke events
/// (including typed passphrases or pasted recovery phrases) can never trigger a heap reallocation
/// that orphans unwiped secret `Key::Char(_)` slots.
pub(crate) const EVENT_RING_CAP: usize = 512;

/// Fixed-capacity, non-reallocating ring buffer of [`Event`] slots that volatile-wipes every slot
/// on pop, explicit wipe, and `Drop`.
pub(crate) struct EventRing {
    slots: Box<[Event]>,
    head: usize,
    len: usize,
}

impl EventRing {
    pub(crate) fn new() -> Self {
        Self {
            slots: vec![Event::Resize(0, 0); EVENT_RING_CAP].into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn as_ptr(&self) -> *const Event {
        self.slots.as_ptr()
    }

    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub(crate) fn remaining(&self) -> usize {
        self.slots.len().saturating_sub(self.len)
    }

    #[inline]
    pub(crate) fn push_back(&mut self, ev: Event) -> bool {
        if self.len >= self.slots.len() {
            return false;
        }
        let tail = (self.head + self.len) % self.slots.len();
        self.slots[tail] = ev;
        self.len += 1;
        true
    }

    #[inline]
    pub(crate) fn back_mut(&mut self) -> Option<&mut Event> {
        if self.len == 0 {
            return None;
        }
        let idx = (self.head + self.len - 1) % self.slots.len();
        Some(&mut self.slots[idx])
    }

    /// Pops the front event and immediately overwrites its vacated ring-buffer slot in place.
    #[inline]
    pub(crate) fn pop_front_wiping(&mut self) -> Option<Event> {
        if self.len == 0 {
            return None;
        }
        let slot = &mut self.slots[self.head];
        let ev = *slot;
        wipe_event_slot(slot);
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        Some(ev)
    }

    /// Wipes every slot in the fixed ring allocation without reallocating, then resets cursors.
    pub(crate) fn wipe(&mut self) {
        for slot in &mut self.slots {
            wipe_event_slot(slot);
        }
        self.head = 0;
        self.len = 0;
    }

    #[cfg(test)]
    pub(crate) fn drain_all(&mut self) -> Vec<Event> {
        let mut out = Vec::with_capacity(self.len);
        while let Some(ev) = self.pop_front_wiping() {
            out.push(ev);
        }
        out
    }
}

impl Drop for EventRing {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// RAII guard for the alternate screen buffer, hidden cursor, and non-blocking raw input mode.
pub struct RawSession {
    active: bool,
    queue: EventRing,
    #[cfg(windows)]
    win_state: Option<win::SavedConsole>,
    #[cfg(windows)]
    high_surrogate: Option<u16>,
    #[cfg(unix)]
    unix_state: Option<unix::SavedTermios>,
    #[cfg(unix)]
    unix_decoder: ansi_input::UnixInputDecoder,
    #[cfg(unix)]
    last_size: (usize, usize),
}

impl RawSession {
    /// Enters raw full-screen mode when `enable_fullscreen && is_interactive_tty()`.
    pub fn enter(enable_fullscreen: bool) -> Self {
        #[cfg(windows)]
        win::snapshot_initial_console();
        init_console();
        let want_active = enable_fullscreen && is_interactive_tty();
        if !want_active {
            return Self {
                active: false,
                queue: EventRing::new(),
                #[cfg(windows)]
                win_state: None,
                #[cfg(windows)]
                high_surrogate: None,
                #[cfg(unix)]
                unix_state: None,
                #[cfg(unix)]
                unix_decoder: ansi_input::UnixInputDecoder::new(),
                #[cfg(unix)]
                last_size: size(),
            };
        }

        #[cfg(windows)]
        let (win_state, entered) = {
            let s = win::enter_raw_mode();
            let ok = s.is_some();
            (s, ok)
        };

        #[cfg(unix)]
        let (unix_state, entered) = {
            let s = unix::enter_raw_mode();
            let ok = s.is_some();
            (s, ok)
        };

        #[cfg(not(any(windows, unix)))]
        let entered = false;

        if entered {
            print!("\x1b[?1049h\x1b[?2004h\x1b[2J\x1b[H\x1b[?25l");
            let _ = io::stdout().flush();
        }

        Self {
            active: entered,
            queue: EventRing::new(),
            #[cfg(windows)]
            win_state,
            #[cfg(windows)]
            high_surrogate: None,
            #[cfg(unix)]
            unix_state,
            #[cfg(unix)]
            unix_decoder: ansi_input::UnixInputDecoder::new(),
            #[cfg(unix)]
            last_size: size(),
        }
    }

    /// Wipes all pending and spare key-event slots and intermediate input buffers in memory
    /// using volatile overwrites so typed passphrases or recovery words cannot linger after
    /// closing a sensitive prompt.
    pub fn wipe_input_buffers(&mut self) {
        self.queue.wipe();
        #[cfg(windows)]
        wipe_option_u16(&mut self.high_surrogate);
        #[cfg(unix)]
        self.unix_decoder.wipe();
    }

    /// Polls for the next keyboard or window-resize event up to `timeout`.
    pub fn poll_event(&mut self, timeout: Duration) -> Option<Event> {
        if let Some(ev) = self.queue.pop_front_wiping() {
            return Some(ev);
        }
        if !self.active {
            if !timeout.is_zero() && !shutdown_requested() {
                std::thread::sleep(timeout.min(Duration::from_millis(50)));
            }
            return None;
        }

        #[cfg(windows)]
        {
            if let Some(ref saved) = self.win_state {
                win::poll_console_events(
                    saved.stdin_handle,
                    timeout,
                    &mut self.high_surrogate,
                    &mut self.queue,
                );
            } else if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(50)));
            }
            self.queue.pop_front_wiping()
        }

        #[cfg(unix)]
        {
            let winch_before = unix::take_sigwinch();
            let cur_size = size();
            if winch_before || cur_size != self.last_size {
                self.last_size = cur_size;
                push_coalesced_resize(&mut self.queue, cur_size.0, cur_size.1);
                if let Some(ev) = self.queue.pop_front_wiping() {
                    return Some(ev);
                }
            }
            if let Some(ref saved) = self.unix_state {
                unix::poll_tty_events(saved.fd, timeout, &mut self.unix_decoder, &mut self.queue);
            } else if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(50)));
            }
            let winch_after = unix::take_sigwinch();
            let after_size = size();
            if winch_after || after_size != self.last_size {
                self.last_size = after_size;
                push_coalesced_resize(&mut self.queue, after_size.0, after_size.1);
            }
            self.queue.pop_front_wiping()
        }

        #[cfg(not(any(windows, unix)))]
        {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(50)));
            }
            None
        }
    }
}

impl Drop for RawSession {
    fn drop(&mut self) {
        self.wipe_input_buffers();
        if self.active {
            // Emit alternate-screen, bracketed-paste & cursor restore BEFORE restoring console
            // output mode so VT escape processing is still enabled on Windows.
            print!("\x1b[?2004l\x1b[0m\x1b[?25h\x1b[?1049l");
            let _ = io::stdout().flush();
        }
        #[cfg(windows)]
        if let Some(saved) = self.win_state.take() {
            win::restore_raw_mode(saved);
        }
        #[cfg(unix)]
        if let Some(saved) = self.unix_state.take() {
            unix::restore_raw_mode(saved);
        }
    }
}

/// Overwrites every byte of an `Event` slot (including enum padding bytes, `18 M-01`) with
/// volatile zeros before installing a neutral `Event::Resize(0, 0)` sentinel plus a `SeqCst`
/// compiler fence so `Key::Char(_)` characters cannot linger in [`EventRing`] slots.
#[inline]
pub(crate) fn wipe_event_slot(slot: &mut Event) {
    // SAFETY: `slot` is an exclusively borrowed `&mut Event` (`Copy`, no destructor).
    // Volatile-zeroing all `size_of::<Event>()` bytes via raw `*mut u8` avoids creating a
    // reference to uninitialized enum padding while guaranteeing no keystroke bytes remain,
    // and `write_volatile(slot, Event::Resize(0, 0))` restores a valid discriminant.
    unsafe {
        let base = (slot as *mut Event).cast::<u8>();
        for i in 0..core::mem::size_of::<Event>() {
            core::ptr::write_volatile(base.add(i), 0);
        }
        core::ptr::write_volatile(slot, Event::Resize(0, 0));
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[cfg(any(windows, test))]
pub(crate) fn wipe_option_u16(slot: &mut Option<u16>) {
    if let Some(v) = slot.as_mut() {
        xcr_secrets::zeroize_slice(core::slice::from_mut(v));
    }
    // SAFETY: `slot` is an exclusively borrowed `&mut Option<u16>` (`Copy`, no destructor).
    unsafe {
        core::ptr::write_volatile(slot, None);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn push_coalesced_resize(queue: &mut EventRing, cols: usize, rows: usize) {
    let (cols, rows) = clamp_canvas_size(cols, rows);
    if let Some(Event::Resize(c, r)) = queue.back_mut() {
        *c = cols;
        *r = rows;
    } else {
        let _ = queue.push_back(Event::Resize(cols, rows));
    }
}

/// Reads a single passphrase line (fixed `512`-byte non-reallocating buffer, rejecting overflow,
/// `18 M-02`) for non-TUI CLI subcommands without spawning `powershell.exe` or `stty`, and
/// without copying secret bytes through `BufReader`. Echo is suppressed via native console modes
/// and always restored by an RAII guard and Ctrl-C/signal handlers; temporary byte buffers are
/// wiped before returning.
pub fn read_secret_line_plain(prompt: &str) -> Option<ZeroizingPassphrase> {
    read_secret_line_with_cap(prompt, DEFAULT_SECRET_LINE_CAPACITY)
}

/// Same as [`read_secret_line_plain`] with an explicit fixed pre-allocated byte capacity (never
/// reallocating and rejecting lines longer than `max_bytes`, `18 M-02`). Use
/// [`MAX_SECRET_BUNDLE_CAPACITY`] for large post-quantum URIs (`xcrpaired2:`, `xcrwatch1:`).
pub fn read_secret_line_with_cap(prompt: &str, max_bytes: usize) -> Option<ZeroizingPassphrase> {
    let cap = max_bytes.clamp(1, MAX_SECRET_BUNDLE_CAPACITY);
    if !io::stdin().is_terminal() {
        #[cfg(windows)]
        let raw = win::read_stdin_line(cap)?;
        #[cfg(unix)]
        let raw = unix::read_fd0_line(cap)?;
        #[cfg(not(any(windows, unix)))]
        let raw = {
            use std::io::Read as _;
            let mut buf = SecretLineBuf::with_line_capacity(cap);
            let mut byte = [0u8; 1];
            let mut overflowed = false;
            loop {
                match io::stdin().read(&mut byte) {
                    Ok(0) => {
                        xcr_secrets::zeroize_bytes(&mut byte);
                        if buf.is_empty() {
                            return None;
                        }
                        break buf.finish_line(cap, overflowed)?;
                    }
                    Ok(_) => {
                        let b = byte[0];
                        xcr_secrets::zeroize_bytes(&mut byte);
                        if push_secret_stream_byte(&mut buf, &mut overflowed, b) {
                            break buf.finish_line(cap, overflowed)?;
                        }
                    }
                    Err(_) => {
                        xcr_secrets::zeroize_bytes(&mut byte);
                        return None;
                    }
                }
            }
        };
        return trim_line_zeroizing(raw);
    }

    #[cfg(windows)]
    win::snapshot_initial_console();
    init_console();
    let prompt_to_stdout = io::stdout().is_terminal();
    if !prompt.is_empty() {
        if prompt_to_stdout {
            print!("{prompt}");
            let _ = io::stdout().flush();
        } else {
            eprint!("{prompt}");
            let _ = io::stderr().flush();
        }
    }

    #[cfg(windows)]
    let res = win::read_no_echo_line(cap);
    #[cfg(unix)]
    let res = unix::read_no_echo_line(cap);
    #[cfg(not(any(windows, unix)))]
    let res: Option<Vec<u8>> = None;

    if prompt_to_stdout {
        println!();
    } else {
        eprintln!();
    }

    let raw = res?;
    trim_line_zeroizing(raw)
}

fn trim_line_zeroizing(mut raw: Vec<u8>) -> Option<ZeroizingPassphrase> {
    let parsed = std::str::from_utf8(&raw)
        .ok()
        .map(|s| ZeroizingPassphrase::new(s.trim_end_matches(&['\r', '\n'][..]).to_owned()));
    xcr_secrets::wipe_vec(&mut raw);
    parsed
}

/// Returns the executable image name for a live process `pid`, or `None` if `pid` is not alive.
/// Never spawns `tasklist.exe` or `/bin/kill`.
pub fn process_image_name(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        win::process_image_name(pid)
    }
    #[cfg(unix)]
    {
        unix::process_image_name(pid)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
        None
    }
}

/// Returns the command line for a live process `pid` when safely queryable on the current OS
/// (`/proc/<pid>/cmdline` on Linux, `ps -o args=` on other Unix without `/proc`, or the current
/// process's own arguments on Windows). Returns `None` if `pid` is not alive or cannot be safely
/// inspected on the current platform.
pub fn process_cmdline(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        win::process_cmdline(pid)
    }
    #[cfg(unix)]
    {
        unix::process_cmdline(pid)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
        None
    }
}

/// Checks whether a live process `pid`'s command line contains `needle` (for example, a target
/// `data_dir` path before sending a termination signal).
///
/// Returns:
/// - `Some(true)` when the command line was queried and contains `needle`.
/// - `Some(false)` when the command line was queried and does **not** contain `needle` (or
///   `needle` is empty).
/// - `None` when `pid` is not alive or command-line inspection is unavailable on this platform.
pub fn process_cmdline_contains(pid: u32, needle: &str) -> Option<bool> {
    let cmdline = process_cmdline(pid)?;
    if needle.is_empty() {
        return Some(false);
    }
    #[cfg(windows)]
    {
        Some(
            cmdline.contains(needle)
                || cmdline
                    .to_ascii_lowercase()
                    .contains(&needle.to_ascii_lowercase()),
        )
    }
    #[cfg(not(windows))]
    {
        Some(cmdline.contains(needle))
    }
}

/// Parses NUL-delimited `/proc/<pid>/cmdline` bytes into a space-joined command line string.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) fn parse_proc_cmdline(raw: &[u8]) -> Option<String> {
    let mut out = String::new();
    for part in raw.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&String::from_utf8_lossy(part));
    }
    (!out.is_empty()).then_some(out)
}

/// Signals/terminates `pid` directly via native OS APIs without spawning `taskkill.exe` or `/bin/kill`.
pub fn terminate_process(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        win::terminate_process(pid)
    }
    #[cfg(unix)]
    {
        unix::terminate_process(pid)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
        false
    }
}

/// Atomically verifies `pid`'s executable image name matches one of `expected_images` and
/// terminates it (on Windows, using a single `OpenProcess` handle to eliminate PID-reuse TOCTOU,
/// `18 M-04`).
pub fn terminate_process_if_image_matches(pid: u32, expected_images: &[&str]) -> bool {
    if pid == 0 || expected_images.is_empty() {
        return false;
    }
    #[cfg(windows)]
    {
        win::terminate_process_if_image_matches(pid, expected_images)
    }
    #[cfg(unix)]
    {
        let Some(image) = unix::process_image_name(pid) else {
            return false;
        };
        let lower = image.to_ascii_lowercase();
        if !expected_images
            .iter()
            .any(|expected| lower == expected.to_ascii_lowercase())
        {
            return false;
        }
        unix::terminate_process(pid)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (pid, expected_images);
        false
    }
}

/// Encodes `input` as standard Base64 without external dependencies (used for OSC-52 clipboard).
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Builds an OSC-52 terminal clipboard escape sequence for sanitized `text`.
///
/// # Examples
///
/// ```
/// use xcr_console_sys::format_osc52_clipboard;
///
/// // Control/ANSI escapes are stripped before Base64 encoding into OSC-52.
/// let seq = format_osc52_clipboard("\x1b[31maddress:abc\x1b[0m");
/// assert_eq!(seq, "\x1b]52;c;YWRkcmVzczphYmM=\x07");
/// ```
pub fn format_osc52_clipboard(text: &str) -> String {
    let clean = sanitize_terminal_text(text);
    let b64 = encode_base64(clean.as_bytes());
    format!("\x1b]52;c;{b64}\x07")
}

/// Returns `true` when Virtual Terminal ANSI output sequences are supported on stdout.
/// Always `true` on Unix; on Windows reflects whether `ENABLE_VIRTUAL_TERMINAL_PROCESSING`
/// succeeded on the active console output handle (false on legacy pre-VT `conhost.exe`).
pub fn vt_output_enabled() -> bool {
    #[cfg(windows)]
    {
        win::vt_output_enabled()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

#[cfg(unix)]
fn unix_set_clipboard(text: &str) -> bool {
    use std::process::{Command, Stdio};
    let candidates: &[(&str, &[&str])] = if cfg!(target_os = "macos") {
        &[("pbcopy", &[])]
    } else {
        &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ]
    };
    for (bin, args) in candidates {
        let Ok(mut child) = Command::new(bin)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin) = child.stdin.take()
            && stdin.write_all(text.as_bytes()).is_ok()
        {
            drop(stdin);
            if child.wait().is_ok_and(|s| s.success()) {
                return true;
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    false
}

#[cfg(unix)]
fn unix_get_clipboard(max_bytes: usize) -> Option<String> {
    use std::io::Read as _;
    use std::process::{Command, Stdio};
    let candidates: &[(&str, &[&str])] = if cfg!(target_os = "macos") {
        &[("pbpaste", &[])]
    } else {
        &[
            ("wl-paste", &["-n"]),
            ("xclip", &["-selection", "clipboard", "-o"]),
            ("xsel", &["--clipboard", "--output"]),
        ]
    };
    for (bin, args) in candidates {
        let Ok(mut child) = Command::new(bin)
            .args(*args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(stdout) = child.stdout.take() {
            let mut buf = Vec::with_capacity(max_bytes.min(4096));
            let _ = stdout.take(max_bytes as u64).read_to_end(&mut buf);
            let ok = child.wait().is_ok_and(|s| s.success());
            if ok
                && !buf.is_empty()
                && let Ok(s) = String::from_utf8(buf)
            {
                return Some(s);
            }
        } else {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    None
}

/// Reads plain text from the OS clipboard, strictly capped at `max_bytes`.
pub fn read_clipboard_text(max_bytes: usize) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        win::get_clipboard_text(max_bytes)
    }
    #[cfg(unix)]
    {
        unix_get_clipboard(max_bytes)
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

/// Copies a non-secret public string (such as a receive address, short code, or viewing key) to
/// the clipboard using native OS clipboard (Win32 on Windows; `pbcopy`/`wl-copy`/`xclip`/`xsel`
/// on Unix) and/or OSC-52 terminal escape. Never panics and always sanitizes control/escape
/// characters before copying.
pub fn copy_to_clipboard(text: &str) -> Result<&'static str, String> {
    let clean = sanitize_terminal_text(text);
    if clean.is_empty() {
        return Err("Nothing to copy.".to_owned());
    }
    #[cfg(windows)]
    let os_ok = win::set_clipboard_text(&clean);
    #[cfg(unix)]
    let os_ok = unix_set_clipboard(&clean);
    #[cfg(not(any(windows, unix)))]
    let os_ok = false;
    let mut osc_ok = false;
    if io::stdout().is_terminal() {
        let seq = format_osc52_clipboard(&clean);
        let stdout = io::stdout();
        let mut out = stdout.lock();
        if out.write_all(seq.as_bytes()).is_ok() && out.flush().is_ok() {
            osc_ok = true;
        }
    }
    match (os_ok, osc_ok) {
        (true, true) => Ok("Copied to system clipboard & terminal (OSC-52)"),
        (true, false) => Ok("Copied to system clipboard"),
        (false, true) => Ok("Sent via terminal OSC-52 only (install wl-copy/xclip/pbcopy for OS clipboard)"),
        (false, false) => Err("Clipboard unavailable in non-interactive session.".to_owned()),
    }
}

fn os_size() -> Option<(usize, usize)> {
    #[cfg(windows)]
    {
        win::query_size()
    }
    #[cfg(unix)]
    {
        unix::query_size()
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn size_clamps_to_minimums_and_self_process_image_resolves() {
        let (c, r) = size();
        assert!(c >= MIN_COLS && c <= usize::from(MAX_TUI_COLS));
        assert!(r >= MIN_ROWS && r <= usize::from(MAX_TUI_ROWS));

        let me = process_image_name(std::process::id());
        assert!(me.is_some_and(|s| !s.is_empty()));
        assert_eq!(process_image_name(0), None);
        assert_eq!(process_image_name(u32::MAX), None);
    }

    #[test]
    fn terminal_dimensions_clamp_hostile_sizes_and_zero_floors() {
        assert_eq!(clamp_canvas_size(65535, 65535), (512, 256));
        assert_eq!(clamp_canvas_size(usize::MAX, usize::MAX), (512, 256));
        assert_eq!(clamp_canvas_size(0, 0), (1, 1));
        assert_eq!(clamp_canvas_size(80, 24), (80, 24));

        assert_eq!(clamp_terminal_size(65535, 65535), (512, 256));
        assert_eq!(clamp_terminal_size(0, 0), (MIN_COLS, MIN_ROWS));
        assert_eq!(clamp_terminal_size(120, 40), (120, 40));

        assert_eq!(parse_size_spec("65535x65535"), Some((512, 256)));
        assert_eq!(parse_size_spec("65535X65535"), Some((512, 256)));
        assert_eq!(parse_size_spec("65535,65535"), Some((512, 256)));
        assert_eq!(parse_size_spec("10x5"), Some((MIN_COLS, MIN_ROWS)));
        assert_eq!(parse_size_spec("120x40"), Some((120, 40)));
        assert_eq!(parse_size_spec("not-a-size"), None);

        assert_eq!(
            resolve_size(Some("65535x65535"), None, None, None),
            (512, 256)
        );
        assert_eq!(
            resolve_size(None, Some((65535, 65535)), None, None),
            (512, 256)
        );
        assert_eq!(
            resolve_size(None, None, Some("65535"), Some("65535")),
            (512, 256)
        );
        assert_eq!(
            resolve_size(None, None, Some("0"), Some("0")),
            (MIN_COLS, MIN_ROWS)
        );

        let mut q = EventRing::new();
        push_coalesced_resize(&mut q, 65535, 65535);
        assert_eq!(q.pop_front_wiping(), Some(Event::Resize(512, 256)));
    }

    #[test]
    fn input_event_queue_and_raw_session_wipe_sensitive_chars_on_consume_and_drop() {
        let mut q = EventRing::new();
        let initial_ptr = q.as_ptr();
        let cap = q.capacity();
        assert_eq!(cap, EVENT_RING_CAP);
        for ch in "secret-seed".chars() {
            assert!(q.push_back(Event::Key(Key::Char(ch))));
        }
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('s'))));
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('e'))));

        q.wipe();
        assert!(q.is_empty());
        assert_eq!(q.capacity(), cap);
        assert_eq!(q.as_ptr(), initial_ptr, "EventRing must never reallocate");

        // Fill past initial capacity (simulating a large paste burst): ring must never reallocate
        // and must reject overflow cleanly once full.
        for _ in 0..EVENT_RING_CAP {
            assert!(q.push_back(Event::Key(Key::Char('X'))));
        }
        assert_eq!(q.remaining(), 0);
        assert!(!q.push_back(Event::Key(Key::Char('Y'))));
        assert_eq!(q.as_ptr(), initial_ptr, "EventRing must never reallocate");
        q.wipe();
        assert_eq!(q.remaining(), EVENT_RING_CAP);

        let mut hi = Some(0xD83Du16);
        wipe_option_u16(&mut hi);
        assert_eq!(hi, None);

        // Verify RawSession wipes queued events both explicitly and via Drop.
        let mut session = RawSession::enter(false);
        assert!(session.queue.push_back(Event::Key(Key::Char('p'))));
        assert!(session.queue.push_back(Event::Key(Key::Char('w'))));
        #[cfg(windows)]
        {
            session.high_surrogate = Some(0xD83D);
        }
        session.wipe_input_buffers();
        assert!(session.queue.is_empty());
        #[cfg(windows)]
        assert_eq!(session.high_surrogate, None);

        assert!(session.queue.push_back(Event::Key(Key::Char('z'))));
        drop(session);
    }

    #[test]
    fn process_cmdline_parsing_and_self_lookup() {
        assert_eq!(
            parse_proc_cmdline(b"/usr/bin/xcr-console\0node\0--data-dir\0/var/lib/my node\0"),
            Some("/usr/bin/xcr-console node --data-dir /var/lib/my node".to_owned())
        );
        assert_eq!(parse_proc_cmdline(b""), None);
        assert_eq!(parse_proc_cmdline(b"\0\0"), None);

        assert_eq!(process_cmdline(0), None);
        assert_eq!(process_cmdline(u32::MAX), None);
        assert_eq!(process_cmdline_contains(0, "xcr"), None);

        let self_pid = std::process::id();
        let cmd = process_cmdline(self_pid).expect("self process cmdline must resolve");
        assert!(!cmd.is_empty());
        assert_eq!(process_cmdline_contains(self_pid, ""), Some(false));
        let token = cmd.split_whitespace().next().expect("argv[0]");
        assert_eq!(process_cmdline_contains(self_pid, token), Some(true));
        assert_eq!(
            process_cmdline_contains(self_pid, "__absent_xcr_cmdline_needle_98765__"),
            Some(false)
        );
    }

    #[test]
    fn trim_line_zeroizing_preserves_leading_and_trailing_passphrase_spaces() {
        let pass = trim_line_zeroizing(b"  correct horse  \r\n".to_vec()).expect("valid utf8");
        assert_eq!(pass.as_str(), "  correct horse  ");
        let lf = trim_line_zeroizing(b" lead\n".to_vec()).expect("valid utf8");
        assert_eq!(lf.as_str(), " lead");
    }

    #[test]
    fn secret_line_buf_enforces_fixed_capacity_without_reallocation_and_rejects_overflow() {
        let mut buf = SecretLineBuf::with_fixed_capacity(DEFAULT_SECRET_LINE_CAPACITY);
        let initial_ptr = buf.buf.as_ptr();
        let initial_cap = buf.buf.capacity();
        assert_eq!(initial_cap, DEFAULT_SECRET_LINE_CAPACITY);
        for _ in 0..DEFAULT_SECRET_LINE_CAPACITY {
            assert!(buf.try_push(b'a'));
        }
        assert_eq!(
            buf.buf.as_ptr(),
            initial_ptr,
            "SecretLineBuf must never reallocate"
        );
        assert!(
            !buf.try_push(b'b'),
            "overflow past 512 bytes must be rejected"
        );
        assert!(!buf.try_extend(b"more"));
        drop(buf);
    }

    #[test]
    fn secret_line_buf_accepts_exact_511_and_512_byte_crlf_passphrases_without_reallocation() {
        let cap = DEFAULT_SECRET_LINE_CAPACITY;
        let run_stream = |input: &[u8]| -> Option<String> {
            let mut raw = SecretLineBuf::with_line_capacity(cap);
            let initial_ptr = raw.buf.as_ptr();
            let mut overflowed = false;
            for &b in input {
                if push_secret_stream_byte(&mut raw, &mut overflowed, b) {
                    assert_eq!(raw.buf.as_ptr(), initial_ptr, "must never reallocate");
                    return raw
                        .finish_line(cap, overflowed)
                        .and_then(trim_line_zeroizing)
                        .map(|p| p.as_str().to_owned());
                }
            }
            assert_eq!(raw.buf.as_ptr(), initial_ptr, "must never reallocate");
            if raw.is_empty() {
                return None;
            }
            raw.finish_line(cap, overflowed)
                .and_then(trim_line_zeroizing)
                .map(|p| p.as_str().to_owned())
        };

        let run_utf16 = |input: &str| -> Option<String> {
            let units: Vec<u16> = input.encode_utf16().collect();
            let mut raw = SecretLineBuf::with_line_capacity(cap);
            let initial_ptr = raw.buf.as_ptr();
            let mut pending_hi = None;
            let mut overflowed = false;
            for chunk in units.chunks(256) {
                if push_secret_utf16_chunk(&mut raw, &mut pending_hi, &mut overflowed, chunk) {
                    wipe_option_u16(&mut pending_hi);
                    assert_eq!(raw.buf.as_ptr(), initial_ptr, "must never reallocate");
                    return raw
                        .finish_line(cap, overflowed)
                        .and_then(trim_line_zeroizing)
                        .map(|p| p.as_str().to_owned());
                }
            }
            wipe_option_u16(&mut pending_hi);
            assert_eq!(raw.buf.as_ptr(), initial_ptr, "must never reallocate");
            if raw.is_empty() {
                return None;
            }
            raw.finish_line(cap, overflowed)
                .and_then(trim_line_zeroizing)
                .map(|p| p.as_str().to_owned())
        };

        let pass_511 = "a".repeat(511);
        let pass_512 = "b".repeat(512);
        let pass_513 = "c".repeat(513);

        // 511-byte and 512-byte CRLF passphrases MUST succeed on both byte streams & Windows UTF-16 console:
        assert_eq!(
            run_stream(format!("{pass_511}\r\n").as_bytes()).as_deref(),
            Some(pass_511.as_str())
        );
        assert_eq!(
            run_stream(format!("{pass_512}\r\n").as_bytes()).as_deref(),
            Some(pass_512.as_str())
        );
        assert_eq!(
            run_stream(format!("{pass_512}\n").as_bytes()).as_deref(),
            Some(pass_512.as_str())
        );
        assert_eq!(
            run_stream(pass_512.as_bytes()).as_deref(),
            Some(pass_512.as_str())
        );
        assert_eq!(
            run_utf16(&format!("{pass_511}\r\n")).as_deref(),
            Some(pass_511.as_str())
        );
        assert_eq!(
            run_utf16(&format!("{pass_512}\r\n")).as_deref(),
            Some(pass_512.as_str())
        );
        assert_eq!(
            run_utf16(&format!("{pass_512}\n")).as_deref(),
            Some(pass_512.as_str())
        );

        // Empty newline / CRLF preserves empty-line return, while immediate EOF returns None:
        assert_eq!(run_stream(b"\r\n").as_deref(), Some(""));
        assert_eq!(run_stream(b"\n").as_deref(), Some(""));
        assert_eq!(run_stream(b""), None);
        assert_eq!(run_utf16("\r\n").as_deref(), Some(""));

        // 513-byte payloads MUST fail closed regardless of LF, CRLF, or EOF:
        assert_eq!(run_stream(format!("{pass_513}\r\n").as_bytes()), None);
        assert_eq!(run_stream(format!("{pass_513}\n").as_bytes()), None);
        assert_eq!(run_stream(pass_513.as_bytes()), None);
        assert_eq!(run_utf16(&format!("{pass_513}\r\n")), None);
        assert_eq!(run_utf16(&format!("{pass_513}\n")), None);
    }

    #[test]
    fn secret_line_buf_supports_slh_dsa_256s_256kib_bundles_without_reallocation_and_rejects_overflow()
     {
        assert_eq!(MAX_SECRET_BUNDLE_CAPACITY, 256 * 1024);

        // 1. Realistic >128 KiB post-lattice SLH-DSA-256s scoped `xcrpaired2:<hex>` bundle (~186 KiB)
        //    fits cleanly without heap reallocation or truncation and round-trips through
        //    `trim_line_zeroizing`.
        let mut slh_bundle = SecretLineBuf::with_fixed_capacity(MAX_SECRET_BUNDLE_CAPACITY);
        let ptr_186k = slh_bundle.buf.as_ptr();
        assert_eq!(slh_bundle.buf.capacity(), 256 * 1024);
        assert!(slh_bundle.try_extend(b"xcrpaired2:"));
        let slh_hex_len = 186 * 1024;
        let chunk = [b'a'; 1024];
        for _ in 0..(slh_hex_len / chunk.len()) {
            assert!(slh_bundle.try_extend(&chunk));
        }
        assert!(slh_bundle.try_extend(b"\r\n"));
        assert_eq!(
            slh_bundle.buf.as_ptr(),
            ptr_186k,
            "SLH-DSA-256s bundle must not reallocate"
        );
        let trimmed = trim_line_zeroizing(slh_bundle.into_vec()).expect("valid utf8 bundle");
        assert_eq!(trimmed.as_str().len(), "xcrpaired2:".len() + slh_hex_len);
        assert!(trimmed.as_str().starts_with("xcrpaired2:"));

        // 2. Exact 256 KiB capacity succeeds with zero heap reallocation, while 256 KiB + 1 is
        //    rejected cleanly.
        let mut max_buf = SecretLineBuf::with_fixed_capacity(MAX_SECRET_BUNDLE_CAPACITY);
        let ptr_max = max_buf.buf.as_ptr();
        for _ in 0..(MAX_SECRET_BUNDLE_CAPACITY / chunk.len()) {
            assert!(max_buf.try_extend(&chunk));
        }
        assert_eq!(max_buf.buf.len(), MAX_SECRET_BUNDLE_CAPACITY);
        assert_eq!(
            max_buf.buf.as_ptr(),
            ptr_max,
            "exact 256 KiB fill must not reallocate"
        );
        assert!(
            !max_buf.try_push(b'x'),
            "256 KiB + 1 byte must be rejected cleanly"
        );
        assert!(
            !max_buf.try_extend(b"overflow"),
            "extending past 256 KiB must be rejected cleanly"
        );
        drop(max_buf);
    }

    #[test]
    fn wipe_event_slot_clears_all_raw_slot_bytes_including_padding() {
        let mut slot = Event::Key(Key::Char('S'));
        wipe_event_slot(&mut slot);
        assert_eq!(slot, Event::Resize(0, 0));
        // Inspect the entire raw byte representation of `Event::Resize(0, 0)` vs the wiped slot
        // to ensure zero residual bytes of `'S'` (`0x53`) survive anywhere in the struct.
        let mut raw = [0u8; core::mem::size_of::<Event>()];
        // SAFETY: `Event` is `Copy`; after `wipe_event_slot` every byte was explicitly written.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&raw const slot).cast::<u8>(),
                raw.as_mut_ptr(),
                raw.len(),
            );
        }
        assert!(
            !raw.contains(&b'S'),
            "residual key byte leaked in Event slot padding: {raw:?}"
        );
    }

    #[test]
    fn graceful_shutdown_handlers_install_idempotently_and_mirror_to_stop_flag() {
        reset_shutdown_flag_for_test();
        assert!(!shutdown_requested());
        assert_eq!(shutdown_signal(), ShutdownSignal::None);
        assert!(!shutdown_flag_arc().load(Ordering::SeqCst));

        // Installing OS graceful shutdown handlers (Win32 SetConsoleCtrlHandler / POSIX signal)
        // must succeed and remain strictly idempotent across repeated calls.
        install_graceful_shutdown_handlers().expect("install graceful shutdown handlers");
        install_graceful_shutdown_handlers().expect("idempotent second install");
        assert!(!shutdown_requested());

        // Cooperative shutdown sets flag + first-signal reason and mirrors cleanly into Arc<AtomicBool>.
        let stop = Arc::new(AtomicBool::new(false));
        assert!(!sync_shutdown_into(&stop));
        let _mirror = mirror_shutdown_into_arc(Arc::clone(&stop), Duration::from_millis(10))
            .expect("spawn shutdown mirror");

        request_shutdown_with_signal(ShutdownSignal::ConsoleClose);
        assert!(shutdown_requested());
        assert!(shutdown_flag_arc().load(Ordering::SeqCst));
        assert_eq!(shutdown_signal(), ShutdownSignal::ConsoleClose);
        assert_eq!(shutdown_signal().as_str(), "console-close");

        // Second signal preserves the first recorded signal reason (first-signal-wins CAS).
        request_shutdown_with_signal(ShutdownSignal::Interrupt);
        assert!(shutdown_requested());
        assert_eq!(shutdown_signal(), ShutdownSignal::ConsoleClose);

        // Background mirror propagates shutdown into `stop` promptly.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !stop.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(stop.load(Ordering::SeqCst));
        assert!(sync_shutdown_into(&stop));

        // Reset restores clean initial state for subsequent tests.
        reset_shutdown_flag_for_test();
        assert!(!shutdown_requested());
        assert_eq!(shutdown_signal(), ShutdownSignal::None);

        // `request_shutdown()` records `Terminate`.
        request_shutdown();
        assert!(shutdown_requested());
        assert_eq!(shutdown_signal(), ShutdownSignal::Terminate);
        assert_eq!(shutdown_signal().as_str(), "terminate");

        reset_shutdown_flag_for_test();
    }

    #[cfg(windows)]
    #[test]
    fn windows_ctrl_event_mapping_covers_all_console_and_shutdown_events() {
        assert_eq!(win::map_win_ctrl_type(0), Some(ShutdownSignal::Interrupt));
        assert_eq!(win::map_win_ctrl_type(1), Some(ShutdownSignal::Interrupt));
        assert_eq!(
            win::map_win_ctrl_type(2),
            Some(ShutdownSignal::ConsoleClose)
        );
        assert_eq!(win::map_win_ctrl_type(5), Some(ShutdownSignal::Terminate));
        assert_eq!(win::map_win_ctrl_type(6), Some(ShutdownSignal::Terminate));
        assert_eq!(win::map_win_ctrl_type(99), None);
    }

    #[cfg(unix)]
    #[test]
    fn unix_signal_mapping_covers_sigint_sigterm_and_sighup() {
        assert_eq!(unix::map_unix_signal(2), Some(ShutdownSignal::Interrupt));
        assert_eq!(unix::map_unix_signal(15), Some(ShutdownSignal::Terminate));
        assert_eq!(unix::map_unix_signal(1), Some(ShutdownSignal::ConsoleClose));
        assert_eq!(unix::map_unix_signal(99), None);
    }
}
