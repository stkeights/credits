// SPDX-License-Identifier: Apache-2.0
//! Native POSIX `termios`, `poll`, `TIOCGWINSZ`, `/proc`, `kill`, and async-signal-safe terminal
//! restoration FFI (zero `stty` / `/bin/kill`).

use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::ffi::{c_char, c_uchar, c_uint, c_ulong, c_void};
use std::fs;
use std::io::{self, Read as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use crate::ansi_input::UnixInputDecoder;
use crate::{Event, ShutdownSignal};

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Winsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const TIOCGWINSZ: c_ulong = 0x5413;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const TIOCGWINSZ: c_ulong = 0x4008_7468;

#[cfg(any(target_os = "linux", target_os = "android"))]
type Tcflag = c_uint;
#[cfg(any(target_os = "macos", target_os = "ios"))]
type Tcflag = c_ulong;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
type Tcflag = c_uint;

#[cfg(any(target_os = "linux", target_os = "android"))]
const NCCS: usize = 32;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const NCCS: usize = 20;

#[cfg(any(target_os = "linux", target_os = "android"))]
const ICANON: Tcflag = 0o0000002;
#[cfg(any(target_os = "linux", target_os = "android"))]
const ECHO: Tcflag = 0o0000010;
#[cfg(any(target_os = "linux", target_os = "android"))]
const ISIG: Tcflag = 0o0000001;
#[cfg(any(target_os = "linux", target_os = "android"))]
const IXON: Tcflag = 0o0002000;
#[cfg(any(target_os = "linux", target_os = "android"))]
const VTIME: usize = 5;
#[cfg(any(target_os = "linux", target_os = "android"))]
const VMIN: usize = 6;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
const ICANON: Tcflag = 0x0000_0100;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const ECHO: Tcflag = 0x0000_0008;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const ISIG: Tcflag = 0x0000_0080;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const IXON: Tcflag = 0x0000_0200;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const VMIN: usize = 16;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const VTIME: usize = 17;

const TCSANOW: i32 = 0;
const O_RDWR: i32 = 2;
#[cfg(any(target_os = "linux", target_os = "android"))]
const O_CLOEXEC: i32 = 0o2000000;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const O_CLOEXEC: i32 = 0x0100_0000;
#[cfg(target_os = "freebsd")]
const O_CLOEXEC: i32 = 0x0010_0000;
#[cfg(target_os = "openbsd")]
const O_CLOEXEC: i32 = 0x0001_0000;
#[cfg(target_os = "netbsd")]
const O_CLOEXEC: i32 = 0x0040_0000;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
const O_CLOEXEC: i32 = 0;

const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;

const POLLIN: i16 = 0x0001;
const SIGHUP: i32 = 1;
const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
const SIG_ERR: usize = usize::MAX;

#[cfg(any(target_os = "linux", target_os = "android"))]
type Nfds = c_ulong;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
type Nfds = c_uint;

#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: Tcflag,
    c_oflag: Tcflag,
    c_cflag: Tcflag,
    c_lflag: Tcflag,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    c_line: c_uchar,
    c_cc: [c_uchar; NCCS],
    _pad: [u8; 64],
}

impl Default for Termios {
    fn default() -> Self {
        Self {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            c_line: 0,
            c_cc: [0; NCCS],
            _pad: [0; 64],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn ioctl(fd: i32, request: c_ulong, ...) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn open(path: *const c_char, oflag: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
    fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
    fn poll(fds: *mut PollFd, nfds: Nfds, timeout: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
    fn raise(sig: i32) -> i32;
}

/// Async-signal-safe saved terminal state (`0 = idle`, `1 = updating`, `2 = active`).
struct SignalTermState {
    state: AtomicU8,
    fd: UnsafeCell<i32>,
    alt_screen: UnsafeCell<bool>,
    orig: UnsafeCell<Termios>,
}

// SAFETY: Access to the inner cells is strictly serialized by `state` transitions (`0 -> 1 -> 2 -> 0`)
// on the main thread before signal handlers observe `state == 2` with `Ordering::Acquire`.
unsafe impl Sync for SignalTermState {}

static SIGNAL_TERM_STATE: SignalTermState = SignalTermState {
    state: AtomicU8::new(0),
    fd: UnsafeCell::new(-1),
    alt_screen: UnsafeCell::new(false),
    orig: UnsafeCell::new(Termios {
        c_iflag: 0,
        c_oflag: 0,
        c_cflag: 0,
        c_lflag: 0,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        c_line: 0,
        c_cc: [0; NCCS],
        _pad: [0; 64],
    }),
};

#[inline]
pub(crate) const fn map_unix_signal(sig: i32) -> Option<ShutdownSignal> {
    match sig {
        SIGINT => Some(ShutdownSignal::Interrupt),
        SIGTERM => Some(ShutdownSignal::Terminate),
        SIGHUP => Some(ShutdownSignal::ConsoleClose),
        _ => None,
    }
}

extern "C" fn graceful_shutdown_signal_handler(sig: i32) {
    if let Some(reason) = map_unix_signal(sig) {
        crate::record_shutdown_signal(reason);
    } else {
        crate::record_shutdown_signal(ShutdownSignal::Terminate);
    }
    // SAFETY: `signal` is async-signal-safe; re-arming preserves graceful handling even on
    // strict System V semantics.
    unsafe {
        let _ = signal(sig, graceful_shutdown_signal_handler as *const () as usize);
    }
}

pub(crate) fn install_graceful_shutdown_handlers() -> io::Result<()> {
    let handler_addr = graceful_shutdown_signal_handler as *const () as usize;
    // SAFETY: Installs async-signal-safe shutdown handlers for SIGINT, SIGTERM, and SIGHUP
    // (preserving SIG_IGN on SIGHUP so `nohup` background daemons survive terminal logout).
    unsafe {
        if signal(SIGINT, handler_addr) == SIG_ERR {
            return Err(io::Error::last_os_error());
        }
        if signal(SIGTERM, handler_addr) == SIG_ERR {
            return Err(io::Error::last_os_error());
        }
        let prev_hup = signal(SIGHUP, handler_addr);
        if prev_hup == SIG_ERR {
            return Err(io::Error::last_os_error());
        }
        if prev_hup == SIG_IGN {
            let _ = signal(SIGHUP, SIG_IGN);
        }
    }
    Ok(())
}

extern "C" fn restore_terminal_on_signal(sig: i32) {
    if crate::is_graceful_shutdown_installed() {
        if let Some(reason) = map_unix_signal(sig) {
            crate::record_shutdown_signal(reason);
        } else {
            crate::record_shutdown_signal(ShutdownSignal::Terminate);
        }
        // SAFETY: Re-arm handler so TUI exits cooperatively and restores termios on Drop
        // instead of hard-killing the process mid-WAL-write.
        unsafe {
            let _ = signal(sig, restore_terminal_on_signal as *const () as usize);
        }
        return;
    }
    // SAFETY: Uses only async-signal-safe POSIX functions (`tcsetattr`, `write`, `signal`, `raise`)
    // and reads `SIGNAL_TERM_STATE` only after observing `state == 2` with acquire ordering.
    unsafe {
        if SIGNAL_TERM_STATE.state.load(Ordering::Acquire) == 2 {
            let fd = *SIGNAL_TERM_STATE.fd.get();
            let alt = *SIGNAL_TERM_STATE.alt_screen.get();
            if alt {
                let reset = b"\x1b[0m\x1b[?25h\x1b[?1049l";
                let _ = write(1, reset.as_ptr().cast(), reset.len());
            }
            if fd >= 0 {
                let _ = tcsetattr(fd, TCSANOW, SIGNAL_TERM_STATE.orig.get().cast_const());
            }
        }
        let _ = signal(sig, SIG_DFL);
        let _ = raise(sig);
    }
}

struct PrevHandlers {
    installed: bool,
    sigint: usize,
    sigterm: usize,
    sighup: usize,
}

impl PrevHandlers {
    fn install(fd: i32, orig: Termios, alt_screen: bool) -> Self {
        if SIGNAL_TERM_STATE
            .state
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Self {
                installed: false,
                sigint: SIG_ERR,
                sigterm: SIG_ERR,
                sighup: SIG_ERR,
            };
        }
        // SAFETY: Exclusive state `1` guarantees no signal handler reads these cells concurrently.
        unsafe {
            *SIGNAL_TERM_STATE.fd.get() = fd;
            *SIGNAL_TERM_STATE.alt_screen.get() = alt_screen;
            *SIGNAL_TERM_STATE.orig.get() = orig;
            SIGNAL_TERM_STATE.state.store(2, Ordering::Release);
            let handler_addr = restore_terminal_on_signal as *const () as usize;
            let sigint = signal(SIGINT, handler_addr);
            let sigterm = signal(SIGTERM, handler_addr);
            let sighup = signal(SIGHUP, handler_addr);
            Self {
                installed: true,
                sigint,
                sigterm,
                sighup,
            }
        }
    }

    fn uninstall(&mut self) {
        if !self.installed {
            return;
        }
        self.installed = false;
        // SAFETY: Restores previous handlers (preserving graceful shutdown handlers if installed)
        // and clears state so no future signal restores stale termios state.
        unsafe {
            if crate::is_graceful_shutdown_installed() {
                let graceful = graceful_shutdown_signal_handler as *const () as usize;
                let _ = signal(SIGINT, graceful);
                let _ = signal(SIGTERM, graceful);
                if self.sighup == SIG_IGN {
                    let _ = signal(SIGHUP, SIG_IGN);
                } else {
                    let _ = signal(SIGHUP, graceful);
                }
            } else {
                if self.sigint != SIG_ERR {
                    let _ = signal(SIGINT, self.sigint);
                }
                if self.sigterm != SIG_ERR {
                    let _ = signal(SIGTERM, self.sigterm);
                }
                if self.sighup != SIG_ERR {
                    let _ = signal(SIGHUP, self.sighup);
                }
            }
        }
        SIGNAL_TERM_STATE.state.store(0, Ordering::Release);
    }
}

pub(crate) struct SavedTermios {
    pub(crate) fd: i32,
    owns_fd: bool,
    orig: Termios,
    signals: PrevHandlers,
}

pub(crate) fn query_size() -> Option<(usize, usize)> {
    for fd in [1i32, 2, 0] {
        let mut ws = Winsize::default();
        // SAFETY: `TIOCGWINSZ` populates `ws` when `fd` refers to a tty.
        let rc = unsafe { ioctl(fd, TIOCGWINSZ, &raw mut ws) };
        if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            return Some((usize::from(ws.ws_col), usize::from(ws.ws_row)));
        }
    }
    None
}

pub(crate) fn enter_raw_mode() -> Option<SavedTermios> {
    // SAFETY: Opens `/dev/tty` with `O_CLOEXEC` (falling back to stdin fd 0), snapshots `Termios`,
    // installs async-signal-safe restore handlers, disables canonical/echo/signal/XON flags, and applies `TCSANOW`.
    unsafe {
        let opened = open(c"/dev/tty".as_ptr(), O_RDWR | O_CLOEXEC);
        let (fd, owns_fd) = if opened >= 0 {
            let _ = fcntl(opened, F_SETFD, FD_CLOEXEC);
            (opened, true)
        } else {
            (0, false)
        };
        let mut orig = Termios::default();
        if tcgetattr(fd, &raw mut orig) != 0 {
            if owns_fd {
                let _ = close(fd);
            }
            return None;
        }
        let mut signals = PrevHandlers::install(fd, orig, true);
        let mut raw = orig;
        raw.c_iflag &= !IXON;
        raw.c_lflag &= !(ICANON | ECHO | ISIG);
        raw.c_cc[VMIN] = 0;
        raw.c_cc[VTIME] = 0;
        if tcsetattr(fd, TCSANOW, &raw const raw) != 0 {
            signals.uninstall();
            if owns_fd {
                let _ = close(fd);
            }
            return None;
        }
        Some(SavedTermios {
            fd,
            owns_fd,
            orig,
            signals,
        })
    }
}

pub(crate) fn restore_raw_mode(mut saved: SavedTermios) {
    // SAFETY: Restores original `Termios` on `saved.fd`, uninstalls signal handlers, and closes `/dev/tty`.
    unsafe {
        let _ = tcsetattr(saved.fd, TCSANOW, &raw const saved.orig);
        saved.signals.uninstall();
        if saved.owns_fd {
            let _ = close(saved.fd);
        }
    }
}

pub(crate) fn poll_tty_events(
    fd: i32,
    timeout: Duration,
    decoder: &mut UnixInputDecoder,
    queue: &mut VecDeque<Event>,
) {
    if crate::shutdown_requested() {
        return;
    }
    let effective_timeout = if decoder.has_pending() {
        timeout.min(Duration::from_millis(25))
    } else {
        timeout
    };
    let timeout_ms = effective_timeout.as_millis().min(1000) as i32;
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    // SAFETY: Single-fd `poll` on valid tty descriptor `fd`.
    let rc = unsafe { poll(&raw mut pfd, 1, timeout_ms) };
    if rc == 0 {
        decoder.flush_pending(queue);
        return;
    }
    if rc < 0 || (pfd.revents & POLLIN) == 0 {
        return;
    }
    let mut buf = [0u8; 64];
    // SAFETY: Reads up to 64 bytes from non-blocking `fd` into stack buffer `buf`.
    let n = unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n > 0 {
        decoder.push_bytes(&buf[..n as usize], queue);
    }
    xcr_secrets::zeroize_bytes(&mut buf);
}

/// Reads a single line directly from fd 0 byte-by-byte without `BufReader` buffering so secret
/// passphrases are never copied into Rust's `StdinLock` buffer.
pub(crate) fn read_fd0_line() -> Option<Vec<u8>> {
    let mut raw = Vec::with_capacity(64);
    let mut byte = 0u8;
    loop {
        // SAFETY: Reads one byte from stdin fd 0 into stack variable `byte`.
        let n = unsafe { read(0, (&raw mut byte).cast(), 1) };
        if n == 1 {
            let b = byte;
            xcr_secrets::zeroize_bytes(core::slice::from_mut(&mut byte));
            raw.push(b);
            if b == b'\n' {
                return Some(raw);
            }
            if raw.len() >= 16 * 1024 {
                return Some(raw);
            }
        } else if n == 0 {
            xcr_secrets::zeroize_bytes(core::slice::from_mut(&mut byte));
            if raw.is_empty() {
                return None;
            }
            return Some(raw);
        } else {
            xcr_secrets::zeroize_bytes(core::slice::from_mut(&mut byte));
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                if crate::shutdown_requested() {
                    xcr_secrets::wipe_vec(&mut raw);
                    return None;
                }
                continue;
            }
            xcr_secrets::wipe_vec(&mut raw);
            return None;
        }
    }
}

pub(crate) fn read_no_echo_line() -> Option<Vec<u8>> {
    struct EchoGuard {
        fd: i32,
        orig: Termios,
        signals: PrevHandlers,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            // SAFETY: Restores original `Termios` (re-enabling `ECHO`) and signal handlers even on EOF/error.
            unsafe {
                let _ = tcsetattr(self.fd, TCSANOW, &raw const self.orig);
            }
            self.signals.uninstall();
        }
    }

    // SAFETY: Disables `ECHO` on stdin fd 0 via `tcgetattr`/`tcsetattr` with signal-safe restore.
    let _guard = unsafe {
        let mut orig = Termios::default();
        if tcgetattr(0, &raw mut orig) != 0 {
            return None;
        }
        let mut signals = PrevHandlers::install(0, orig, false);
        let mut no_echo = orig;
        no_echo.c_lflag &= !ECHO;
        if tcsetattr(0, TCSANOW, &raw const no_echo) != 0 {
            signals.uninstall();
            return None;
        }
        EchoGuard {
            fd: 0,
            orig,
            signals,
        }
    };

    read_fd0_line()
}

pub(crate) fn process_image_name(pid: u32) -> Option<String> {
    let pid_i32 = i32::try_from(pid).ok()?;
    if pid_i32 <= 0 {
        return None;
    }
    // SAFETY: Signal 0 performs liveness/permission check without delivering a signal.
    if unsafe { kill(pid_i32, 0) } != 0 {
        return None;
    }
    if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status"))
        && status.lines().any(|l| {
            l.strip_prefix("State:")
                .is_some_and(|s| s.trim_start().starts_with('Z'))
        })
    {
        return None;
    }
    if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
        let text = exe.to_string_lossy();
        let clean = text.strip_suffix(" (deleted)").unwrap_or(&text);
        let base = clean.rsplit('/').next().unwrap_or(clean).trim();
        if !base.is_empty() {
            return Some(base.to_owned());
        }
    }
    if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
        let trimmed = comm.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    let ps_bin = ["/bin/ps", "/usr/bin/ps"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("/bin/ps");
    let out = Command::new(ps_bin)
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let comm = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!comm.is_empty()).then_some(comm)
}

pub(crate) fn process_cmdline(pid: u32) -> Option<String> {
    let pid_i32 = i32::try_from(pid).ok()?;
    if pid_i32 <= 0 {
        return None;
    }
    // SAFETY: Signal 0 performs liveness/permission check without delivering a signal.
    if unsafe { kill(pid_i32, 0) } != 0 {
        return None;
    }
    if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status"))
        && status.lines().any(|l| {
            l.strip_prefix("State:")
                .is_some_and(|s| s.trim_start().starts_with('Z'))
        })
    {
        return None;
    }
    if let Ok(file) = fs::File::open(format!("/proc/{pid}/cmdline")) {
        let mut raw = Vec::new();
        if file.take(64 * 1024).read_to_end(&mut raw).is_ok() {
            return crate::parse_proc_cmdline(&raw);
        }
        return None;
    }
    if Path::new("/proc").is_dir() {
        return None;
    }
    let ps_bin = ["/bin/ps", "/usr/bin/ps"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("/bin/ps");
    let out = Command::new(ps_bin)
        .args(["-p", &pid.to_string(), "-o", "args="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let args = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!args.is_empty()).then_some(args)
}

pub(crate) fn terminate_process(pid: u32) -> bool {
    let Ok(pid_i32) = i32::try_from(pid) else {
        return false;
    };
    if pid_i32 <= 0 {
        return false;
    }
    // SAFETY: `pid_i32 > 0` guarantees we signal only that single process, never a process group.
    unsafe { kill(pid_i32, SIGTERM) == 0 }
}
