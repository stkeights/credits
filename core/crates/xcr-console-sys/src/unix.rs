//! Native POSIX `termios`, `poll`, `TIOCGWINSZ`, `/proc`, and `kill` FFI (zero `stty` / `/bin/kill`).

use std::collections::VecDeque;
use std::ffi::{c_char, c_uchar, c_uint, c_ulong, c_void};
use std::fs;
use std::io::{self, BufRead};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::Event;
use crate::ansi_input::parse_unix_input_bytes;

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
const POLLIN: i16 = 0x0001;
const SIGTERM: i32 = 15;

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
    fn open(path: *const c_char, oflag: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
    fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
    fn poll(fds: *mut PollFd, nfds: Nfds, timeout: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
}

pub(crate) struct SavedTermios {
    pub(crate) fd: i32,
    owns_fd: bool,
    orig: Termios,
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
    // SAFETY: Opens `/dev/tty` (falling back to stdin fd 0), snapshots `Termios` with generous
    // trailing padding, disables canonical/echo/signal/XON flags, and applies `TCSANOW`.
    unsafe {
        let opened = open(c"/dev/tty".as_ptr(), O_RDWR);
        let (fd, owns_fd) = if opened >= 0 {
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
        let mut raw = orig;
        raw.c_iflag &= !IXON;
        raw.c_lflag &= !(ICANON | ECHO | ISIG);
        raw.c_cc[VMIN] = 0;
        raw.c_cc[VTIME] = 0;
        if tcsetattr(fd, TCSANOW, &raw const raw) != 0 {
            if owns_fd {
                let _ = close(fd);
            }
            return None;
        }
        Some(SavedTermios { fd, owns_fd, orig })
    }
}

pub(crate) fn restore_raw_mode(saved: SavedTermios) {
    // SAFETY: Restores original `Termios` on `saved.fd` and closes `/dev/tty` if we opened it.
    unsafe {
        let _ = tcsetattr(saved.fd, TCSANOW, &raw const saved.orig);
        if saved.owns_fd {
            let _ = close(saved.fd);
        }
    }
}

pub(crate) fn poll_tty_events(fd: i32, timeout: Duration, queue: &mut VecDeque<Event>) {
    let timeout_ms = timeout.as_millis().min(1000) as i32;
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    // SAFETY: Single-fd `poll` on valid tty descriptor `fd`.
    let rc = unsafe { poll(&raw mut pfd, 1, timeout_ms) };
    if rc <= 0 || (pfd.revents & POLLIN) == 0 {
        return;
    }
    let mut buf = [0u8; 64];
    // SAFETY: Reads up to 64 bytes from non-blocking `fd` into stack buffer `buf`.
    let n = unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n > 0 {
        parse_unix_input_bytes(&buf[..n as usize], queue);
    }
}

pub(crate) fn read_no_echo_line() -> Option<Vec<u8>> {
    struct EchoGuard {
        fd: i32,
        orig: Termios,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            // SAFETY: Restores original `Termios` (re-enabling `ECHO`) even on EOF/error.
            unsafe {
                let _ = tcsetattr(self.fd, TCSANOW, &raw const self.orig);
            }
        }
    }

    // SAFETY: Disables `ECHO` on stdin fd 0 via `tcgetattr`/`tcsetattr`.
    let _guard = unsafe {
        let mut orig = Termios::default();
        if tcgetattr(0, &raw mut orig) != 0 {
            return None;
        }
        let mut no_echo = orig;
        no_echo.c_lflag &= !ECHO;
        if tcsetattr(0, TCSANOW, &raw const no_echo) != 0 {
            return None;
        }
        EchoGuard { fd: 0, orig }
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
