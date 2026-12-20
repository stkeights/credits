// SPDX-License-Identifier: Apache-2.0
//! Native POSIX `termios`, `poll`, `TIOCGWINSZ`, `sigaction`, `/proc`, `kill`, and
//! async-signal-safe terminal restoration FFI (zero `stty` / `/bin/kill`, architecture-safe
//! across Linux `x86_64`/`aarch64`/`arm`/`powerpc`/`mips`/`sparc`/`riscv`, Android, macOS, and
//! BSDs).

use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_uchar, c_uint, c_ulong, c_void};
use std::fs;
use std::io::{self, Read as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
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

const _: () = assert!(core::mem::size_of::<Winsize>() == 8);

// `ioctl(fd, request, ...)` takes `c_int` on musl & Android and `c_ulong` on glibc/macOS/BSD.
#[cfg(any(all(target_os = "linux", target_env = "musl"), target_os = "android"))]
type IoctlRequest = c_int;
#[cfg(not(any(all(target_os = "linux", target_env = "musl"), target_os = "android")))]
type IoctlRequest = c_ulong;

// `TIOCGWINSZ`: `_IOR('t', 104, struct winsize)` = `0x4008_7468` on macOS/iOS/BSDs and on
// Linux PowerPC / MIPS / SPARC; `0x5413` on asm-generic Linux (`x86_64`, `x86`, `aarch64`,
// `arm`, `riscv*`, `s390x`, `loongarch64`) and Android.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "mips32r6",
            target_arch = "mips64r6",
            target_arch = "sparc",
            target_arch = "sparc64"
        )
    )
))]
const TIOCGWINSZ: IoctlRequest = 0x4008_7468;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "mips32r6",
            target_arch = "mips64r6",
            target_arch = "sparc",
            target_arch = "sparc64"
        )
    )
)))]
const TIOCGWINSZ: IoctlRequest = 0x5413;

#[cfg(any(target_os = "macos", target_os = "ios"))]
type Tcflag = c_ulong;
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
type Tcflag = c_uint;

#[cfg(any(target_os = "macos", target_os = "ios"))]
type Speed = c_ulong;
#[cfg(all(
    not(any(target_os = "macos", target_os = "ios")),
    not(target_os = "android")
))]
type Speed = c_uint;

#[cfg(target_os = "linux")]
const NCCS: usize = 32;
#[cfg(target_os = "android")]
const NCCS: usize = 19;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const NCCS: usize = 20;

// `termios` mode bits: asm-generic Linux (`x86_64`, `aarch64`, `arm`, `riscv*`, `s390x`,
// `loongarch64`, `mips*`, `sparc*`) vs PowerPC Linux & BSD/macOS (`ICANON=0x100`, `ISIG=0x80`,
// `IXON=0x200`).
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "powerpc", target_arch = "powerpc64"))
))]
const ICANON: Tcflag = 0o0000002;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "powerpc", target_arch = "powerpc64"))
))]
const ECHO: Tcflag = 0o0000010;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "powerpc", target_arch = "powerpc64"))
))]
const ISIG: Tcflag = 0o0000001;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "powerpc", target_arch = "powerpc64"))
))]
const IXON: Tcflag = 0o0002000;

#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "powerpc", target_arch = "powerpc64"))
)))]
const ICANON: Tcflag = 0x0000_0100;
#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "powerpc", target_arch = "powerpc64"))
)))]
const ECHO: Tcflag = 0x0000_0008;
#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "powerpc", target_arch = "powerpc64"))
)))]
const ISIG: Tcflag = 0x0000_0080;
#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "powerpc", target_arch = "powerpc64"))
)))]
const IXON: Tcflag = 0x0000_0200;

// `c_cc` control-character indices (`VMIN` / `VTIME`) per OS & Linux architecture:
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "powerpc", target_arch = "powerpc64")
))]
const VMIN: usize = 5;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "powerpc", target_arch = "powerpc64")
))]
const VTIME: usize = 7;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6",
        target_arch = "sparc",
        target_arch = "sparc64"
    )
))]
const VMIN: usize = 4;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6",
        target_arch = "sparc",
        target_arch = "sparc64"
    )
))]
const VTIME: usize = 5;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6",
        target_arch = "sparc",
        target_arch = "sparc64"
    ))
))]
const VTIME: usize = 5;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6",
        target_arch = "sparc",
        target_arch = "sparc64"
    ))
))]
const VMIN: usize = 6;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
const VMIN: usize = 16;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const VTIME: usize = 17;

const _: () = assert!(VMIN < NCCS && VTIME < NCCS);
const _: () = assert!(SIGWINCH == 20 || SIGWINCH == 28);
const _: () = assert!(SA_RESTART != 0);

const TCSANOW: c_int = 0;
const O_RDWR: c_int = 2;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "sparc", target_arch = "sparc64")
))]
const O_CLOEXEC: c_int = 0x0040_0000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
const O_CLOEXEC: c_int = 0o2000000;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const O_CLOEXEC: c_int = 0x0100_0000;
#[cfg(target_os = "freebsd")]
const O_CLOEXEC: c_int = 0x0010_0000;
#[cfg(target_os = "openbsd")]
const O_CLOEXEC: c_int = 0x0001_0000;
#[cfg(target_os = "netbsd")]
const O_CLOEXEC: c_int = 0x0040_0000;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
const O_CLOEXEC: c_int = 0;

const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;

const POLLIN: i16 = 0x0001;

const SIGHUP: c_int = 1;
const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6"
    )
))]
const SIGWINCH: c_int = 20;
#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6"
    )
)))]
const SIGWINCH: c_int = 28;

const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
const SA_RESTART: c_int = 0x1000_0000;
#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "sparc", target_arch = "sparc64"))
)))]
const SA_RESTART: c_int = 0x0002;

#[cfg(any(target_os = "linux", target_os = "android"))]
type Nfds = c_ulong;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
type Nfds = c_uint;

// Architecture-accurate POSIX `sigset_t`:
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SigSet {
    bits: [c_ulong; 128 / core::mem::size_of::<c_ulong>()],
}

#[cfg(target_os = "linux")]
impl Default for SigSet {
    fn default() -> Self {
        Self {
            bits: [0; 128 / core::mem::size_of::<c_ulong>()],
        }
    }
}

#[cfg(target_os = "android")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigSet {
    bits: c_ulong,
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "openbsd"))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigSet {
    bits: u32,
}

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigSet {
    bits: [u32; 4],
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "openbsd",
    target_os = "freebsd",
    target_os = "netbsd"
)))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigSet {
    bits: [u64; 16],
}

// Architecture-accurate POSIX `struct sigaction`:
// - Linux MIPS: `sa_flags` precedes `sa_handler`, followed by `sa_mask` (no `sa_restorer`).
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6"
    )
))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigAction {
    sa_flags: c_uint,
    sa_handler: usize,
    sa_mask: SigSet,
}

// - Linux s390x glibc (64-bit big-endian): 4-byte `__glibc_reserved0` precedes `sa_flags`.
#[cfg(all(target_os = "linux", target_arch = "s390x", not(target_env = "musl")))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigAction {
    sa_handler: usize,
    sa_mask: SigSet,
    _reserved: c_int,
    sa_flags: c_int,
    sa_restorer: usize,
}

// - Linux all other architectures (`x86_64`, `x86`, `aarch64`, `arm`, `powerpc*`, `riscv*`,
//   `sparc*`, `loongarch64`, and `s390x` musl): identical field order on both glibc and musl.
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6",
        all(target_arch = "s390x", not(target_env = "musl"))
    ))
))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigAction {
    sa_handler: usize,
    sa_mask: SigSet,
    sa_flags: c_int,
    sa_restorer: usize,
}

// - Android 64-bit Bionic (`__LP64__`): `sa_flags` precedes `sa_handler`.
#[cfg(all(target_os = "android", target_pointer_width = "64"))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigAction {
    sa_flags: c_int,
    sa_handler: usize,
    sa_mask: SigSet,
    sa_restorer: usize,
}

// - Android 32-bit Bionic: `sa_handler` first.
#[cfg(all(target_os = "android", not(target_pointer_width = "64")))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigAction {
    sa_handler: usize,
    sa_mask: SigSet,
    sa_flags: c_int,
    sa_restorer: usize,
}

// - FreeBSD: `sa_flags` precedes `sa_mask`.
#[cfg(target_os = "freebsd")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigAction {
    sa_handler: usize,
    sa_flags: c_int,
    sa_mask: SigSet,
}

// - macOS, iOS, OpenBSD, NetBSD (and fallback POSIX): `sa_handler`, `sa_mask`, `sa_flags`.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigAction {
    sa_handler: usize,
    sa_mask: SigSet,
    sa_flags: c_int,
}

const _: () = assert!(
    core::mem::size_of::<SigAction>()
        >= core::mem::size_of::<usize>() + core::mem::size_of::<SigSet>()
);

impl SigAction {
    /// Builds a clean `SigAction` with an empty `sa_mask` via `sigemptyset`.
    ///
    /// # Safety
    /// Calls `sigemptyset` on the stack-owned `sa_mask`.
    unsafe fn new(handler: usize, flags: c_int) -> Self {
        let mut act = Self::default();
        // SAFETY: `act.sa_mask` is a valid aligned `SigSet`.
        let _ = unsafe { sigemptyset(&raw mut act.sa_mask) };
        act.sa_handler = handler;
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "mips32r6",
                target_arch = "mips64r6"
            )
        ))]
        {
            act.sa_flags = flags as c_uint;
        }
        #[cfg(not(all(
            target_os = "linux",
            any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "mips32r6",
                target_arch = "mips64r6"
            )
        )))]
        {
            act.sa_flags = flags;
        }
        act
    }

    #[inline]
    const fn handler(&self) -> usize {
        self.sa_handler
    }
}

// Architecture-accurate POSIX `struct termios`:
// PowerPC musl matches the PowerPC kernel layout (`c_cc` precedes `c_line`), whereas all other
// Linux targets (and PowerPC glibc, which translates inside `tcgetattr`) place `c_line` before
// `c_cc`. macOS and BSDs omit `c_line` and carry `c_ispeed`/`c_ospeed` after `c_cc`.
#[cfg(all(
    target_os = "linux",
    target_env = "musl",
    any(target_arch = "powerpc", target_arch = "powerpc64")
))]
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: Tcflag,
    c_oflag: Tcflag,
    c_cflag: Tcflag,
    c_lflag: Tcflag,
    c_cc: [c_uchar; NCCS],
    c_line: c_uchar,
    c_ispeed: Speed,
    c_ospeed: Speed,
    _pad: [u8; 32],
}

#[cfg(all(
    target_os = "linux",
    not(all(
        target_env = "musl",
        any(target_arch = "powerpc", target_arch = "powerpc64")
    ))
))]
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: Tcflag,
    c_oflag: Tcflag,
    c_cflag: Tcflag,
    c_lflag: Tcflag,
    c_line: c_uchar,
    c_cc: [c_uchar; NCCS],
    c_ispeed: Speed,
    c_ospeed: Speed,
    _pad: [u8; 32],
}

#[cfg(target_os = "android")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: Tcflag,
    c_oflag: Tcflag,
    c_cflag: Tcflag,
    c_lflag: Tcflag,
    c_line: c_uchar,
    c_cc: [c_uchar; NCCS],
    _pad: [u8; 32],
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: Tcflag,
    c_oflag: Tcflag,
    c_cflag: Tcflag,
    c_lflag: Tcflag,
    c_cc: [c_uchar; NCCS],
    c_ispeed: Speed,
    c_ospeed: Speed,
    _pad: [u8; 32],
}

impl Termios {
    const fn zeroed() -> Self {
        Self {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            c_line: 0,
            c_cc: [0; NCCS],
            #[cfg(not(target_os = "android"))]
            c_ispeed: 0,
            #[cfg(not(target_os = "android"))]
            c_ospeed: 0,
            _pad: [0; 32],
        }
    }
}

impl Default for Termios {
    fn default() -> Self {
        Self::zeroed()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn tcgetattr(fd: c_int, termios_p: *mut Termios) -> c_int;
    fn tcsetattr(fd: c_int, optional_actions: c_int, termios_p: *const Termios) -> c_int;
    fn poll(fds: *mut PollFd, nfds: Nfds, timeout: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn sigemptyset(set: *mut SigSet) -> c_int;
    fn sigaction(sig: c_int, act: *const SigAction, oldact: *mut SigAction) -> c_int;
    fn raise(sig: c_int) -> c_int;
}

/// Async-signal-safe `SIGWINCH` flag set by [`sigwinch_handler`] so `RawSession` reacts to
/// terminal resizes immediately without waiting for the `poll` timeout.
static SIGWINCH_RECEIVED: AtomicBool = AtomicBool::new(false);

extern "C" fn sigwinch_handler(_sig: c_int) {
    SIGWINCH_RECEIVED.store(true, Ordering::Release);
}

#[inline]
pub(crate) fn take_sigwinch() -> bool {
    SIGWINCH_RECEIVED.swap(false, Ordering::AcqRel)
}

unsafe fn query_sigaction(sig: c_int) -> io::Result<SigAction> {
    let mut old = SigAction::default();
    // SAFETY: Queries the current disposition of `sig` without mutating it.
    if unsafe { sigaction(sig, core::ptr::null(), &raw mut old) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(old)
}

unsafe fn install_sigaction(sig: c_int, handler: usize, flags: c_int) -> io::Result<SigAction> {
    // SAFETY: Builds a clean `SigAction` with empty `sa_mask` and installs it atomically.
    let act = unsafe { SigAction::new(handler, flags) };
    let mut old = SigAction::default();
    if unsafe { sigaction(sig, &raw const act, &raw mut old) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(old)
}

unsafe fn restore_sigaction(sig: c_int, prev: &SigAction) {
    // SAFETY: Restores a previously captured `SigAction` struct for `sig`.
    let _ = unsafe { sigaction(sig, core::ptr::from_ref(prev), core::ptr::null_mut()) };
}

/// Async-signal-safe saved terminal state (`0 = idle`, `1 = updating`, `2 = active`).
struct SignalTermState {
    state: AtomicU8,
    fd: UnsafeCell<c_int>,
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
    orig: UnsafeCell::new(Termios::zeroed()),
};

#[inline]
pub(crate) const fn map_unix_signal(sig: c_int) -> Option<ShutdownSignal> {
    match sig {
        SIGINT => Some(ShutdownSignal::Interrupt),
        SIGTERM => Some(ShutdownSignal::Terminate),
        SIGHUP => Some(ShutdownSignal::ConsoleClose),
        _ => None,
    }
}

extern "C" fn graceful_shutdown_signal_handler(sig: c_int) {
    if let Some(reason) = map_unix_signal(sig) {
        crate::record_shutdown_signal(reason);
    } else {
        crate::record_shutdown_signal(ShutdownSignal::Terminate);
    }
}

pub(crate) fn install_graceful_shutdown_handlers() -> io::Result<()> {
    let handler_addr = graceful_shutdown_signal_handler as *const () as usize;
    // SAFETY: Installs persistent POSIX `sigaction` handlers (with `SA_RESTART` and empty
    // `sa_mask`) for `SIGINT`, `SIGTERM`, and `SIGHUP`. Inspects `SIGHUP` first so `SIG_IGN`
    // (e.g. `nohup`) is never even momentarily disturbed.
    unsafe {
        let _ = install_sigaction(SIGINT, handler_addr, SA_RESTART)?;
        let _ = install_sigaction(SIGTERM, handler_addr, SA_RESTART)?;
        let prev_hup = query_sigaction(SIGHUP)?;
        if prev_hup.handler() != SIG_IGN {
            let _ = install_sigaction(SIGHUP, handler_addr, SA_RESTART)?;
        }
    }
    Ok(())
}

extern "C" fn restore_terminal_on_signal(sig: c_int) {
    if crate::is_graceful_shutdown_installed() {
        if let Some(reason) = map_unix_signal(sig) {
            crate::record_shutdown_signal(reason);
        } else {
            crate::record_shutdown_signal(ShutdownSignal::Terminate);
        }
        return;
    }
    // SAFETY: Uses only POSIX.1-2008 async-signal-safe functions (`tcsetattr`, `write`,
    // `sigemptyset`, `sigaction`, `raise`) and reads `SIGNAL_TERM_STATE` only after observing
    // `state == 2` with acquire ordering.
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
        let dfl = SigAction::new(SIG_DFL, 0);
        let _ = sigaction(sig, &raw const dfl, core::ptr::null_mut());
        let _ = raise(sig);
    }
}

struct PrevHandlers {
    installed: bool,
    sigint: Option<SigAction>,
    sigterm: Option<SigAction>,
    sighup: Option<SigAction>,
    sigwinch: Option<SigAction>,
}

impl PrevHandlers {
    fn install(fd: c_int, orig: Termios, alt_screen: bool) -> Self {
        if SIGNAL_TERM_STATE
            .state
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Self {
                installed: false,
                sigint: None,
                sigterm: None,
                sighup: None,
                sigwinch: None,
            };
        }
        // SAFETY: Exclusive state `1` guarantees no signal handler reads these cells concurrently.
        unsafe {
            *SIGNAL_TERM_STATE.fd.get() = fd;
            *SIGNAL_TERM_STATE.alt_screen.get() = alt_screen;
            *SIGNAL_TERM_STATE.orig.get() = orig;
            SIGNAL_TERM_STATE.state.store(2, Ordering::Release);

            let handler_addr = restore_terminal_on_signal as *const () as usize;
            // For raw fullscreen TUI (`alt_screen == true`), use `SA_RESTART` so stdout writes
            // are not interrupted while `poll()` still wakes immediately with `EINTR`. For
            // `read_no_echo_line` (`alt_screen == false`), omit `SA_RESTART` so Ctrl-C / SIGTERM
            // breaks blocking `read(0)` cleanly and `EchoGuard` restores echo immediately.
            let term_flags = if alt_screen { SA_RESTART } else { 0 };
            let sigint = install_sigaction(SIGINT, handler_addr, term_flags).ok();
            let sigterm = install_sigaction(SIGTERM, handler_addr, term_flags).ok();
            let sighup = match query_sigaction(SIGHUP) {
                Ok(prev) if prev.handler() == SIG_IGN => None,
                Ok(_) => install_sigaction(SIGHUP, handler_addr, term_flags).ok(),
                Err(_) => None,
            };
            let sigwinch = if alt_screen {
                SIGWINCH_RECEIVED.store(false, Ordering::Release);
                install_sigaction(SIGWINCH, sigwinch_handler as *const () as usize, SA_RESTART).ok()
            } else {
                None
            };
            Self {
                installed: true,
                sigint,
                sigterm,
                sighup,
                sigwinch,
            }
        }
    }

    fn uninstall(&mut self) {
        if !self.installed {
            return;
        }
        self.installed = false;
        // SAFETY: Restores previous `SigAction` dispositions (preserving graceful shutdown
        // handlers if installed) and clears state so no future signal restores stale termios.
        unsafe {
            if let Some(prev) = self.sigwinch.take() {
                restore_sigaction(SIGWINCH, &prev);
            }
            if crate::is_graceful_shutdown_installed() {
                let graceful = graceful_shutdown_signal_handler as *const () as usize;
                let _ = install_sigaction(SIGINT, graceful, SA_RESTART);
                let _ = install_sigaction(SIGTERM, graceful, SA_RESTART);
                if self.sighup.take().is_some() {
                    let _ = install_sigaction(SIGHUP, graceful, SA_RESTART);
                }
            } else {
                if let Some(prev) = self.sigint.take() {
                    restore_sigaction(SIGINT, &prev);
                }
                if let Some(prev) = self.sigterm.take() {
                    restore_sigaction(SIGTERM, &prev);
                }
                if let Some(prev) = self.sighup.take() {
                    restore_sigaction(SIGHUP, &prev);
                }
            }
        }
        SIGNAL_TERM_STATE.state.store(0, Ordering::Release);
    }
}

pub(crate) struct SavedTermios {
    pub(crate) fd: c_int,
    owns_fd: bool,
    orig: Termios,
    signals: PrevHandlers,
}

pub(crate) fn query_size() -> Option<(usize, usize)> {
    for fd in [1, 2, 0] {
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
    // installs async-signal-safe `sigaction` restore handlers, disables canonical/echo/signal/XON
    // flags, and applies `TCSANOW`.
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
    fd: c_int,
    timeout: Duration,
    decoder: &mut UnixInputDecoder,
    queue: &mut VecDeque<Event>,
) {
    if crate::shutdown_requested() || SIGWINCH_RECEIVED.load(Ordering::Acquire) {
        return;
    }
    let effective_timeout = if decoder.has_pending() {
        timeout.min(Duration::from_millis(25))
    } else {
        timeout
    };
    let timeout_ms = effective_timeout.as_millis().min(1000) as c_int;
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

const EPERM: c_int = 1;

/// Returns `true` if `kill(pid, 0)` indicates the process is still alive (including `EPERM`,
/// which means the PID exists under another UID, `18 M-04`).
#[inline]
fn unix_pid_exists(pid_i32: c_int) -> bool {
    // SAFETY: Signal 0 performs liveness/permission check without delivering a signal.
    if unsafe { kill(pid_i32, 0) } == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(EPERM)
}

/// Reads a single line directly from fd 0 byte-by-byte into a fixed pre-allocated zeroizing buffer
/// (never reallocating and rejecting overflow so secret heap chunks never leak, `18 M-02`).
pub(crate) fn read_fd0_line(max_bytes: usize) -> Option<Vec<u8>> {
    let mut raw = crate::SecretLineBuf::with_fixed_capacity(max_bytes);
    let mut byte = 0u8;
    let mut overflowed = false;
    loop {
        // SAFETY: Reads one byte from stdin fd 0 into stack variable `byte`.
        let n = unsafe { read(0, (&raw mut byte).cast(), 1) };
        if n == 1 {
            let b = byte;
            xcr_secrets::zeroize_bytes(core::slice::from_mut(&mut byte));
            if b == b'\n' {
                if overflowed {
                    return None;
                }
                let _ = raw.try_push(b);
                return Some(raw.into_vec());
            }
            if overflowed {
                continue;
            }
            if !raw.try_push(b) {
                overflowed = true;
            }
        } else if n == 0 {
            xcr_secrets::zeroize_bytes(core::slice::from_mut(&mut byte));
            if overflowed || raw.is_empty() {
                return None;
            }
            return Some(raw.into_vec());
        } else {
            xcr_secrets::zeroize_bytes(core::slice::from_mut(&mut byte));
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                if crate::shutdown_requested() {
                    return None;
                }
                continue;
            }
            return None;
        }
    }
}

pub(crate) fn read_no_echo_line(max_bytes: usize) -> Option<Vec<u8>> {
    struct EchoGuard {
        fd: c_int,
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

    read_fd0_line(max_bytes)
}

pub(crate) fn process_image_name(pid: u32) -> Option<String> {
    let pid_i32 = c_int::try_from(pid).ok()?;
    if pid_i32 <= 0 {
        return None;
    }
    if !unix_pid_exists(pid_i32) {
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
    normalize_ps_comm_basename(&String::from_utf8_lossy(&out.stdout))
}

fn normalize_ps_comm_basename(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed).trim();
    (!base.is_empty()).then(|| base.to_owned())
}

pub(crate) fn process_cmdline(pid: u32) -> Option<String> {
    let pid_i32 = c_int::try_from(pid).ok()?;
    if pid_i32 <= 0 {
        return None;
    }
    if !unix_pid_exists(pid_i32) {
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
    let Ok(pid_i32) = c_int::try_from(pid) else {
        return false;
    };
    if pid_i32 <= 0 {
        return false;
    }
    // SAFETY: `pid_i32 > 0` guarantees we signal only that single process, never a process group.
    unsafe { kill(pid_i32, SIGTERM) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_sigaction_query_and_sigwinch_latch_work() {
        // SAFETY: Pure read-only query of `SIGINT` disposition via POSIX `sigaction`.
        let act = unsafe { query_sigaction(SIGINT) }.expect("query SIGINT sigaction");
        let _ = act.handler();
        // SAFETY: Constructs a clean `SigAction` with empty `sa_mask` via `sigemptyset`.
        let clean = unsafe { SigAction::new(SIG_DFL, SA_RESTART) };
        assert_eq!(clean.handler(), SIG_DFL);
        // Verify `SIGWINCH` atomic latch round-trips cleanly.
        SIGWINCH_RECEIVED.store(true, Ordering::Release);
        assert!(take_sigwinch());
        assert!(!take_sigwinch());
    }

    #[test]
    fn ps_comm_basename_strips_macos_full_executable_paths() {
        assert_eq!(
            normalize_ps_comm_basename("/usr/local/bin/xcr-console\n").as_deref(),
            Some("xcr-console")
        );
        assert_eq!(
            normalize_ps_comm_basename("xcr-console\n").as_deref(),
            Some("xcr-console")
        );
        assert_eq!(normalize_ps_comm_basename("   "), None);
        assert_eq!(normalize_ps_comm_basename("/usr/local/bin/"), None);
    }
}
