// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Isolated zero-dependency OS graceful-shutdown signal handlers for the `xcr-gateway` binary.
//!
//! This is the ONLY module in the entire `xcr-gateway` workspace permitted to use `unsafe`,
//! keeping all four library crates (`xcr-http-kit`, `xcr-tx-broadcaster`, `xcr-merchant-pos`,
//! `xcr-http402`) and `crates/xcr-gateway/src/lib.rs` under `#![forbid(unsafe_code)]`.
//!
//! - **Unix:** registers POSIX `sigaction` handlers (empty `sa_mask`, `SA_RESTART`) for `SIGINT`,
//!   `SIGTERM`, and non-ignored `SIGHUP`. Handlers perform ONLY lock-free atomic stores
//!   (POSIX.1-2008 async-signal-safe).
//! - **Windows:** registers a Win32 `SetConsoleCtrlHandler` callback handling `CTRL_C_EVENT`,
//!   `CTRL_BREAK_EVENT`, `CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`, and `CTRL_SHUTDOWN_EVENT`,
//!   returning `TRUE` so the gateway drains sockets and flushes payment-channel vouchers cleanly.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use xcr_gateway::ShutdownSignal;

/// Async-signal-safe termination latch observed by the gateway and `--relay` server loops.
static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

/// Encoded termination reason recorded by the OS signal handler:
/// `0 = none`, `1 = SIGINT/CTRL_C`, `2 = SIGTERM/CTRL_SHUTDOWN`, `3 = SIGHUP/CTRL_CLOSE`.
static SIGNAL_KIND: AtomicU8 = AtomicU8::new(0);

/// Ensures OS signal handlers are installed at most once per process.
static INSTALLED: AtomicBool = AtomicBool::new(false);

const KIND_INTERRUPT: u8 = 1;
const KIND_TERMINATE: u8 = 2;
const KIND_CLOSE: u8 = 3;

#[inline]
fn record_signal(kind: u8) {
    let _ = SIGNAL_KIND.compare_exchange(0, kind, Ordering::AcqRel, Ordering::Acquire);
    SIGNAL_STOP.store(true, Ordering::Release);
}

/// Returns the human-readable name of the OS signal that triggered shutdown, if any.
pub fn signal_name() -> Option<&'static str> {
    match SIGNAL_KIND.load(Ordering::Acquire) {
        KIND_INTERRUPT => {
            #[cfg(windows)]
            {
                Some("CTRL_C")
            }
            #[cfg(not(windows))]
            {
                Some("SIGINT")
            }
        }
        KIND_TERMINATE => {
            #[cfg(windows)]
            {
                Some("CTRL_SHUTDOWN")
            }
            #[cfg(not(windows))]
            {
                Some("SIGTERM")
            }
        }
        KIND_CLOSE => {
            #[cfg(windows)]
            {
                Some("CTRL_CLOSE")
            }
            #[cfg(not(windows))]
            {
                Some("SIGHUP")
            }
        }
        _ => None,
    }
}

/// Installs the OS termination signal handlers once per process and returns a [`ShutdownSignal`]
/// bound to the async-signal-safe latch.
pub fn install() -> io::Result<ShutdownSignal> {
    if !INSTALLED.swap(true, Ordering::AcqRel)
        && let Err(err) = imp::install_os_handlers()
    {
        INSTALLED.store(false, Ordering::Release);
        return Err(err);
    }
    Ok(ShutdownSignal::with_global(&SIGNAL_STOP))
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod imp {
    use core::ffi::{c_int, c_uint, c_ulong};
    use std::io;

    use super::{KIND_CLOSE, KIND_INTERRUPT, KIND_TERMINATE, record_signal};

    const SIGHUP: c_int = 1;
    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;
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

    #[cfg(all(target_os = "android", target_pointer_width = "64"))]
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SigAction {
        sa_flags: c_int,
        sa_handler: usize,
        sa_mask: SigSet,
        sa_restorer: usize,
    }

    #[cfg(all(target_os = "android", not(target_pointer_width = "64")))]
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SigAction {
        sa_handler: usize,
        sa_mask: SigSet,
        sa_flags: c_int,
        sa_restorer: usize,
    }

    #[cfg(target_os = "freebsd")]
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SigAction {
        sa_handler: usize,
        sa_flags: c_int,
        sa_mask: SigSet,
    }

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

    unsafe extern "C" {
        fn sigemptyset(set: *mut SigSet) -> c_int;
        fn sigaction(sig: c_int, act: *const SigAction, oldact: *mut SigAction) -> c_int;
    }

    impl SigAction {
        /// Builds a `SigAction` with an empty `sa_mask` via POSIX `sigemptyset`.
        ///
        /// # Safety
        /// Caller must provide a valid handler function pointer address (or `SIG_DFL`/`SIG_IGN`).
        unsafe fn new(handler: usize, flags: c_int) -> Self {
            let mut act = Self::default();
            // SAFETY: `act.sa_mask` is a valid, stack-owned, aligned `SigSet`.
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

        fn handler(&self) -> usize {
            self.sa_handler
        }
    }

    #[inline]
    pub(super) const fn map_unix_signal(sig: c_int) -> Option<u8> {
        match sig {
            SIGINT => Some(KIND_INTERRUPT),
            SIGTERM => Some(KIND_TERMINATE),
            SIGHUP => Some(KIND_CLOSE),
            _ => None,
        }
    }

    extern "C" fn handle_termination_signal(sig: c_int) {
        record_signal(map_unix_signal(sig).unwrap_or(KIND_TERMINATE));
    }

    /// Queries the current disposition of `sig` without mutating it.
    ///
    /// # Safety
    /// `sig` must be a valid POSIX signal number.
    unsafe fn query_sigaction(sig: c_int) -> io::Result<SigAction> {
        let mut old = SigAction::default();
        // SAFETY: Passing `NULL` for `act` only reads the existing disposition into `old`.
        if unsafe { sigaction(sig, core::ptr::null(), &raw mut old) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(old)
    }

    /// Installs `handler` for `sig` with `flags` and an empty `sa_mask`.
    ///
    /// # Safety
    /// `handler` must be a valid async-signal-safe `extern "C" fn(c_int)` function address.
    unsafe fn install_sigaction(sig: c_int, handler: usize, flags: c_int) -> io::Result<()> {
        // SAFETY: `handler` is validated by caller; `SigAction::new` initializes `sa_mask`.
        let act = unsafe { SigAction::new(handler, flags) };
        // SAFETY: `act` is a valid initialized `SigAction` struct; `oldact` is null.
        if unsafe { sigaction(sig, &raw const act, core::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn install_os_handlers() -> io::Result<()> {
        let handler_addr = handle_termination_signal as *const () as usize;
        // SAFETY: `handle_termination_signal` only executes lock-free atomic stores (strictly
        // POSIX.1-2008 async-signal-safe). `SIGHUP` is queried first so `nohup` (`SIG_IGN`) is
        // never disturbed.
        unsafe {
            install_sigaction(SIGINT, handler_addr, SA_RESTART)?;
            install_sigaction(SIGTERM, handler_addr, SA_RESTART)?;
            let prev_hup = query_sigaction(SIGHUP)?;
            if prev_hup.handler() != SIG_IGN {
                install_sigaction(SIGHUP, handler_addr, SA_RESTART)?;
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::io;

    use super::{KIND_CLOSE, KIND_INTERRUPT, KIND_TERMINATE, record_signal};

    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;
    const CTRL_CLOSE_EVENT: u32 = 2;
    const CTRL_LOGOFF_EVENT: u32 = 5;
    const CTRL_SHUTDOWN_EVENT: u32 = 6;

    type ConsoleCtrlHandler = unsafe extern "system" fn(ctrl_type: u32) -> i32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(handler_routine: Option<ConsoleCtrlHandler>, add: i32) -> i32;
    }

    #[inline]
    pub(super) const fn map_win_ctrl_type(ctrl_type: u32) -> Option<u8> {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => Some(KIND_INTERRUPT),
            CTRL_CLOSE_EVENT => Some(KIND_CLOSE),
            CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => Some(KIND_TERMINATE),
            _ => None,
        }
    }

    unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
        let Some(kind) = map_win_ctrl_type(ctrl_type) else {
            return 0;
        };
        record_signal(kind);
        // Return TRUE (1) so Windows grants the shutdown grace window instead of abruptly
        // terminating the gateway mid-flush.
        1
    }

    pub(super) fn install_os_handlers() -> io::Result<()> {
        // SAFETY: Registers `console_ctrl_handler` (a valid `extern "system"` callback that only
        // performs lock-free atomic stores) with Win32 `SetConsoleCtrlHandler`.
        let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) != 0 };
        if ok {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::io;

    pub(super) fn install_os_handlers() -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    #[test]
    fn install_is_idempotent_and_maps_os_signals() {
        let sig1 = install().unwrap();
        let sig2 = install().unwrap();
        assert!(!sig1.is_triggered());
        assert!(!sig2.is_triggered());
        sig1.trigger();
        assert!(sig1.is_triggered());
        assert!(!sig2.is_triggered());

        #[cfg(unix)]
        {
            assert_eq!(imp::map_unix_signal(2), Some(KIND_INTERRUPT));
            assert_eq!(imp::map_unix_signal(15), Some(KIND_TERMINATE));
            assert_eq!(imp::map_unix_signal(1), Some(KIND_CLOSE));
            assert_eq!(imp::map_unix_signal(99), None);
        }
        #[cfg(windows)]
        {
            assert_eq!(imp::map_win_ctrl_type(0), Some(KIND_INTERRUPT));
            assert_eq!(imp::map_win_ctrl_type(1), Some(KIND_INTERRUPT));
            assert_eq!(imp::map_win_ctrl_type(2), Some(KIND_CLOSE));
            assert_eq!(imp::map_win_ctrl_type(5), Some(KIND_TERMINATE));
            assert_eq!(imp::map_win_ctrl_type(6), Some(KIND_TERMINATE));
            assert_eq!(imp::map_win_ctrl_type(99), None);
        }
    }

    #[test]
    fn unsafe_code_stays_isolated_to_signal_module_only() {
        let gateway_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let workspace_root = gateway_root
            .ancestors()
            .find(|dir| dir.join("Cargo.toml").is_file())
            .expect("workspace Cargo.toml must exist");
        let crates_dir = gateway_root.join("crates");
        let mut allowed_files = Vec::new();
        for crate_entry in fs::read_dir(&crates_dir).unwrap().flatten() {
            let src_dir = crate_entry.path().join("src");
            if !src_dir.is_dir() {
                continue;
            }
            for file in fs::read_dir(&src_dir).unwrap().flatten() {
                let path = file.path();
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let text = fs::read_to_string(&path).unwrap();
                let count = text.matches("#[allow(unsafe_code)]").count();
                if count > 0 {
                    allowed_files.push((path, count));
                }
            }
        }
        assert_eq!(
            allowed_files.len(),
            1,
            "only crates/xcr-gateway/src/signal.rs may allow unsafe_code: {allowed_files:?}"
        );
        assert!(
            allowed_files[0].0.ends_with("signal.rs"),
            "{:?}",
            allowed_files[0]
        );

        let root_manifest = fs::read_to_string(workspace_root.join("Cargo.toml")).unwrap();
        assert!(root_manifest.contains("unsafe_code = \"forbid\""));
        let gw_lib = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src")
                .join("lib.rs"),
        )
        .unwrap();
        assert!(gw_lib.contains("#![forbid(unsafe_code)]"));
    }
}
