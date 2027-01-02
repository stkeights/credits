// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]

use std::process::ExitCode;

/// Installs the bit-exact-verified SIMD crypto backend once at startup, emitting a non-fatal
/// diagnostic if parity verification ever fails instead of silently swallowing errors.
fn install_console_simd_backend() {
    match xcr_crypto_simd::install_simd_backend() {
        Ok(_) | Err(xcr_crypto::backend::BackendParityError::AlreadyRegistered) => {}
        Err(err) => {
            eprintln!(
                "warning: verified SIMD crypto backend parity check failed ({err:?}); continuing with ScalarBackend"
            );
        }
    }
}

/// Installs cross-platform OS graceful shutdown signal handlers (`SIGTERM`, `SIGINT`, `SIGHUP`,
/// Windows `SetConsoleCtrlHandler`, `[S5-C5]`) and runs `console_main` on a 16 MiB stack
/// (`[S5-H5]`) so post-quantum `SLH-DSA-256s` / `ML-DSA-87` / `ML-KEM-1024` / STARK
/// self-checks, key rotations, and wallet derivations never overflow Windows' 1 MiB default
/// main-thread stack.
#[cfg(windows)]
fn pause_on_windows_double_click_error() {
    use std::io::{self, IsTerminal, Write};
    if std::env::args_os().nth(1).is_none()
        && io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && std::env::var_os("CI").is_none()
    {
        eprint!("\nPress Enter to close...");
        let _ = io::stderr().flush();
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
    }
}

fn main() -> ExitCode {
    install_console_simd_backend();
    let _ = xcr_console_sys::install_graceful_shutdown_handlers();
    let code = std::thread::Builder::new()
        .name("xcr-console".to_owned())
        .stack_size(xcr_console::CONSOLE_WORKER_STACK_BYTES)
        .spawn(xcr_console::console_main)
        .map_or_else(
            |_| xcr_console::console_main(),
            |h| h.join().unwrap_or_else(|_| ExitCode::from(1)),
        );
    #[cfg(windows)]
    if code != ExitCode::SUCCESS {
        pause_on_windows_double_click_error();
    }
    code
}
