// SPDX-License-Identifier: Apache-2.0
use std::process::ExitCode;

/// Installs cross-platform OS graceful shutdown signal handlers (`SIGTERM`, `SIGINT`, `SIGHUP`,
/// Windows `SetConsoleCtrlHandler`, `[S5-C5]`) and runs `console_main` on a 16 MiB stack
/// (`[S5-H5]`) so post-quantum `SLH-DSA-256s` / `ML-DSA-87` / `ML-KEM-1024` / STARK
/// self-checks, key rotations, and wallet derivations never overflow Windows' 1 MiB default
/// main-thread stack.
fn main() -> ExitCode {
    let _ = xcr_console_sys::install_graceful_shutdown_handlers();
    std::thread::Builder::new()
        .name("xcr-console".to_owned())
        .stack_size(xcr_console::CONSOLE_WORKER_STACK_BYTES)
        .spawn(xcr_console::console_main)
        .map_or_else(
            |_| xcr_console::console_main(),
            |h| h.join().unwrap_or_else(|_| ExitCode::from(1)),
        )
}
