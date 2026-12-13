// SPDX-License-Identifier: Apache-2.0
use std::process::ExitCode;

/// Runs `console_main` on a 16 MiB stack so post-quantum ML-DSA-87 / ML-KEM-1024 / STARK
/// self-checks and key derivations never overflow Windows' 1 MiB default main-thread stack.
fn main() -> ExitCode {
    std::thread::Builder::new()
        .name("xcr-console".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(xcr_console::console_main)
        .map_or_else(
            |_| xcr_console::console_main(),
            |h| h.join().unwrap_or_else(|_| ExitCode::from(1)),
        )
}
