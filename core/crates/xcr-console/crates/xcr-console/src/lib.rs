// SPDX-License-Identifier: AGPL-3.0-only
//! Unified 40–60 FPS event-driven console application, Wallet, Miner/Node, and Headless Server
//! entrypoint for `xcr-console`.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

mod actions;
mod cli;
mod modal_machine;
mod modals;
mod state;
mod worker;

/// Dedicated 16 MiB worker stack size (`[S5-H5]`) so post-quantum `SLH-DSA-256s` (`0x07`),
/// `ML-DSA-87`, `ML-KEM-1024`, and Suite `0x04` STARK verifications never overflow Windows'
/// 1 MiB default main-thread stack.
pub const CONSOLE_WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;

pub use cli::console_main;
pub use state::run_tui;
pub use xcr_console_ui::AppTab;
