// SPDX-License-Identifier: Apache-2.0
//! Unified 40–60 FPS event-driven console application, Wallet, Miner/Node, and Headless Server
//! entrypoint for `xcr-console`.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`).

mod actions;
mod cli;
mod modals;
mod state;

pub use cli::console_main;
pub use state::run_tui;
pub use xcr_console_ui::AppTab;
