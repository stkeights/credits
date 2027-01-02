// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Keyless public store-and-forward transaction broadcaster and SMS multi-part collector (`--relay`).

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod tx_broadcaster;

pub use tx_broadcaster::{
    DeskResult, MAX_RELAY_BATCH_ITEMS, RelayDesk, form_body_text, handle, serve_relay,
    serve_relay_with_shutdown, spawn_retry_thread, spawn_retry_thread_with_shutdown,
};
