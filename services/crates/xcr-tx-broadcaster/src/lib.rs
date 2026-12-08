// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! Keyless public store-and-forward transaction broadcaster and SMS multi-part collector (`--relay`).

#![forbid(unsafe_code)]

pub mod tx_broadcaster;

pub use tx_broadcaster::{
    DeskResult, MAX_RELAY_BATCH_ITEMS, RelayDesk, form_body_text, handle, serve_relay,
    spawn_retry_thread,
};
