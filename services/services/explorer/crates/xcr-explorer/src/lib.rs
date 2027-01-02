// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Keyless read-only public network explorer and validator state snapshotter (`xcr-explorer`).
//!
//! Security invariant: `xcr-explorer` holds **zero keys** and has **zero dependency on `xcr-wallet`**.

#![forbid(unsafe_code)]

pub mod explorer;

pub use explorer::{
    ExplorerSeed, default_explorer_seeds, explorer_discovered_peers_for_network,
    explorer_seeds_for_network, explorer_snapshot_json, explorer_snapshot_json_for_network,
    explorer_snapshot_json_with_peers, explorer_snapshot_json_with_peers_and_prev, serve_explorer,
    serve_explorer_for_network, serve_explorer_with_peers,
};
