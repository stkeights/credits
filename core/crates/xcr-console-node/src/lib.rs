// SPDX-License-Identifier: Apache-2.0
//! Node layout, detached local process lifecycle, background RPC/log telemetry polling,
//! `systemd` / headless cloud-server parity, P2P Canary self-update hooks, and WAL tools.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`).

pub mod headless;
pub mod layout;
pub mod lifecycle;
pub mod readiness;
pub mod telemetry;
pub mod wal;

pub use headless::try_dispatch;
pub use layout::{Layout, TempLayout};
pub use lifecycle::{
    NodeStatus, SEED_DNS_TIMEOUT, START_NODE, local_rpc, run_blocking, seed_peers,
    select_bind_addr, start_detached, status, status_at, stop,
};
pub use readiness::{ReadinessCheck, ReadinessReport, check_readiness};
pub use telemetry::{Account, LiveData, LiveSnapshot, Net, Via, fetch_snapshot, tail_log_lines};
pub use xcr_consensus::MAINNET_GENESIS_ISO8601;
