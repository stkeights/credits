//! Node layout, detached local process lifecycle, background RPC/log telemetry polling,
//! `systemd` / headless cloud-server parity, P2P Canary self-update hooks, and WAL tools.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`).

pub mod headless;
pub mod layout;
pub mod lifecycle;
pub mod telemetry;
pub mod wal;

pub use headless::try_dispatch;
pub use layout::{Layout, TempLayout};
pub use lifecycle::{
    NodeStatus, START_NODE, local_rpc, run_blocking, seed_peers, start_detached, status, status_at,
    stop,
};
pub use telemetry::{Account, LiveData, LiveSnapshot, Net, Via, fetch_snapshot, tail_log_lines};
