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

pub use headless::{run_daemon_with_stop_flag, run_peer_with_stop_flag, try_dispatch};
pub use layout::{
    Layout, NETWORK_MODE_AUTO, NETWORK_MODE_TESTNET_ONLY, NETWORK_MODE_TESTNET_PINNED, TempLayout,
    derive_mainnet_cutover_dir,
};
pub use lifecycle::{
    CutoverDaemonInfo, GRACEFUL_SHUTDOWN_TIMEOUT, GRACEFUL_STOP_POLL_INTERVAL, MAX_NODE_LOG_BYTES,
    MAX_ROTATED_LOG_FILES, NODE_IDENTITY_FILE, NODE_LOCK_FILE, NodeLockGuard, NodeStatus,
    PayToCutoverMigration, RotatingNodeLog, SEED_DNS_TIMEOUT, START_NODE, STOP_REQUEST_FILE,
    detect_cutover_testnet_daemon, is_node_lock_held, local_rpc,
    migrate_pay_to_for_mainnet_cutover, rotate_log_file_copy_truncate, run_at,
    run_at_with_stop_flag, run_blocking, seed_peers, select_bind_addr, start_detached,
    start_detached_at, status, status_at, stop, stop_at, try_acquire_node_lock,
    verify_existing_node_identity,
};
pub use readiness::{ReadinessCheck, ReadinessReport, check_readiness};
pub use telemetry::{
    Account, LiveData, LiveSnapshot, Net, TelemetryPeerPool, Via, bits_to_credits_f64,
    fetch_snapshot, format_bits_xcr, tail_log_lines,
};
pub use xcr_consensus::{MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX};
