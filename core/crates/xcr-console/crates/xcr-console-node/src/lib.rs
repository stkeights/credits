// SPDX-License-Identifier: AGPL-3.0-only
//! Node layout, detached local process lifecycle, background RPC/log telemetry polling,
//! `systemd` / headless cloud-server parity, P2P Canary self-update hooks, and WAL tools.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub mod headless;
pub mod layout;
pub mod lifecycle;
pub mod readiness;
pub mod telemetry;
pub mod wal;

pub use headless::{
    LOG_FORMAT_ENV, LogFormat, format_headless_log_line, format_startup_banner,
    format_startup_banner_with_format, run_daemon_with_stop_flag, run_peer_with_stop_flag,
    try_dispatch,
};
pub use layout::{
    Layout, NETWORK_MODE_AUTO, NETWORK_MODE_TESTNET_ONLY, NETWORK_MODE_TESTNET_PINNED, TempLayout,
    derive_mainnet_cutover_dir,
};
pub use lifecycle::{
    CutoverDaemonInfo, GRACEFUL_SHUTDOWN_TIMEOUT, GRACEFUL_STOP_POLL_INTERVAL,
    MAINNET_STAGED_PAY_TO_DOMAIN_FILE, MAINNET_STAGED_PAY_TO_FILE,
    MAINNET_STAGED_PAY_TO_OWNER_FILE, MAINNET_STAGED_PAY_TO_POLICY_DOMAIN_FILE,
    MAINNET_STAGED_PAY_TO_POLICY_FILE, MAX_NODE_LOG_BYTES, MAX_ROTATED_LOG_FILES,
    NODE_IDENTITY_FILE, NODE_LOCK_FILE, NODE_VERSION_FILE, NodeLockGuard, NodeStatus,
    NodeUpdateTriggerReport, PAY_TO_HANDLE_MIGRATE_FILE, PayToCutoverMigration, RotatingNodeLog,
    SEED_DNS_TIMEOUT, START_NODE, STOP_REQUEST_FILE, current_node_version_stamp,
    describe_reward_routing, detect_cutover_testnet_daemon, format_reward_chain_domain_tag,
    format_reward_chain_domain_tag_exact, is_node_lock_held, load_reward_policy_from_dir,
    local_rpc, migrate_pay_to_for_mainnet_cutover, read_pay_to_target,
    rotate_log_file_copy_truncate, run_at, run_at_with_stop_flag, run_blocking,
    running_daemon_matches_current_version, save_reward_policy_to_dir, seed_peers,
    select_bind_addr, stage_mainnet_pay_to, stage_mainnet_reward_policy, start_detached,
    start_detached_at, status, status_at, stop, stop_at, trigger_node_update_at,
    try_acquire_node_lock, upgrade_running_daemon_if_outdated, validate_node_log_file_path,
    verify_existing_node_identity, verify_reward_chain_domain_tag, verify_staged_mainnet_policy,
};
pub use readiness::{ReadinessCheck, ReadinessReport, check_readiness};
pub use telemetry::{
    Account, LiveData, LiveSnapshot, Net, TelemetryPeerPool, Via, bits_to_credits_f64,
    fetch_snapshot, format_bits_xcr, tail_log_lines,
};
pub use xcr_consensus::{MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX};
