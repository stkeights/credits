// SPDX-License-Identifier: AGPL-3.0-only
//! Headless server (`peer` / `daemon` / `genesis-status`), P2P Canary self-update hooks,
//! and out-of-process Linux OpenCL `gpu-worker` bridge.
//!
//! # Post-Launch Change Impact: `[UPGRADE-ABI-FROZEN]`
//!
//! The `--self-check`, `--constitution-report`, `--shadow-replay`, and `--release-suite` CLI
//! entrypoints delegate to `xcr-node` / `xcr_wire_protocol::update_abi` and are invoked by
//! already-deployed nodes during self-update preflight; preserve their flags and exit contracts
//! indefinitely. See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::env;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_consensus::{
    GenesisStandbyStatus, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX, NetworkProfile,
    VerifiableGenesisBeacon,
};
use xcr_node::{
    AutoUpdateMode, DEFAULT_MAX_HOT_ACCOUNTS, MeshPeerConfig, MiningSchedule, NodeRunOptions,
    NodeShutdownReason, auto_cutover_to_mainnet_enabled, current_local_mining_schedule,
    current_ponc_miner_threads, execute_local_self_check, format_utc_offset,
    is_gpu_zk_boost_enabled, is_local_mining_enabled, local_utc_offset_minutes,
    run_mesh_peer_with_options, run_node_daemon, set_gpu_zk_boost_enabled,
    set_local_mining_enabled, set_local_mining_schedule, set_node_auto_update_mode,
    set_ponc_miner_threads, should_cutover_to_mainnet,
};
use xcr_primitives::Amount;
use xcr_wire_protocol::update_abi::{
    CONSTITUTION_REPORT_FLAG, SELF_CHECK_FLAG, SHADOW_REPLAY_FLAG,
};

use crate::layout::derive_mainnet_cutover_dir;
use crate::lifecycle::{
    CooperativeStopGuard, NodeLockGuard, clear_own_pid_in_dir, migrate_pay_to_for_mainnet_cutover,
    start_log_rotation_monitor_from_env_or_path, try_acquire_node_lock,
    try_acquire_node_lock_for_upgrade_handoff, verify_existing_node_identity,
};
use crate::wal::{run_compact_wal_cmd, run_repair_wal_cmd};

/// Environment variable selecting headless `peer`/`daemon` log line formatting (`human` default,
/// or `json` for single-line RFC 8259 structured JSON logs with zero third-party dependencies).
pub const LOG_FORMAT_ENV: &str = "XCR_LOG_FORMAT";

/// Output format for headless `peer` / `daemon` log messages (`XCR_LOG_FORMAT`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogFormat {
    /// Human-readable terminal/journald log lines (default).
    #[default]
    Human,
    /// Single-line RFC 8259 JSON objects (`XCR_LOG_FORMAT=json`).
    Json,
}

impl LogFormat {
    /// Parses a raw `XCR_LOG_FORMAT` value (`"json"` case-insensitively selects [`LogFormat::Json`];
    /// any unset, empty, or other value preserves [`LogFormat::Human`] as the safe default).
    #[inline]
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("json") => Self::Json,
            _ => Self::Human,
        }
    }

    /// Reads [`LOG_FORMAT_ENV`] (`XCR_LOG_FORMAT`) from the process environment.
    #[inline]
    #[must_use]
    pub fn from_env() -> Self {
        let raw = env::var(LOG_FORMAT_ENV).ok();
        Self::parse(raw.as_deref())
    }
}

/// Appends `value` as a quoted RFC 8259 JSON string after stripping unsafe terminal escapes/BiDi
/// characters so JSON logs remain valid and terminal-safe with zero external crates.
fn push_json_escaped_str(out: &mut String, value: &str) {
    let clean = xcr_console_sys::sanitize_terminal_text(value);
    out.push('"');
    for ch in clean.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Formats one headless `peer`/`daemon` log record as either human-readable text
/// ([`LogFormat::Human`], the default) or a single-line RFC 8259 JSON object
/// ([`LogFormat::Json`], selected via `XCR_LOG_FORMAT=json`) with zero third-party dependencies.
///
/// # Examples
///
/// ```
/// use xcr_console_node::{LogFormat, format_headless_log_line};
///
/// let human = format_headless_log_line(
///     LogFormat::Human,
///     1_798_761_600,
///     "info",
///     "PoNC",
///     "Active CPU compute threads: 4",
///     &[("threads", "4")],
/// );
/// assert_eq!(human, "[PoNC] Active CPU compute threads: 4");
///
/// let json = format_headless_log_line(
///     LogFormat::Json,
///     1_798_761_600,
///     "info",
///     "PoNC",
///     "Active CPU compute threads: 4",
///     &[("threads", "4")],
/// );
/// assert_eq!(
///     json,
///     r#"{"ts_unix":1798761600,"level":"info","component":"PoNC","msg":"Active CPU compute threads: 4","threads":"4"}"#
/// );
/// ```
#[must_use]
pub fn format_headless_log_line(
    format: LogFormat,
    ts_unix: u64,
    level: &str,
    component: &str,
    message: &str,
    fields: &[(&str, &str)],
) -> String {
    match format {
        LogFormat::Human => {
            let clean_msg = xcr_console_sys::sanitize_terminal_text(message);
            let clean_comp = xcr_console_sys::sanitize_terminal_text(component);
            if clean_comp.is_empty() {
                clean_msg
            } else {
                format!("[{clean_comp}] {clean_msg}")
            }
        }
        LogFormat::Json => {
            let mut out = String::with_capacity(96 + message.len());
            let _ = write!(out, "{{\"ts_unix\":{ts_unix},\"level\":");
            push_json_escaped_str(&mut out, level);
            out.push_str(",\"component\":");
            push_json_escaped_str(&mut out, component);
            out.push_str(",\"msg\":");
            push_json_escaped_str(&mut out, message);
            for &(key, val) in fields {
                out.push(',');
                push_json_escaped_str(&mut out, key);
                out.push(':');
                push_json_escaped_str(&mut out, val);
            }
            out.push('}');
            out
        }
    }
}

fn emit_headless_stderr(level: &str, component: &str, message: &str, fields: &[(&str, &str)]) {
    let line = format_headless_log_line(
        LogFormat::from_env(),
        current_unix_secs(),
        level,
        component,
        message,
        fields,
    );
    eprintln!("{line}");
}

fn emit_headless_stdout(level: &str, component: &str, message: &str, fields: &[(&str, &str)]) {
    let line = format_headless_log_line(
        LogFormat::from_env(),
        current_unix_secs(),
        level,
        component,
        message,
        fields,
    );
    println!("{line}");
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) fn start_opencl_gpu_worker() -> Option<String> {
    let exe = env::current_exe().ok()?;
    xcr_node::start_gpu_worker(&exe, &[xcr_gpu_sys::worker::WORKER_COMMAND])
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub(crate) fn start_opencl_gpu_worker() -> Option<String> {
    None
}

fn resolve_peer_endpoint(spec: &str) -> Result<Vec<SocketAddr>, String> {
    spec.to_socket_addrs()
        .map(|iter| iter.collect())
        .map_err(|e| format!("unable to resolve peer '{spec}': {e}"))
}

/// Applies environment overrides (`XCR_SEED_PEERS`, `XCR_MINER_THREADS`, `XCR_AUTO_UPDATE`),
/// merges built-in seed introducers, starts the Linux OpenCL worker if enabled, and arms the
/// P2P self-update boot-health rollback watchdog on `data_dir`.
pub fn configure_runtime_and_watchdog(
    data_dir: &Path,
    seed_peers: &mut Vec<SocketAddr>,
    bind_addr: SocketAddr,
    network: NetworkProfile,
    explicit_update_mode: Option<AutoUpdateMode>,
) -> Result<(), ExitCode> {
    configure_runtime_inner(
        data_dir,
        seed_peers,
        bind_addr,
        network,
        explicit_update_mode,
        false,
    )
    .map(|_| ())
    .map_err(|(code, msg)| {
        if !msg.is_empty() {
            emit_headless_stderr("error", "runtime", &msg, &[]);
        }
        code
    })
}

/// Same as [`configure_runtime_and_watchdog`], while acquiring and returning the persistent
/// exclusive OS lockfile (`<data_dir>/node.lock`) BEFORE touching `node.pid` or running the
/// boot watchdog (and dropping the lock before exec/spawn if a watchdog rollback occurs).
pub(crate) fn configure_runtime_and_watchdog_with_lock(
    data_dir: &Path,
    seed_peers: &mut Vec<SocketAddr>,
    bind_addr: SocketAddr,
    network: NetworkProfile,
    explicit_update_mode: Option<AutoUpdateMode>,
) -> Result<NodeLockGuard, (ExitCode, String)> {
    match configure_runtime_inner(
        data_dir,
        seed_peers,
        bind_addr,
        network,
        explicit_update_mode,
        true,
    )? {
        Some(guard) => Ok(guard),
        None => Err((
            ExitCode::from(1),
            format!(
                "internal error: exclusive node lock was not acquired for {}",
                data_dir.display()
            ),
        )),
    }
}

fn configure_runtime_inner(
    data_dir: &Path,
    seed_peers: &mut Vec<SocketAddr>,
    bind_addr: SocketAddr,
    network: NetworkProfile,
    explicit_update_mode: Option<AutoUpdateMode>,
    acquire_lock: bool,
) -> Result<Option<NodeLockGuard>, (ExitCode, String)> {
    if let Err(err) = xcr_secrets::ensure_owner_only_dir(data_dir) {
        return Err((
            ExitCode::from(1),
            format!(
                "failed to prepare owner-only data directory {}: {err}",
                data_dir.display()
            ),
        ));
    }

    // Fail closed if an existing `node_identity.bin` is corrupt or unreadable rather than
    // allowing silent validator identity regeneration (`[MED-1]`).
    if let Err(msg) = verify_existing_node_identity(data_dir) {
        return Err((ExitCode::from(1), msg));
    }

    let node_lock = if acquire_lock {
        // When an upgrade restart handoff is in flight (`update_boot_guard.txt` present), allow a
        // brief bounded wait on Windows/Unix for the exiting parent to close its `node.lock` handle
        // (`20 HIGH-09`), while keeping duplicate startups fail-fast when no guard exists.
        let lock_res = if data_dir.join("update_boot_guard.txt").exists() {
            try_acquire_node_lock_for_upgrade_handoff(data_dir, Duration::from_secs(3))
        } else {
            try_acquire_node_lock(data_dir)
        };
        match lock_res {
            Ok(guard) => Some(guard),
            Err(msg) => return Err((ExitCode::from(1), msg)),
        }
    } else {
        None
    };

    let chosen_mode = match explicit_update_mode {
        Some(mode) => mode,
        None => {
            let from_env = env::var(xcr_node::self_update::AUTO_UPDATE_ENV).ok();
            match xcr_node::self_update::auto_update_mode_from_env_value(from_env.as_deref()) {
                Ok(mode) => mode.unwrap_or(AutoUpdateMode::Canary),
                Err(why) => return Err((ExitCode::from(2), why)),
            }
        }
    };
    set_node_auto_update_mode(chosen_mode);

    // Delegate to `check_startup_boot_watchdog_path` (`18 H-01`), which captures the canonical
    // executable path BEFORE swapping/unlinking `.prev` so Linux `/proc/self/exe` NEVER yields
    // `"<path> (deleted)"` -> `ENOENT` during rollback re-exec!
    match xcr_node::self_update::check_startup_boot_watchdog_path(data_dir) {
        Err(err) => {
            return Err((ExitCode::from(1), format!("boot watchdog failed: {err}")));
        }
        Ok(None) => {}
        Ok(Some(restored_exe)) => {
            // Release `node.lock` BEFORE exec/spawn so the rolled-back binary acquires it cleanly
            // on Windows and Unix (`20 HIGH-09`).
            drop(node_lock);
            match xcr_node::self_update::exec_or_spawn_updated_node(&restored_exe) {
                Ok(()) => return Err((ExitCode::SUCCESS, String::new())),
                Err(err) => {
                    return Err((
                        ExitCode::from(1),
                        format!("failed re-launching rolled-back node binary: {err}"),
                    ));
                }
            }
        }
    }

    for addr in
        xcr_p2p::resolve_network_bootstrap_peers(network, crate::lifecycle::SEED_DNS_TIMEOUT)
    {
        if addr != bind_addr && !seed_peers.contains(&addr) {
            seed_peers.push(addr);
        }
    }

    if let Ok(env_val_only) = env::var("XCR_VALIDATE_ONLY")
        && matches!(
            env_val_only.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    {
        set_local_mining_enabled(false);
    }
    if let Ok(env_sched) = env::var("XCR_MINE_SCHEDULE")
        && !env_sched.trim().is_empty()
        && let Ok(sched) = MiningSchedule::parse(&env_sched)
    {
        set_local_mining_schedule(Some(sched));
    }
    if let Ok(env_threads) = env::var("XCR_MINER_THREADS")
        && let Ok(parsed_t) = env_threads.trim().parse::<usize>()
    {
        set_ponc_miner_threads(parsed_t.max(1));
    }
    let threads = current_ponc_miner_threads();
    let threads_str = threads.to_string();
    if !is_local_mining_enabled() {
        emit_headless_stderr(
            "info",
            "PoNC",
            "Mode: validate-only (0% mining CPU, 0W GPU; full P2P validation, relay, and RPC active)",
            &[("mode", "validate-only")],
        );
    } else if let Some(sched) = current_local_mining_schedule() {
        let range = sched.format_range();
        let tz = format_utc_offset(local_utc_offset_minutes());
        emit_headless_stderr(
            "info",
            "PoNC",
            &format!(
                "Scheduled mining active: {range} ({tz}; {threads} CPU threads in window, validate-only outside window)"
            ),
            &[("threads", &threads_str), ("schedule", &range), ("tz", &tz)],
        );
    } else {
        emit_headless_stderr(
            "info",
            "PoNC",
            &format!(
                "Active CPU compute threads: {threads} (proportional difficulty-weighted Share-DAG)"
            ),
            &[("threads", &threads_str)],
        );
    }
    if is_local_mining_enabled()
        && is_gpu_zk_boost_enabled()
        && let Some(gpu_name) = start_opencl_gpu_worker()
    {
        emit_headless_stderr(
            "info",
            "PoNC-GPU",
            &format!(
                "Headless GPU ZK prover ready in its worker process: {gpu_name} (0W idle until tx flow)"
            ),
            &[("gpu", &gpu_name)],
        );
    }

    if network == NetworkProfile::Mainnet {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let GenesisStandbyStatus::StandbyCountdown {
            seconds_remaining, ..
        } = VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None)
        {
            let days = seconds_remaining / 86_400;
            let hours = (seconds_remaining % 86_400) / 3_600;
            let mins = (seconds_remaining % 3_600) / 60;
            let rem_str = seconds_remaining.to_string();
            emit_headless_stdout(
                "info",
                "STANDBY",
                &format!(
                    "Mainnet ({}) armed in Live Standby Mesh — {days}d {hours}h {mins}m until {} (auto-unlocks once the first Bitcoin block at or after {} has {} confirmations, about an hour later).",
                    network.chain_id(),
                    MAINNET_GENESIS_ISO8601,
                    MAINNET_GENESIS_ISO8601,
                    xcr_consensus::GENESIS_CROSSING_CONFIRMATIONS
                ),
                &[
                    ("chain_id", network.chain_id()),
                    ("seconds_remaining", &rem_str),
                ],
            );
        }
        if xcr_consensus::MAINNET_BTC_GENESIS_CHECKPOINT.is_none() {
            emit_headless_stderr(
                "warn",
                "STANDBY",
                &format!(
                    "WARNING: this build has no pinned Bitcoin genesis checkpoint and can never unlock Mainnet Epoch 0. Install the final Mainnet readiness release before {MAINNET_GENESIS_ISO8601}."
                ),
                &[("chain_id", network.chain_id())],
            );
        }
    }

    let _ = xcr_secrets::write_owner_only_file(
        &data_dir.join("node.pid"),
        format!("{}\n", std::process::id()).as_bytes(),
    );

    Ok(node_lock)
}

fn run_on_large_stack<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let handle = std::thread::Builder::new()
        .name("xcr-self-check".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(f)
        .map_err(|err| format!("failed to spawn 16 MiB worker thread: {err}"))?;
    handle
        .join()
        .map_err(|_| "16 MiB worker thread panicked".to_owned())
}

/// Dispatches `xcr-headless-node`-compatible server, self-update, GPU worker, and WAL subcommands.
/// Returns `Some(ExitCode)` if `first` matched a headless command/hook, or `None` otherwise.
pub fn try_dispatch(first: &str, rest: &[String]) -> Option<ExitCode> {
    if first == xcr_gpu_sys::worker::WORKER_COMMAND {
        let code = xcr_gpu_sys::worker::run_worker_on_stdio();
        return Some(exit_code_from_i32(code));
    }

    match first {
        "--version" | "-V" | "version" => {
            println!("xcr-console {}", xcr_primitives::FULL_VERSION);
            Some(ExitCode::SUCCESS)
        }
        SELF_CHECK_FLAG | "self-check" => {
            Some(match run_on_large_stack(execute_local_self_check) {
                Ok(Ok(banner)) => {
                    println!("{banner}");
                    ExitCode::SUCCESS
                }
                Ok(Err(err)) => {
                    eprintln!("SELF_CHECK_FAILED: {err}");
                    ExitCode::from(1)
                }
                Err(err) => {
                    eprintln!("SELF_CHECK_FAILED: {err}");
                    ExitCode::from(1)
                }
            })
        }
        "--release-suite" | "release-suite" => Some(
            match run_on_large_stack(xcr_node::self_update::run_release_suite) {
                Ok(Ok(report)) => {
                    print!("{report}");
                    ExitCode::SUCCESS
                }
                Ok(Err(err)) => {
                    eprintln!("RELEASE_SUITE_FAILED: {err}");
                    ExitCode::from(1)
                }
                Err(err) => {
                    eprintln!("RELEASE_SUITE_FAILED: {err}");
                    ExitCode::from(1)
                }
            },
        ),
        CONSTITUTION_REPORT_FLAG | "constitution-report" => {
            let challenge = rest.first().map(String::as_str).unwrap_or("");
            Some(
                match xcr_node::self_update::constitution::print_money_report(challenge) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("constitution-report: {err}");
                        ExitCode::from(2)
                    }
                },
            )
        }
        SHADOW_REPLAY_FLAG | "shadow-replay" => {
            let code = xcr_node::self_update::shadow::shadow_replay_command(rest);
            Some(exit_code_from_i32(code))
        }
        "genesis-status" => {
            print_genesis_status();
            Some(ExitCode::SUCCESS)
        }
        "peer" => Some(run_peer_cmd(rest)),
        "daemon" => Some(run_daemon_cmd(rest)),
        "compact-wal" => Some(run_compact_wal_cmd(rest)),
        "repair-wal" => Some(run_repair_wal_cmd(rest)),
        _ => None,
    }
}

fn exit_code_from_i32(code: i32) -> ExitCode {
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(u8::try_from(code.clamp(1, 255)).unwrap_or(1))
    }
}

fn print_genesis_status() {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let status = VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None);
    println!("==========================================================================");
    println!("  Credits (∀ / XCR) — {MAINNET_GENESIS_ISO8601} Fair-Launch Genesis Gate");
    println!("==========================================================================");
    println!("  Node Build         : {}", xcr_primitives::FULL_VERSION);
    println!(
        "  Mainnet Chain ID   : {}",
        NetworkProfile::Mainnet.chain_id()
    );
    println!("  Target Genesis UTC : {MAINNET_GENESIS_ISO8601} (Unix {MAINNET_GENESIS_UNIX})");
    println!(
        "  Genesis Supply     : {} (Zero Premine / Zero Insider Allocation)",
        Amount::ZERO.format_symbolic()
    );
    match status {
        GenesisStandbyStatus::StandbyCountdown {
            seconds_remaining, ..
        } => {
            let days = seconds_remaining / 86_400;
            let hours = (seconds_remaining % 86_400) / 3_600;
            let mins = (seconds_remaining % 3_600) / 60;
            println!("  Gate Status        : STANDBY ARMED (Early Pre-Mine Blocked)");
            println!("  Countdown to Epoch0: {days}d {hours}h {mins}m ({seconds_remaining}s)");
        }
        GenesisStandbyStatus::AwaitingPublicBeacon { .. } => {
            println!("  Gate Status        : GENESIS WINDOW OPEN — Awaiting Bitcoin Block Beacon");
        }
        GenesisStandbyStatus::ReadyToLaunch(_) => {
            println!("  Gate Status        : LIVE");
        }
    }
    match xcr_consensus::MAINNET_BTC_GENESIS_CHECKPOINT {
        Some(checkpoint) => println!(
            "  Bitcoin Checkpoint : height {} ({})",
            checkpoint.height,
            checkpoint.block_hash().to_hex()
        ),
        None => {
            println!("  Bitcoin Checkpoint : NOT PINNED — this build cannot unlock Mainnet Epoch 0")
        }
    }
    println!(
        "  Epoch 0 Seed From  : first Bitcoin block dated >= genesis, after {} confirmations",
        xcr_consensus::GENESIS_CROSSING_CONFIRMATIONS
    );
    println!("==========================================================================");
}

#[derive(Debug)]
struct ParsedPeerArgs {
    network: NetworkProfile,
    bind_addr: SocketAddr,
    explicit_bind: Option<SocketAddr>,
    data_dir: PathBuf,
    mainnet_data_dir: Option<PathBuf>,
    seed_peers: Vec<SocketAddr>,
    min_quorum_peers: usize,
    epoch_ms: u64,
    threads: Option<usize>,
    disable_gpu: bool,
    validate_only: bool,
    mine_schedule: Option<MiningSchedule>,
    stay_on_testnet: bool,
    auto_update_mode: Option<AutoUpdateMode>,
}

fn default_peer_bind_addr(network: NetworkProfile) -> SocketAddr {
    match network {
        NetworkProfile::LocalDevnet => SocketAddr::from((Ipv4Addr::LOCALHOST, 9500)),
        NetworkProfile::Mainnet | NetworkProfile::TestnetBeta => {
            crate::lifecycle::select_bind_addr(9501)
        }
    }
}

fn parse_peer_args(args: &[String]) -> Result<ParsedPeerArgs, String> {
    let mut network = NetworkProfile::LocalDevnet;
    let mut explicit_bind: Option<SocketAddr> = None;
    let mut data_dir = PathBuf::from("./peer-data");
    let mut mainnet_data_dir: Option<PathBuf> = None;
    let mut seed_peers: Vec<SocketAddr> = Vec::new();
    let mut explicit_min_quorum_peers: Option<usize> = None;
    let mut explicit_epoch_ms: Option<u64> = None;
    let mut threads: Option<usize> = None;
    let mut disable_gpu = false;
    let mut validate_only = false;
    let mut mine_schedule: Option<MiningSchedule> = None;
    let mut stay_on_testnet = false;
    let mut auto_update_mode: Option<AutoUpdateMode> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--devnet" => {
                network = NetworkProfile::LocalDevnet;
                i += 1;
            }
            "--testnet" => {
                network = NetworkProfile::TestnetBeta;
                i += 1;
            }
            "--stay-on-testnet" | "--no-auto-cutover" => {
                stay_on_testnet = true;
                i += 1;
            }
            "--mainnet" => {
                network = NetworkProfile::Mainnet;
                i += 1;
            }
            flag @ ("--genesis-beacon" | "--genesis-headline") => {
                return Err(format!(
                    "{flag} was removed: a Bitcoin block hash alone cannot unlock Mainnet. \
                     The node fetches and verifies the Bitcoin header chain from its pinned \
                     checkpoint by itself, or takes one from `xcr-cli unlock-genesis-headers`."
                ));
            }
            "--network" if i + 1 < args.len() => {
                network = match args[i + 1].as_str() {
                    "testnet" => NetworkProfile::TestnetBeta,
                    "testnet-pinned" | "testnet-only" => {
                        stay_on_testnet = true;
                        NetworkProfile::TestnetBeta
                    }
                    "mainnet" => NetworkProfile::Mainnet,
                    "devnet" => NetworkProfile::LocalDevnet,
                    other => {
                        return Err(format!(
                            "invalid --network '{other}' (expected testnet|testnet-pinned|mainnet|devnet)"
                        ));
                    }
                };
                i += 2;
            }
            "--bind" if i + 1 < args.len() => {
                explicit_bind = Some(
                    args[i + 1]
                        .parse()
                        .map_err(|e| format!("invalid --bind address '{}': {e}", args[i + 1]))?,
                );
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--mainnet-data-dir" if i + 1 < args.len() => {
                mainnet_data_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            arg if arg.starts_with("--mainnet-data-dir=") => {
                let val = arg.trim_start_matches("--mainnet-data-dir=");
                if val.is_empty() {
                    return Err("invalid --mainnet-data-dir: path must not be empty".to_owned());
                }
                mainnet_data_dir = Some(PathBuf::from(val));
                i += 1;
            }
            "--seed" if i + 1 < args.len() => {
                let resolved = resolve_peer_endpoint(&args[i + 1])
                    .map_err(|e| format!("invalid --seed '{}': {e}", args[i + 1]))?;
                seed_peers.extend(resolved);
                i += 2;
            }
            "--min-quorum-peers" if i + 1 < args.len() => {
                let parsed: usize = args[i + 1].parse().map_err(|e| {
                    format!("invalid --min-quorum-peers integer '{}': {e}", args[i + 1])
                })?;
                explicit_min_quorum_peers = Some(parsed);
                i += 2;
            }
            "--epoch-ms" if i + 1 < args.len() => {
                let parsed: u64 = args[i + 1]
                    .parse()
                    .map_err(|e| format!("invalid --epoch-ms integer '{}': {e}", args[i + 1]))?;
                explicit_epoch_ms = Some(parsed);
                i += 2;
            }
            "--threads" if i + 1 < args.len() => {
                let t: usize = args[i + 1]
                    .parse()
                    .map_err(|e| format!("invalid --threads integer '{}': {e}", args[i + 1]))?;
                threads = Some(t.max(1));
                i += 2;
            }
            "--no-gpu" => {
                disable_gpu = true;
                i += 1;
            }
            "--validate-only" | "--no-mine" => {
                validate_only = true;
                i += 1;
            }
            "--mine-schedule" if i + 1 < args.len() => {
                mine_schedule = Some(MiningSchedule::parse(&args[i + 1])?);
                i += 2;
            }
            arg if arg.starts_with("--mine-schedule=") => {
                let val = arg.trim_start_matches("--mine-schedule=");
                mine_schedule = Some(MiningSchedule::parse(val)?);
                i += 1;
            }
            "--auto-update" if i + 1 < args.len() => {
                auto_update_mode = Some(AutoUpdateMode::parse(&args[i + 1]).ok_or_else(|| {
                    format!(
                        "invalid --auto-update '{}' (expected canary|eager|locked-in|stage|off)",
                        args[i + 1]
                    )
                })?);
                i += 2;
            }
            arg if arg.starts_with("--auto-update=") => {
                let val = arg.trim_start_matches("--auto-update=");
                auto_update_mode = Some(AutoUpdateMode::parse(val).ok_or_else(|| {
                    format!(
                        "invalid --auto-update '{val}' (expected canary|eager|locked-in|stage|off)"
                    )
                })?);
                i += 1;
            }
            other => {
                return Err(format!("unknown peer flag: {other}"));
            }
        }
    }

    if let Some(ref m_dir) = mainnet_data_dir
        && crate::lifecycle::paths_equivalent(&data_dir, m_dir)
    {
        return Err(format!(
            "--mainnet-data-dir '{}' must be distinct from --data-dir '{}' to prevent Testnet/Mainnet WAL and identity collision on cutover",
            m_dir.display(),
            data_dir.display()
        ));
    }

    if !network.allows_operator_consensus_overrides() {
        if explicit_min_quorum_peers.is_some() {
            return Err(format!(
                "--min-quorum-peers override is not allowed on {:?}; consensus quorum is pinned to {}",
                network,
                network.min_genesis_quorum_peers()
            ));
        }
        if explicit_epoch_ms.is_some() {
            return Err(format!(
                "--epoch-ms override is not allowed on {:?}; consensus epoch interval is pinned to {} ms",
                network,
                network.epoch_interval_ms()
            ));
        }
    }

    let min_quorum_peers =
        explicit_min_quorum_peers.unwrap_or_else(|| network.min_genesis_quorum_peers());
    let epoch_ms = explicit_epoch_ms.unwrap_or_else(|| network.epoch_interval_ms());
    let bind_addr = explicit_bind.unwrap_or_else(|| default_peer_bind_addr(network));

    Ok(ParsedPeerArgs {
        network,
        bind_addr,
        explicit_bind,
        data_dir,
        mainnet_data_dir,
        seed_peers,
        min_quorum_peers,
        epoch_ms,
        threads,
        disable_gpu,
        validate_only,
        mine_schedule,
        stay_on_testnet,
        auto_update_mode,
    })
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn resolve_cutover_mainnet_dir(testnet_dir: &Path, explicit_mainnet_dir: Option<&Path>) -> PathBuf {
    match explicit_mainnet_dir {
        Some(dir) => dir.to_path_buf(),
        None => derive_mainnet_cutover_dir(testnet_dir),
    }
}

fn peer_help_text() -> &'static str {
    "\
Usage: xcr-console peer [OPTIONS]

Run a headless Credits (XCR) mesh peer / compute node.

Options:
  --testnet                      Join TestnetBeta (auto-cutover to Mainnet at genesis)
  --mainnet                      Join Mainnet (2027-01-01T00:00:00Z genesis gate)
  --devnet                       Join LocalDevnet (1s epochs, 127.0.0.1:9500)
  --network <mode>               Network profile: testnet | testnet-pinned | mainnet | devnet
  --stay-on-testnet              Opt out of automatic Testnet -> Mainnet cutover
  --bind <ip:port>               UDP P2P/RPC bind address (default: [::]:9501 or 127.0.0.1:9500)
  --data-dir <path>              Owner-only node state/WAL directory (default: ./peer-data)
  --mainnet-data-dir <path>      Target directory for automatic Mainnet cutover
  --seed <host:port>             Additional bootstrap seed peer (repeatable)
  --threads <N>                  CPU PoNC compute worker threads
  --no-gpu                       Disable OpenCL GPU ZK boost worker
  --validate-only, --no-mine     Run as a low-CPU validator/relay node (0% mining CPU, 0W GPU)
  --mine-schedule <HH:MM-HH:MM>  Daily local-time mining window (validate-only outside window)
  --auto-update <mode>           Self-update mode: canary | eager | locked-in | stage | off
  --min-quorum-peers <N>         (devnet only) Minimum quorum peer count
  --epoch-ms <ms>                (devnet only) Consensus epoch interval in ms
  -h, --help                     Print this help and exit"
}

fn daemon_help_text() -> &'static str {
    "\
Usage: xcr-console daemon [OPTIONS]

Run a standalone single-node development Credits (XCR) daemon.

Options:
  --bind <ip:port>               RPC/P2P bind address (default: 127.0.0.1:9400)
  --data-dir <path>              Owner-only daemon data directory (default: ./credit-data)
  -h, --help                     Print this help and exit"
}

/// Formats a clean, structured startup banner for `peer` / `daemon` showing network, data dir,
/// bind address, and readiness status (human-readable default).
pub fn format_startup_banner(
    role: &str,
    network: NetworkProfile,
    data_dir: &Path,
    bind_addr: SocketAddr,
    readiness_summary: &str,
) -> String {
    format_startup_banner_with_format(
        LogFormat::Human,
        0,
        role,
        network,
        data_dir,
        bind_addr,
        readiness_summary,
    )
}

/// Formats the `peer` / `daemon` startup record in either [`LogFormat::Human`] (multi-line human
/// banner) or [`LogFormat::Json`] (single-line RFC 8259 JSON object for `XCR_LOG_FORMAT=json`).
#[must_use]
pub fn format_startup_banner_with_format(
    format: LogFormat,
    ts_unix: u64,
    role: &str,
    network: NetworkProfile,
    data_dir: &Path,
    bind_addr: SocketAddr,
    readiness_summary: &str,
) -> String {
    let clean_dir = xcr_console_sys::sanitize_terminal_text(&data_dir.display().to_string());
    let clean_ready = xcr_console_sys::sanitize_terminal_text(readiness_summary);
    match format {
        LogFormat::Human => format!(
            "Credits (XCR) {role} starting — {}\n  Network   : {} ({:?})\n  Data dir  : {clean_dir}\n  Bind addr : {bind_addr}\n  Readiness : {clean_ready}",
            xcr_primitives::FULL_VERSION,
            network.chain_id(),
            network,
        ),
        LogFormat::Json => {
            let bind_str = bind_addr.to_string();
            let net_debug = format!("{network:?}");
            format_headless_log_line(
                LogFormat::Json,
                ts_unix,
                "info",
                role,
                &format!("Credits (XCR) {role} starting"),
                &[
                    ("version", xcr_primitives::FULL_VERSION),
                    ("chain_id", network.chain_id()),
                    ("network", &net_debug),
                    ("data_dir", &clean_dir),
                    ("bind_addr", &bind_str),
                    ("readiness", &clean_ready),
                ],
            )
        }
    }
}

fn quick_dir_readiness_summary(data_dir: &Path, network: NetworkProfile) -> String {
    let owner_ok = xcr_secrets::is_owner_only(data_dir);
    let has_pay_to = xcr_node::read_pay_to_target(data_dir).is_some()
        || data_dir.join(xcr_node::PAY_TO_POLICY_FILE).exists();
    match (owner_ok, has_pay_to, network) {
        (true, true, _) => "READY (owner-only dir, reward target configured)".to_owned(),
        (true, false, NetworkProfile::Mainnet) => {
            "ACTION NEEDED (no pay_to target set for Mainnet; rewards go to node.wallet)".to_owned()
        }
        (true, false, _) => "READY (owner-only dir; rewards go to node.wallet)".to_owned(),
        (false, _, _) => "WARN (check data directory owner-only permissions)".to_owned(),
    }
}

fn run_peer_cmd(args: &[String]) -> ExitCode {
    run_peer_with_stop_flag(args, Arc::new(AtomicBool::new(false)))
}

/// Runs `xcr-console peer` with OS signal graceful shutdown (`[S5-C5]`), continuous runtime log
/// rotation (`[S5-C6]`), and automatic Testnet -> Mainnet midnight cutover with atomic
/// `pay_to.pub` / `pay_to.policy` preservation (`[CRIT-1]`, `[HIGH-1]`).
pub fn run_peer_with_stop_flag(args: &[String], stop: Arc<AtomicBool>) -> ExitCode {
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        println!("{}", peer_help_text());
        return ExitCode::SUCCESS;
    }
    let _ = xcr_console_sys::install_graceful_shutdown_handlers();
    let mut parsed = match parse_peer_args(args) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("error: {msg}");
            eprintln!("Run 'xcr-console peer --help' for usage.");
            return ExitCode::from(2);
        }
    };
    if let Some(t) = parsed.threads {
        set_ponc_miner_threads(t);
    }
    if parsed.disable_gpu {
        set_gpu_zk_boost_enabled(false);
    }
    if parsed.validate_only {
        set_local_mining_enabled(false);
        set_local_mining_schedule(None);
    } else if let Some(sched) = parsed.mine_schedule {
        set_local_mining_enabled(true);
        set_local_mining_schedule(Some(sched));
    }

    let _log_rotator = start_log_rotation_monitor_from_env_or_path(None);

    let mut active_network = parsed.network;
    let mut active_data_dir = parsed.data_dir.clone();
    let mut active_bind_addr = parsed.bind_addr;
    let mut active_seed_peers = std::mem::take(&mut parsed.seed_peers);
    let mut active_min_quorum = parsed.min_quorum_peers;
    let mut active_epoch_ms = parsed.epoch_ms;
    let mut auto_cutover = active_network == NetworkProfile::TestnetBeta
        && !parsed.stay_on_testnet
        && auto_cutover_to_mainnet_enabled();

    // If booted on `TestnetBeta` at or after `MAINNET_GENESIS_UNIX` without `--stay-on-testnet`,
    // preserve reward routing and transition directly onto Mainnet cleanly.
    if should_cutover_to_mainnet(
        crate::lifecycle::to_node_network(active_network),
        auto_cutover,
        current_unix_secs(),
    ) {
        let mainnet_dir =
            resolve_cutover_mainnet_dir(&active_data_dir, parsed.mainnet_data_dir.as_deref());
        let from_dir = active_data_dir.display().to_string();
        let to_dir = mainnet_dir.display().to_string();
        emit_headless_stderr(
            "info",
            "CUTOVER",
            &format!(
                "Mainnet genesis ({MAINNET_GENESIS_ISO8601}) already reached; promoting pre-staged Mainnet reward routing from {from_dir} into {to_dir} and launching Mainnet."
            ),
            &[("from_dir", &from_dir), ("to_dir", &to_dir)],
        );
        if let Err(err) = migrate_pay_to_for_mainnet_cutover(&active_data_dir, &mainnet_dir) {
            emit_headless_stderr(
                "error",
                "CUTOVER",
                &format!("xcr-console peer failed promoting Mainnet reward routing: {err}"),
                &[],
            );
            return ExitCode::from(1);
        }
        active_network = NetworkProfile::Mainnet;
        active_data_dir = mainnet_dir;
        active_bind_addr = parsed
            .explicit_bind
            .unwrap_or_else(|| default_peer_bind_addr(NetworkProfile::Mainnet));
        active_seed_peers.clear();
        active_min_quorum = NetworkProfile::Mainnet.min_genesis_quorum_peers();
        active_epoch_ms = NetworkProfile::Mainnet.epoch_interval_ms();
        auto_cutover = false;
    }

    loop {
        if xcr_console_sys::sync_shutdown_into(&stop) {
            return ExitCode::SUCCESS;
        }
        let node_lock = match configure_runtime_and_watchdog_with_lock(
            &active_data_dir,
            &mut active_seed_peers,
            active_bind_addr,
            active_network,
            parsed.auto_update_mode,
        ) {
            Ok(lock) => lock,
            Err((code, msg)) => {
                if !msg.is_empty() {
                    emit_headless_stderr("error", "peer", &msg, &[]);
                }
                return code;
            }
        };
        let stop_guard = CooperativeStopGuard::start(active_data_dir.clone(), Arc::clone(&stop));
        let ready = quick_dir_readiness_summary(&active_data_dir, active_network);
        println!(
            "{}",
            format_startup_banner_with_format(
                LogFormat::from_env(),
                current_unix_secs(),
                "peer",
                active_network,
                &active_data_dir,
                active_bind_addr,
                &ready,
            )
        );

        let mesh = MeshPeerConfig {
            network: crate::lifecycle::to_node_network(active_network),
            bind_addr: active_bind_addr,
            data_dir: active_data_dir.clone(),
            seed_peers: active_seed_peers,
            min_quorum_peers: active_min_quorum,
            epoch_interval: Duration::from_millis(active_epoch_ms.max(100)),
            rules: None,
        };
        let opts = NodeRunOptions {
            reward_pubkey_override: None,
            auto_cutover_to_mainnet: auto_cutover,
            max_hot_accounts: DEFAULT_MAX_HOT_ACCOUNTS,
        };
        let res = run_mesh_peer_with_options(mesh, opts);
        drop(stop_guard);
        clear_own_pid_in_dir(&active_data_dir);
        drop(node_lock);

        match res {
            Ok(NodeShutdownReason::Stopped) => return ExitCode::SUCCESS,
            Ok(NodeShutdownReason::UpgradeRestart(new_exe)) => {
                // `node_lock` has already been dropped above so the upgraded process can take
                // `node.lock` immediately on Windows without a handle-teardown race (`20 HIGH-09`).
                if let Err(err) = xcr_node::self_update::exec_or_spawn_updated_node(&new_exe) {
                    emit_headless_stderr(
                        "error",
                        "peer",
                        &format!(
                            "xcr-console peer failed launching upgraded node {}: {err}",
                            new_exe.display()
                        ),
                        &[],
                    );
                    return ExitCode::from(1);
                }
                return ExitCode::SUCCESS;
            }
            Ok(NodeShutdownReason::MainnetCutoverReached) => {
                if xcr_console_sys::sync_shutdown_into(&stop) {
                    return ExitCode::SUCCESS;
                }
                let mainnet_dir = resolve_cutover_mainnet_dir(
                    &active_data_dir,
                    parsed.mainnet_data_dir.as_deref(),
                );
                let bind_str = active_bind_addr.to_string();
                let to_dir = mainnet_dir.display().to_string();
                emit_headless_stderr(
                    "info",
                    "CUTOVER",
                    &format!(
                        "TestnetBeta flushed WAL and released {bind_str} cleanly at {MAINNET_GENESIS_ISO8601}; transitioning to Mainnet in {to_dir}."
                    ),
                    &[("bind_addr", &bind_str), ("mainnet_dir", &to_dir)],
                );
                match migrate_pay_to_for_mainnet_cutover(&active_data_dir, &mainnet_dir) {
                    Ok(migrated) => {
                        if migrated.any_copied() {
                            emit_headless_stderr(
                                "info",
                                "CUTOVER",
                                &format!(
                                    "Promoted Mainnet reward routing into {to_dir} (pay_to.pub={}, pay_to.policy={}, pay_to.handle={}).",
                                    migrated.copied_pay_to_pub,
                                    migrated.copied_pay_to_policy,
                                    migrated.copied_pay_to_handle
                                ),
                                &[("mainnet_dir", &to_dir)],
                            );
                        }
                    }
                    Err(err) => {
                        emit_headless_stderr(
                            "error",
                            "CUTOVER",
                            &format!(
                                "xcr-console peer failed promoting Mainnet reward routing: {err}"
                            ),
                            &[],
                        );
                        return ExitCode::from(1);
                    }
                }
                active_network = NetworkProfile::Mainnet;
                active_data_dir = mainnet_dir;
                active_bind_addr = parsed
                    .explicit_bind
                    .unwrap_or_else(|| default_peer_bind_addr(NetworkProfile::Mainnet));
                active_seed_peers = Vec::new();
                active_min_quorum = NetworkProfile::Mainnet.min_genesis_quorum_peers();
                active_epoch_ms = NetworkProfile::Mainnet.epoch_interval_ms();
                auto_cutover = false;
            }
            Ok(_) => return ExitCode::SUCCESS,
            Err(err) => {
                emit_headless_stderr(
                    "error",
                    "peer",
                    &format!("xcr-console peer exited with error: {err}"),
                    &[],
                );
                return ExitCode::from(1);
            }
        }
    }
}

fn run_daemon_cmd(args: &[String]) -> ExitCode {
    run_daemon_with_stop_flag(args, Arc::new(AtomicBool::new(false)))
}

/// Runs `xcr-console daemon` (single-node devnet) with OS graceful shutdown handlers (`[S5-C5]`),
/// caller-owned cooperative `stop` flag, and corrupt-identity protection (`[MED-1]`).
pub fn run_daemon_with_stop_flag(args: &[String], stop: Arc<AtomicBool>) -> ExitCode {
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        println!("{}", daemon_help_text());
        return ExitCode::SUCCESS;
    }
    let _ = xcr_console_sys::install_graceful_shutdown_handlers();
    let mut bind_addr: SocketAddr = SocketAddr::from((Ipv4Addr::LOCALHOST, 9400));
    let mut data_dir = PathBuf::from("./credit-data");

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind_addr = match args[i + 1].parse() {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("error: invalid --bind address '{}': {e}", args[i + 1]);
                        eprintln!("Run 'xcr-console daemon --help' for usage.");
                        return ExitCode::from(2);
                    }
                };
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => {
                eprintln!("error: unknown daemon flag '{other}'");
                eprintln!("Run 'xcr-console daemon --help' for usage.");
                return ExitCode::from(2);
            }
        }
    }

    if xcr_console_sys::sync_shutdown_into(&stop) {
        return ExitCode::SUCCESS;
    }

    if let Err(err) = xcr_secrets::ensure_owner_only_dir(&data_dir) {
        emit_headless_stderr(
            "error",
            "daemon",
            &format!(
                "failed to prepare owner-only data directory {}: {err}",
                data_dir.display()
            ),
            &[],
        );
        return ExitCode::from(1);
    }
    if let Err(msg) = verify_existing_node_identity(&data_dir) {
        emit_headless_stderr("error", "daemon", &msg, &[]);
        return ExitCode::from(1);
    }

    let _node_lock = match try_acquire_node_lock(&data_dir) {
        Ok(lock) => lock,
        Err(msg) => {
            emit_headless_stderr("error", "daemon", &msg, &[]);
            return ExitCode::from(1);
        }
    };
    let _ = xcr_secrets::write_owner_only_file(
        &data_dir.join("node.pid"),
        format!("{}\n", std::process::id()).as_bytes(),
    );
    let _log_rotator = start_log_rotation_monitor_from_env_or_path(None);
    let stop_guard = CooperativeStopGuard::start(data_dir.clone(), stop);
    let ready = quick_dir_readiness_summary(&data_dir, NetworkProfile::LocalDevnet);
    println!(
        "{}",
        format_startup_banner_with_format(
            LogFormat::from_env(),
            current_unix_secs(),
            "daemon",
            NetworkProfile::LocalDevnet,
            &data_dir,
            bind_addr,
            &ready,
        )
    );

    let res = run_node_daemon(bind_addr, &data_dir);
    drop(stop_guard);
    clear_own_pid_in_dir(&data_dir);
    if let Err(err) = res {
        emit_headless_stderr(
            "error",
            "daemon",
            &format!("xcr-console daemon exited with error: {err}"),
            &[],
        );
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn peer_flags_match_headless_node_systemd_contract() {
        let raw: Vec<String> = [
            "--testnet",
            "--bind",
            "0.0.0.0:9501",
            "--data-dir",
            "/root/testnet-peer",
            "--threads",
            "2",
            "--no-gpu",
            "--auto-update=canary",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let parsed = parse_peer_args(&raw).expect("parse systemd peer flags");
        assert_eq!(parsed.network, NetworkProfile::TestnetBeta);
        assert_eq!(parsed.bind_addr, "0.0.0.0:9501".parse().unwrap());
        assert_eq!(parsed.data_dir, PathBuf::from("/root/testnet-peer"));
        assert_eq!(
            parsed.min_quorum_peers,
            NetworkProfile::TestnetBeta.min_genesis_quorum_peers()
        );
        assert_eq!(
            parsed.epoch_ms,
            NetworkProfile::TestnetBeta.epoch_interval_ms()
        );
        assert_eq!(parsed.threads, Some(2));
        assert!(parsed.disable_gpu);
        assert!(!parsed.validate_only);
        assert_eq!(parsed.mine_schedule, None);
        assert_eq!(parsed.auto_update_mode, Some(AutoUpdateMode::Canary));
    }

    #[test]
    fn peer_flags_parse_validate_only_and_mine_schedule() {
        let to_vec = |slice: &[&str]| slice.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        let val_only = parse_peer_args(&to_vec(&["--mainnet", "--validate-only"]))
            .expect("parse --validate-only");
        assert!(val_only.validate_only);

        let no_mine =
            parse_peer_args(&to_vec(&["--mainnet", "--no-mine"])).expect("parse --no-mine");
        assert!(no_mine.validate_only);

        let scheduled = parse_peer_args(&to_vec(&["--mainnet", "--mine-schedule", "22:00-07:00"]))
            .expect("parse --mine-schedule");
        assert_eq!(scheduled.mine_schedule, Some(MiningSchedule::OVERNIGHT));

        let scheduled_eq =
            parse_peer_args(&to_vec(&["--mainnet", "--mine-schedule=09:00-17:30"]))
                .expect("parse --mine-schedule=");
        assert_eq!(
            scheduled_eq.mine_schedule,
            Some(MiningSchedule::new(9 * 60, 17 * 60 + 30).unwrap())
        );

        assert!(parse_peer_args(&to_vec(&["--mainnet", "--mine-schedule=25:00-07:00"])).is_err());
        assert!(parse_peer_args(&to_vec(&["--mainnet", "--mine-schedule=09:00-09:00"])).is_err());
    }

    #[test]
    fn self_check_and_unknown_flags_dispatch_cleanly() {
        assert_eq!(try_dispatch("--version", &[]), Some(ExitCode::SUCCESS));
        assert_eq!(try_dispatch("--self-check", &[]), Some(ExitCode::SUCCESS));
        assert_eq!(try_dispatch("not-a-headless-hook", &[]), None);
        assert!(parse_peer_args(&["--bogus".to_owned()]).is_err());
    }

    #[test]
    fn parse_peer_args_rejects_consensus_overrides_on_public_networks_and_allows_devnet() {
        let to_vec = |slice: &[&str]| slice.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        // Mainnet rejects --min-quorum-peers and --epoch-ms (even canonical values or reversed flag order):
        assert!(parse_peer_args(&to_vec(&["--mainnet", "--min-quorum-peers", "1"])).is_err());
        assert!(parse_peer_args(&to_vec(&["--mainnet", "--min-quorum-peers", "3"])).is_err());
        assert!(parse_peer_args(&to_vec(&["--min-quorum-peers", "3", "--mainnet"])).is_err());
        assert!(parse_peer_args(&to_vec(&["--mainnet", "--epoch-ms", "1000"])).is_err());
        assert!(parse_peer_args(&to_vec(&["--mainnet", "--epoch-ms", "60000"])).is_err());

        // TestnetBeta rejects --min-quorum-peers and --epoch-ms:
        assert!(parse_peer_args(&to_vec(&["--testnet", "--min-quorum-peers", "1"])).is_err());
        assert!(parse_peer_args(&to_vec(&["--testnet", "--min-quorum-peers", "3"])).is_err());
        assert!(parse_peer_args(&to_vec(&["--testnet", "--epoch-ms", "5000"])).is_err());
        assert!(
            parse_peer_args(&to_vec(&["--network", "testnet", "--epoch-ms", "60000"])).is_err()
        );

        // LocalDevnet allows --min-quorum-peers and --epoch-ms overrides and defaults to 127.0.0.1:9500:
        let dev_default = parse_peer_args(&to_vec(&["--devnet"])).expect("devnet defaults");
        assert_eq!(dev_default.network, NetworkProfile::LocalDevnet);
        assert_eq!(
            dev_default.min_quorum_peers,
            NetworkProfile::LocalDevnet.min_genesis_quorum_peers()
        );
        assert_eq!(
            dev_default.epoch_ms,
            NetworkProfile::LocalDevnet.epoch_interval_ms()
        );
        assert_eq!(
            dev_default.bind_addr,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 9500))
        );

        let dev_override = parse_peer_args(&to_vec(&[
            "--devnet",
            "--min-quorum-peers",
            "2",
            "--epoch-ms",
            "500",
        ]))
        .expect("devnet allows overrides");
        assert_eq!(dev_override.min_quorum_peers, 2);
        assert_eq!(dev_override.epoch_ms, 500);

        // Mainnet & TestnetBeta default to publicly reachable unspecified bind (`[::]:9501` or `0.0.0.0:9501`),
        // NEVER loopback `127.0.0.1:9500`:
        for flag in ["--mainnet", "--testnet"] {
            let parsed = parse_peer_args(&to_vec(&[flag])).expect("public default peer args");
            assert!(
                parsed.bind_addr.ip().is_unspecified(),
                "{flag} default bind_addr must be unspecified ([::] or 0.0.0.0), got {}",
                parsed.bind_addr
            );
            assert!(
                !parsed.bind_addr.ip().is_loopback(),
                "{flag} must not bind loopback by default"
            );
            assert_eq!(
                parsed.min_quorum_peers,
                parsed.network.min_genesis_quorum_peers()
            );
            assert_eq!(parsed.epoch_ms, parsed.network.epoch_interval_ms());
        }
    }

    #[test]
    fn peer_cutover_flags_and_stop_flag_short_circuit_cleanly() {
        let to_vec = |slice: &[&str]| slice.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        let pinned = parse_peer_args(&to_vec(&[
            "--testnet",
            "--stay-on-testnet",
            "--data-dir",
            "/root/testnet-peer",
            "--mainnet-data-dir=/root/custom-mainnet",
        ]))
        .expect("parse cutover flags");
        assert_eq!(pinned.network, NetworkProfile::TestnetBeta);
        assert!(pinned.stay_on_testnet);
        assert_eq!(
            resolve_cutover_mainnet_dir(&pinned.data_dir, pinned.mainnet_data_dir.as_deref()),
            PathBuf::from("/root/custom-mainnet")
        );

        let default_target =
            parse_peer_args(&to_vec(&["--testnet", "--data-dir", "/root/testnet-peer"]))
                .expect("parse default cutover target");
        assert!(!default_target.stay_on_testnet);
        assert_eq!(
            resolve_cutover_mainnet_dir(
                &default_target.data_dir,
                default_target.mainnet_data_dir.as_deref()
            ),
            PathBuf::from("/root/mainnet-peer")
        );

        let pinned_via_net =
            parse_peer_args(&to_vec(&["--network", "testnet-pinned"])).expect("testnet-pinned");
        assert_eq!(pinned_via_net.network, NetworkProfile::TestnetBeta);
        assert!(pinned_via_net.stay_on_testnet);

        // Pre-triggered stop flag exits `run_peer_with_stop_flag` cleanly without launching:
        let tmp = crate::layout::TempLayout::new("peer-pre-stop");
        let dir = tmp.layout.root.join("dev-peer");
        let stop = Arc::new(AtomicBool::new(true));
        let code = run_peer_with_stop_flag(
            &to_vec(&["--devnet", "--data-dir", &dir.to_string_lossy()]),
            stop,
        );
        assert_eq!(code, ExitCode::SUCCESS);

        // MD-22: Explicit `--mainnet-data-dir` equal to `--data-dir` MUST be rejected with ExitCode(2):
        assert!(
            parse_peer_args(&to_vec(&[
                "--testnet",
                "--data-dir",
                "/root/peer-data",
                "--mainnet-data-dir",
                "/root/peer-data",
            ]))
            .is_err()
        );
        assert!(
            parse_peer_args(&to_vec(&[
                "--testnet",
                "--data-dir",
                "./peer-data",
                "--mainnet-data-dir=peer-data",
            ]))
            .is_err()
        );
        let same_dir_code = run_peer_with_stop_flag(
            &to_vec(&[
                "--testnet",
                "--data-dir",
                &dir.to_string_lossy(),
                "--mainnet-data-dir",
                &dir.to_string_lossy(),
            ]),
            Arc::new(AtomicBool::new(true)),
        );
        assert_eq!(same_dir_code, ExitCode::from(2));
    }

    #[test]
    fn configure_runtime_refuses_corrupt_node_identity() {
        let tmp = crate::layout::TempLayout::new("headless-corrupt-id");
        let data_dir = tmp.layout.root.join("node-mainnet");
        xcr_secrets::ensure_owner_only_dir(&data_dir).unwrap();
        xcr_secrets::write_owner_only_file(
            &data_dir.join(crate::lifecycle::NODE_IDENTITY_FILE),
            b"BAD_ID_DATA",
        )
        .unwrap();
        let mut seeds = Vec::new();
        let res = configure_runtime_and_watchdog_with_lock(
            &data_dir,
            &mut seeds,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 9500)),
            NetworkProfile::LocalDevnet,
            None,
        );
        let (code, msg) = res.unwrap_err();
        assert_eq!(code, ExitCode::from(1));
        assert!(msg.contains("corrupt node identity"), "msg={msg}");
    }

    #[test]
    fn peer_and_daemon_help_exit_zero_and_startup_banner_is_structured() {
        assert_eq!(
            try_dispatch("peer", &["--help".to_owned()]),
            Some(ExitCode::SUCCESS)
        );
        assert_eq!(
            try_dispatch("peer", &["-h".to_owned()]),
            Some(ExitCode::SUCCESS)
        );
        assert_eq!(
            try_dispatch("daemon", &["--help".to_owned()]),
            Some(ExitCode::SUCCESS)
        );
        assert_eq!(
            try_dispatch("daemon", &["-h".to_owned()]),
            Some(ExitCode::SUCCESS)
        );
        let banner = format_startup_banner(
            "peer",
            NetworkProfile::Mainnet,
            Path::new("/var/lib/credits/mainnet"),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 9501)),
            "READY (owner-only dir)",
        );
        assert!(banner.contains("xcr-mainnet-2027"));
        assert!(banner.contains("/var/lib/credits/mainnet"));
        assert!(banner.contains("0.0.0.0:9501"));
        assert!(banner.contains("READY (owner-only dir)"));
    }

    #[test]
    fn headless_log_format_defaults_human_and_emits_escaped_json_when_enabled() {
        assert_eq!(LogFormat::parse(None), LogFormat::Human);
        assert_eq!(LogFormat::parse(Some("")), LogFormat::Human);
        assert_eq!(LogFormat::parse(Some("human")), LogFormat::Human);
        assert_eq!(LogFormat::parse(Some("invalid")), LogFormat::Human);
        assert_eq!(LogFormat::parse(Some("json")), LogFormat::Json);
        assert_eq!(LogFormat::parse(Some(" JSON ")), LogFormat::Json);

        let human = format_headless_log_line(
            LogFormat::Human,
            MAINNET_GENESIS_UNIX,
            "info",
            "CUTOVER",
            "Transitioning cleanly",
            &[("bind_addr", "[::]:9501")],
        );
        assert_eq!(human, "[CUTOVER] Transitioning cleanly");

        let json = format_headless_log_line(
            LogFormat::Json,
            MAINNET_GENESIS_UNIX,
            "warn",
            "STANDBY",
            "Path \"C:\\xcr\" \x1b[31m\u{202e}alert\nline2",
            &[("node", "peer\"1")],
        );
        assert!(json.starts_with("{\"ts_unix\":1798761600,"));
        assert!(json.ends_with('}'));
        assert!(
            !json.contains('\n'),
            "JSON log line must be single-line: {json}"
        );
        assert!(
            !json.contains('\x1b'),
            "ANSI escape leaked into JSON: {json}"
        );
        assert!(
            !json.contains('\u{202e}'),
            "BiDi override leaked into JSON: {json}"
        );
        assert!(
            json.contains(r#"\"C:\\xcr\""#),
            "quotes and backslashes must be RFC 8259 escaped: {json}"
        );
        assert!(
            json.contains(r#""node":"peer\"1""#),
            "fields missing: {json}"
        );

        let json_banner = format_startup_banner_with_format(
            LogFormat::Json,
            MAINNET_GENESIS_UNIX,
            "peer",
            NetworkProfile::Mainnet,
            Path::new("/var/lib/credits/mainnet"),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 9501)),
            "READY (owner-only dir)",
        );
        assert!(json_banner.contains(r#""component":"peer""#));
        assert!(json_banner.contains(r#""chain_id":"xcr-mainnet-2027""#));
        assert!(json_banner.contains(r#""bind_addr":"0.0.0.0:9501""#));
        assert!(!json_banner.contains('\n'));
    }
}
