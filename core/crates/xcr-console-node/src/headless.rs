// SPDX-License-Identifier: Apache-2.0
//! Headless server (`peer` / `daemon` / `genesis-status`), P2P Canary self-update hooks,
//! and out-of-process Linux OpenCL `gpu-worker` bridge.
//!
//! # Post-Launch Change Impact: `[UPGRADE-ABI-FROZEN]`
//!
//! The `--self-check`, `--constitution-report`, `--shadow-replay`, and `--release-suite` CLI
//! entrypoints delegate to `xcr-node` / `xcr_wire_protocol::update_abi` and are invoked by
//! already-deployed nodes during self-update preflight; preserve their flags and exit contracts
//! indefinitely. See `xcr-org/.github/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::env;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_consensus::{
    GenesisStandbyStatus, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX, NetworkProfile,
    VerifiableGenesisBeacon,
};
use xcr_node::{
    AutoUpdateMode, MeshPeerConfig, check_startup_boot_watchdog, current_ponc_miner_threads,
    execute_local_self_check, is_gpu_zk_boost_enabled, run_mesh_peer, run_node_daemon,
    set_gpu_zk_boost_enabled, set_node_auto_update_mode, set_ponc_miner_threads,
};
use xcr_types::Amount;

use crate::lifecycle::{NodeLockGuard, clear_own_pid_in_dir, try_acquire_node_lock};
use crate::wal::{run_compact_wal_cmd, run_repair_wal_cmd};

#[cfg(target_os = "linux")]
pub(crate) fn start_opencl_gpu_worker() -> Option<String> {
    xcr_node::start_gpu_worker(
        Path::new("/proc/self/exe"),
        &[xcr_gpu_sys::worker::WORKER_COMMAND],
    )
}

#[cfg(not(target_os = "linux"))]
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
            eprintln!("{msg}");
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
    configure_runtime_inner(
        data_dir,
        seed_peers,
        bind_addr,
        network,
        explicit_update_mode,
        true,
    )
    .map(|guard| guard.expect("lock requested"))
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

    let node_lock = if acquire_lock {
        match try_acquire_node_lock(data_dir) {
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

    match check_startup_boot_watchdog(data_dir) {
        Err(err) => {
            return Err((ExitCode::from(1), format!("boot watchdog failed: {err}")));
        }
        Ok(false) => {}
        Ok(true) => {
            let restored_exe = match env::current_exe() {
                Ok(exe) => exe,
                Err(err) => {
                    return Err((
                        ExitCode::from(1),
                        format!("failed re-launching rolled-back node binary: {err}"),
                    ));
                }
            };
            // Release `node.lock` before exec/spawn so the rolled-back binary can acquire it immediately.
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

    if let Ok(env_threads) = env::var("XCR_MINER_THREADS")
        && let Ok(parsed_t) = env_threads.trim().parse::<usize>()
    {
        set_ponc_miner_threads(parsed_t.max(1));
    }
    eprintln!(
        "[PoNC] Active CPU compute threads: {} (proportional difficulty-weighted Share-DAG)",
        current_ponc_miner_threads()
    );
    if is_gpu_zk_boost_enabled()
        && let Some(gpu_name) = start_opencl_gpu_worker()
    {
        eprintln!(
            "[PoNC-GPU] Headless GPU ZK prover ready in its worker process: {gpu_name} (0W idle until tx flow)"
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
            println!(
                "[STANDBY] Mainnet ({}) armed in Live Standby Mesh — {days}d {hours}h {mins}m until {} (auto-unlocks once the first Bitcoin block at or after {} has {} confirmations, about an hour later).",
                network.chain_id(),
                MAINNET_GENESIS_ISO8601,
                MAINNET_GENESIS_ISO8601,
                xcr_consensus::GENESIS_CROSSING_CONFIRMATIONS
            );
        }
        if xcr_consensus::MAINNET_BTC_GENESIS_CHECKPOINT.is_none() {
            eprintln!(
                "[STANDBY] WARNING: this build has no pinned Bitcoin genesis checkpoint and can never unlock Mainnet Epoch 0. Install the final Mainnet readiness release before {MAINNET_GENESIS_ISO8601}."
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
            println!("xcr-console {}", xcr_types::FULL_VERSION);
            Some(ExitCode::SUCCESS)
        }
        "--self-check" | "self-check" => Some(match run_on_large_stack(execute_local_self_check) {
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
        }),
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
        "--constitution-report" | "constitution-report" => {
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
        "--shadow-replay" | "shadow-replay" => {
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
    println!("  Node Build         : {}", xcr_types::FULL_VERSION);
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
    data_dir: PathBuf,
    seed_peers: Vec<SocketAddr>,
    min_quorum_peers: usize,
    epoch_ms: u64,
    threads: Option<usize>,
    disable_gpu: bool,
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
    let mut seed_peers: Vec<SocketAddr> = Vec::new();
    let mut explicit_min_quorum_peers: Option<usize> = None;
    let mut explicit_epoch_ms: Option<u64> = None;
    let mut threads: Option<usize> = None;
    let mut disable_gpu = false;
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
                    "mainnet" => NetworkProfile::Mainnet,
                    "devnet" => NetworkProfile::LocalDevnet,
                    other => {
                        return Err(format!(
                            "invalid --network '{other}' (expected testnet|mainnet|devnet)"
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
        data_dir,
        seed_peers,
        min_quorum_peers,
        epoch_ms,
        threads,
        disable_gpu,
        auto_update_mode,
    })
}

fn run_peer_cmd(args: &[String]) -> ExitCode {
    let mut parsed = match parse_peer_args(args) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    if let Some(t) = parsed.threads {
        set_ponc_miner_threads(t);
    }
    if parsed.disable_gpu {
        set_gpu_zk_boost_enabled(false);
    }
    let data_dir = parsed.data_dir.clone();
    let _node_lock = match configure_runtime_and_watchdog_with_lock(
        &data_dir,
        &mut parsed.seed_peers,
        parsed.bind_addr,
        parsed.network,
        parsed.auto_update_mode,
    ) {
        Ok(lock) => lock,
        Err((code, msg)) => {
            if !msg.is_empty() {
                eprintln!("{msg}");
            }
            return code;
        }
    };

    let mesh = MeshPeerConfig {
        network: crate::lifecycle::to_node_network(parsed.network),
        bind_addr: parsed.bind_addr,
        data_dir: parsed.data_dir,
        seed_peers: parsed.seed_peers,
        min_quorum_peers: parsed.min_quorum_peers,
        epoch_interval: Duration::from_millis(parsed.epoch_ms.max(100)),
        rules: None,
    };
    let res = run_mesh_peer(mesh);
    clear_own_pid_in_dir(&data_dir);
    if let Err(err) = res {
        eprintln!("xcr-console peer exited with error: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn run_daemon_cmd(args: &[String]) -> ExitCode {
    let mut bind_addr: SocketAddr = SocketAddr::from((Ipv4Addr::LOCALHOST, 9400));
    let mut data_dir = PathBuf::from("./credit-data");

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind_addr = match args[i + 1].parse() {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("invalid --bind address '{}': {e}", args[i + 1]);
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
                eprintln!("unknown daemon flag: {other}");
                return ExitCode::from(2);
            }
        }
    }

    if let Err(err) = xcr_secrets::ensure_owner_only_dir(&data_dir) {
        eprintln!(
            "failed to prepare owner-only data directory {}: {err}",
            data_dir.display()
        );
        return ExitCode::from(1);
    }

    let _node_lock = match try_acquire_node_lock(&data_dir) {
        Ok(lock) => lock,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(1);
        }
    };
    let _ = xcr_secrets::write_owner_only_file(
        &data_dir.join("node.pid"),
        format!("{}\n", std::process::id()).as_bytes(),
    );

    let res = run_node_daemon(bind_addr, &data_dir);
    clear_own_pid_in_dir(&data_dir);
    if let Err(err) = res {
        eprintln!("xcr-console daemon exited with error: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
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
        assert_eq!(parsed.auto_update_mode, Some(AutoUpdateMode::Canary));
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
}
