// SPDX-License-Identifier: Apache-2.0
//! Headless server (`peer` / `daemon` / `genesis-status`), P2P Canary self-update hooks,
//! and out-of-process Linux OpenCL `gpu-worker` bridge.

use std::env;
use std::net::{SocketAddr, ToSocketAddrs};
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
    let mut specs_to_resolve: Vec<String> = Vec::new();
    if let Ok(env_seeds) = env::var("XCR_SEED_PEERS") {
        for entry in env_seeds
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            specs_to_resolve.push(entry.to_owned());
        }
    }

    let builtin_seeds: &[&str] = match network {
        NetworkProfile::TestnetBeta => xcr_consensus::TESTNET_SEED_NODES,
        NetworkProfile::Mainnet => xcr_consensus::MAINNET_SEED_NODES,
        NetworkProfile::LocalDevnet => &[],
    };
    for &seed in builtin_seeds {
        if !specs_to_resolve.iter().any(|s| s == seed) {
            specs_to_resolve.push(seed.to_owned());
        }
    }
    if !specs_to_resolve.is_empty() {
        let refs: Vec<&str> = specs_to_resolve.iter().map(String::as_str).collect();
        for addr in
            crate::lifecycle::resolve_seed_specs_bounded(&refs, crate::lifecycle::SEED_DNS_TIMEOUT)
        {
            if addr != bind_addr && !seed_peers.contains(&addr) {
                seed_peers.push(addr);
            }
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

    let chosen_mode = match explicit_update_mode {
        Some(mode) => mode,
        None => {
            let from_env = env::var(xcr_node::self_update::AUTO_UPDATE_ENV).ok();
            match xcr_node::self_update::auto_update_mode_from_env_value(from_env.as_deref()) {
                Ok(mode) => mode.unwrap_or(AutoUpdateMode::Canary),
                Err(why) => {
                    eprintln!("{why}");
                    return Err(ExitCode::from(2));
                }
            }
        }
    };
    set_node_auto_update_mode(chosen_mode);

    if let Err(err) = xcr_secrets::ensure_owner_only_dir(data_dir) {
        eprintln!(
            "failed to prepare owner-only data directory {}: {err}",
            data_dir.display()
        );
        return Err(ExitCode::from(1));
    }
    match check_startup_boot_watchdog(data_dir) {
        Err(err) => {
            eprintln!("boot watchdog failed: {err}");
            return Err(ExitCode::from(1));
        }
        Ok(false) => {}
        Ok(true) => {
            let restored_exe = match env::current_exe() {
                Ok(exe) => exe,
                Err(err) => {
                    eprintln!("failed re-launching rolled-back node binary: {err}");
                    return Err(ExitCode::from(1));
                }
            };
            match xcr_node::self_update::exec_or_spawn_updated_node(&restored_exe) {
                Ok(()) => return Err(ExitCode::SUCCESS),
                Err(err) => {
                    eprintln!("failed re-launching rolled-back node binary: {err}");
                    return Err(ExitCode::from(1));
                }
            }
        }
    }

    let _ = xcr_secrets::write_owner_only_file(
        &data_dir.join("node.pid"),
        format!("{}\n", std::process::id()).as_bytes(),
    );

    Ok(())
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
    println!("  Genesis Supply     : ∀ 0.000000 XCR (Zero Premine / Zero Insider Allocation)");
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

fn parse_peer_args(args: &[String]) -> Result<ParsedPeerArgs, String> {
    let mut network = NetworkProfile::LocalDevnet;
    let mut bind_addr: SocketAddr = "127.0.0.1:9500".parse().expect("valid default socket addr");
    let mut data_dir = PathBuf::from("./peer-data");
    let mut seed_peers: Vec<SocketAddr> = Vec::new();
    let mut min_quorum_peers: usize = 3;
    let mut epoch_ms: u64 = 60_000;
    let mut threads: Option<usize> = None;
    let mut disable_gpu = false;
    let mut auto_update_mode: Option<AutoUpdateMode> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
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
                bind_addr = args[i + 1]
                    .parse()
                    .map_err(|e| format!("invalid --bind address '{}': {e}", args[i + 1]))?;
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
                min_quorum_peers = args[i + 1].parse().map_err(|e| {
                    format!("invalid --min-quorum-peers integer '{}': {e}", args[i + 1])
                })?;
                i += 2;
            }
            "--epoch-ms" if i + 1 < args.len() => {
                epoch_ms = args[i + 1]
                    .parse()
                    .map_err(|e| format!("invalid --epoch-ms integer '{}': {e}", args[i + 1]))?;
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
    if let Err(code) = configure_runtime_and_watchdog(
        &parsed.data_dir,
        &mut parsed.seed_peers,
        parsed.bind_addr,
        parsed.network,
        parsed.auto_update_mode,
    ) {
        return code;
    }

    let mesh = MeshPeerConfig {
        network: crate::lifecycle::to_node_network(parsed.network),
        bind_addr: parsed.bind_addr,
        data_dir: parsed.data_dir,
        seed_peers: parsed.seed_peers,
        min_quorum_peers: parsed.min_quorum_peers,
        epoch_interval: Duration::from_millis(parsed.epoch_ms.max(100)),
        rules: None,
    };
    if let Err(err) = run_mesh_peer(mesh) {
        eprintln!("xcr-console peer exited with error: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn run_daemon_cmd(args: &[String]) -> ExitCode {
    let mut bind_addr: SocketAddr = "127.0.0.1:9400".parse().expect("valid default socket addr");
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

    if let Err(err) = run_node_daemon(bind_addr, &data_dir) {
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
            "--min-quorum-peers",
            "3",
            "--epoch-ms",
            "60000",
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
        assert_eq!(parsed.min_quorum_peers, 3);
        assert_eq!(parsed.epoch_ms, 60_000);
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
}
