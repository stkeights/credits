// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

#![forbid(unsafe_code)]

//! Multi-process node harness binary spawned by `xcr-testnet` network/attack tests and GPU worker
//! pipe tests (`peer`, `daemon`, and `gpu-worker`). Production operators run `xcr-console`
//! (`https://github.com/xcr-org/xcr-console`).

use std::env;
use std::fs;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process;
use std::time::Duration;

use xcr_consensus::NetworkProfile;
use xcr_node::{
    AutoUpdateMode, MeshPeerConfig, current_ponc_miner_threads, execute_local_self_check,
    is_gpu_zk_boost_enabled, run_mesh_peer, run_node_daemon, set_gpu_zk_boost_enabled,
    set_node_auto_update_mode, set_ponc_miner_threads,
};

fn resolve_peer_endpoint(spec: &str) -> Result<Vec<SocketAddr>, String> {
    spec.to_socket_addrs()
        .map(|iter| iter.collect())
        .map_err(|e| format!("unable to resolve peer '{spec}': {e}"))
}

#[cfg(target_os = "linux")]
fn start_opencl_gpu_worker() -> Option<String> {
    xcr_node::start_gpu_worker(
        std::path::Path::new("/proc/self/exe"),
        &[xcr_gpu_sys::worker::WORKER_COMMAND],
    )
}

#[cfg(not(target_os = "linux"))]
fn start_opencl_gpu_worker() -> Option<String> {
    None
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some(xcr_gpu_sys::worker::WORKER_COMMAND) {
        process::exit(xcr_gpu_sys::worker::run_worker_on_stdio());
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--version" | "-V" | "version")
    ) {
        println!("xcr-testnet-node {}", xcr_primitives::FULL_VERSION);
        return;
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--self-check" | "self-check")
    ) {
        match execute_local_self_check() {
            Ok(banner) => {
                println!("{banner}");
                return;
            }
            Err(err) => {
                eprintln!("SELF_CHECK_FAILED: {err}");
                process::exit(1);
            }
        }
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--constitution-report" | "constitution-report")
    ) {
        let challenge = args.get(1).map(String::as_str).unwrap_or("");
        if let Err(err) = xcr_node::self_update::constitution::print_money_report(challenge) {
            eprintln!("constitution-report: {err}");
            process::exit(2);
        }
        return;
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--shadow-replay" | "shadow-replay")
    ) {
        process::exit(xcr_node::self_update::shadow::shadow_replay_command(
            &args[1..],
        ));
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--boot-watchdog-test")
    ) {
        let Some(dir_arg) = args.get(1) else {
            eprintln!("usage: xcr-testnet-node --boot-watchdog-test <data-dir>");
            process::exit(2);
        };
        let data_dir = PathBuf::from(dir_arg);
        let _ = fs::create_dir_all(&data_dir);
        match xcr_node::self_update::check_startup_boot_watchdog_path(&data_dir) {
            Err(err) => {
                eprintln!("WATCHDOG_ERROR: {err}");
                process::exit(1);
            }
            Ok(Some(restored_exe)) => {
                println!("WATCHDOG_ROLLED_BACK {}", restored_exe.display());
                return;
            }
            Ok(None) => {
                if let Ok(code_str) = env::var("XCR_TESTNET_CRASH_EXIT_CODE")
                    && let Ok(code) = code_str.trim().parse::<i32>()
                {
                    process::exit(code);
                }
                println!("WATCHDOG_BOOT_OK");
                return;
            }
        }
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--chaos-launch-soak" | "chaos-launch-soak")
    ) {
        run_chaos_soak_cli(&args[1..]);
        return;
    }
    if args.first().map(String::as_str) == Some("peer") {
        let mut network = NetworkProfile::LocalDevnet;
        let mut bind_addr: SocketAddr = "127.0.0.1:9500".parse().unwrap();
        let mut data_dir = PathBuf::from("./peer-data");
        let mut seed_peers: Vec<SocketAddr> = Vec::new();
        let mut min_quorum_peers: usize = 3;
        let mut epoch_ms: u64 = 60_000;
        let mut auto_update_mode: Option<AutoUpdateMode> = None;
        let mut rehearse_genesis_standby = false;

        let mut i = 1usize;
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
                "--network" if i + 1 < args.len() => {
                    network = match args[i + 1].as_str() {
                        "testnet" => NetworkProfile::TestnetBeta,
                        "mainnet" => NetworkProfile::Mainnet,
                        "devnet" => NetworkProfile::LocalDevnet,
                        other => {
                            eprintln!(
                                "invalid --network '{other}' (expected testnet|mainnet|devnet)"
                            );
                            process::exit(2);
                        }
                    };
                    i += 2;
                }
                "--bind" if i + 1 < args.len() => {
                    bind_addr = args[i + 1].parse().unwrap_or_else(|e| {
                        eprintln!("invalid --bind address '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    i += 2;
                }
                "--data-dir" if i + 1 < args.len() => {
                    data_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                }
                "--seed" if i + 1 < args.len() => {
                    let resolved = resolve_peer_endpoint(&args[i + 1]).unwrap_or_else(|e| {
                        eprintln!("invalid --seed '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    seed_peers.extend(resolved);
                    i += 2;
                }
                "--min-quorum-peers" if i + 1 < args.len() => {
                    min_quorum_peers = args[i + 1].parse().unwrap_or_else(|e| {
                        eprintln!("invalid --min-quorum-peers integer '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    i += 2;
                }
                "--epoch-ms" if i + 1 < args.len() => {
                    epoch_ms = args[i + 1].parse().unwrap_or_else(|e| {
                        eprintln!("invalid --epoch-ms integer '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    i += 2;
                }
                "--threads" if i + 1 < args.len() => {
                    let t: usize = args[i + 1].parse().unwrap_or_else(|e| {
                        eprintln!("invalid --threads integer '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    set_ponc_miner_threads(t.max(1));
                    i += 2;
                }
                "--no-gpu" => {
                    set_gpu_zk_boost_enabled(false);
                    i += 1;
                }
                "--auto-update" if i + 1 < args.len() => {
                    auto_update_mode = Some(AutoUpdateMode::parse(&args[i + 1]).unwrap_or_else(
                        || {
                            eprintln!(
                                "invalid --auto-update '{}' (expected canary|eager|locked-in|stage|off)",
                                args[i + 1]
                            );
                            process::exit(2);
                        },
                    ));
                    i += 2;
                }
                "--rehearse-genesis-standby" => {
                    rehearse_genesis_standby = true;
                    i += 1;
                }
                arg if arg.starts_with("--auto-update=") => {
                    let val = arg.trim_start_matches("--auto-update=");
                    auto_update_mode = Some(AutoUpdateMode::parse(val).unwrap_or_else(|| {
                        eprintln!(
                            "invalid --auto-update '{val}' (expected canary|eager|locked-in|stage|off)"
                        );
                        process::exit(2);
                    }));
                    i += 1;
                }
                other => {
                    eprintln!("unknown peer flag: {other}");
                    process::exit(2);
                }
            }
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

        let chosen_mode = auto_update_mode.unwrap_or_else(|| {
            let from_env = env::var(xcr_node::self_update::AUTO_UPDATE_ENV).ok();
            match xcr_node::self_update::auto_update_mode_from_env_value(from_env.as_deref()) {
                Ok(mode) => mode.unwrap_or(AutoUpdateMode::Canary),
                Err(why) => {
                    eprintln!("{why}");
                    process::exit(2);
                }
            }
        });
        set_node_auto_update_mode(chosen_mode);
        if rehearse_genesis_standby {
            if network != NetworkProfile::LocalDevnet {
                eprintln!("--rehearse-genesis-standby is only valid with --network devnet");
                process::exit(2);
            }
            xcr_node::set_devnet_genesis_standby_rehearsal(true);
        }

        let _ = fs::create_dir_all(&data_dir);
        match xcr_node::self_update::check_startup_boot_watchdog_path(&data_dir) {
            Err(err) => {
                eprintln!("boot watchdog failed: {err}");
                process::exit(1);
            }
            Ok(None) => {}
            Ok(Some(restored_exe)) => {
                if let Err(err) = xcr_node::self_update::exec_or_spawn_updated_node(&restored_exe) {
                    eprintln!("failed re-launching rolled-back node binary: {err}");
                    process::exit(1);
                }
                // A successful spawn must not fall through into the mesh loop on the old image.
                process::exit(0);
            }
        }

        if let Err(err) = run_mesh_peer(MeshPeerConfig {
            network,
            bind_addr,
            data_dir,
            seed_peers,
            min_quorum_peers,
            epoch_interval: Duration::from_millis(epoch_ms.max(100)),
            rules: None,
        }) {
            eprintln!("xcr-testnet-node peer exited with error: {err}");
            process::exit(1);
        }
        return;
    }
    if args.first().map(String::as_str) == Some("daemon") {
        let mut bind_addr: SocketAddr = "127.0.0.1:9400".parse().unwrap();
        let mut data_dir = PathBuf::from("./credit-data");
        let mut i = 1usize;
        while i < args.len() {
            match args[i].as_str() {
                "--bind" if i + 1 < args.len() => {
                    bind_addr = args[i + 1].parse().unwrap_or_else(|e| {
                        eprintln!("invalid --bind address '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    i += 2;
                }
                "--data-dir" if i + 1 < args.len() => {
                    data_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                }
                other => {
                    eprintln!("unknown daemon flag: {other}");
                    process::exit(2);
                }
            }
        }
        if let Err(err) = run_node_daemon(bind_addr, &data_dir) {
            eprintln!("xcr-testnet-node daemon exited with error: {err}");
            process::exit(1);
        }
        return;
    }
    eprintln!(
        "usage: xcr-testnet-node <peer|daemon|gpu-worker|version|--self-check|--shadow-replay|--chaos-launch-soak> [flags]"
    );
    process::exit(2);
}

fn parse_flag_value<'a>(flag: &str, args: &'a [String], i: &mut usize) -> Option<&'a str> {
    if args[*i] == flag {
        if *i + 1 >= args.len() {
            eprintln!("missing value for {flag}");
            process::exit(2);
        }
        let val = args[*i + 1].as_str();
        *i += 2;
        Some(val)
    } else if let Some(rest) = args[*i]
        .strip_prefix(flag)
        .and_then(|s| s.strip_prefix('='))
    {
        *i += 1;
        Some(rest)
    } else {
        None
    }
}

fn run_chaos_soak_cli(args: &[String]) {
    let mut cfg = xcr_testnet::chaos_soak::ChaosSoakConfig::default();
    let mut i = 0usize;
    while i < args.len() {
        if let Some(val) = parse_flag_value("--nodes", args, &mut i) {
            cfg.nodes = val.parse().unwrap_or_else(|e| {
                eprintln!("invalid --nodes integer '{val}': {e}");
                process::exit(2);
            });
        } else if let Some(val) = parse_flag_value("--rounds", args, &mut i) {
            cfg.rounds = val.parse().unwrap_or_else(|e| {
                eprintln!("invalid --rounds integer '{val}': {e}");
                process::exit(2);
            });
        } else if let Some(val) = parse_flag_value("--loss-ppm", args, &mut i) {
            cfg.packet_loss_ppm = val.parse().unwrap_or_else(|e| {
                eprintln!("invalid --loss-ppm integer '{val}': {e}");
                process::exit(2);
            });
        } else if let Some(val) = parse_flag_value("--epoch-ms", args, &mut i) {
            cfg.epoch_ms = val.parse().unwrap_or_else(|e| {
                eprintln!("invalid --epoch-ms integer '{val}': {e}");
                process::exit(2);
            });
        } else if let Some(val) = parse_flag_value("--latency-ms", args, &mut i) {
            cfg.latency_ms = val.parse().unwrap_or_else(|e| {
                eprintln!("invalid --latency-ms integer '{val}': {e}");
                process::exit(2);
            });
        } else if let Some(val) = parse_flag_value("--jitter-ms", args, &mut i) {
            cfg.jitter_ms = val.parse().unwrap_or_else(|e| {
                eprintln!("invalid --jitter-ms integer '{val}': {e}");
                process::exit(2);
            });
        } else {
            eprintln!(
                "unknown --chaos-launch-soak flag '{}' (expected --nodes|--rounds|--loss-ppm|--epoch-ms|--latency-ms|--jitter-ms)",
                args[i]
            );
            process::exit(2);
        }
    }

    if !(5..=12).contains(&cfg.nodes) {
        eprintln!("--nodes must be between 5 and 12 (got {})", cfg.nodes);
        process::exit(2);
    }
    if cfg.rounds < 1 {
        eprintln!("--rounds must be >= 1 (got {})", cfg.rounds);
        process::exit(2);
    }
    if cfg.epoch_ms < 200 {
        eprintln!("--epoch-ms must be >= 200 (got {})", cfg.epoch_ms);
        process::exit(2);
    }
    if cfg.packet_loss_ppm >= 1_000_000 {
        eprintln!("--loss-ppm must be < 1000000 (got {})", cfg.packet_loss_ppm);
        process::exit(2);
    }

    if let Ok(exe) = env::current_exe() {
        xcr_testnet::set_node_binary(exe);
    }

    let report = xcr_testnet::chaos_soak::run_chaos_launch_soak(cfg);
    println!(
        "CHAOS_LAUNCH_SOAK_OK final_epoch={} finalized_tx_count={} final_state_root={} circulating_supply=\"{}\" total_burned=\"{}\" dropped_packets={} wal_crash_restarts={} canary_shadow_replay_verified={} genesis_standby_unlocked={} seal_chain_pruned={} binary_canary_rolled_back={} supply_delta_conserved={}",
        report.final_epoch,
        report.finalized_tx_count,
        report.final_state_root.to_hex(),
        report.circulating_supply.format_symbolic(),
        report.total_burned.format_symbolic(),
        report.dropped_packets,
        report.wal_crash_restarts,
        report.canary_shadow_replay_verified,
        report.genesis_standby_unlocked,
        report.seal_chain_pruned,
        report.binary_canary_rolled_back,
        report.supply_delta_conserved,
    );
}
