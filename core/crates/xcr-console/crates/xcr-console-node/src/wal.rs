// SPDX-License-Identifier: AGPL-3.0-only
//! Lossless `credit.wal` checkpoint compaction (`compact-wal`) and damage truncation (`repair-wal`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use xcr_wal_store::PersistentLedger;

use crate::layout::Layout;
use crate::lifecycle::NodeLockGuard;

#[cfg(test)]
fn check_wal_not_in_use(cmd_name: &str, data_dir: &Path) -> Result<(), String> {
    if let Some(pid_opt) = crate::lifecycle::live_node_in_data_dir(data_dir) {
        let who = match pid_opt {
            Some(pid) => format!(" (pid {pid})"),
            None => " (live node or local RPC active)".to_owned(),
        };
        return Err(format!(
            "Refusing to run {cmd_name} while a Credits node is running in {}{who}. Stop the node first (`xcr-console stop`).",
            data_dir.display()
        ));
    }
    Ok(())
}

/// Atomically acquires the exclusive OS lockfile (`<data_dir>/node.lock`) BEFORE opening
/// `PersistentLedger`, eliminating the TOCTOU window between liveness probing and WAL mutation,
/// and also rejects legacy nodes without `node.lock` that still answer live RPC on `data_dir`.
fn acquire_wal_exclusive_lock(cmd_name: &str, data_dir: &Path) -> Result<NodeLockGuard, String> {
    if !data_dir.is_dir() {
        return Err(format!(
            "data directory {} does not exist",
            data_dir.display()
        ));
    }
    let lock = crate::lifecycle::try_acquire_node_lock(data_dir).map_err(|_| {
        let who = fs::read_to_string(data_dir.join("node.pid"))
            .ok()
            .and_then(|t| t.trim().parse::<u32>().ok())
            .map(|pid| format!(" (pid {pid})"))
            .unwrap_or_else(|| " (node.lock held)".to_owned());
        format!(
            "Refusing to run {cmd_name} while a Credits node is running in {}{who}. Stop the node first (`xcr-console stop`).",
            data_dir.display()
        )
    })?;
    if crate::lifecycle::probe_live_rpc_in_dir(data_dir).is_some() {
        drop(lock);
        return Err(format!(
            "Refusing to run {cmd_name} while a Credits node is running in {} (live local RPC active). Stop the node first (`xcr-console stop`).",
            data_dir.display()
        ));
    }
    Ok(lock)
}

fn default_wal_data_dir() -> PathBuf {
    let legacy = PathBuf::from("./peer-data");
    if legacy.join("credit.wal").exists() {
        legacy
    } else {
        Layout::from_env().node_dir()
    }
}

fn parse_data_dir_flag(cmd_name: &str, args: &[String]) -> Result<PathBuf, String> {
    let mut data_dir = default_wal_data_dir();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => {
                return Err(format!("unknown {cmd_name} flag: {other}"));
            }
        }
    }
    Ok(data_dir)
}

pub fn run_compact_wal_cmd(args: &[String]) -> ExitCode {
    let data_dir = match parse_data_dir_flag("compact-wal", args) {
        Ok(d) => d,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    let _wal_lock = match acquire_wal_exclusive_lock("compact-wal", &data_dir) {
        Ok(lock) => lock,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(1);
        }
    };
    let wal_path = data_dir.join("credit.wal");
    let before_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    let mut ledger = match PersistentLedger::open(&wal_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to open {}: {e}", wal_path.display());
            return ExitCode::from(1);
        }
    };
    let before_root = ledger.state_merkle_root();
    let epochs = ledger.latest_epoch.0;
    let accounts = ledger.accounts.len();
    let txs = ledger.finalized_txs.len();
    // Relies on `xcr-wal-store`'s streaming `compact_checkpoint()` (Audit M1 / WAL C-4).
    if let Err(e) = ledger.compact_checkpoint() {
        eprintln!("compact_checkpoint failed: {e}");
        return ExitCode::from(1);
    }
    drop(ledger);
    let after_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    let verified = match PersistentLedger::open(&wal_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to reopen compacted {}: {e}", wal_path.display());
            return ExitCode::from(1);
        }
    };
    let after_root = verified.state_merkle_root();
    if before_root != after_root {
        eprintln!("CRITICAL: state_merkle_root mismatch ({before_root} != {after_root})");
        return ExitCode::from(1);
    }
    println!("WAL Path          : {}", wal_path.display());
    println!("Settled Epoch     : {epochs}");
    println!("Pockets / Txs     : {accounts} pockets | {txs} finalized txs");
    println!("Compacted Bytes   : {before_bytes} B -> {after_bytes} B");
    println!("Verified Root     : {after_root} (100% lossless match)");
    ExitCode::SUCCESS
}

pub fn run_repair_wal_cmd(args: &[String]) -> ExitCode {
    let data_dir = match parse_data_dir_flag("repair-wal", args) {
        Ok(d) => d,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    let _wal_lock = match acquire_wal_exclusive_lock("repair-wal", &data_dir) {
        Ok(lock) => lock,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(1);
        }
    };
    let wal_path = data_dir.join("credit.wal");
    match xcr_wal_store::cut_wal_at_damage(&wal_path) {
        Ok(None) => {
            println!(
                "{} has no damage in the middle; nothing was changed",
                wal_path.display()
            );
            ExitCode::SUCCESS
        }
        Ok(Some(cut)) => {
            println!("WAL Path          : {}", wal_path.display());
            println!(
                "Damage            : byte offset {} (seq {}); next intact record at byte offset {} (seq {})",
                cut.damage.offset,
                cut.damage.expected_seq,
                cut.damage.intact_offset,
                cut.damage.intact_seq
            );
            println!("Copy Kept         : {}", cut.damaged_copy.display());
            println!("Bytes Cut         : {}", cut.bytes_cut);
            println!("Start the node again; it catches up on the rest from its peers.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("failed to repair {}: {e}", wal_path.display());
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse};
    use xcr_primitives::{Address, Amount, EpochId, Hash32};

    use crate::layout::TempLayout;

    #[test]
    fn wal_commands_refuse_when_live_node_is_running_in_data_dir() {
        let tmp = TempLayout::new("wal-live-guard");
        tmp.layout.ensure_dirs().unwrap();
        let data_dir = tmp.layout.node_dir();

        // Stopped directory passes the guard:
        assert!(check_wal_not_in_use("compact-wal", &data_dir).is_ok());

        // Start a mock RPC node answering `GetNetworkTelemetry` on `data_dir/bound_port`:
        let mut server =
            DatagramEndpoint::bind_loopback(0x77a1_0001, Duration::from_millis(40)).unwrap();
        let port = server.local_addr().port();
        fs::write(
            crate::layout::bound_port_file(&data_dir),
            format!("{port}\n"),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                if pkt.frame.channel != ChannelTag::ClientRpcRequest {
                    continue;
                }
                if let Some(NodeRpcRequest::GetNetworkTelemetry) =
                    NodeRpcRequest::decode(&pkt.frame.payload)
                {
                    let reply = NodeRpcResponse::NetworkTelemetry {
                        epoch: EpochId(1),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 0,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                        connected_peers: 1,
                        active_miners: 1,
                        peers_seen_24h: 1,
                    };
                    let _ =
                        server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &reply.encode());
                }
            }
        });

        let err = check_wal_not_in_use("compact-wal", &data_dir).unwrap_err();
        assert!(err.contains("Refusing to run compact-wal"), "err={err}");
        let args = vec![
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().into_owned(),
        ];
        assert_eq!(run_compact_wal_cmd(&args), ExitCode::from(1));
        assert_eq!(run_repair_wal_cmd(&args), ExitCode::from(1));

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }

    #[test]
    fn wal_commands_acquire_exclusive_node_lock_and_refuse_when_held() {
        let tmp = TempLayout::new("wal-lock-guard");
        tmp.layout.ensure_dirs().unwrap();
        let data_dir = tmp.layout.node_dir();
        let wal_path = data_dir.join("credit.wal");

        // Create a real WAL with 2 epoch records so `compact-wal` has real data to compact:
        {
            let mut ledger = PersistentLedger::open(&wal_path).unwrap();
            ledger
                .append(xcr_wal_store::WalRecord::RecordEpochSettlement {
                    epoch: EpochId(0),
                    minted_emission: Amount::from_credits(10).unwrap(),
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: Vec::new(),
                })
                .unwrap();
        }

        let args = vec![
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().into_owned(),
        ];

        // While a node holds `node.lock`, both `compact-wal` and `repair-wal` MUST refuse:
        let node_lock = crate::lifecycle::try_acquire_node_lock(&data_dir).unwrap();
        assert_eq!(run_compact_wal_cmd(&args), ExitCode::from(1));
        assert_eq!(run_repair_wal_cmd(&args), ExitCode::from(1));
        drop(node_lock);

        // Once `node.lock` is released, both commands acquire exclusive lock and succeed:
        assert_eq!(run_compact_wal_cmd(&args), ExitCode::SUCCESS);
        assert_eq!(run_repair_wal_cmd(&args), ExitCode::SUCCESS);
        assert!(!crate::lifecycle::is_node_lock_held(&data_dir));
    }
}
