//! Lossless `credit.wal` checkpoint compaction (`compact-wal`) and damage truncation (`repair-wal`).

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use xcr_wal_store::PersistentLedger;

use crate::layout::Layout;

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
