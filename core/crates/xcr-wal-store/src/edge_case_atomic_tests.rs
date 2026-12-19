// ============================================================================================== //
// Edge-case locks for PersistentLedger atomic / dry-run staging (NODE-01).
// ============================================================================================== //

use super::*;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io;
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_primitives::{AccountState, Address, Amount, Hash32};

fn temp_wal(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = env::temp_dir().join(format!("xcr_edge_atomic_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");
    (dir, wal)
}

fn set_balances(n: u8, updates: &[(Address, u64)]) -> WalRecord {
    WalRecord::UpsertPriceOrFreeTransfer {
        tx_id: Hash32::from_bytes([n; 32]),
        oracle_report: None,
        free_slot: None,
        account_updates: updates
            .iter()
            .map(|(address, credits)| {
                (
                    *address,
                    Amount::from_credits(u128::from(*credits)).unwrap(),
                )
            })
            .collect(),
        fee_burned: Amount::ZERO,
    }
}

fn upsert(addr: Address, pk: xcr_crypto::PublicKey, credits: u64) -> WalRecord {
    WalRecord::UpsertAccount {
        address: addr,
        public_key: pk,
        state: AccountState::new(
            Amount::from_credits(u128::from(credits)).unwrap(),
            Amount::from_bits(u128::MAX),
        ),
    }
}

/// Empty atomic success commits nothing and leaves root / seq unchanged.
#[test]
fn atomic_empty_success_touches_neither_state_nor_wal() {
    let (dir, wal) = temp_wal("empty");
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x41; 32]);
    let a = kp.address();
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(upsert(a, kp.public_key(), 10)).unwrap();
    let root = ledger.state_merkle_root();
    let seq = ledger.record_count();

    ledger
        .execute_atomic_operation(|_l| Ok::<_, io::Error>(()))
        .unwrap();
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.record_count(), seq);
    let _ = fs::remove_dir_all(&dir);
}

/// A mid-operation error rolls every staged record back; a later success can still commit.
#[test]
fn atomic_error_then_success_keeps_prior_failure_invisible() {
    let (dir, wal) = temp_wal("err_ok");
    let kp_a = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x51; 32]);
    let kp_b = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x52; 32]);
    let a = kp_a.address();
    let b = kp_b.address();
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(upsert(a, kp_a.public_key(), 10)).unwrap();
    ledger.append(upsert(b, kp_b.public_key(), 20)).unwrap();
    let root = ledger.state_merkle_root();
    let seq = ledger.record_count();

    ledger.restrict_debited_accounts(BTreeSet::from([a]));
    let err = ledger
        .execute_atomic_operation(|l| {
            l.append_nosync(set_balances(1, &[(a, 9)]))?;
            l.append_nosync(set_balances(2, &[(b, 19)]))?;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(undeclared_debit(&err), Some(b));
    ledger.end_spend_guard();
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.record_count(), seq);

    ledger
        .execute_atomic_operation(|l| {
            l.append_nosync(set_balances(3, &[(a, 8)]))?;
            Ok(())
        })
        .unwrap();
    assert_ne!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.record_count(), seq + 1);
    let _ = fs::remove_dir_all(&dir);
}

/// Dry-run restores state after multi-record probe mutations.
#[test]
fn dry_run_restores_root_after_multi_record_probe() {
    let (dir, wal) = temp_wal("dry");
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x61; 32]);
    let a = kp.address();
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(upsert(a, kp.public_key(), 10)).unwrap();
    let root = ledger.state_merkle_root();

    let (res, count) = ledger.dry_run_operation(|l| -> io::Result<()> {
        l.append_nosync(set_balances(1, &[(a, 4)]))?;
        l.append_nosync(set_balances(2, &[(a, 7)]))?;
        Ok(())
    });
    res.unwrap();
    assert_eq!(count, 2);
    assert_eq!(ledger.state_merkle_root(), root);
    let _ = fs::remove_dir_all(&dir);
}

/// Explicit `begin_stage`/`abort_stage`/`commit_stage` and `abort_group` delegate cleanly to
/// `WalEngine`, restoring state bit-for-bit on abort and persisting cleanly on commit.
#[test]
fn explicit_stage_and_group_abort_and_commit_delegate_to_wal_engine() {
    let (dir, wal) = temp_wal("stage_group");
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x71; 32]);
    let a = kp.address();
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(upsert(a, kp.public_key(), 10)).unwrap();
    let base_root = ledger.state_merkle_root();
    let base_seq = ledger.record_count();

    ledger.begin_stage().unwrap();
    ledger.append_nosync(set_balances(1, &[(a, 3)])).unwrap();
    assert_ne!(ledger.state_merkle_root(), base_root);
    assert_eq!(ledger.record_count(), base_seq);
    ledger.abort_stage().unwrap();
    assert_eq!(ledger.state_merkle_root(), base_root);
    assert_eq!(ledger.record_count(), base_seq);

    ledger.begin_stage().unwrap();
    ledger.append_nosync(set_balances(2, &[(a, 6)])).unwrap();
    ledger.commit_stage(true).unwrap();
    let staged_root = ledger.state_merkle_root();
    assert_ne!(staged_root, base_root);
    assert_eq!(ledger.record_count(), base_seq + 1);

    ledger.begin_group();
    ledger.append_nosync(set_balances(3, &[(a, 2)])).unwrap();
    assert_ne!(ledger.state_merkle_root(), staged_root);
    ledger.abort_group().unwrap();
    assert_eq!(ledger.state_merkle_root(), staged_root);
    assert_eq!(ledger.record_count(), base_seq + 1);

    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), staged_root);
    assert_eq!(reopened.record_count(), base_seq + 1);
    let _ = fs::remove_dir_all(&dir);
}
