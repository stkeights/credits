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

/// Regression (`C-08`): `compact_checkpoint()` MUST preserve exact FIFO insertion order of
/// `pq_pool_recent_roots` (not lexicographical `BTreeSet` order), so the 4,097th rolling root
/// evicts the identical oldest root on compacted vs uncompacted peers with identical
/// `state_merkle_root()`.
#[test]
fn c08_compact_checkpoint_preserves_pq_pool_recent_roots_fifo_order() {
    let (dir_uncompacted, wal_uncompacted) = temp_wal("c08_uncompacted");
    let (dir_compacted, wal_compacted) = temp_wal("c08_compacted");

    let mut uncompacted = PersistentLedger::open(&wal_uncompacted).unwrap();
    let mut compacted = PersistentLedger::open(&wal_compacted).unwrap();

    let cap = xcr_state::ledger_apply::MAX_RECENT_PQ_POOL_ROOTS;
    // Insert `cap` rolling epoch-seal anchors in strictly DESCENDING byte order (1 `UpsertPqPool`
    // + 1 `RecordEpochSettlement` per epoch under `S3-08`) so FIFO oldest (`roots[0]`, largest
    // bytes) != lexicographical min (`roots[cap-1]`).
    let mut roots = Vec::with_capacity(cap);
    let mut batch = Vec::with_capacity(cap * 2);
    for i in 0..cap {
        let rev = (cap - 1 - i) as u32;
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&rev.to_be_bytes());
        bytes[31] = 0xAA;
        let r = Hash32::from_bytes(bytes);
        roots.push(r);
        let mut tx = [0u8; 32];
        tx[..4].copy_from_slice(&(i as u32).to_le_bytes());
        tx[31] = 0x11;
        batch.push(WalRecord::UpsertPqPool {
            tx_id: Hash32::from_bytes(tx),
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: vec![r],
            frontier: if i + 1 == cap {
                vec![0x55; 16]
            } else {
                Vec::new()
            },
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        });
        batch.push(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId((i + 1) as u64),
            minted_emission: Amount::ZERO,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        });
    }
    uncompacted.append_batch(batch.clone()).unwrap();
    compacted.append_batch(batch).unwrap();
    assert_eq!(uncompacted.pq_pool_recent_roots.len(), cap);
    assert_eq!(
        uncompacted.state_merkle_root(),
        compacted.state_merkle_root()
    );

    // Compact + reopen `compacted`.
    compacted.compact_checkpoint().unwrap();
    drop(compacted);
    let mut compacted = PersistentLedger::open(&wal_compacted).unwrap();
    assert_eq!(
        compacted.pq_pool_recent_roots, uncompacted.pq_pool_recent_roots,
        "FIFO order of pq_pool_recent_roots must survive compact_checkpoint + reopen"
    );
    assert_eq!(
        compacted.state_merkle_root(),
        uncompacted.state_merkle_root()
    );

    // Append and settle the (cap + 1)-th epoch anchor on BOTH peers: must evict `roots[0]` (the
    // oldest inserted root, which has the LARGEST byte representation, NOT the lexicographical
    // minimum!).
    let next_root = Hash32::from_bytes([0xFE; 32]);
    let push_and_settle = vec![
        WalRecord::UpsertPqPool {
            tx_id: Hash32::from_bytes([0x22; 32]),
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: vec![next_root],
            frontier: vec![0x66; 16],
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId((cap + 1) as u64),
            minted_emission: Amount::ZERO,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
    ];
    uncompacted.append_batch(push_and_settle.clone()).unwrap();
    compacted.append_batch(push_and_settle).unwrap();

    assert!(!compacted.pq_pool_roots.contains(&roots[0]));
    assert!(compacted.pq_pool_roots.contains(&roots[cap - 1]));
    assert!(compacted.pq_pool_roots.contains(&next_root));
    assert_eq!(
        compacted.pq_pool_recent_roots,
        uncompacted.pq_pool_recent_roots
    );
    assert_eq!(
        compacted.state_merkle_root(),
        uncompacted.state_merkle_root()
    );

    let _ = fs::remove_dir_all(&dir_uncompacted);
    let _ = fs::remove_dir_all(&dir_compacted);
}

/// Regression (`C-09`, `13 H-07`): `compact_checkpoint()` delegates to
/// `LedgerState::contract_snapshot_records`, preserving `last_epoch_difficulty_q8`,
/// `lane_fee_market`, `finalized_tx_order` epochs, and `pq_pool_raw_nullifiers` bit-for-bit.
#[test]
fn c09_compact_checkpoint_preserves_difficulty_fee_market_tx_order_and_raw_nullifiers() {
    let (dir, wal) = temp_wal("c09_snapshot_parity");
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x91; 32]);
    let addr = kp.address();

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(0),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger.append(upsert(addr, kp.public_key(), 100)).unwrap();
    ledger
        .append(WalRecord::SetEpochDifficulty {
            difficulty_q8: 0x0012_3456,
        })
        .unwrap();
    let market = StoredLaneFeeMarket::new_with_capacities(1_500, true, 128, 256, 64);
    ledger
        .append(WalRecord::SetLaneFeeMarket { market })
        .unwrap();
    ledger
        .append(WalRecord::RecordFastFinality {
            tx_id: Hash32::from_bytes([0x33; 32]),
            sender: addr,
            new_nonce: 1,
            new_balance: Amount::from_credits(90).unwrap(),
            new_daily_spent: Amount::from_credits(10).unwrap(),
            day_index: 1,
            recipient_stealth: Address::from_bytes([0x44; 32]),
            stealth_amount: Amount::from_credits(10).unwrap(),
            fee_worker: Amount::ZERO,
            fee_burned: Amount::ZERO,
            nullifier: Some(Hash32::from_bytes([0x55; 32])),
            epoch: xcr_primitives::EpochId(7),
        })
        .unwrap();
    let raw_nf = [0x01u8; 32];
    let keyed_nf = xcr_state::pq_nullifier_key(&raw_nf);
    ledger
        .append(WalRecord::RecordPqPoolEraNullifiers {
            era: 0,
            keyed_nullifiers: vec![keyed_nf],
            raw_nullifiers: vec![Hash32::from_bytes(raw_nf)],
        })
        .unwrap();

    let root_before = ledger.state_merkle_root();
    let diff_before = ledger.last_epoch_difficulty_q8;
    let market_before = ledger.lane_fee_market;
    let order_before = ledger.finalized_tx_order.clone();
    let raw_nfs_before = ledger.pq_pool_raw_nullifiers.clone();

    ledger.compact_checkpoint().unwrap();
    drop(ledger);

    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_before);
    assert_eq!(reopened.last_epoch_difficulty_q8, diff_before);
    assert_eq!(reopened.lane_fee_market, market_before);
    assert_eq!(reopened.finalized_tx_order, order_before);
    assert_eq!(reopened.pq_pool_raw_nullifiers, raw_nfs_before);

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`C-26b` / `13 C-04`): `compact_checkpoint()` with an active legacy supply floor and
/// pre-floor burns below the floor must NOT self-brick on reload; and a failed `adopt_staged_wal`
/// must leave `credit.wal` untouched and `wal_file` open & writable (never zombie `None`).
#[test]
fn c26b_compact_survives_legacy_supply_floor_and_failed_adopt_keeps_wal_alive() {
    let (dir, wal) = temp_wal("c26b_floor_and_zombie");
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x92; 32]);
    let addr = kp.address();
    let floor_bps = 1_000u16; // 10% floor
    let floor_from_epoch = 5u64;

    let mut ledger =
        PersistentLedger::open_with_legacy_supply_floor(&wal, floor_bps, floor_from_epoch).unwrap();
    // Epoch 0 (before floor_from_epoch=5): mint 1,000,000 bits and burn 950,000 bits so
    // circulating_supply = 50,000 (< 10% floor of 100,000, legal because epoch 0 < 5).
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(0),
            minted_emission: Amount::from_bits(1_000_000),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::from_bits(950_000),
            payouts: Vec::new(),
        })
        .unwrap();
    // Epoch 6 (>= floor_from_epoch=5): zero burn, mint 1,000 bits.
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(6),
            minted_emission: Amount::from_bits(1_000),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger.append(upsert(addr, kp.public_key(), 10)).unwrap();

    let root_before = ledger.state_merkle_root();
    let supply_before = (
        ledger.circulating_supply,
        ledger.total_burned,
        ledger.latest_epoch,
    );

    // Compaction MUST verify reload against the same supply floor and succeed cleanly.
    ledger.compact_checkpoint().unwrap();
    assert_eq!(ledger.state_merkle_root(), root_before);

    // Attempt to adopt a corrupt staged WAL: MUST fail BEFORE swapping and keep `self.wal_file`
    // open & writable (never zombie `None`).
    let bad_staged = dir.join("bad_staged.wal");
    fs::write(&bad_staged, b"NOT_A_VALID_WAL").unwrap();
    let adopt_err = ledger.adopt_staged_wal(&bad_staged).unwrap_err();
    assert_eq!(adopt_err.kind(), io::ErrorKind::InvalidData, "{adopt_err}");
    assert_eq!(ledger.state_merkle_root(), root_before);

    // Live node must still append durably after failed adoption.
    ledger
        .append(set_balances(7, &[(addr, 9)]))
        .expect("wal_file must remain open after failed adopt_staged_wal");
    let root_after_live_write = ledger.state_merkle_root();
    drop(ledger);

    let reopened =
        PersistentLedger::open_with_legacy_supply_floor(&wal, floor_bps, floor_from_epoch).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_after_live_write);
    assert_eq!(
        (
            reopened.circulating_supply,
            reopened.total_burned,
            reopened.latest_epoch,
        ),
        supply_before
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`13 H-02`): exclusive OS locks on `credit.wal.lock` and `state.lock` prevent
/// concurrent `PersistentLedger::open`, `cut_wal_at_damage`, and `DiskStateStore::open`.
#[test]
fn h02_exclusive_os_locks_reject_concurrent_open_and_repair() {
    let (dir, wal) = temp_wal("h02_locks");
    let ledger = PersistentLedger::open(&wal).unwrap();

    let err_open = PersistentLedger::open(&wal)
        .err()
        .expect("concurrent PersistentLedger::open must fail with WouldBlock");
    assert_eq!(err_open.kind(), io::ErrorKind::WouldBlock, "{err_open}");

    let err_repair =
        cut_wal_at_damage(&wal).expect_err("cut_wal_at_damage must refuse a live locked WAL");
    assert_eq!(err_repair.kind(), io::ErrorKind::WouldBlock, "{err_repair}");

    drop(ledger);
    // Once dropped, reopening and repair both acquire the lock cleanly.
    let reopened = PersistentLedger::open(&wal).unwrap();
    drop(reopened);
    assert!(cut_wal_at_damage(&wal).unwrap().is_none());

    // DiskStateStore directory lock (`state.lock`).
    let kv_dir = dir.join("kv");
    let store = DiskStateStore::open(&kv_dir, DiskStateStoreConfig::default()).unwrap();
    let err_kv = DiskStateStore::open(&kv_dir, DiskStateStoreConfig::default())
        .err()
        .expect("concurrent DiskStateStore::open must fail with WouldBlock");
    assert_eq!(err_kv.kind(), io::ErrorKind::WouldBlock, "{err_kv}");
    drop(store);
    let _reopened_kv = DiskStateStore::open(&kv_dir, DiskStateStoreConfig::default()).unwrap();

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`13 H-04`): V2 authenticated `.pending` sidecar recovers the FULL seal group even
/// when power loss leaves zero-filled / torn trailing bytes after the first frame in `credit.wal`,
/// and ignores a tampered `.pending` sidecar without corrupting the WAL.
#[test]
fn h04_v2_pending_recovers_full_group_over_zero_filled_tail_and_rejects_tampered_mac() {
    let (dir, wal) = temp_wal("h04_pending_v2");
    let kp_a = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xa1; 32]);
    let kp_b = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xa2; 32]);
    let kp_c = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xa3; 32]);

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger
        .append(upsert(kp_a.address(), kp_a.public_key(), 10))
        .unwrap();
    let len_before = fs::metadata(&wal).unwrap().len();
    let next = ledger.record_count();
    let wal_before = fs::read(&wal).unwrap();
    drop(ledger);

    // Build two group frames (`b` and `c`) and construct an authenticated V2 `.pending` sidecar.
    let rec_b = upsert(kp_b.address(), kp_b.public_key(), 20);
    let rec_c = upsert(kp_c.address(), kp_c.public_key(), 30);
    let mut group_frames = Vec::new();
    rec_b.encode_frame_into(next, &mut group_frames).unwrap();
    rec_c
        .encode_frame_into(next + 1, &mut group_frames)
        .unwrap();

    let tail_len = wal_before.len().min(16);
    let mut pre_tail = [0u8; 16];
    pre_tail[..tail_len].copy_from_slice(&wal_before[wal_before.len() - tail_len..]);

    let mut pending_v2 = Vec::new();
    pending_v2.extend_from_slice(b"XCRPND02");
    pending_v2.extend_from_slice(&len_before.to_le_bytes());
    pending_v2.push(tail_len as u8);
    pending_v2.extend_from_slice(&pre_tail);
    pending_v2.extend_from_slice(&(group_frames.len() as u64).to_le_bytes());
    pending_v2.extend_from_slice(&group_frames);
    let mac = xcr_crypto::sha256(&pending_v2);
    pending_v2.extend_from_slice(&mac);

    // First verify a tampered V2 `.pending` MAC is safely discarded without mutating `credit.wal`.
    let mut tampered = pending_v2.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    fs::write(crate::ledger::group_pending_path(&wal), &tampered).unwrap();
    let clean = PersistentLedger::open(&wal).unwrap();
    assert!(clean.accounts.contains_key(&kp_a.address()));
    assert!(!clean.accounts.contains_key(&kp_b.address()));
    assert!(!crate::ledger::group_pending_path(&wal).exists());
    drop(clean);

    // Now simulate power loss mid-group-write: frame_b landed + 37 zero-filled sector bytes at EOF.
    let mut frame_b = Vec::new();
    rec_b.encode_frame_into(next, &mut frame_b).unwrap();
    let mut torn_wal = wal_before.clone();
    torn_wal.extend_from_slice(&frame_b);
    torn_wal.extend_from_slice(&[0u8; 37]);
    fs::write(&wal, &torn_wal).unwrap();
    fs::write(crate::ledger::group_pending_path(&wal), &pending_v2).unwrap();

    let recovered = PersistentLedger::open(&wal).unwrap();
    assert!(recovered.accounts.contains_key(&kp_a.address()));
    assert!(
        recovered.accounts.contains_key(&kp_b.address())
            && recovered.accounts.contains_key(&kp_c.address()),
        "V2 pending recovery must replay the complete seal group over zero-filled tail bytes"
    );
    assert!(!crate::ledger::group_pending_path(&wal).exists());

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`13 H-06`): if a Windows mid-swap crash leaves `credit.wal` missing while
/// `credit.wal.bak` holds the pre-swap WAL, `PersistentLedger::open` restores `.bak` instead of
/// booting an empty Genesis WAL.
#[test]
fn h06_backup_sidecar_restores_missing_wal_instead_of_genesis_boot() {
    let (dir, wal) = temp_wal("h06_bak_recovery");
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xb1; 32]);
    let addr = kp.address();

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(upsert(addr, kp.public_key(), 42)).unwrap();
    let expected_root = ledger.state_merkle_root();
    drop(ledger);

    // Move `credit.wal` -> `credit.wal.bak` so `credit.wal` is absent.
    let bak = crate::ledger::wal_backup_path(&wal);
    fs::rename(&wal, &bak).unwrap();
    assert!(!wal.exists() && bak.exists());

    let restored = PersistentLedger::open(&wal).unwrap();
    assert_eq!(restored.state_merkle_root(), expected_root);
    assert!(restored.accounts.contains_key(&addr));
    assert!(wal.exists() && !bak.exists());

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`13 H-09`): `cut_wal_at_damage` must break the deadlock when RAID-6 parity reports
/// more than two corrupted 4 KiB sectors in one stripe, backing up `.damaged-*`, truncating
/// cleanly at the first damaged frame, removing stale `.parity`, and allowing
/// `PersistentLedger::open` to recover.
#[test]
fn h09_cut_wal_at_damage_breaks_raid6_more_than_two_bad_sector_deadlock() {
    let (dir, wal) = temp_wal("h09_raid6_3_bad_sectors");
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    // Write enough accounts to span >20 KiB (>= 5 sectors of 4 KiB in stripe 0).
    let mut first_addr = Address::from_bytes([0u8; 32]);
    for i in 1u16..=200 {
        let mut seed = [0u8; 32];
        seed[..2].copy_from_slice(&i.to_le_bytes());
        let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, seed);
        if i == 1 {
            first_addr = kp.address();
        }
        ledger
            .append_nosync(upsert(kp.address(), kp.public_key(), u64::from(i)))
            .unwrap();
    }
    ledger.flush_wal().unwrap();
    let wal_len = fs::metadata(&wal).unwrap().len();
    assert!(
        wal_len > (SCRUB_SECTOR_BYTES as u64) * 4,
        "test WAL must span >= 5 sectors ({wal_len} bytes)"
    );
    write_wal_parity_sidecar(&wal).unwrap();
    drop(ledger);

    // Corrupt 3 distinct 4 KiB sectors (sectors 1, 2, 3) inside stripe 0 (>2 bad sectors!).
    let mut raw = fs::read(&wal).unwrap();
    for sector in [1usize, 2, 3] {
        let off = sector * SCRUB_SECTOR_BYTES + 128;
        for b in &mut raw[off..off + 64] {
            *b ^= 0xA5;
        }
    }
    fs::write(&wal, &raw).unwrap();

    // `PersistentLedger::open` MUST fail closed (`InvalidData`) because RAID-6 cannot heal 3 bad sectors.
    let open_err = PersistentLedger::open(&wal)
        .err()
        .expect("open must fail closed on 3 bad RAID-6 sectors");
    assert_eq!(open_err.kind(), io::ErrorKind::InvalidData, "{open_err}");

    // `cut_wal_at_damage` MUST succeed instead of deadlocking on the RAID-6 error!
    let cut = cut_wal_at_damage(&wal)
        .expect("cut_wal_at_damage must break the >2 bad sector deadlock")
        .expect("damage cut report must be returned");
    assert!(cut.damage.offset >= WAL_MAGIC.len() as u64);
    assert!(cut.damage.offset < wal_len);
    assert!(cut.bytes_cut > 0);
    assert!(cut.damaged_copy.exists());
    assert!(!parity_sidecar_path(&wal).exists());

    // After cutting, `PersistentLedger::open` succeeds and retains intact early frames.
    let recovered = PersistentLedger::open(&wal).unwrap();
    assert!(recovered.accounts.contains_key(&first_addr));
    assert!(recovered.record_count() >= 1);

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`13 M-04`): `WalFollower::with_legacy_supply_floor` enforces supply-floor rules on
/// streamed frames just like `PersistentLedger::open_with_legacy_supply_floor`.
#[test]
fn m04_wal_follower_enforces_legacy_supply_floor() {
    let (dir, wal) = temp_wal("m04_follower_floor");
    // Write a WAL without a supply floor that burns 95% of supply at epoch 10.
    let mut writer = PersistentLedger::open(&wal).unwrap();
    writer
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(10),
            minted_emission: Amount::from_bits(1_000_000),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::from_bits(950_000),
            payouts: Vec::new(),
        })
        .unwrap();
    drop(writer);

    // A follower enforcing a 10% floor starting at epoch 5 MUST refuse the epoch-10 burn!
    let mut follower = WalFollower::with_legacy_supply_floor(&wal, 1_000, 5);
    let err = follower
        .poll(|_, _, _| Ok(()))
        .expect_err("follower must refuse legacy supply floor violation");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn da_c1_5_persistent_ledger_and_cut_wal_refuse_unix_symlinks() {
    let (dir, wal) = temp_wal("da_c1_5_wal_symlink");
    let target = dir.join("real.wal");
    {
        let mut ledger = PersistentLedger::open(&target).unwrap();
        let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xd1; 32]);
        ledger
            .append(upsert(kp.address(), kp.public_key(), 10))
            .unwrap();
    }
    std::os::unix::fs::symlink(&target, &wal).unwrap();

    let err = PersistentLedger::open(&wal).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    let cut_err = cut_wal_at_damage(&wal).err().unwrap();
    assert_eq!(cut_err.kind(), io::ErrorKind::InvalidInput);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn da_c1_5_persistent_ledger_and_cut_wal_refuse_windows_ntfs_junction() {
    let (dir, wal) = temp_wal("da_c1_5_wal_win_junction");
    let target_dir = dir.join("real_target_dir");
    fs::create_dir_all(&target_dir).unwrap();
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &wal.to_string_lossy(),
            &target_dir.to_string_lossy(),
        ])
        .status()
        .expect("invoke cmd /C mklink /J");
    assert!(status.success(), "mklink /J failed: {status}");

    let err = PersistentLedger::open(&wal).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    let cut_err = cut_wal_at_damage(&wal).err().unwrap();
    assert_eq!(cut_err.kind(), io::ErrorKind::InvalidInput);

    let _ = fs::remove_dir(&wal);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn persistent_ledger_drop_flushes_dirty_nosync_records() {
    let (dir, wal) = temp_wal("drop_flush_dirty");
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x91; 32]);
    let addr = kp.address();
    let expected_root;
    {
        let mut ledger = PersistentLedger::open(&wal).unwrap();
        ledger
            .append_nosync(upsert(addr, kp.public_key(), 42))
            .unwrap();
        expected_root = ledger.state_merkle_root();
        // Deliberately drop without calling `flush_wal()` explicitly: Drop performs a
        // best-effort flush so dirty committed WAL frames survive graceful shutdown.
    }
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    assert_eq!(
        reopened.accounts.get(&addr).unwrap().state.balance,
        Amount::from_credits(42).unwrap()
    );
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}
