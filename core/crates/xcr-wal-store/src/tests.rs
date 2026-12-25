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

//! Tests of the ledger store as a whole.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use std::env;
use xcr_crypto::Keypair;
use xcr_crypto::{PublicKey, SignatureScheme, domain_hash};
use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32};

/// A catch-up import keeps every spent nullifier, even when there are more of them than
/// payment records to carry them (private-pool spends have none), and keeps them after a
/// restart: losing one would let a restarted joiner accept a double spend.
#[test]
fn catch_up_import_keeps_every_spent_nullifier() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_import_nf_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    // Tallies from before the import must not survive it in memory only.
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_bits(10),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: vec![(Address::from_bytes([9; 32]), Amount::from_bits(10))],
        })
        .unwrap();
    let nullifiers: BTreeSet<Hash32> = (0..2_100u32)
        .map(|i| domain_hash("TEST.NF", &[&i.to_le_bytes()]))
        .collect();
    let txs: BTreeSet<Hash32> = [Hash32::from_bytes([1; 32])].into();
    ledger
        .import_synced_state(
            EpochId(4),
            Amount::from_credits(100).unwrap(),
            Amount::from_bits(5),
            BTreeMap::new(),
            BTreeMap::new(),
            nullifiers.clone(),
            txs.clone(),
        )
        .unwrap();
    assert_eq!(&*ledger.spent_nullifiers, &nullifiers);
    assert_eq!(&*ledger.finalized_txs, &txs);
    assert!(
        ledger.miner_balances.is_empty(),
        "memory matches the rewritten log"
    );
    let root = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(&*reopened.spent_nullifiers, &nullifiers);
    assert_eq!(reopened.state_merkle_root(), root);

    let rec = WalRecord::RecordSpentNullifiers {
        nullifiers: nullifiers.iter().take(3).copied().collect(),
    };
    assert_eq!(
        WalRecord::from_tagged_bytes(&rec.to_tagged_bytes()),
        Some(rec)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn quantum_safe_pool_state_survives_replay_and_compaction() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_pq_pool_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    let nf = pq_nullifier_key(&[0x42; 32]);
    let notes: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i; 1700]).collect();
    let roots: Vec<Hash32> = (0..20u8).map(|i| Hash32::from_bytes([i; 32])).collect();
    let snapshot = |l: &PersistentLedger| {
        (
            l.pq_pool_notes.clone(),
            l.pq_pool_roots.clone(),
            l.pq_pool_balance,
            l.spent_nullifiers.contains(&nf),
            l.pq_pool_frontier.clone(),
            l.state_merkle_root(),
        )
    };
    let before;
    {
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: xcr_primitives::EpochId(0),
                minted_emission: Amount::from_credits(50).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(Amount::from_credits(50).unwrap(), NO_LIMIT),
            })
            .unwrap();
        let root0 = ledger.state_merkle_root();
        // A deposit of 30 credits creating 20 notes, then a spend publishing a nullifier.
        ledger
            .append(WalRecord::UpsertPqPool {
                tx_id: Hash32::from_bytes([1; 32]),
                nullifiers: Vec::new(),
                notes: notes.clone(),
                roots: roots[..19].to_vec(),
                frontier: vec![0xF1; 40],
                new_pool_balance: Amount::from_credits(30).unwrap(),
                account_updates: vec![(kp.address(), Amount::from_credits(20).unwrap())],
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPqPool {
                tx_id: Hash32::from_bytes([2; 32]),
                nullifiers: vec![nf],
                notes: Vec::new(),
                roots: roots[19..].to_vec(),
                frontier: Vec::new(),
                new_pool_balance: Amount::from_credits(29).unwrap(),
                account_updates: Vec::new(),
                fee_burned: Amount::from_credits(1).unwrap(),
            })
            .unwrap();
        assert_ne!(ledger.state_merkle_root(), root0);
        assert_eq!(ledger.pq_pool_notes.len(), 20);
        assert!(
            ledger
                .spent_nullifiers
                .contains(&Hash32::from_bytes([2; 32]))
        );
        before = snapshot(&ledger);
    }
    // Replayed from the WAL...
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(snapshot(&ledger), before);
    // ...and rebuilt from a compacted WAL.
    ledger.compact_checkpoint().unwrap();
    assert_eq!(snapshot(&ledger), before);
    drop(ledger);
    let ledger = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(snapshot(&ledger), before);
    // Under `S3-08`, `roots[..18]` are frozen prefix era roots while the second intra-epoch
    // `UpsertPqPool` replaces `pq_pool_live_root` (`roots[18]` -> `roots[19]`), giving 19 live
    // roots preserved across compaction via `SetPqPoolLiveRoot`.
    assert_eq!(ledger.pq_pool_roots.len(), 19);
    assert_eq!(ledger.pq_pool_live_root, Some(roots[19]));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hybrid_key_bundles_persist_survive_compaction_and_reject_mismatches() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_key_bundle_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");

    let alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
    let bob = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x62; 32]);
    let account = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x63; 32]);
    let alice_bundle = alice.hybrid_key_bundle().unwrap().clone();
    let bob_bundle = bob.hybrid_key_bundle().unwrap().clone();
    let state = AccountState::new(Amount::from_credits(5).unwrap(), NO_LIMIT);

    let root_before;
    {
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        // No account yet: a bundle can't be recorded.
        assert!(!ledger.key_bundle_fits(&alice.address(), &alice_bundle));
        for kp in [&alice, &account] {
            ledger
                .append(WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: state.clone(),
                })
                .unwrap();
        }
        root_before = ledger.state_merkle_root();

        // Mismatched bundles are ignored even if they reach the WAL.
        assert!(!ledger.key_bundle_fits(&alice.address(), &bob_bundle));
        assert!(!ledger.key_bundle_fits(&account.address(), &alice_bundle));
        ledger
            .append(WalRecord::PublishKeyBundle {
                address: alice.address(),
                bundle: bob_bundle.clone(),
            })
            .unwrap();
        ledger
            .append(WalRecord::PublishKeyBundle {
                address: account.address(),
                bundle: alice_bundle.clone(),
            })
            .unwrap();
        assert!(ledger.key_bundles.is_empty());

        assert!(ledger.key_bundle_fits(&alice.address(), &alice_bundle));
        ledger
            .append(WalRecord::PublishKeyBundle {
                address: alice.address(),
                bundle: alice_bundle.clone(),
            })
            .unwrap();
        assert_eq!(
            ledger.key_bundles.get(&alice.address()),
            Some(&alice_bundle)
        );
        // Once recorded it is never replaced, and a second publish isn't needed.
        assert!(!ledger.key_bundle_fits(&alice.address(), &alice_bundle));
        // The bundle is already committed to by the account key: the state root is unchanged.
        assert_eq!(ledger.state_merkle_root(), root_before);
    }

    // Replayed from the WAL after a restart.
    {
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(ledger.key_bundles.len(), 1);
        assert_eq!(
            ledger.key_bundles.get(&alice.address()),
            Some(&alice_bundle)
        );
        ledger.compact_checkpoint().unwrap();
    }

    // ...and still there after compaction rewrote the WAL.
    let ledger = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(ledger.key_bundles.len(), 1);
    assert_eq!(
        ledger.key_bundles.get(&alice.address()),
        Some(&alice_bundle)
    );
    assert_eq!(ledger.state_merkle_root(), root_before);

    // Record encoding round-trips.
    let rec = WalRecord::PublishKeyBundle {
        address: alice.address(),
        bundle: alice_bundle,
    };
    let mut payload = Vec::new();
    let tag = rec.encode_payload_into(&mut payload);
    assert_eq!(payload.len(), rec.payload_size_hint());
    assert_eq!(WalRecord::decode(tag, &payload), Some(rec));
    assert_eq!(WalRecord::decode(tag, &payload[..payload.len() - 1]), None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_persists_replays_and_recovers_from_torn_crash_write() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");

    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x21; 32]);
    let addr = kp.address();
    let expected_root;

    {
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_credits(100).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![(addr, Amount::from_credits(100).unwrap())],
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertAccount {
                address: addr,
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(80).unwrap(),
                    Amount::from_credits(25).unwrap(),
                ),
            })
            .unwrap();
        ledger
            .append(WalRecord::RecordFastFinality {
                tx_id: Hash32::from_bytes([0x99; 32]),
                sender: addr,
                new_nonce: 1,
                new_balance: Amount::from_credits(75).unwrap(),
                new_daily_spent: Amount::from_credits(5).unwrap(),
                day_index: 1,
                recipient_stealth: Address::from_bytes([0xaa; 32]),
                stealth_amount: Amount::from_bits(4_999_500),
                fee_worker: Amount::from_bits(350),
                fee_burned: Amount::from_bits(150),
                nullifier: Some(Hash32::from_bytes([0x77; 32])),
                epoch: xcr_primitives::EpochId(0),
            })
            .unwrap();
        expected_root = ledger.state_merkle_root();
    }

    // Simulate power-loss torn write by appending 11 garbage bytes at EOF:
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(b"TORN_CRASH!").unwrap();
    }

    // Reopen: must truncate torn tail and reconstruct identical state + Merkle root!
    let recovered = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(recovered.state_merkle_root(), expected_root);
    assert_eq!(
        recovered.accounts[&addr].state.balance,
        Amount::from_credits(75).unwrap()
    );
    assert!(
        recovered
            .spent_nullifiers
            .contains(&xcr_state::fast_nullifier_key(&Hash32::from_bytes(
                [0x77; 32]
            )))
    );
    assert!(
        !recovered
            .spent_nullifiers
            .contains(&Hash32::from_bytes([0x77; 32]))
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Writes a small WAL at `wal_path` and returns its next sequence number and state root.
fn write_small_wal(wal_path: &Path) -> (u64, Hash32) {
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x5a; 32]);
    let mut ledger = PersistentLedger::open(wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: vec![(kp.address(), Amount::from_credits(100).unwrap())],
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(80).unwrap(),
                Amount::from_credits(25).unwrap(),
            ),
        })
        .unwrap();
    (ledger.record_count(), ledger.state_merkle_root())
}

/// One complete WAL frame with a correct checksum, whatever its tag and payload.
fn raw_wal_frame(seq: u64, tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(29 + payload.len());
    frame.extend_from_slice(&seq.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.push(tag);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&record_checksum_16(seq, tag, payload));
    frame
}

fn small_settlement(epoch: u64) -> WalRecord {
    WalRecord::RecordEpochSettlement {
        epoch: EpochId(epoch),
        minted_emission: Amount::from_credits(1).unwrap(),
        worker_fees: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: Vec::new(),
    }
}

fn append_raw(wal_path: &Path, bytes: &[u8]) {
    let mut f = OpenOptions::new().append(true).open(wal_path).unwrap();
    f.write_all(bytes).unwrap();
}

#[test]
fn wal_record_from_newer_version_fails_loudly_and_is_never_truncated() {
    let dir = env::temp_dir().join(format!("xcr_wal_newer_tag_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let (next_seq, _) = write_small_wal(&wal_path);

    // A whole frame a newer build wrote, with a tag this build does not know, followed by
    // another valid frame: replay must stop with an error, not cut either of them off.
    assert!(!is_known_wal_tag(250));
    append_raw(&wal_path, &raw_wal_frame(next_seq, 250, b"from the future"));
    let mut tail = Vec::new();
    small_settlement(2)
        .encode_frame_into(next_seq + 1, &mut tail)
        .unwrap();
    append_raw(&wal_path, &tail);
    let before = fs::read(&wal_path).unwrap();

    for _ in 0..2 {
        let err = PersistentLedger::open(&wal_path)
            .err()
            .expect("open must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let msg = err.to_string();
        assert!(msg.contains("unknown tag 250"), "{msg}");
        assert!(msg.contains("newer version of Credits"), "{msg}");
        assert!(msg.contains("Upgrade this node"), "{msg}");
        assert_eq!(
            fs::read(&wal_path).unwrap(),
            before,
            "WAL must be untouched"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_record_of_the_retired_original_pool_says_to_reset_the_data_folder() {
    let dir = env::temp_dir().join(format!("xcr_wal_retired_tag_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let (next_seq, _) = write_small_wal(&wal_path);

    // An `UpsertShieldedPool` frame that a build from before the pool's removal wrote.
    assert!(is_retired_wal_tag(TAG_RETIRED_SHIELDED_POOL));
    assert!(!is_known_wal_tag(TAG_RETIRED_SHIELDED_POOL));
    let mut payload = vec![0x17; 32];
    payload.extend_from_slice(&[0, 0]);
    payload.extend_from_slice(&[0; 16]);
    payload.extend_from_slice(&0u32.to_le_bytes());
    append_raw(
        &wal_path,
        &raw_wal_frame(next_seq, TAG_RETIRED_SHIELDED_POOL, &payload),
    );
    let before = fs::read(&wal_path).unwrap();

    let err = PersistentLedger::open(&wal_path)
        .err()
        .expect("open must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let msg = err.to_string();
    assert!(msg.contains("retired kind"), "{msg}");
    assert!(msg.contains("tag 18"), "{msg}");
    assert!(msg.contains("data folder must be reset"), "{msg}");
    assert!(!msg.contains("newer version"), "{msg}");
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        before,
        "WAL must be untouched"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_known_tag_that_fails_to_decode_is_not_treated_as_a_torn_tail() {
    let dir = env::temp_dir().join(format!("xcr_wal_bad_payload_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let (next_seq, _) = write_small_wal(&wal_path);

    // Known tag, correct checksum, payload the decoder refuses.
    append_raw(
        &wal_path,
        &raw_wal_frame(next_seq, TAG_UPSERT_ACCOUNT, &[1, 2, 3]),
    );
    let before = fs::read(&wal_path).unwrap();

    let err = PersistentLedger::open(&wal_path)
        .err()
        .expect("open must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let msg = err.to_string();
    assert!(msg.contains(&format!("tag {TAG_UPSERT_ACCOUNT}")), "{msg}");
    assert!(msg.contains("does not decode"), "{msg}");
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        before,
        "WAL must be untouched"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_torn_or_corrupt_tail_is_still_truncated() {
    let dir = env::temp_dir().join(format!("xcr_wal_torn_tail_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let (next_seq, root) = write_small_wal(&wal_path);
    let good_len = fs::metadata(&wal_path).unwrap().len();

    let mut frame = Vec::new();
    small_settlement(2)
        .encode_frame_into(next_seq, &mut frame)
        .unwrap();
    // An unknown tag whose checksum does not verify is corruption, not a newer record.
    let mut bad_mac = raw_wal_frame(next_seq, 250, b"garbled");
    *bad_mac.last_mut().unwrap() ^= 0xff;
    // A frame claiming an impossible length.
    let mut bad_len = frame.clone();
    bad_len[8..12].copy_from_slice(&u32::MAX.to_le_bytes());

    let tails: [&[u8]; 4] = [
        &frame[..frame.len() - 1], // payload/checksum cut short by a crash
        &frame[..20],              // header cut short
        &bad_mac,
        &bad_len,
    ];
    for tail in tails {
        append_raw(&wal_path, tail);
        assert!(fs::metadata(&wal_path).unwrap().len() > good_len);
        let ledger = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(ledger.state_merkle_root(), root);
        assert_eq!(ledger.record_count(), next_seq);
        drop(ledger);
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), good_len);
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Every crash or bit-rot a WAL's last record can suffer: for each byte of that record, the log
/// cut off there, that byte with each of its bits flipped, and everything from there to the end
/// zeroed. Each damaged log must open without a panic, keep every earlier record, drop the
/// damaged one (its checksum no longer verifies, so it is a torn tail, never a record that fails to
/// decode) and cut the file back to the earlier records, with exactly the state root of a
/// ledger that only ever held them. Damage that leaves the bytes unchanged (zeroing bytes that
/// were already zero) must keep the last record.
#[test]
fn wal_every_torn_or_flipped_byte_of_the_last_record_drops_only_that_record() {
    let dir = env::temp_dir().join(format!("xcr_wal_torn_sweep_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let kp1 = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x11; 32]);
    let kp2 = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x22; 32]);
    let records = vec![
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: vec![(kp1.address(), Amount::from_credits(100).unwrap())],
        },
        WalRecord::UpsertAccount {
            address: kp1.address(),
            public_key: kp1.public_key(),
            state: AccountState::new(
                Amount::from_credits(90).unwrap(),
                Amount::from_credits(25).unwrap(),
            ),
        },
        WalRecord::RecordSpentNullifiers {
            nullifiers: (0..3u8)
                .map(|i| domain_hash("TEST.TORN.NF", &[&[i]]))
                .collect(),
        },
        small_settlement(2),
        // The record whose every byte is damaged in turn.
        WalRecord::UpsertAccount {
            address: kp2.address(),
            public_key: kp2.public_key(),
            state: AccountState::new(
                Amount::from_bits(123_456_789),
                Amount::from_credits(7).unwrap(),
            ),
        },
    ];
    let (earlier, last) = records.split_at(records.len() - 1);

    // A ledger that only ever held the earlier records, and one that holds them all.
    let build = |name: &str, recs: &[WalRecord]| {
        let path = dir.join(name);
        let mut ledger = PersistentLedger::open(&path).unwrap();
        for r in recs {
            ledger.append(r.clone()).unwrap();
        }
        let out = (
            fs::read(&path).unwrap(),
            ledger.state_merkle_root(),
            ledger.record_count(),
        );
        drop(ledger);
        out
    };
    let (prefix, prefix_root, prefix_next_seq) = build("prefix.wal", earlier);
    let (full, full_root, full_next_seq) = build("full.wal", &records);
    assert_ne!(
        prefix_root, full_root,
        "the last record must change the state"
    );
    assert_eq!(&full[..prefix.len()], &prefix[..]);
    assert_eq!(full_next_seq, prefix_next_seq + 1);
    let last_frame_len = full.len() - prefix.len();
    let mut encoded = Vec::new();
    last[0]
        .encode_frame_into(prefix_next_seq, &mut encoded)
        .unwrap();
    assert_eq!(encoded.len(), last_frame_len);

    let case_path = dir.join("case.wal");
    let mut cases = 0usize;
    let mut check = |damaged: Vec<u8>, what: &str| {
        fs::write(&case_path, &damaged).unwrap();
        let ledger = PersistentLedger::open(&case_path).unwrap_or_else(|e| {
            panic!("{what}: a damaged last record must not stop the node: {e}")
        });
        let (root, next_seq) = (ledger.state_merkle_root(), ledger.record_count());
        drop(ledger);
        let after = fs::read(&case_path).unwrap();
        if damaged == full {
            assert_eq!(root, full_root, "{what}: unchanged bytes keep the record");
            assert_eq!(next_seq, full_next_seq, "{what}");
            assert_eq!(after, full, "{what}");
        } else {
            assert_eq!(
                root, prefix_root,
                "{what}: only the earlier records survive"
            );
            assert_eq!(next_seq, prefix_next_seq, "{what}");
            assert_eq!(after, prefix, "{what}: the damaged tail is cut off");
        }
        cases += 1;
    };

    for off in prefix.len()..full.len() {
        check(full[..off].to_vec(), &format!("cut at {off}"));
        for bit in 0..8 {
            let mut flipped = full.clone();
            flipped[off] ^= 1 << bit;
            check(flipped, &format!("bit {bit} flipped at {off}"));
        }
        let mut zeroed = full.clone();
        zeroed[off..].fill(0);
        check(zeroed, &format!("zeroed from {off}"));
    }
    assert_eq!(cases, last_frame_len * 10);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_compact_checkpoint_preserves_exact_state_root_and_shrinks_file() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_compact_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");

    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x42; 32]);
    let addr = kp.address();
    let stealth_dest = Address::from_bytes([0xbb; 32]);

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    for ep in 0..40u64 {
        ledger
            .append_nosync(WalRecord::RecordEpochSettlement {
                epoch: EpochId(ep + 1),
                minted_emission: Amount::from_credits(100).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![(addr, Amount::from_credits(100).unwrap())],
            })
            .unwrap();
        let mut st = AccountState::new(
            Amount::from_credits(u128::from(ep + 1) * 100).unwrap(),
            Amount::from_credits(250).unwrap(),
        );
        st.nonce = ep;
        ledger
            .append_nosync(WalRecord::UpsertAccount {
                address: addr,
                public_key: kp.public_key(),
                state: st,
            })
            .unwrap();
    }
    for i in 0..25u64 {
        let tx_id = domain_hash("XCR.TEST.TX", &[&i.to_le_bytes()]);
        let nullifier = if i % 2 == 0 {
            Some(domain_hash("XCR.TEST.NULL", &[&i.to_le_bytes()]))
        } else {
            None
        };
        ledger
            .append_nosync(WalRecord::RecordFastFinality {
                tx_id,
                sender: addr,
                new_nonce: 40 + i + 1,
                new_balance: Amount::from_credits(3_900).unwrap(),
                new_daily_spent: Amount::from_credits(1).unwrap(),
                day_index: 1,
                recipient_stealth: stealth_dest,
                stealth_amount: Amount::from_bits(10_000),
                fee_worker: Amount::from_bits(350),
                fee_burned: Amount::from_bits(150),
                nullifier,
                epoch: xcr_primitives::EpochId(0),
            })
            .unwrap();
    }
    ledger.flush_wal().unwrap();

    let before_bytes = fs::metadata(&wal_path).unwrap().len();
    let before_root = ledger.state_merkle_root();
    let before_supply = ledger.circulating_supply;
    let before_burned = ledger.total_burned;
    let before_tx_count = ledger.finalized_txs.len();

    ledger.compact_checkpoint().unwrap();
    let after_bytes = fs::metadata(&wal_path).unwrap().len();
    assert!(
        after_bytes < before_bytes,
        "expected compacted WAL ({after_bytes} B) < uncompacted WAL ({before_bytes} B)"
    );

    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), before_root);
    assert_eq!(reopened.circulating_supply, before_supply);
    assert_eq!(reopened.total_burned, before_burned);
    assert_eq!(reopened.finalized_txs.len(), before_tx_count);
    assert_eq!(reopened.latest_epoch, EpochId(40));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn closed_htlcs_book_orders_and_group_pledges_prune_with_identical_state_root() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_prune_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("prune.wal");

    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x44; 32]);
    let addr = kp.address();
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        })
        .unwrap();

    // Add 1 settled HTLC (opened first, then settled), 1 closed DEX order, 1 open DEX order, and 1 finalized GroupPledge:
    let h_id = Hash32::from_bytes([0x11; 32]);
    ledger
        .append(WalRecord::UpsertHtlc {
            htlc: StoredHtlc {
                escrow_id: h_id,
                sender: addr,
                recipient: addr,
                amount: Amount::from_credits(5).unwrap(),
                hashlock: Hash32::from_bytes([0x22; 32]),
                expiry_unix: 1_000,
                status: 0,
                revealed_preimage: None,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertHtlc {
            htlc: StoredHtlc {
                escrow_id: h_id,
                sender: addr,
                recipient: addr,
                amount: Amount::from_credits(5).unwrap(),
                hashlock: Hash32::from_bytes([0x22; 32]),
                expiry_unix: 1_000,
                status: 1,
                revealed_preimage: Some([0x33; 32]),
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    let closed_ord = StoredOrder {
        order_id: Hash32::from_bytes([0x44; 32]),
        seq_priority: 1,
        maker: addr,
        asset_id: Hash32::from_bytes([0x55; 32]),
        is_sell_asset: false,
        remaining_units: 0,
        price_bits_per_unit: 10_000,
        escrowed_xcr: Amount::ZERO,
        closed: true,
    };
    let open_ord = StoredOrder {
        order_id: Hash32::from_bytes([0x66; 32]),
        seq_priority: 2,
        maker: addr,
        asset_id: Hash32::from_bytes([0x55; 32]),
        is_sell_asset: false,
        remaining_units: 25,
        price_bits_per_unit: 10_000,
        escrowed_xcr: Amount::from_bits(250_000),
        closed: false,
    };
    ledger
        .append(WalRecord::UpsertOrderBook {
            tx_id: Hash32::from_bytes([0x77; 32]),
            order_updates: vec![closed_ord, open_ord],
            asset_updates: vec![(addr, Hash32::from_bytes([0x55; 32]), 0)],
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    ledger
        .append(WalRecord::UpsertGroupPledge {
            tx_id: Hash32::from_bytes([0x88; 32]),
            group_pledge: StoredGroupPledge {
                group_pledge_id: Hash32::from_bytes([0x99; 32]),
                creator: addr,
                beneficiary: addr,
                title: "Settled Demo".to_owned(),
                goal_amount: Amount::from_credits(10).unwrap(),
                deadline_unix: 1_000,
                status: 1,
                pledges: vec![(addr, Amount::from_credits(10).unwrap())],
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    let root_before = ledger.state_merkle_root();
    // Terminal HTLCs, closed orders, and 0-unit asset balances are pruned immediately on apply by
    // `xcr_state`; the settled GroupPledge stays for 30 days (`CLOSED_CONTRACT_RETENTION_SECS`).
    assert!(ledger.htlcs.is_empty());
    assert_eq!(ledger.book_orders.len(), 1);
    assert_eq!(ledger.open_order_index.len(), 1);
    assert!(ledger.asset_balances.is_empty());
    assert_eq!(ledger.group_pledges.len(), 1);
    assert_eq!(ledger.prune_closed_contracts(5_000, 3_600), 0);
    assert_eq!(ledger.group_pledges.len(), 1);
    assert_eq!(ledger.prune_closed_contracts(1_000 + 31 * 86_400, 3_600), 1);
    assert!(ledger.htlcs.is_empty());
    assert!(ledger.group_pledges.is_empty());
    assert_eq!(ledger.book_orders.len(), 1);
    assert_eq!(ledger.open_order_index.len(), 1);
    assert_eq!(ledger.state_merkle_root(), root_before);

    // WAL Audit M-5: if a closed order is present in `book_orders` + `open_order_index`,
    // `prune_closed_contracts` evicts it from BOTH maps so `open_order_index` never retains stale keys.
    let stale_ord = StoredOrder {
        order_id: Hash32::from_bytes([0x67; 32]),
        seq_priority: 3,
        maker: addr,
        asset_id: Hash32::from_bytes([0x55; 32]),
        is_sell_asset: false,
        remaining_units: 0,
        price_bits_per_unit: 9_000,
        escrowed_xcr: Amount::ZERO,
        closed: true,
    };
    ledger
        .open_order_index
        .insert(LedgerState::order_index_key(&stale_ord), ());
    ledger.book_orders.insert(stale_ord.order_id, stale_ord);
    assert_eq!(ledger.prune_closed_contracts(1_000 + 31 * 86_400, 3_600), 1);
    assert_eq!(ledger.book_orders.len(), 1);
    assert_eq!(ledger.open_order_index.len(), 1);
    assert_eq!(ledger.state_merkle_root(), root_before);

    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_before);
    assert!(reopened.htlcs.is_empty());
    assert!(reopened.group_pledges.is_empty());
    assert_eq!(reopened.book_orders.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

fn full_scan_audit(ledger: &PersistentLedger) -> (u128, SupplyCheckReport, u64, u64) {
    let accounts_u128: u128 = ledger
        .accounts
        .values()
        .map(|p| p.state.balance.bits())
        .sum();
    let stealth_u128: u128 = ledger.stealth_utxos.values().map(|a| a.bits()).sum();
    let htlc_u128: u128 = ledger
        .htlcs
        .values()
        .filter(|h| h.status == 0)
        .map(|h| h.amount.bits())
        .sum();
    let chan_u128: u128 = ledger
        .pay_channels
        .values()
        .filter(|c| !c.closed)
        .map(|c| c.deposit.bits())
        .sum();
    let sv_u128: u128 = ledger
        .script_vaults
        .values()
        .filter(|v| !v.spent)
        .map(|v| v.amount.bits())
        .sum();
    let camp_u128: u128 = ledger
        .group_pledges
        .values()
        .filter(|c| c.status == 0)
        .flat_map(|c| c.pledges.iter().map(|(_, a)| a.bits()))
        .sum();
    let dex_u128: u128 = ledger
        .book_orders
        .values()
        .filter(|o| !o.closed)
        .map(|o| o.escrowed_xcr.bits())
        .sum();
    let amm_u128: u128 = ledger
        .liquidity_pools
        .values()
        .map(|p| p.reserve_xcr.bits())
        .sum();
    let held_payment_u128: u128 = ledger
        .held_payments
        .values()
        .filter(|c| !c.closed)
        .map(|c| c.amount.bits())
        .sum();
    let drop_u128: u128 = ledger
        .drops
        .values()
        .filter(|rp| rp.remaining_claims > 0)
        .map(|rp| rp.each_amount.bits() * (rp.remaining_claims as u128))
        .sum();

    let vault_u128: u128 = ledger.vaults.values().map(vault_locked_bits).sum();
    let pq_u128: u128 = ledger.pq_pool_balance.bits();
    let allow_u128: u128 = ledger
        .offline_allowances
        .values()
        .map(|a| a.locked().bits())
        .sum();
    let cs_u128: u128 = ledger
        .cancellable_sends
        .values()
        .filter(|s| s.is_pending())
        .map(|s| s.amount.bits())
        .sum();
    let mandate_u128: u128 = ledger
        .recurring_mandates
        .values()
        .map(|m| m.locked().bits())
        .sum();

    let locked_u128 = vault_u128
        + pq_u128
        + allow_u128
        + cs_u128
        + mandate_u128
        + htlc_u128
        + chan_u128
        + sv_u128
        + camp_u128
        + dex_u128
        + amm_u128
        + held_payment_u128
        + drop_u128;
    let archived_u128: u128 = ledger
        .archived_stubs
        .values()
        .map(|s| s.archived_bits)
        .sum();
    let total = accounts_u128 + stealth_u128 + locked_u128 + archived_u128 + ledger.dust_swept_bits;
    let report = SupplyCheckReport {
        accounts_total: Amount::from_bits(accounts_u128),
        stealth_utxos_total: Amount::from_bits(stealth_u128),
        locked_contracts_total: Amount::from_bits(locked_u128),
        archived_accounts_total: Amount::from_bits(archived_u128),
        circulating_supply: ledger.circulating_supply,
        total_burned: ledger.total_burned,
        delta_conservation_verified: total <= ledger.circulating_supply.bits(),
    };
    let open_sv = ledger.script_vaults.values().filter(|v| !v.spent).count() as u64;
    let max_seq = ledger
        .book_orders
        .values()
        .map(|o| o.seq_priority)
        .max()
        .unwrap_or(0)
        .max(ledger.max_order_seq);
    (total, report, open_sv, max_seq)
}

fn assert_incremental_matches_full_scan(ledger: &PersistentLedger) {
    let (exp_total, exp_report, exp_sv, exp_seq) = full_scan_audit(ledger);
    assert_eq!(ledger.total_live_accounted_bits(), exp_total);
    assert_eq!(ledger.supply_check_report(), exp_report);
    assert_eq!(ledger.open_script_vaults_count(), exp_sv);
    assert_eq!(ledger.max_order_seq, exp_seq);
    assert_eq!(
        ledger.state_merkle_root(),
        ledger.compute_state_merkle_root()
    );
}

#[test]
fn incremental_o1_totals_and_cached_root_match_full_scans_across_mutations() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_incremental_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("inc.wal");

    let kp_a = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x61; 32]);
    let kp_b = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x62; 32]);
    let addr_a = kp_a.address();
    let addr_b = kp_b.address();
    let stealth_addr = Address::from_bytes([0xcc; 32]);

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    assert_incremental_matches_full_scan(&ledger);

    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(200).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: vec![(addr_a, Amount::from_credits(200).unwrap())],
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: addr_a,
            public_key: kp_a.public_key(),
            state: AccountState::new(
                Amount::from_credits(150).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: addr_b,
            public_key: kp_b.public_key(),
            state: AccountState::new(
                Amount::from_credits(50).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        })
        .unwrap();
    assert_incremental_matches_full_scan(&ledger);

    // Fast finality + second stealth UTXO to same address (exercises `.entry(addr)` occupied path) + claim:
    for i in 1..=2u64 {
        ledger
            .append_nosync(WalRecord::RecordFastFinality {
                tx_id: Hash32::from_bytes([i as u8; 32]),
                sender: addr_a,
                new_nonce: i,
                new_balance: Amount::from_credits(u128::from(150 - i * 5)).unwrap(),
                new_daily_spent: Amount::from_credits(u128::from(i * 5)).unwrap(),
                day_index: 1,
                recipient_stealth: stealth_addr,
                stealth_amount: Amount::from_bits(4_999_500),
                fee_worker: Amount::from_bits(350),
                fee_burned: Amount::from_bits(150),
                nullifier: None,
                epoch: xcr_primitives::EpochId(0),
            })
            .unwrap();
        assert_incremental_matches_full_scan(&ledger);
    }
    ledger
        .append_nosync(WalRecord::ClaimStealthUtxo {
            tx_id: Hash32::from_bytes([0x03; 32]),
            one_time_address: stealth_addr,
            claimant_account: addr_b,
            new_account_balance: Amount::from_bits(50_000_000 + 9_998_500),
            fee_burned: Amount::from_bits(500),
            claim_nullifier: Hash32::from_bytes([0x04; 32]),
        })
        .unwrap();
    assert_incremental_matches_full_scan(&ledger);

    // ScriptVault open -> spend, HTLC open -> claim, PayChan open -> close, DEX orders, AMM, HeldPayment, drop:
    let sv_id = Hash32::from_bytes([0x10; 32]);
    ledger
        .append_nosync(WalRecord::UpsertScriptVault {
            vault: StoredScriptVault {
                vault_id: sv_id,
                depositor: addr_a,
                script_hash: Hash32::from_bytes([0x11; 32]),
                amount: Amount::from_credits(10).unwrap(),
                spent: false,
            },
            account_updates: vec![(addr_a, Amount::from_credits(130).unwrap())],
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(ledger.open_script_vaults_count(), 1);
    assert_incremental_matches_full_scan(&ledger);

    ledger
        .append_nosync(WalRecord::UpsertOrderBook {
            tx_id: Hash32::from_bytes([0x12; 32]),
            order_updates: vec![
                StoredOrder {
                    order_id: Hash32::from_bytes([0x13; 32]),
                    seq_priority: 7,
                    maker: addr_a,
                    asset_id: Hash32::from_bytes([0x14; 32]),
                    is_sell_asset: false,
                    remaining_units: 10,
                    price_bits_per_unit: 5_000,
                    escrowed_xcr: Amount::from_bits(50_000),
                    closed: false,
                },
                StoredOrder {
                    order_id: Hash32::from_bytes([0x15; 32]),
                    seq_priority: 12,
                    maker: addr_a,
                    asset_id: Hash32::from_bytes([0x14; 32]),
                    is_sell_asset: false,
                    remaining_units: 0,
                    price_bits_per_unit: 5_000,
                    escrowed_xcr: Amount::ZERO,
                    closed: true,
                },
            ],
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(ledger.max_order_seq, 12);
    assert_incremental_matches_full_scan(&ledger);

    ledger
        .append_nosync(WalRecord::UpsertLiquidityPool {
            tx_id: Hash32::from_bytes([0x16; 32]),
            pool: Some(StoredLiquidityPool::constant_product(
                Hash32::from_bytes([0x14; 32]),
                Amount::from_credits(4).unwrap(),
                100,
                200,
            )),
            lp_updates: Vec::new(),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    ledger
        .append_nosync(WalRecord::UpsertHeldFundsOrBurn {
            tx_id: Hash32::from_bytes([0x18; 32]),
            held_payment: Some(StoredHeldPayment {
                claim_id: Hash32::from_bytes([0x19; 32]),
                sender: addr_a,
                recipient: addr_b,
                amount: Amount::from_credits(2).unwrap(),
                expiry_unix: 9_999,
                closed: false,
            }),
            drop_entry: Some(StoredDrop {
                drop_id: Hash32::from_bytes([0x1a; 32]),
                creator: addr_a,
                each_amount: Amount::from_credits(1).unwrap(),
                remaining_claims: 3,
                claim_key_root: Hash32::from_bytes([0x1b; 32]),
                expiry_unix: 9_999,
                claimants: Vec::new(),
            }),
            auto_onboard_account: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            total_burned_delta: Amount::ZERO,
        })
        .unwrap();
    ledger.flush_wal().unwrap();
    assert_incremental_matches_full_scan(&ledger);

    // Spend ScriptVault, archive Account B, prune closed DEX order, compact & reopen:
    ledger
        .append(WalRecord::UpsertScriptVault {
            vault: StoredScriptVault {
                vault_id: sv_id,
                depositor: addr_a,
                script_hash: Hash32::from_bytes([0x11; 32]),
                amount: Amount::from_credits(10).unwrap(),
                spent: true,
            },
            account_updates: vec![(addr_a, Amount::from_credits(140).unwrap())],
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(ledger.open_script_vaults_count(), 0);
    assert_incremental_matches_full_scan(&ledger);

    // Archiving moves Account B's balance from the hot total to the archived one: the sum
    // the supply check sees doesn't change.
    let before_archive = ledger.total_live_accounted_bits();
    let batch = ledger
        .archive_accounts(&[addr_b], EpochId(1), false)
        .unwrap()
        .unwrap();
    assert!(!ledger.accounts.contains_key(&addr_b));
    assert!(batch.tree.prove(&addr_b).is_some());
    assert_eq!(ledger.total_live_accounted_bits(), before_archive);
    assert_incremental_matches_full_scan(&ledger);

    let _ = ledger.prune_closed_contracts(5_000, 3_600);
    assert_eq!(ledger.max_order_seq, 12);
    assert_incremental_matches_full_scan(&ledger);

    // Verify direct `pub` field mutation never returns a stale cached `state_merkle_root()`:
    let r1 = ledger.state_merkle_root();
    ledger.latest_epoch = EpochId(99);
    let r2 = ledger.state_merkle_root();
    assert_ne!(r1, r2);
    assert_eq!(r2, ledger.compute_state_merkle_root());
    ledger.latest_epoch = EpochId(1);
    assert_eq!(ledger.state_merkle_root(), r1);

    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), r1);
    assert_incremental_matches_full_scan(&reopened);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vault_state_balance_and_pending_withdrawals_commit_to_state_root_and_supply_check() {
    let dir = env::temp_dir().join(format!("xcr_wal_vault_tree_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("vault.wal");

    let owner = Address::from_bytes([0x51; 32]);
    let dest = Address::from_bytes([0x52; 32]);
    let guardian_root = Hash32::from_bytes([0x77; 32]);

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    let root_empty = ledger.state_merkle_root();

    ledger
        .append(WalRecord::UpsertVault {
            owner,
            timelock_ms: 86_400_000,
            balance: Amount::from_credits(500).unwrap(),
            guardian_threshold: 2,
            pq_guardian_root: guardian_root,
        })
        .unwrap();

    let root_vault_500 = ledger.state_merkle_root();
    assert_ne!(root_vault_500, root_empty);
    assert_eq!(
        ledger.supply_check_report().locked_contracts_total,
        Amount::from_credits(500).unwrap()
    );
    assert_incremental_matches_full_scan(&ledger);

    // Updating Vault balance updates both `state_merkle_root()` and `SupplyCheckReport`:
    ledger
        .append(WalRecord::UpsertVault {
            owner,
            timelock_ms: 86_400_000,
            balance: Amount::from_credits(350).unwrap(),
            guardian_threshold: 2,
            pq_guardian_root: guardian_root,
        })
        .unwrap();
    let root_vault_350 = ledger.state_merkle_root();
    assert_ne!(root_vault_350, root_vault_500);
    assert_eq!(
        ledger.supply_check_report().locked_contracts_total,
        Amount::from_credits(350).unwrap()
    );

    // Replay from WAL and after `compact_checkpoint()`:
    drop(ledger);
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_vault_350);
    assert_eq!(
        reopened.supply_check_report().locked_contracts_total,
        Amount::from_credits(350).unwrap()
    );
    reopened.compact_checkpoint().unwrap();
    assert_eq!(reopened.state_merkle_root(), root_vault_350);

    // Queuing a pending time-locked withdrawal keeps total locked XCR conserved (`200 + 150 = 350`)
    // while changing `state_merkle_root()` to commit to the pending withdrawal!
    let mut vault_with_pending = reopened.vaults.get(&owner).unwrap().clone();
    vault_with_pending
        .queue_withdrawal(dest, Amount::from_credits(150).unwrap(), 1_000)
        .unwrap();
    assert_eq!(
        vault_with_pending.balance,
        Amount::from_credits(200).unwrap()
    );
    reopened
        .append(WalRecord::UpsertVaultState {
            tx_id: Some(Hash32::from_bytes([0x88; 32])),
            owner,
            vault: vault_with_pending.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_with_pending = reopened.state_merkle_root();
    assert_ne!(root_with_pending, root_vault_350);
    assert_eq!(
        reopened.supply_check_report().locked_contracts_total,
        Amount::from_credits(350).unwrap()
    );
    assert_incremental_matches_full_scan(&reopened);

    // Full recomputation, WAL replay, and `compact_checkpoint()` preserve pending withdrawals:
    reopened.recompute_state_tree();
    assert_eq!(reopened.state_merkle_root(), root_with_pending);
    reopened.compact_checkpoint().unwrap();
    drop(reopened);

    let after_compact = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(after_compact.state_merkle_root(), root_with_pending);
    assert_eq!(after_compact.vaults.get(&owner), Some(&vault_with_pending));
    assert_eq!(
        after_compact.supply_check_report().locked_contracts_total,
        Amount::from_credits(350).unwrap()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compact_checkpoint_preserves_exact_finalized_txs_with_3000_extra_nullifiers() {
    let dir = env::temp_dir().join(format!("xcr_wal_compact_3000nf_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("compact_nf.wal");

    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x73; 32]);
    let addr = kp.address();

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(7),
            minted_emission: Amount::from_credits(500).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(500).unwrap(),
                Amount::from_credits(200).unwrap(),
            ),
        })
        .unwrap();

    // Record 5 real fast-finality transactions + 1 anchored contract (`UpsertHandle`):
    for i in 0..5u64 {
        let tx_id = domain_hash("XCR.TEST.REAL_TX", &[&i.to_le_bytes()]);
        let nf = domain_hash("XCR.TEST.TX_NF", &[&i.to_le_bytes()]);
        ledger
            .append_nosync(WalRecord::RecordFastFinality {
                tx_id,
                sender: addr,
                new_nonce: i + 1,
                new_balance: Amount::from_credits(u128::from(500 - (i + 1) * 2)).unwrap(),
                new_daily_spent: Amount::from_credits(u128::from((i + 1) * 2)).unwrap(),
                day_index: 1,
                recipient_stealth: Address::from_bytes([(i as u8) + 1; 32]),
                stealth_amount: Amount::from_credits(2).unwrap(),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: Some(nf),
                epoch: xcr_primitives::EpochId(0),
            })
            .unwrap();
    }
    let handle_tx = domain_hash("XCR.TEST.HANDLE_TX", &[b"alice"]);
    ledger
        .append_nosync(WalRecord::UpsertHandle {
            tx_id: handle_tx,
            handle: StoredOnchainHandle {
                name: "alice".to_owned(),
                owner: addr,
                owner_pubkey: kp.public_key(),
                stealth_uri: "address/private:demo".to_owned(),
                owner_since_epoch: 7,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    // Append 3,000 extra spent nullifiers across multiple `MAX_NULLIFIERS_PER_RECORD` chunks
    // (with low byte `0x00..` so some sort BEFORE every real `tx_id` in `BTreeSet`!):
    let extra_nullifiers: Vec<Hash32> = (0..3_000u32)
        .map(|i| {
            let mut h = domain_hash("XCR.TEST.EXTRA_NF", &[&i.to_le_bytes()]);
            if i == 0 {
                h.0[0] = 0x00;
                h.0[1] = 0x00;
            }
            h
        })
        .collect();
    for chunk in extra_nullifiers.chunks(MAX_NULLIFIERS_PER_RECORD) {
        ledger
            .append_nosync(WalRecord::RecordSpentNullifiers {
                nullifiers: chunk.to_vec(),
            })
            .unwrap();
    }
    ledger.flush_wal().unwrap();

    assert_eq!(ledger.finalized_txs.len(), 5);
    assert!(ledger.is_tx_finalized(&handle_tx));
    assert_eq!(ledger.spent_nullifiers.len(), 3_006);

    let before_txs = ledger.finalized_txs.clone();
    let before_nullifiers = ledger.spent_nullifiers.clone();
    let before_root = ledger.state_merkle_root();

    ledger.compact_checkpoint().unwrap();

    // In-memory state immediately after compaction:
    assert_eq!(ledger.finalized_txs, before_txs);
    assert_eq!(ledger.spent_nullifiers, before_nullifiers);
    assert_eq!(ledger.state_merkle_root(), before_root);

    // Reopened state replayed from the compacted WAL:
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.finalized_txs, before_txs);
    assert_eq!(reopened.spent_nullifiers, before_nullifiers);
    assert_eq!(reopened.state_merkle_root(), before_root);

    let _ = fs::remove_dir_all(&dir);
}

fn account_record(seed: u8, credits: u64) -> (Address, WalRecord) {
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [seed; 32]);
    (
        kp.address(),
        WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: AccountState::new(Amount::from_credits(u128::from(credits)).unwrap(), NO_LIMIT),
        },
    )
}

#[test]
fn a_copied_frame_is_cut_and_a_skipped_sequence_stops_the_open() {
    let dir = env::temp_dir().join(format!("xcr_wal_seq_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let (next_seq, root) = write_small_wal(&wal);
    let before = fs::read(&wal).unwrap();

    // A second copy of an earlier sequence, with a matching check value.
    append_raw(&wal, &raw_wal_frame(next_seq - 1, 1, b"again"));
    let opened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(opened.state_merkle_root(), root);
    assert_eq!(opened.record_count(), next_seq);
    drop(opened);
    assert_eq!(fs::read(&wal).unwrap(), before, "the copied frame was kept");

    // A frame that skips one sequence number, with another intact frame after it:
    // damage in the middle, not a torn tail, so the file is left untouched.
    append_raw(&wal, &raw_wal_frame(next_seq + 1, 1, b"gap"));
    append_raw(&wal, &raw_wal_frame(next_seq + 2, 1, b"after"));
    let damaged = fs::read(&wal).unwrap();
    let err = PersistentLedger::open(&wal).err().expect("open must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
    assert_eq!(fs::read(&wal).unwrap(), damaged);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_torn_group_is_rewritten_whole_from_its_pending_file() {
    let dir = env::temp_dir().join(format!("xcr_wal_group_pending_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let (kept, kept_record) = account_record(0xa1, 5);
    ledger.append(kept_record).unwrap();
    let len_before = fs::metadata(&wal).unwrap().len();
    let next = ledger.record_count();
    drop(ledger);

    let (b, record_b) = account_record(0xa2, 6);
    let (c, record_c) = account_record(0xa3, 7);
    let mut frames = Vec::new();
    record_b.encode_frame_into(next, &mut frames).unwrap();
    record_c.encode_frame_into(next + 1, &mut frames).unwrap();
    let mut pending = len_before.to_le_bytes().to_vec();
    pending.extend_from_slice(&frames);
    fs::write(crate::ledger::group_pending_path(&wal), &pending).unwrap();
    let mut first = Vec::new();
    record_b.encode_frame_into(next, &mut first).unwrap();
    append_raw(&wal, &first);

    let opened = PersistentLedger::open(&wal).unwrap();
    assert!(opened.accounts.contains_key(&kept));
    assert!(opened.accounts.contains_key(&b) && opened.accounts.contains_key(&c));
    assert!(!crate::ledger::group_pending_path(&wal).exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_group_reaches_the_wal_all_at_once_when_it_is_committed() {
    let dir = env::temp_dir().join(format!("xcr_wal_group_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let (a, record_a) = account_record(0x91, 10);
    let (b, record_b) = account_record(0x92, 20);
    let (c, record_c) = account_record(0x93, 30);

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(record_a).unwrap();
    ledger.begin_group();
    ledger.append(record_b.clone()).unwrap();
    ledger.append_batch(vec![record_c.clone()]).unwrap();
    // The records count in memory at once...
    assert!(ledger.accounts.contains_key(&b) && ledger.accounts.contains_key(&c));
    // ...a second writer cannot open the locked WAL (`13 H-02`), and a read-only follower sees
    // none of the uncommitted group records on disk.
    let lock_err = PersistentLedger::open(&wal)
        .err()
        .expect("second writer must be refused by exclusive WAL lock");
    assert_eq!(lock_err.kind(), io::ErrorKind::WouldBlock, "{lock_err}");
    let mut follower = crate::WalFollower::new(&wal);
    follower.poll(|_, _, _| Ok(())).unwrap();
    let on_disk = follower.state();
    assert!(on_disk.accounts.contains_key(&a));
    assert!(!on_disk.accounts.contains_key(&b) && !on_disk.accounts.contains_key(&c));

    ledger.commit_group().unwrap();
    assert!(
        !crate::ledger::group_pending_path(&wal).exists(),
        "a committed group left its pending file"
    );
    let root = ledger.state_merkle_root();
    // Records appended after the group follow it in the WAL as usual.
    let (d, record_d) = account_record(0x94, 40);
    ledger.append_nosync(record_d).unwrap();
    ledger.flush_wal().unwrap();
    let after = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert!(reopened.accounts.contains_key(&b) && reopened.accounts.contains_key(&c));
    assert!(reopened.accounts.contains_key(&d));
    assert_ne!(root, after);
    assert_eq!(reopened.state_merkle_root(), after);
    let _ = fs::remove_dir_all(&dir);
}

/// C-3: `group_pending_path` must not duplicate directory components on relative `--data-dir`
/// paths; `begin_group()`, `commit_group()`, and `recover_pending_group()` must all succeed.
#[test]
fn relative_wal_path_group_commit_and_pending_recovery_succeed() {
    struct CleanupDir(std::path::PathBuf);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let rel_dir = std::path::PathBuf::from(format!("./rel-test-wal-{}", std::process::id()));
    let _ = fs::remove_dir_all(&rel_dir);
    let _cleanup = CleanupDir(rel_dir.clone());
    let wal = rel_dir.join("credit.wal");

    let pending_path = crate::ledger::group_pending_path(&wal);
    assert_eq!(
        pending_path,
        rel_dir.join("credit.wal.pending"),
        "group_pending_path must not duplicate relative directory components"
    );

    let (a, record_a) = account_record(0xC1, 10);
    let (b, record_b) = account_record(0xC2, 20);
    let (c, record_c) = account_record(0xC3, 30);
    let (d, record_d) = account_record(0xC4, 40);

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append_nosync(record_a).unwrap();
    ledger.begin_group();
    ledger.append(record_b).unwrap();
    ledger.commit_group().unwrap();
    assert!(!pending_path.exists());
    let len_before = fs::metadata(&wal).unwrap().len();
    let next = ledger.record_count();
    drop(ledger);

    // Simulate a torn group write leaving a `.pending` sidecar next to the relative WAL path.
    let mut frames = Vec::new();
    record_c.encode_frame_into(next, &mut frames).unwrap();
    record_d.encode_frame_into(next + 1, &mut frames).unwrap();
    let mut pending = len_before.to_le_bytes().to_vec();
    pending.extend_from_slice(&frames);
    fs::write(&pending_path, &pending).unwrap();
    let mut first = Vec::new();
    record_c.encode_frame_into(next, &mut first).unwrap();
    append_raw(&wal, &first);

    let recovered = PersistentLedger::open(&wal).unwrap();
    assert!(recovered.accounts.contains_key(&a));
    assert!(recovered.accounts.contains_key(&b));
    assert!(recovered.accounts.contains_key(&c));
    assert!(recovered.accounts.contains_key(&d));
    assert!(!pending_path.exists());
}

#[test]
fn checking_an_operation_changes_nothing_and_stops_it_at_its_first_write() {
    let dir = env::temp_dir().join(format!("xcr_wal_check_only_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let (a, record_a) = account_record(0xA1, 10);
    let (b, record_b) = account_record(0xA2, 20);
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(record_a).unwrap();
    let root = ledger.state_merkle_root();

    // An operation that only reads is not stopped.
    let (found, stopped) = ledger.preflight(|l| l.accounts.contains_key(&a));
    assert!(found && !stopped);

    // One that writes is stopped at the write, and the ledger is as it was.
    let mut reached_the_end = false;
    let (outcome, stopped) = ledger.preflight(|l| -> io::Result<()> {
        l.append_nosync(record_b.clone())?;
        reached_the_end = true;
        Ok(())
    });
    assert!(stopped && !reached_the_end);
    assert!(is_preflight_stop(&outcome.unwrap_err()));
    assert!(!is_preflight_stop(&io::Error::other("disk full")));
    assert!(!ledger.accounts.contains_key(&b));
    assert_eq!(ledger.state_merkle_root(), root);

    // Afterwards the ledger takes records again.
    ledger.append(record_b).unwrap();
    drop(ledger);
    assert!(
        PersistentLedger::open(&wal)
            .unwrap()
            .accounts
            .contains_key(&b)
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A daily limit no test here reaches: these tests are not about limits.
const NO_LIMIT: Amount = Amount::from_bits(u128::MAX);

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

#[test]
fn a_check_reports_the_accounts_an_operation_would_spend_from() {
    let dir = env::temp_dir().join(format!("xcr_wal_watch_spenders_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let (a, record_a) = account_record(0xB1, 10);
    let (b, record_b) = account_record(0xB2, 20);
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    ledger.append(record_a).unwrap();
    ledger.append(record_b).unwrap();
    let root = ledger.state_merkle_root();

    // A moves 4 credits to B: A is spent from, B is not.
    ledger.track_debited_accounts();
    let (outcome, stopped) =
        ledger.preflight(|l| l.append_nosync(set_balances(1, &[(a, 6), (b, 24)])));
    assert!(stopped && is_preflight_stop(&outcome.unwrap_err()));
    assert_eq!(ledger.end_spend_guard(), BTreeSet::from([a]));
    assert_eq!(ledger.state_merkle_root(), root);

    // A record that only pays in spends from nobody. Nor does one that leaves a balance alone.
    ledger.track_debited_accounts();
    let _ = ledger.preflight(|l| l.append_nosync(set_balances(2, &[(a, 10), (b, 21)])));
    assert!(ledger.end_spend_guard().is_empty());

    // Changing how an existing Account may spend counts as spending from it; creating an Account
    // does not.
    let (c, record_c) = account_record(0xB3, 5);
    let (_, mut relimited) = account_record(0xB1, 10);
    if let WalRecord::UpsertAccount { state, .. } = &mut relimited {
        state.nonce += 1;
    }
    ledger.track_debited_accounts();
    let _ = ledger.preflight(|l| l.append_nosync(relimited));
    let _ = ledger.preflight(|l| l.append_nosync(record_c));
    assert_eq!(ledger.end_spend_guard(), BTreeSet::from([a]));
    assert!(!ledger.accounts.contains_key(&c));
    // With no guard set, nothing is noted and nothing is refused.
    assert!(ledger.end_spend_guard().is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_record_that_spends_from_an_account_not_set_aside_is_refused_whole() {
    let dir = env::temp_dir().join(format!("xcr_wal_allow_spenders_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let (a, record_a) = account_record(0xC1, 10);
    let (b, record_b) = account_record(0xC2, 20);
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(record_a).unwrap();
    ledger.append(record_b).unwrap();
    let root = ledger.state_merkle_root();
    let records = ledger.record_count();

    // Only A is set aside. A record that takes from B is refused, and none of it is applied:
    // not even the part that pays A.
    ledger.restrict_debited_accounts(BTreeSet::from([a]));
    let refused = ledger
        .append_nosync(set_balances(1, &[(a, 15), (b, 15)]))
        .unwrap_err();
    assert_eq!(undeclared_debit(&refused), Some(b));
    assert_eq!(undeclared_debit(&io::Error::other("disk full")), None);
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.record_count(), records);

    // Taking from A and paying B is allowed, and so is paying an Account that is not set aside.
    ledger.append(set_balances(2, &[(a, 4), (b, 26)])).unwrap();
    ledger.append(set_balances(3, &[(b, 27)])).unwrap();
    let after = ledger.state_merkle_root();
    assert_ne!(after, root);
    assert_eq!(ledger.end_spend_guard(), BTreeSet::from([a, b]));

    // Once the guard is lifted any Account may be spent from again, and a restart replays
    // exactly the records that were accepted.
    ledger.append(set_balances(4, &[(b, 1)])).unwrap();
    let last = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), last);
    assert_eq!(
        reopened.accounts[&a].state.balance,
        Amount::from_credits(4).unwrap()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_record_that_pays_an_account_the_ledger_does_not_hold_is_refused_whole() {
    let dir = env::temp_dir().join(format!("xcr_wal_unknown_pocket_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let (a, record_a) = account_record(0xD1, 10);
    let (missing, record_missing) = account_record(0xD2, 0);
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(record_a).unwrap();
    let root = ledger.state_merkle_root();
    let records = ledger.record_count();

    // Taking 5 from A to pay an address with no Account would lose the 5: it is refused, by
    // every way of appending, and nothing of it is applied.
    let lossy = || set_balances(1, &[(a, 5), (missing, 5)]);
    let refused = ledger.append(lossy()).unwrap_err();
    assert_eq!(unknown_account(&refused), Some(missing));
    assert_eq!(unknown_account(&io::Error::other("disk full")), None);
    assert!(unknown_account(&ledger.append_nosync(lossy()).unwrap_err()).is_some());
    assert!(unknown_account(&ledger.append_batch(vec![lossy()]).unwrap_err()).is_some());
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.record_count(), records);

    // A batch may open the Account first and pay it afterwards.
    ledger.append_batch(vec![record_missing, lossy()]).unwrap();
    assert_eq!(
        ledger.accounts[&missing].state.balance,
        Amount::from_credits(5).unwrap()
    );
    let last = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), last);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn what_a_partial_stealth_claim_leaves_survives_a_restart() {
    let dir = env::temp_dir().join(format!("xcr_wal_stealth_rest_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let output = Address::from_bytes([0x5A; 32]);
    let left = Amount::from_credits(3).unwrap();
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let empty_root = ledger.state_merkle_root();
    ledger
        .append(WalRecord::KeepStealthRemainder {
            one_time_address: output,
            amount: left,
        })
        .unwrap();
    assert_eq!(ledger.stealth_utxos.get(&output), Some(&left));
    let root = ledger.state_merkle_root();
    assert_ne!(root, empty_root);
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.stealth_utxos.get(&output), Some(&left));
    assert_eq!(reopened.state_merkle_root(), root);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ledger_state_merkle_root_is_order_independent_across_record_permutations() {
    let dir = env::temp_dir().join(format!("xcr_wal_order_indep_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let kp1 = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x81; 32]);
    let kp2 = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x82; 32]);
    let kp3 = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x83; 32]);

    let records = vec![
        WalRecord::UpsertAccount {
            address: kp1.address(),
            public_key: kp1.public_key(),
            state: AccountState::new(Amount::from_credits(10).unwrap(), NO_LIMIT),
        },
        WalRecord::UpsertAccount {
            address: kp2.address(),
            public_key: kp2.public_key(),
            state: AccountState::new(Amount::from_credits(20).unwrap(), NO_LIMIT),
        },
        WalRecord::UpsertAccount {
            address: kp3.address(),
            public_key: kp3.public_key(),
            state: AccountState::new(Amount::from_credits(30).unwrap(), NO_LIMIT),
        },
        WalRecord::UpsertVault {
            owner: kp1.address(),
            timelock_ms: 60_000,
            balance: Amount::from_credits(100).unwrap(),
            guardian_threshold: 1,
            pq_guardian_root: Hash32::from_bytes([0xAA; 32]),
        },
        WalRecord::UpsertLegacyState {
            owner: kp2.address(),
            state: StoredLegacyState::new(None, 42),
        },
        WalRecord::RecordSpentNullifiers {
            nullifiers: vec![
                Hash32::from_bytes([0x11; 32]),
                Hash32::from_bytes([0x22; 32]),
            ],
        },
    ];

    let mut l_fwd = PersistentLedger::open(dir.join("fwd.wal")).unwrap();
    for rec in &records {
        l_fwd.append_nosync(rec.clone()).unwrap();
    }

    let mut l_rev = PersistentLedger::open(dir.join("rev.wal")).unwrap();
    for rec in records.iter().rev() {
        l_rev.append_nosync(rec.clone()).unwrap();
    }

    assert_eq!(l_fwd.state_merkle_root(), l_rev.state_merkle_root());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_large_orders_and_account_updates_replay_and_preserve_state_root() {
    let dir = env::temp_dir().join(format!("xcr_wal_str01_large_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("large_updates.wal");

    let accounts: Vec<(Address, PublicKey)> = (0..320u32)
        .map(|i| {
            let pk = PublicKey {
                scheme: SignatureScheme::AccountSchnorr25519,
                merkle_root: domain_hash("XCR.TEST.STR01.PK", &[&i.to_le_bytes()]),
            };
            (pk.to_address(), pk)
        })
        .collect();

    let asset_id = domain_hash("XCR.TEST.STR01.ASSET", &[b"DEMO"]);
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();

    ledger
        .append_nosync(WalRecord::RecordEpochSettlement {
            epoch: EpochId(12),
            minted_emission: Amount::from_credits(1_000_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();

    for &(addr, pk) in &accounts {
        ledger
            .append_nosync(WalRecord::UpsertAccount {
                address: addr,
                public_key: pk,
                state: AccountState::new(
                    Amount::from_credits(1_000).unwrap(),
                    Amount::from_credits(500).unwrap(),
                ),
            })
            .unwrap();
    }

    // Verify 1-byte backward-compatible count for `< 0xFF` (`120` orders) vs 5-byte `0xFF`
    // escape for `>= 0xFF` (`310` account updates), plus exact `payload_size_hint()` match.
    let orders_120: Vec<StoredOrder> = (0..120u64)
        .map(|i| StoredOrder {
            order_id: domain_hash("XCR.TEST.STR01.ORD_A", &[&i.to_le_bytes()]),
            seq_priority: i + 1,
            maker: accounts[i as usize].0,
            asset_id,
            is_sell_asset: i % 2 == 0,
            remaining_units: 50 + i,
            price_bits_per_unit: 1_000 + u128::from(i) * 10,
            escrowed_xcr: if i % 2 == 0 {
                Amount::ZERO
            } else {
                Amount::from_bits(50_000 + u128::from(i) * 100)
            },
            closed: false,
        })
        .collect();

    let asset_updates_150: Vec<(Address, Hash32, u64)> = (0..150usize)
        .map(|i| (accounts[i].0, asset_id, 10_000 + i as u64))
        .collect();

    let account_updates_310: Vec<(Address, Amount)> = (0..310usize)
        .map(|i| {
            (
                accounts[i].0,
                Amount::from_bits(900 * xcr_primitives::BITS_PER_CREDIT + (i as u128) * 1_000),
            )
        })
        .collect();

    let order_rec = WalRecord::UpsertOrderBook {
        tx_id: domain_hash("XCR.TEST.STR01.TX", &[&1u64.to_le_bytes()]),
        order_updates: orders_120,
        asset_updates: asset_updates_150,
        account_updates: account_updates_310.clone(),
        fee_burned: Amount::from_bits(250),
    };
    let mut raw_payload = Vec::new();
    let tag = order_rec.encode_payload_into(&mut raw_payload);
    assert_eq!(raw_payload.len(), order_rec.payload_size_hint());
    // Byte 32 is the 1-byte order count (`120 < 0xFF`), preserving legacy WAL wire format:
    assert_eq!(raw_payload[32], 120u8);
    assert_eq!(
        WalRecord::decode(tag, &raw_payload),
        Some(order_rec.clone())
    );

    // Non-canonical `0xFF` escape (`0xFF` followed by `< 255`) must be rejected:
    let mut non_canonical = Vec::new();
    non_canonical.push(0xFF);
    non_canonical.extend_from_slice(&42u32.to_le_bytes());
    let mut pos = 0usize;
    assert!(decode_var_count(&non_canonical, &mut pos, 40, MAX_WAL_COLLECTION_ITEMS).is_none());

    ledger.append_nosync(order_rec).unwrap();

    // Also test `>= 255` orders (`260` orders) + `260` LP share updates + `305` pledge refunds:
    let orders_260: Vec<StoredOrder> = (0..260u64)
        .map(|i| StoredOrder {
            order_id: domain_hash("XCR.TEST.STR01.ORD_B", &[&i.to_le_bytes()]),
            seq_priority: 200 + i,
            maker: accounts[i as usize].0,
            asset_id,
            is_sell_asset: true,
            remaining_units: 10 + i,
            price_bits_per_unit: 2_000 + u128::from(i),
            escrowed_xcr: Amount::ZERO,
            closed: false,
        })
        .collect();
    let lp_updates_260: Vec<(Address, Hash32, u128)> = (0..260usize)
        .map(|i| (accounts[i].0, asset_id, 500 + i as u128))
        .collect();
    let lp_rec = WalRecord::UpsertLiquidityPool {
        tx_id: domain_hash("XCR.TEST.STR01.TX", &[&2u64.to_le_bytes()]),
        pool: Some(StoredLiquidityPool::constant_product(
            asset_id,
            Amount::from_credits(500).unwrap(),
            25_000,
            100_000,
        )),
        lp_updates: lp_updates_260,
        order_updates: orders_260,
        asset_updates: Vec::new(),
        account_updates: account_updates_310,
        fee_burned: Amount::from_bits(100),
    };
    let mut lp_payload = Vec::new();
    let lp_tag = lp_rec.encode_payload_into(&mut lp_payload);
    assert_eq!(lp_payload.len(), lp_rec.payload_size_hint());
    assert_eq!(WalRecord::decode(lp_tag, &lp_payload), Some(lp_rec.clone()));
    ledger.append_nosync(lp_rec).unwrap();

    let refund_updates_305: Vec<(Address, Amount)> = (0..305usize)
        .map(|i| {
            (
                accounts[i].0,
                Amount::from_bits(950 * xcr_primitives::BITS_PER_CREDIT + (i as u128) * 500),
            )
        })
        .collect();
    let pledge_rec = WalRecord::UpsertGroupPledge {
        tx_id: domain_hash("XCR.TEST.STR01.TX", &[&3u64.to_le_bytes()]),
        group_pledge: StoredGroupPledge {
            group_pledge_id: domain_hash("XCR.TEST.STR01.PLEDGE", &[b"P1"]),
            creator: accounts[0].0,
            beneficiary: accounts[1].0,
            title: "Community Hardware Pool".to_owned(),
            goal_amount: Amount::from_credits(50_000).unwrap(),
            deadline_unix: 1_900_000_000,
            status: 2, // Refunded across 305 backers
            pledges: (0..305usize)
                .map(|i| (accounts[i].0, Amount::from_credits(10).unwrap()))
                .collect(),
        },
        account_updates: refund_updates_305,
        fee_burned: Amount::ZERO,
    };
    let mut pledge_payload = Vec::new();
    let pledge_tag = pledge_rec.encode_payload_into(&mut pledge_payload);
    assert_eq!(pledge_payload.len(), pledge_rec.payload_size_hint());
    assert_eq!(
        WalRecord::decode(pledge_tag, &pledge_payload),
        Some(pledge_rec.clone())
    );
    ledger.append(pledge_rec).unwrap();

    assert_eq!(ledger.book_orders.len(), 380);
    assert_eq!(ledger.accounts.len(), 320);
    assert_incremental_matches_full_scan(&ledger);

    let expected_root = ledger.state_merkle_root();
    let expected_orders = ledger.book_orders.clone();
    let expected_accounts = ledger.accounts.clone();
    let expected_assets = ledger.asset_balances.clone();
    let expected_lp = ledger.amm_lp_shares.clone();
    let expected_pledges = ledger.group_pledges.clone();

    drop(ledger);

    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    assert_eq!(reopened.book_orders, expected_orders);
    assert_eq!(reopened.accounts, expected_accounts);
    assert_eq!(reopened.asset_balances, expected_assets);
    assert_eq!(reopened.amm_lp_shares, expected_lp);
    assert_eq!(reopened.group_pledges, expected_pledges);
    assert_incremental_matches_full_scan(&reopened);

    reopened.compact_checkpoint().unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    drop(reopened);

    let after_compact = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(after_compact.state_merkle_root(), expected_root);
    assert_eq!(after_compact.book_orders, expected_orders);
    assert_eq!(after_compact.accounts, expected_accounts);
    assert_eq!(after_compact.asset_balances, expected_assets);
    assert_eq!(after_compact.amm_lp_shares, expected_lp);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn state_merkle_root_commits_to_tokens_orders_htlcs_allowances_and_never_stales() {
    use crate::offline_allowances::CLAIM_PAID;

    let dir = env::temp_dir().join(format!("xcr_wal_str02_merkle_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("merkle_coverage.wal");

    let kp_alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
    let kp_bob = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x92; 32]);
    let alice = kp_alice.address();
    let bob = kp_bob.address();

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: alice,
            public_key: kp_alice.public_key(),
            state: AccountState::new(
                Amount::from_credits(800).unwrap(),
                Amount::from_credits(200).unwrap(),
            ),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: bob,
            public_key: kp_bob.public_key(),
            state: AccountState::new(
                Amount::from_credits(200).unwrap(),
                Amount::from_credits(200).unwrap(),
            ),
        })
        .unwrap();

    let mut prev_root = ledger.state_merkle_root();

    // 1. Token definition & supply mutation sensitivity (even with zero balance_updates):
    let asset_id = domain_hash("XCR.TEST.STR02.TOKEN", &[b"GOLD"]);
    ledger
        .append(WalRecord::UpsertToken {
            tx_id: domain_hash("XCR.TEST.STR02.TX", &[&1u64.to_le_bytes()]),
            asset: Some(StoredToken {
                asset_id,
                issuer: alice,
                ticker: "GOLD".to_owned(),
                total_supply: 1_000_000,
                decimals: 6,
            }),
            balance_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_after_token = ledger.state_merkle_root();
    assert_ne!(root_after_token, prev_root);
    prev_root = root_after_token;

    //Compare two ledgers differing ONLY in token total_supply (`UpsertHeldFundsOrBurn`):
    let mut ledger_alt = PersistentLedger::open(dir.join("alt_tok.wal")).unwrap();
    for rec in [
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
        WalRecord::UpsertAccount {
            address: alice,
            public_key: kp_alice.public_key(),
            state: AccountState::new(
                Amount::from_credits(800).unwrap(),
                Amount::from_credits(200).unwrap(),
            ),
        },
        WalRecord::UpsertAccount {
            address: bob,
            public_key: kp_bob.public_key(),
            state: AccountState::new(
                Amount::from_credits(200).unwrap(),
                Amount::from_credits(200).unwrap(),
            ),
        },
        WalRecord::UpsertToken {
            tx_id: domain_hash("XCR.TEST.STR02.TX", &[&1u64.to_le_bytes()]),
            asset: Some(StoredToken {
                asset_id,
                issuer: alice,
                ticker: "GOLD".to_owned(),
                total_supply: 999_999,
                decimals: 6,
            }),
            balance_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
    ] {
        ledger_alt.append_nosync(rec).unwrap();
    }
    assert_ne!(ledger.state_merkle_root(), ledger_alt.state_merkle_root());

    ledger
        .append(WalRecord::UpsertHeldFundsOrBurn {
            tx_id: domain_hash("XCR.TEST.STR02.TX", &[&2u64.to_le_bytes()]),
            held_payment: None,
            drop_entry: None,
            auto_onboard_account: None,
            asset_supply_update: Some((asset_id, 950_000)),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            total_burned_delta: Amount::ZERO,
        })
        .unwrap();
    let root_after_supply_burn = ledger.state_merkle_root();
    assert_ne!(root_after_supply_burn, prev_root);
    prev_root = root_after_supply_burn;

    // 2. DEX book order open -> price/unit mutation -> cancel sensitivity:
    let order_id = domain_hash("XCR.TEST.STR02.ORD", &[&1u64.to_le_bytes()]);
    ledger
        .append(WalRecord::UpsertOrderBook {
            tx_id: domain_hash("XCR.TEST.STR02.TX", &[&3u64.to_le_bytes()]),
            order_updates: vec![StoredOrder {
                order_id,
                seq_priority: 1,
                maker: alice,
                asset_id,
                is_sell_asset: false,
                remaining_units: 100,
                price_bits_per_unit: 5_000,
                escrowed_xcr: Amount::from_bits(500_000),
                closed: false,
            }],
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_after_order = ledger.state_merkle_root();
    assert_ne!(root_after_order, prev_root);
    prev_root = root_after_order;

    // Partial fill mutating `remaining_units` & `escrowed_xcr`:
    ledger
        .append(WalRecord::UpsertOrderBook {
            tx_id: domain_hash("XCR.TEST.STR02.TX", &[&4u64.to_le_bytes()]),
            order_updates: vec![StoredOrder {
                order_id,
                seq_priority: 1,
                maker: alice,
                asset_id,
                is_sell_asset: false,
                remaining_units: 40,
                price_bits_per_unit: 5_000,
                escrowed_xcr: Amount::from_bits(200_000),
                closed: false,
            }],
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_after_partial_order = ledger.state_merkle_root();
    assert_ne!(root_after_partial_order, prev_root);
    prev_root = root_after_partial_order;

    // 3. HTLC open -> expiry change -> claim sensitivity (note `UpsertHtlc` adds no nullifier,
    //    so root changes come purely from the HTLC leaf itself!):
    let escrow_id = domain_hash("XCR.TEST.STR02.HTLC", &[&1u64.to_le_bytes()]);
    let mut htlc = StoredHtlc {
        escrow_id,
        sender: alice,
        recipient: bob,
        amount: Amount::from_credits(5).unwrap(),
        hashlock: domain_hash("XCR.TEST.STR02.HL", &[b"secret"]),
        expiry_unix: 1_900_000_000,
        status: 0,
        revealed_preimage: None,
    };
    ledger
        .append(WalRecord::UpsertHtlc {
            htlc: htlc.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_htlc_open = ledger.state_merkle_root();
    assert_ne!(root_htlc_open, prev_root);

    htlc.expiry_unix = 1_900_000_600;
    ledger
        .append(WalRecord::UpsertHtlc {
            htlc: htlc.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_htlc_extended = ledger.state_merkle_root();
    assert_ne!(root_htlc_extended, root_htlc_open);

    htlc.status = 1;
    htlc.revealed_preimage = Some([0x55; 32]);
    ledger
        .append(WalRecord::UpsertHtlc {
            htlc,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_htlc_claimed = ledger.state_merkle_root();
    assert_ne!(root_htlc_claimed, root_htlc_extended);
    prev_root = root_htlc_claimed;

    // 4. Offline allowance open -> claim recorded -> close sensitivity (using an already-spent
    //    `tx_id` so nullifiers do not change and ONLY the allowance leaf changes!):
    let anchor_tx = domain_hash("XCR.TEST.STR02.TX", &[&1u64.to_le_bytes()]);
    assert!(ledger.spent_nullifiers.contains(&anchor_tx));
    let mut allowance = StoredOfflineAllowance {
        allowance_id: domain_hash("XCR.TEST.STR02.ALLOW", &[&1u64.to_le_bytes()]),
        owner: alice,
        owner_pubkey: kp_alice.public_key(),
        amount: Amount::from_credits(25).unwrap(),
        pay_until_unix: 1_900_000_000,
        claims_until_unix: 1_900_086_400,
        paid_out: Amount::ZERO,
        double_spent: false,
        closed: false,
        claims: Vec::new(),
    };
    ledger
        .append(WalRecord::UpsertOfflineAllowance {
            tx_id: anchor_tx,
            allowance: allowance.clone(),
            auto_onboard_account: None,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_allow_open = ledger.state_merkle_root();
    assert_ne!(root_allow_open, prev_root);

    assert!(allowance.insert_claim(StoredOfflineClaim {
        payment_id: domain_hash("XCR.TEST.STR02.CLAIM", &[&1u64.to_le_bytes()]),
        recipient: bob,
        counter: 1,
        slice_start: Amount::ZERO,
        amount: Amount::from_credits(5).unwrap(),
        status: CLAIM_PAID,
        paid: Amount::from_credits(5).unwrap(),
    }));
    allowance.paid_out = Amount::from_credits(5).unwrap();
    ledger
        .append(WalRecord::UpsertOfflineAllowance {
            tx_id: anchor_tx,
            allowance: allowance.clone(),
            auto_onboard_account: None,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_allow_claimed = ledger.state_merkle_root();
    assert_ne!(root_allow_claimed, root_allow_open);

    // 5. Session state, deposit filter allowlist, PayChan settled_amount, and PQ frontier
    //    (all anchored to `anchor_tx` so root changes prove direct leaf sensitivity!):
    ledger
        .append(WalRecord::UpsertSessionState {
            tx_id: anchor_tx,
            state: StoredSessionState {
                session_id: domain_hash("XCR.TEST.STR02.SESS", &[&1u64.to_le_bytes()]),
                cumulative_spent: Amount::from_credits(3).unwrap(),
                revoked: false,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_session = ledger.state_merkle_root();
    assert_ne!(root_session, root_allow_claimed);

    ledger
        .append(WalRecord::UpsertGovOrShield {
            tx_id: anchor_tx,
            poll: None,
            delegate_update: None,
            shield: Some(StoredDepositFilter {
                owner: alice,
                min_deposit: Amount::from_credits(1).unwrap(),
                strict_allowlist_only: true,
                allowlist: vec![bob],
            }),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_shield_1 = ledger.state_merkle_root();
    assert_ne!(root_shield_1, root_session);

    ledger
        .append(WalRecord::UpsertGovOrShield {
            tx_id: anchor_tx,
            poll: None,
            delegate_update: None,
            shield: Some(StoredDepositFilter {
                owner: alice,
                min_deposit: Amount::from_credits(1).unwrap(),
                strict_allowlist_only: true,
                allowlist: Vec::new(),
            }),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_shield_2 = ledger.state_merkle_root();
    assert_ne!(root_shield_2, root_shield_1);

    ledger
        .append(WalRecord::UpsertPqPool {
            tx_id: domain_hash("XCR.TEST.STR02.PQ1", &[b"1"]),
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: vec![domain_hash("XCR.TEST.STR02.PQROOT", &[b"r1"])],
            frontier: vec![0xAA; 32],
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_pq_1 = ledger.state_merkle_root();
    assert_ne!(root_pq_1, root_shield_2);

    ledger
        .append(WalRecord::UpsertPqPool {
            tx_id: domain_hash("XCR.TEST.STR02.PQ2", &[b"2"]),
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: vec![0xBB; 32],
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_pq_2 = ledger.state_merkle_root();
    assert_ne!(root_pq_2, root_pq_1);

    // Account Merkle inclusion proof inside `state_tree` stays 100% valid alongside contract leaves:
    let alice_leaf = account_leaf_hash(
        &alice,
        &ledger.accounts[&alice].public_key,
        &ledger.accounts[&alice].state,
    );
    let proof = ledger.state_tree.prove(&alice_leaf).unwrap();
    assert!(proof.verify(&alice_leaf, &ledger.state_tree.root()));

    // Reopen and compact_checkpoint produce the exact same root:
    assert_incremental_matches_full_scan(&ledger);
    drop(ledger);
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_pq_2);
    reopened.compact_checkpoint().unwrap();
    assert_eq!(reopened.state_merkle_root(), root_pq_2);
    drop(reopened);

    let mut after_compact = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(after_compact.state_merkle_root(), root_pq_2);

    // `import_synced_state` must immediately invalidate/refresh `cached_state_root`:
    after_compact
        .import_synced_state(
            EpochId(5),
            Amount::from_credits(50).unwrap(),
            Amount::ZERO,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        )
        .unwrap();
    let synced_root = after_compact.state_merkle_root();
    assert_ne!(synced_root, root_pq_2);
    assert_eq!(synced_root, after_compact.compute_state_merkle_root());

    let _ = fs::remove_dir_all(&dir);
}

/// Everything a rule reads from an Account is in its leaf: changing its daily limit, what it has
/// spent today or its current day changes the state root, so two nodes that disagree on what a
/// Account may still spend today cannot certify the same root.
#[test]
fn the_account_leaf_changes_when_the_limit_or_the_days_spending_changes() {
    use crate::state_leaves::account_leaf_hash;
    let addr = Address::from_bytes([0x5A; 32]);
    let pk = PublicKey {
        scheme: SignatureScheme::AccountSchnorr25519,
        merkle_root: Hash32::ZERO,
    };
    let base = AccountState::new(
        Amount::from_credits(10).unwrap(),
        Amount::from_credits(25).unwrap(),
    );
    let leaf = account_leaf_hash(&addr, &pk, &base);
    let changes: [fn(&mut AccountState); 6] = [
        |s| s.balance = Amount::from_credits(11).unwrap(),
        |s| s.nonce += 1,
        |s| s.daily_limit = Amount::from_credits(26).unwrap(),
        |s| s.daily_spent = Amount::from_bits(1),
        |s| s.current_day += 1,
        |s| s.aux_commitment = Hash32::from_bytes([1; 32]),
    ];
    for change in changes {
        let mut other = base.clone();
        change(&mut other);
        assert_ne!(account_leaf_hash(&addr, &pk, &other), leaf);
    }

    // In the ledger: the same Account with another limit gives another root, and a contract
    // spend (which only moves the day's spending besides the balance) is in the root too.
    let dir = env::temp_dir().join(format!("xcr_pocket_leaf_v4_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x5B; 32]);
    let mut ledger = PersistentLedger::open(dir.join("leaf.wal")).unwrap();
    let put = |ledger: &mut PersistentLedger, state: AccountState| {
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state,
            })
            .unwrap();
        ledger.state_merkle_root()
    };
    let root_25 = put(&mut ledger, base.clone());
    let mut higher = base.clone();
    higher.daily_limit = Amount::from_credits(26).unwrap();
    let root_26 = put(&mut ledger, higher.clone());
    assert_ne!(root_25, root_26);
    let mut spent = higher;
    spent.daily_spent = Amount::from_credits(1).unwrap();
    assert_ne!(put(&mut ledger, spent), root_26);
    assert_incremental_matches_full_scan(&ledger);
    let _ = fs::remove_dir_all(dir);
}

/// E18: a shielded-pool record that would create money is refused when appended, and stops
/// the node when found in the WAL at start-up; honest deposits, spends and restatements pass.
#[test]
fn shielded_pool_records_that_create_money_are_refused_on_append_and_replay() {
    let dir = env::temp_dir().join(format!("xcr_wal_pq_conserve_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x72; 32]);
    let xcr = |n: u64| Amount::from_credits(u128::from(n)).unwrap();
    let pool_rec = |id: u8, pool: Amount, accounts: Vec<(Address, Amount)>, burned: Amount| {
        WalRecord::UpsertPqPool {
            tx_id: Hash32::from_bytes([id; 32]),
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: pool,
            account_updates: accounts,
            fee_burned: burned,
        }
    };
    let next_seq;
    {
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: xcr_primitives::EpochId(0),
                minted_emission: xcr(50),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(xcr(50), NO_LIMIT),
            })
            .unwrap();
        // Honest deposit (Account 50 -> 20, pool 0 -> 30) and a spend burning 1 of its fee.
        ledger
            .append(pool_rec(
                1,
                xcr(30),
                vec![(kp.address(), xcr(20))],
                Amount::ZERO,
            ))
            .unwrap();
        ledger
            .append_nosync(pool_rec(2, xcr(29), Vec::new(), xcr(1)))
            .unwrap();

        // The pool grows with nothing paid in; a withdrawal pays out more than the pool gives;
        // the burn exceeds what left.
        let before = (ledger.pq_pool_balance, ledger.record_count());
        for bad in [
            pool_rec(3, xcr(40), Vec::new(), Amount::ZERO),
            pool_rec(4, xcr(19), vec![(kp.address(), xcr(31))], Amount::ZERO),
            pool_rec(5, xcr(28), Vec::new(), xcr(2)),
        ] {
            let err = ledger.append(bad.clone()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
            assert!(ledger.append_nosync(bad).is_err());
            assert_eq!((ledger.pq_pool_balance, ledger.record_count()), before);
        }
        // Replaying a spent `tx_id` via `UpsertPqPool` is refused (no E18 bypass), and
        // `SnapshotPqPool` is refused on normal append (only accepted during snapshot replay).
        assert!(
            ledger
                .append(pool_rec(1, xcr(29), Vec::new(), Amount::ZERO))
                .is_err()
        );
        assert!(
            ledger
                .append(pool_rec(
                    2,
                    xcr(29),
                    vec![(kp.address(), xcr(45))],
                    Amount::ZERO
                ))
                .is_err()
        );
        assert!(
            ledger
                .append(WalRecord::SnapshotPqPool {
                    nullifiers: Vec::new(),
                    notes: Vec::new(),
                    roots: Vec::new(),
                    frontier: Vec::new(),
                    pool_balance: xcr(29),
                })
                .is_err()
        );
        ledger.flush_wal().unwrap();
        next_seq = ledger.record_count();
    }
    // The honest WAL replays; compaction (which restates the pool) replays too.
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.pq_pool_balance, xcr(29));
    reopened.compact_checkpoint().unwrap();
    drop(reopened);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.pq_pool_balance, xcr(29));
    let next_seq = next_seq.max(reopened.record_count());
    drop(reopened);

    // A minting record written straight into the WAL (a damaged file or a faulty build) stops
    // start-up and leaves the file as it was.
    let mut frame = Vec::new();
    pool_rec(9, xcr(1_000), Vec::new(), Amount::ZERO)
        .encode_frame_into(next_seq, &mut frame)
        .unwrap();
    append_raw(&wal_path, &frame);
    let before = fs::read(&wal_path).unwrap();
    let err = PersistentLedger::open(&wal_path)
        .err()
        .expect("open must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("creates money"), "{err}");
    assert_eq!(fs::read(&wal_path).unwrap(), before);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_roundtrip_preserves_root_across_closed_orders_key_records_miners_and_free_slots_state_01_04()
 {
    let dir = env::temp_dir().join(format!("xcr_wal_state01_04_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_a = dir.join("a.wal");
    let wal_b = dir.join("b.wal");

    let alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x21; 32]);
    let miner = Address::from_bytes([0x31; 32]);
    let archived_addr = Address::from_bytes([0x41; 32]);

    let mut ledger = PersistentLedger::open(&wal_a).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(7),
            minted_emission: Amount::from_credits(250).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::from_bits(15),
            payouts: vec![(miner, Amount::from_credits(50).unwrap())],
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: AccountState::new(Amount::from_credits(200).unwrap(), NO_LIMIT),
        })
        .unwrap();
    // Standalone key record for an archived account without a live Account (`STATE-03`).
    let kr = xcr_contracts::key_rotation::KeyRecord {
        generation: 2,
        active_pubkey: alice.public_key(),
        escape_root: Some(Hash32([0x55; 32])),
        escape_signed_only: false,
    };
    ledger
        .append(WalRecord::SetKeyRecord {
            tx_id: Some(Hash32([0x61; 32])),
            address: archived_addr,
            record: kr,
            fee_burned: Amount::ZERO,
            account_updates: Vec::new(),
        })
        .unwrap();
    // Free transfers on day 5 (stale) and day 10 (live).
    ledger
        .append(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: Hash32([0x62; 32]),
            oracle_report: None,
            free_slot: Some((alice.address(), 5, 1)),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: Hash32([0x63; 32]),
            oracle_report: None,
            free_slot: Some((alice.address(), 10, 2)),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    // Open order with seq_priority = 77, then close it so open orders are empty (`STATE-04`).
    let order_id = Hash32([0x64; 32]);
    let asset_id = Hash32([0x65; 32]);
    ledger
        .append(WalRecord::UpsertOrderBook {
            tx_id: Hash32([0x66; 32]),
            order_updates: vec![StoredOrder {
                order_id,
                seq_priority: 77,
                maker: alice.address(),
                asset_id,
                is_sell_asset: true,
                remaining_units: 10,
                price_bits_per_unit: 100,
                escrowed_xcr: Amount::ZERO,
                closed: false,
            }],
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertOrderBook {
            tx_id: Hash32([0x67; 32]),
            order_updates: vec![StoredOrder {
                order_id,
                seq_priority: 77,
                maker: alice.address(),
                asset_id,
                is_sell_asset: true,
                remaining_units: 0,
                price_bits_per_unit: 100,
                escrowed_xcr: Amount::ZERO,
                closed: true,
            }],
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    // `EX-05`: `prune_closed_contracts` evicts the closed order without resetting `max_order_seq`
    // and NEVER mutates consensus-committed `free_transfers_used_today` or `state_merkle_root()`!
    let pre_prune_root = ledger.state_merkle_root();
    let _ = ledger.prune_closed_contracts(10 * 86_400 + 100, 3_600);
    assert!(ledger.book_orders.is_empty());
    assert_eq!(ledger.max_order_seq, 77);
    assert_eq!(ledger.state_merkle_root(), pre_prune_root);
    assert_eq!(
        ledger.free_transfers_used_today.get(&(alice.address(), 5)),
        Some(&1)
    );
    assert_eq!(
        ledger.free_transfers_used_today.get(&(alice.address(), 10)),
        Some(&2)
    );

    // Day-5 free slot is pruned ONLY via the explicit WAL-logged `PruneFreeTransfersBeforeDay`
    // record (emitted atomically by `EpochSealCommitPlan::commit_into`).
    ledger
        .append(WalRecord::PruneFreeTransfersBeforeDay { min_keep_day: 10 })
        .unwrap();
    assert!(
        !ledger
            .free_transfers_used_today
            .contains_key(&(alice.address(), 5))
    );
    assert_eq!(
        ledger.free_transfers_used_today.get(&(alice.address(), 10)),
        Some(&2)
    );
    let expected_root = ledger.state_merkle_root();
    ledger.recompute_state_tree();
    assert_eq!(ledger.state_merkle_root(), expected_root);

    // Export -> import into fresh ledger B and verify identical state_merkle_root().
    let anchor = ledger.spent_nullifiers.iter().next().copied();
    let snap_records = ledger.contract_snapshot_records(anchor);
    let mut synced = PersistentLedger::open(&wal_b).unwrap();
    synced
        .import_synced_state(
            EpochId(ledger.latest_epoch.0 - 1),
            ledger.circulating_supply,
            ledger.total_burned,
            ledger.accounts.clone(),
            ledger.stealth_utxos.clone(),
            ledger.spent_nullifiers.clone(),
            ledger.finalized_txs.clone(),
        )
        .unwrap();
    let payouts: Vec<(Address, Amount)> = ledger
        .miner_balances
        .iter()
        .map(|(&a, &amt)| (a, amt))
        .collect();
    synced
        .append(WalRecord::RecordEpochSettlement {
            epoch: ledger.latest_epoch,
            minted_emission: Amount::ZERO,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts,
        })
        .unwrap();
    synced.append_batch(snap_records).unwrap();

    assert_eq!(synced.max_order_seq, 77);
    assert_eq!(synced.key_records.get(&archived_addr), Some(&kr));
    assert_eq!(synced.miner_balances, ledger.miner_balances);
    assert_eq!(
        synced.free_transfers_used_today,
        ledger.free_transfers_used_today
    );
    assert_eq!(synced.state_merkle_root(), expected_root);

    // Compaction + reopen also preserves the exact root.
    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_a).unwrap();
    assert_eq!(reopened.max_order_seq, 77);
    assert_eq!(reopened.state_merkle_root(), expected_root);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_and_append_batch_enforce_transient_spenders_and_guards_node_01_11() {
    let dir = env::temp_dir().join(format!("xcr_wal_node01_11_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");

    let kp_a = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x71; 32]);
    let kp_b = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x72; 32]);
    let a = kp_a.address();
    let b = kp_b.address();

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: a,
            public_key: kp_a.public_key(),
            state: AccountState::new(
                Amount::from_credits(10).unwrap(),
                Amount::from_credits(8).unwrap(),
            ),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: b,
            public_key: kp_b.public_key(),
            state: AccountState::new(Amount::from_credits(20).unwrap(), NO_LIMIT),
        })
        .unwrap();
    let base_root = ledger.state_merkle_root();
    let base_seq = ledger.record_count();

    // 1) Multi-record dry run: Record #1 debits A (10 -> 4); Record #2 credits A back (4 -> 12 >= 10)
    // and debits B (20 -> 18). Both A and B MUST be reported as spenders, and state restored!
    ledger.track_debited_accounts();
    let (res, count) = ledger.dry_run_operation(|l| -> io::Result<()> {
        l.append_nosync(set_balances(1, &[(a, 4)]))?;
        l.append_nosync(set_balances(2, &[(a, 12), (b, 18)]))?;
        Ok(())
    });
    res.unwrap();
    assert_eq!(count, 2);
    assert_eq!(ledger.end_spend_guard(), BTreeSet::from([a, b]));
    assert_eq!(ledger.state_merkle_root(), base_root);

    // 2) Intra-record transient debit (`ExecuteBundle` net gain with `fee_burned > 0`):
    let bundle_gain = WalRecord::UpsertLaneOrBundle {
        tx_id: Hash32([0x81; 32]),
        lane_update: None,
        order_updates: Vec::new(),
        asset_updates: Vec::new(),
        account_updates: vec![(a, Amount::from_credits(15).unwrap())],
        fee_burned: Amount::from_bits(10),
    };
    assert_eq!(ledger.debited_accounts_of(&bundle_gain), vec![a]);

    // 3) Atomic multi-record execution rolls back Record #1 if Record #2 hits `UndeclaredDebit`:
    ledger.restrict_debited_accounts(BTreeSet::from([a]));
    let err = ledger
        .execute_atomic_operation(|l| {
            l.append_nosync(set_balances(3, &[(a, 9)]))?;
            l.append_nosync(set_balances(4, &[(b, 19)]))?;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(undeclared_debit(&err), Some(b));
    ledger.end_spend_guard();
    assert_eq!(ledger.state_merkle_root(), base_root);
    assert_eq!(ledger.record_count(), base_seq);

    // 4) `NODE-11`: `append_batch` enforces cumulative daily limits (5 + 5 = 10 > 8 limit on A)
    // and `check_pq_pool_record` (`E18` money creation).
    let over_batch = ledger
        .append_batch(vec![set_balances(5, &[(a, 5)]), set_balances(6, &[(a, 0)])])
        .unwrap_err();
    assert_eq!(over_batch.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(over_daily_limit(&over_batch), Some(a));

    let bad_pool = WalRecord::UpsertPqPool {
        tx_id: Hash32([0x99; 32]),
        nullifiers: Vec::new(),
        notes: Vec::new(),
        roots: Vec::new(),
        frontier: Vec::new(),
        new_pool_balance: Amount::from_credits(100).unwrap(),
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let pool_err = ledger.append_batch(vec![bad_pool]).unwrap_err();
    assert_eq!(pool_err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(ledger.state_merkle_root(), base_root);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stale_raid6_parity_sidecar_never_corrupts_imported_or_adopted_wal_node_05() {
    let dir = env::temp_dir().join(format!("xcr_wal_node05_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_a = dir.join("a.wal");
    let wal_b = dir.join("b.wal");

    let (addr, _) = account_record(0x91, 50);
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x91; 32]);

    let mut old_ledger = PersistentLedger::open(&wal_a).unwrap();
    old_ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(50),
            minted_emission: Amount::from_credits(50).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    old_ledger
        .append(WalRecord::UpsertAccount {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(Amount::from_credits(50).unwrap(), NO_LIMIT),
        })
        .unwrap();
    old_ledger.compact_checkpoint().unwrap();
    let old_parity = fs::read(parity_sidecar_path(&wal_a)).unwrap();
    let old_len = fs::metadata(&wal_a).unwrap().len();

    // Build a newer synced WAL of the EXACT same byte length (`old_len`) with Epoch 99 and balance 99.
    let mut new_ledger = PersistentLedger::open(&wal_b).unwrap();
    new_ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(99),
            minted_emission: Amount::from_credits(99).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    new_ledger
        .append(WalRecord::UpsertAccount {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(Amount::from_credits(99).unwrap(), NO_LIMIT),
        })
        .unwrap();
    new_ledger.compact_checkpoint().unwrap();
    assert_eq!(fs::metadata(&wal_b).unwrap().len(), old_len);
    let expected_root = new_ledger.state_merkle_root();
    drop(new_ledger);

    // Adopt `wal_b` into `old_ledger`: stale parity & pending sidecars must be replaced cleanly.
    fs::write(crate::ledger::group_pending_path(&wal_a), b"stale-pending").unwrap();
    old_ledger.adopt_staged_wal(&wal_b).unwrap();
    assert!(!crate::ledger::group_pending_path(&wal_a).exists());
    assert_eq!(old_ledger.latest_epoch, EpochId(99));
    assert_eq!(old_ledger.state_merkle_root(), expected_root);
    drop(old_ledger);

    // Even if an attacker or faulty backup places `old_parity` beside the valid Epoch-99 `wal_a`,
    // `PersistentLedger::open` must NEVER "heal" `wal_a` back to Epoch 50!
    fs::write(parity_sidecar_path(&wal_a), &old_parity).unwrap();
    let reopened = PersistentLedger::open(&wal_a).unwrap();
    assert_eq!(reopened.latest_epoch, EpochId(99));
    assert_eq!(
        reopened.accounts[&addr].state.balance,
        Amount::from_credits(99).unwrap()
    );
    assert_eq!(reopened.state_merkle_root(), expected_root);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn smuggled_wal_frames_inside_torn_eof_payload_are_truncated_cleanly_node_12() {
    let dir = env::temp_dir().join(format!("xcr_wal_node12_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");

    let (next_seq, expected_root) = write_small_wal(&wal);
    let good_len = fs::metadata(&wal).unwrap().len();

    // Craft a smuggled sequence of valid frames (`next_seq`, `next_seq + 1`, `next_seq + 2`) inside
    // user-controlled note bytes of an `UpsertPqPool` record (`seq = next_seq`).
    let mut smuggled_note = vec![0x42; 64];
    let smuggled_start_in_note = smuggled_note.len();
    for s in [next_seq, next_seq + 1, next_seq + 2] {
        small_settlement(900 + s)
            .encode_frame_into(s, &mut smuggled_note)
            .unwrap();
    }
    let smuggled_end_in_note = smuggled_note.len();
    smuggled_note.extend_from_slice(&[0x77; 256]);

    let outer = WalRecord::UpsertPqPool {
        tx_id: Hash32([0xAB; 32]),
        nullifiers: Vec::new(),
        notes: vec![smuggled_note],
        roots: Vec::new(),
        frontier: Vec::new(),
        new_pool_balance: Amount::ZERO,
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let mut outer_frame = Vec::new();
    outer.encode_frame_into(next_seq, &mut outer_frame).unwrap();

    // Test both a mid-note tear AND a tear landing right after the smuggled inner frames:
    let cut_mid = outer_frame.len() - 80;
    let cut_exact_inner = 13 + 32 + 2 + 2 + 4 + smuggled_end_in_note;
    let _ = smuggled_start_in_note;
    for cut in [cut_mid, cut_exact_inner] {
        let mut file_bytes = fs::read(&wal).unwrap();
        file_bytes.truncate(good_len as usize);
        file_bytes.extend_from_slice(&outer_frame[..cut]);
        fs::write(&wal, &file_bytes).unwrap();

        let reopened = PersistentLedger::open(&wal)
            .expect("smuggled inner frame in torn tail must be truncated, not halt startup");
        assert_eq!(reopened.state_merkle_root(), expected_root);
        assert_eq!(reopened.record_count(), next_seq);
        drop(reopened);
        assert_eq!(fs::metadata(&wal).unwrap().len(), good_len);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn recurring_mandate_with_escrowed_pull_survives_compaction_and_reopen_with_exact_root_and_supply()
{
    let _: u8 = crate::TAG_UPSERT_RECURRING_MANDATE;
    let dir = env::temp_dir().join(format!("xcr_wal_mandate_ifr18_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("credit.wal");

    let payer_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xA1; 32]);
    let payee_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xA2; 32]);
    let payer = payer_kp.address();
    let payee = payee_kp.address();

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(3),
            minted_emission: Amount::from_credits(200).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: payer,
            public_key: payer_kp.public_key(),
            state: AccountState::new(Amount::from_credits(150).unwrap(), NO_LIMIT),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: payee,
            public_key: payee_kp.public_key(),
            state: AccountState::new(Amount::from_credits(50).unwrap(), NO_LIMIT),
        })
        .unwrap();

    let open_id = domain_hash("XCR.TEST.IFR18.MANDATE", &[b"open"]);
    let pull_id = domain_hash("XCR.TEST.IFR18.PULL", &[b"p0"]);
    let bond = Amount::from_bits(100_000); // 0.10 XCR
    let pull_amt = Amount::from_credits(12).unwrap();
    let fee_burned = Amount::from_bits(150);
    let payer_after_pull = Amount::from_credits(150)
        .unwrap()
        .checked_sub(bond)
        .unwrap()
        .checked_sub(pull_amt)
        .unwrap()
        .checked_sub(fee_burned)
        .unwrap();

    let open_mandate = crate::StoredRecurringMandate {
        mandate_id: open_id,
        payer,
        payer_pubkey: payer_kp.public_key(),
        payee,
        max_amount_per_period: Amount::from_credits(20).unwrap(),
        period_secs: 30 * 86_400,
        created_unix: 1_700_000_000,
        expires_unix: 1_730_000_000,
        undo_window_secs: 86_400,
        deposit_bond: bond,
        last_pulled_period: Some(0),
        escrowed_pull: Some(crate::PendingMandatePull {
            pull_id,
            period_index: 0,
            amount: pull_amt,
            pulled_at_unix: 1_700_000_100,
        }),
        closed: false,
    };
    ledger
        .append(WalRecord::UpsertRecurringMandate {
            tx_id: pull_id,
            mandate: open_mandate.clone(),
            account_updates: vec![(payer, payer_after_pull)],
            fee_burned,
        })
        .unwrap();

    // Also open and cancel a second mandate to verify pruning + compaction discard closed mandates
    // without changing `state_merkle_root()` or `supply_check_report()`.
    let closed_id = domain_hash("XCR.TEST.IFR18.MANDATE", &[b"closed"]);
    let mut second_mandate = crate::StoredRecurringMandate {
        mandate_id: closed_id,
        payer,
        payer_pubkey: payer_kp.public_key(),
        payee,
        max_amount_per_period: Amount::from_credits(5).unwrap(),
        period_secs: 7 * 86_400,
        created_unix: 1_700_000_000,
        expires_unix: 1_710_000_000,
        undo_window_secs: 3_600,
        deposit_bond: bond,
        last_pulled_period: None,
        escrowed_pull: None,
        closed: false,
    };
    ledger
        .append(WalRecord::UpsertRecurringMandate {
            tx_id: closed_id,
            mandate: second_mandate.clone(),
            account_updates: vec![(payer, payer_after_pull.checked_sub(bond).unwrap())],
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    second_mandate.closed = true;
    let cancel_tx = domain_hash("XCR.TEST.IFR18.CANCEL", &[b"c2"]);
    ledger
        .append(WalRecord::UpsertRecurringMandate {
            tx_id: cancel_tx,
            mandate: second_mandate,
            account_updates: vec![(payer, payer_after_pull)],
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    assert_incremental_matches_full_scan(&ledger);
    let expected_root = ledger.state_merkle_root();
    let expected_supply = ledger.supply_check_report();
    assert_eq!(
        expected_supply.locked_contracts_total,
        bond.checked_add(pull_amt).unwrap()
    );
    assert_eq!(
        expected_supply
            .accounts_total
            .checked_add(expected_supply.locked_contracts_total)
            .unwrap(),
        expected_supply.circulating_supply
    );

    // Pruning evicts the closed mandate while preserving open_mandate, state root, and supply check:
    assert_eq!(ledger.prune_closed_contracts(1_700_005_000, 3_600), 1);
    assert_eq!(ledger.recurring_mandates.len(), 1);
    assert_eq!(ledger.recurring_mandates.get(&open_id), Some(&open_mandate));
    assert_eq!(ledger.state_merkle_root(), expected_root);
    assert_eq!(ledger.supply_check_report(), expected_supply);
    assert_incremental_matches_full_scan(&ledger);

    // Compact checkpoint + reopen preserves bit-exact root, supply check, and escrowed_pull:
    ledger.compact_checkpoint().unwrap();
    assert_eq!(ledger.state_merkle_root(), expected_root);
    assert_eq!(ledger.supply_check_report(), expected_supply);
    drop(ledger);

    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.recurring_mandates.len(), 1);
    assert_eq!(
        reopened.recurring_mandates.get(&open_id),
        Some(&open_mandate)
    );
    assert_eq!(reopened.state_merkle_root(), expected_root);
    assert_eq!(reopened.supply_check_report(), expected_supply);
    assert_incremental_matches_full_scan(&reopened);

    let _ = fs::remove_dir_all(&dir);
}

/// Unrecoverable RAID heal damage must fail [`PersistentLedger::open`], not be discarded.
#[test]
fn open_fails_closed_when_parity_heal_exceeds_two_bad_sectors() {
    let dir = env::temp_dir().join(format!("xcr_wal_heal_fail_closed_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");
    let original: Vec<u8> = (0..3 * SCRUB_SECTOR_BYTES)
        .map(|i| (i.wrapping_mul(73) ^ (i >> 5)) as u8)
        .collect();
    fs::write(&wal, &original).unwrap();
    write_wal_parity_sidecar(&wal).unwrap();
    let mut too_many = original.clone();
    for sector in 0..3 {
        too_many[sector * SCRUB_SECTOR_BYTES] ^= 0xff;
    }
    fs::write(&wal, &too_many).unwrap();
    let err = match PersistentLedger::open(&wal) {
        Ok(_) => panic!("unrecoverable heal must block open"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("exceeds 2"),
        "unexpected open error: {err}"
    );
    assert_eq!(fs::read(&wal).unwrap(), too_many, "WAL must be left alone");
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-SAFE-06 and CLAIM-MINE-02 WAL persistence: `SetWorkRate` and `SetForwardingPhi`
/// survive `contract_snapshot_records`, `compact_checkpoint`, restart reopen, and snapshot import
/// with identical `state_merkle_root()` and `state_commitment()`.
#[test]
fn work_rate_and_forwarding_phi_survive_compaction_reopen_and_snapshot_import() {
    let dir = env::temp_dir().join(format!("xcr_wal_work_rate_phi_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");
    let imported_wal = dir.join("imported.wal");

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let root_empty = ledger.state_merkle_root();

    let mut phi_bytes = [0u8; 44];
    for (i, b) in phi_bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    ledger
        .append_batch(vec![
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema: 1_010_000,
                last_verified_work: 500_000,
                last_distributed_bits: 12_345_678,
            },
            WalRecord::SetForwardingPhi { phi_bytes },
        ])
        .unwrap();

    let root_after = ledger.state_merkle_root();
    assert_ne!(root_after, root_empty);
    assert_eq!(ledger.work_per_credit_micros_ema, 1_010_000);
    assert_eq!(ledger.last_epoch_verified_work, 500_000);
    assert_eq!(ledger.last_epoch_distributed_bits, 12_345_678);
    assert_eq!(ledger.forwarding_phi_bytes, Some(phi_bytes));

    let snap_records = ledger.contract_snapshot_records(None);
    assert!(snap_records.iter().any(|r| matches!(
        r,
        WalRecord::SetWorkRate {
            work_per_credit_micros_ema: 1_010_000,
            last_verified_work: 500_000,
            last_distributed_bits: 12_345_678,
        }
    )));
    assert!(snap_records.iter().any(|r| matches!(
        r,
        WalRecord::SetForwardingPhi { phi_bytes: b } if *b == phi_bytes
    )));

    // Compaction + restart recovery preserves exact state and root.
    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.work_per_credit_micros_ema, 1_010_000);
    assert_eq!(reopened.last_epoch_verified_work, 500_000);
    assert_eq!(reopened.last_epoch_distributed_bits, 12_345_678);
    assert_eq!(reopened.forwarding_phi_bytes, Some(phi_bytes));
    assert_eq!(reopened.state_merkle_root(), root_after);

    // Snapshot import into a fresh WAL reconstructs the exact same state & root.
    let mut imported = PersistentLedger::open(&imported_wal).unwrap();
    for rec in snap_records {
        let round_trip =
            WalRecord::from_tagged_bytes(&rec.to_tagged_bytes()).expect("tagged decode");
        imported.append_nosync(round_trip).unwrap();
    }
    imported.flush_wal().unwrap();
    assert_eq!(imported.work_per_credit_micros_ema, 1_010_000);
    assert_eq!(imported.last_epoch_verified_work, 500_000);
    assert_eq!(imported.last_epoch_distributed_bits, 12_345_678);
    assert_eq!(imported.forwarding_phi_bytes, Some(phi_bytes));
    assert_eq!(imported.state_merkle_root(), root_after);

    let _ = fs::remove_dir_all(&dir);
}

/// Regression lock for `WAL Audit C-4`: `compact_checkpoint()` and `import_synced_state_ordered()`
/// preserve `AccountIndexRegistry` ID order, real `finalized_tx_order` epochs, `swap_offers`,
/// `extensions`, `extension_locked`, `archived_batch_roots`, root-only waterlines, `dust_swept_bits`,
/// `retired_era_archives`, `pq_pool_frozen_era_roots`, multi-chunk `pq_pool` (with frontier on chunk 0
/// only), and work cleanly even when `spent_nullifiers` is empty and on Windows file replacement.
#[test]
fn compact_checkpoint_preserves_index_epochs_extensions_swaps_archives_and_empty_nullifiers_c4() {
    use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
    use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
    use xcr_state::archival::{ArchivedBatchRoot, RetiredEraRecord};

    let dir = env::temp_dir().join(format!("xcr_wal_c4_full_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(12),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();

    // Register three accounts in deliberately non-sorted Address order to verify `AccountIndexRegistry`
    // IDs (0, 1, 2) are never scrambled into BTreeMap Address order after compaction + reopen.
    let mut kps = [
        Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x11; 32]),
        Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x22; 32]),
        Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x33; 32]),
    ];
    kps.sort_by_key(|k| k.address());
    let [kp0, kp1, kp2] = kps;
    let ordered_kps = [kp2, kp0, kp1];
    for kp in &ordered_kps {
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(Amount::from_credits(100).unwrap(), NO_LIMIT),
            })
            .unwrap();
    }
    // Under `xcr-protocol#345c32a5` (`[H-01]`), `AccountRef::Index` is permanently retired from
    // consensus so `account_index` stays empty while all accounts preserve exact state roots.
    let expected_index = ledger.account_index.clone();
    assert!(expected_index.is_empty());
    assert_eq!(ledger.accounts.len(), 3);

    // Finalize fast transactions across distinct epochs (3, 7, 12) so `finalized_tx_order` has
    // non-zero real epochs.
    let tx_ep3 = Hash32::from_bytes([0xA3; 32]);
    let tx_ep7 = Hash32::from_bytes([0xA7; 32]);
    let tx_ep12 = Hash32::from_bytes([0xAC; 32]);
    for (idx, (tx_id, ep)) in [(tx_ep3, 3u64), (tx_ep7, 7), (tx_ep12, 12)]
        .into_iter()
        .enumerate()
    {
        let sender = ordered_kps[idx].address();
        ledger
            .append(WalRecord::RecordFastFinality {
                tx_id,
                sender,
                new_nonce: 1,
                new_balance: Amount::from_credits(99).unwrap(),
                new_daily_spent: Amount::from_credits(1).unwrap(),
                day_index: 1,
                recipient_stealth: Address::from_bytes([(0xD0 + idx) as u8; 32]),
                stealth_amount: Amount::from_credits(1).unwrap(),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: Some(Hash32::from_bytes([(0xB0 + idx) as u8; 32])),
                epoch: EpochId(ep),
            })
            .unwrap();
    }
    let expected_tx_order = ledger.finalized_tx_order.clone();
    assert!(expected_tx_order.contains(&(EpochId(3), tx_ep3)));
    assert!(expected_tx_order.contains(&(EpochId(7), tx_ep7)));
    assert!(expected_tx_order.contains(&(EpochId(12), tx_ep12)));

    // Populate extensions, extension_locked, swap_offers, archived_batch_roots, waterlines,
    // dust_swept_bits, retired_era_archives, pq_pool_frozen_era_roots, and multi-chunk pq_pool.
    let ext_id = Hash32::from_bytes([0xE1; 32]);
    let ext_entry = ExtensionRegistryEntry::new(
        ext_id,
        0x03,
        Hash32::from_bytes([0xE2; 32]),
        ordered_kps[0].address(),
        Amount::from_bits(5_000),
    );
    let swap_offer = AtomicSwapOffer {
        offer_id: Hash32::from_bytes([0xF1; 32]),
        maker_address: ordered_kps[1].address(),
        maker_pubkey: ordered_kps[1].public_key(),
        xcr_amount: Amount::from_bits(2_500),
        counter_asset: "BTC".to_owned(),
        counter_amount: "0.02".to_owned(),
        hashlock: Hash32::from_bytes([0xF2; 32]),
        timelock_secs: 7_200,
        expiry_unix: 2_500_000_000,
        signature_bytes: vec![0x42; 64],
    };
    let batch_root = ArchivedBatchRoot {
        epoch: EpochId(10),
        root: Hash32::from_bytes([0xC1; 32]),
        leaf_count: 5,
        total_archived_bits: 12_345,
    };
    let retired_era = RetiredEraRecord {
        era: 0,
        frozen_note_root: Hash32::from_bytes([0xC2; 32]),
        retired_at_epoch: 4,
        unspent_archive_root: Hash32::from_bytes([0xC3; 32]),
        evicted_nullifier_count: 42,
        retired_backup_root_384: [0xC9; 48],
    };
    let frozen_root = Hash32::from_bytes([0xC4; 32]);

    ledger
        .append_batch(vec![
            WalRecord::RecordExtensionEntry { entry: ext_entry },
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: Hash32::ZERO,
                amount: Amount::from_bits(9_000),
            },
            WalRecord::UpsertSwapOffer {
                offer: swap_offer.clone(),
            },
            WalRecord::RecordArchivedBatchRoot { batch: batch_root },
            WalRecord::Archive(ArchiveRecord::StateSnapshot {
                root_only_min_post_archive_nonce: 99,
                root_only_archive_epoch_waterline: EpochId(10),
                dust_swept_bits: 7_777,
                next_archive_seq: 17,
                retired_era_archives: vec![retired_era],
                pq_pool_frozen_era_roots: vec![frozen_root],
                pq_pool_era_retired_at: vec![(1, 11)],
                retired_era_backup_roots_384: vec![(0, [0xC9; 48])],
            }),
        ])
        .unwrap();

    // Multi-chunk shielded pool (> 16 notes so `SnapshotPqPool` streams across 2+ chunks with
    // `pq_pool_frontier` only attached to chunk 0).
    let pq_notes: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i; 64]).collect();
    let pq_frontier = vec![0x9Au8; 256];
    ledger
        .append_snapshot_nosync(WalRecord::SnapshotPqPool {
            nullifiers: Vec::new(),
            notes: pq_notes.clone(),
            roots: vec![Hash32::from_bytes([0xC5; 32])],
            frontier: pq_frontier.clone(),
            pool_balance: Amount::from_bits(4_200),
        })
        .unwrap();
    ledger.flush_wal().unwrap();

    let expected_root = ledger.state_merkle_root();

    // Compact checkpoint twice in a row (exercises Windows handle close/reopen too).
    ledger.compact_checkpoint().unwrap();
    ledger.compact_checkpoint().unwrap();
    assert_eq!(ledger.state_merkle_root(), expected_root);
    drop(ledger);

    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    assert_eq!(reopened.account_index, expected_index);
    assert_eq!(reopened.finalized_tx_order, expected_tx_order);
    assert_eq!(reopened.extensions.get(&ext_id), Some(&ext_entry));
    assert_eq!(
        reopened.extension_locked.get(&(ext_id, Hash32::ZERO)),
        Some(&Amount::from_bits(9_000))
    );
    assert_eq!(
        reopened.swap_offers.get(&swap_offer.offer_id),
        Some(&swap_offer)
    );
    assert_eq!(
        reopened.archived_batch_roots.get(&batch_root.root),
        Some(&batch_root)
    );
    assert_eq!(reopened.root_only_min_post_archive_nonce, 99);
    assert_eq!(reopened.root_only_archive_epoch_waterline, EpochId(10));
    assert_eq!(reopened.dust_swept_bits, 7_777);
    assert_eq!(reopened.next_archive_seq, 17);
    assert_eq!(reopened.retired_era_archives.get(&0), Some(&retired_era));
    assert!(reopened.pq_pool_frozen_era_roots.contains(&frozen_root));
    assert_eq!(reopened.pq_pool_era_retired_at.get(&1), Some(&11));
    assert_eq!(reopened.pq_pool_notes, pq_notes);
    assert_eq!(reopened.pq_pool_frontier, pq_frontier);
    assert_eq!(reopened.pq_pool_balance, Amount::from_bits(4_200));

    // Verify `import_synced_state_ordered` preserves exact AccountIndexRegistry & finalized_tx_order.
    let imported_wal = dir.join("imported.wal");
    let mut synced = PersistentLedger::open(&imported_wal).unwrap();
    let addr_order: Vec<Address> = ordered_kps.iter().map(Keypair::address).collect();
    synced
        .import_synced_state_ordered(
            reopened.latest_epoch,
            reopened.circulating_supply,
            reopened.total_burned,
            reopened.accounts.clone(),
            &addr_order,
            reopened.stealth_utxos.clone(),
            reopened
                .spent_nullifiers
                .iter()
                .copied()
                .collect::<BTreeSet<_>>(),
            reopened
                .finalized_txs
                .iter()
                .copied()
                .collect::<BTreeSet<_>>(),
            Some(&reopened.finalized_tx_order.iter().copied().collect()),
        )
        .unwrap();
    assert_eq!(synced.account_index, expected_index);
    assert_eq!(synced.finalized_tx_order, expected_tx_order);
    drop(synced);
    drop(reopened);

    // Empty `spent_nullifiers` ledger with `pq_pool`, `extensions`, `swap_offers`, `retired_era_archives`:
    // `compact_checkpoint` MUST NOT skip any of them when `spent_nullifiers` is empty!
    let empty_nf_wal = dir.join("empty_nf.wal");
    let mut empty_nf = PersistentLedger::open(&empty_nf_wal).unwrap();
    empty_nf
        .append_batch(vec![
            WalRecord::RecordExtensionEntry { entry: ext_entry },
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: Hash32::ZERO,
                amount: Amount::from_bits(1_111),
            },
            WalRecord::UpsertSwapOffer {
                offer: swap_offer.clone(),
            },
            WalRecord::Archive(ArchiveRecord::StateSnapshot {
                root_only_min_post_archive_nonce: 5,
                root_only_archive_epoch_waterline: EpochId(2),
                dust_swept_bits: 333,
                next_archive_seq: 4,
                retired_era_archives: vec![retired_era],
                pq_pool_frozen_era_roots: vec![frozen_root],
                pq_pool_era_retired_at: Vec::new(),
                retired_era_backup_roots_384: vec![(0, [0xC9; 48])],
            }),
        ])
        .unwrap();
    empty_nf
        .append_snapshot_nosync(WalRecord::SnapshotPqPool {
            nullifiers: Vec::new(),
            notes: vec![vec![0x55; 32]],
            roots: vec![Hash32::from_bytes([0xC6; 32])],
            frontier: pq_frontier.clone(),
            pool_balance: Amount::from_bits(800),
        })
        .unwrap();
    empty_nf.flush_wal().unwrap();
    assert!(empty_nf.spent_nullifiers.is_empty());
    let empty_nf_root = empty_nf.state_merkle_root();
    empty_nf.compact_checkpoint().unwrap();
    drop(empty_nf);

    let empty_nf_reopened = PersistentLedger::open(&empty_nf_wal).unwrap();
    assert_eq!(empty_nf_reopened.state_merkle_root(), empty_nf_root);
    assert_eq!(empty_nf_reopened.pq_pool_frontier, pq_frontier);
    assert_eq!(empty_nf_reopened.pq_pool_balance, Amount::from_bits(800));
    assert_eq!(empty_nf_reopened.extensions.get(&ext_id), Some(&ext_entry));
    assert_eq!(
        empty_nf_reopened.swap_offers.get(&swap_offer.offer_id),
        Some(&swap_offer)
    );
    assert_eq!(
        empty_nf_reopened.retired_era_archives.get(&0),
        Some(&retired_era)
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Regression lock for `WAL Audit C-7`: when `walk_wal` verifies the WAL cleanly, a corrupt or
/// stale `.parity` sidecar must NOT hard-fail startup; `PersistentLedger::open` recovers cleanly
/// and rebuilds a fresh valid `.parity` sidecar.
#[test]
fn open_rebuilds_stale_or_corrupt_parity_sidecar_when_wal_is_intact_c7() {
    let dir = env::temp_dir().join(format!("xcr_wal_c7_stale_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    for i in 1..=200u64 {
        let (_, rec) = account_record((i % 250 + 1) as u8, i);
        ledger.append_nosync(rec).unwrap();
    }
    ledger.flush_wal().unwrap();
    let expected_root = ledger.state_merkle_root();
    let wal_len = fs::metadata(&wal).unwrap().len();
    assert!(wal_len > 3 * SCRUB_SECTOR_BYTES as u64);
    drop(ledger);

    // Case 1: corrupt `.parity` header/garbage -> open succeeds and rebuilds valid parity.
    let sidecar = parity_sidecar_path(&wal);
    fs::write(&sidecar, b"GARBAGE_PARITY_DATA").unwrap();
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    drop(reopened);
    assert_eq!(verify_and_heal_wal_file(&wal).unwrap(), 0);

    // Case 2: valid `.parity` belonging to a DIFFERENT file of the exact same byte length
    // (differing in > 2 sectors!) -> open STILL succeeds and rebuilds valid parity for `wal`.
    let other = dir.join("other.wal");
    fs::write(&other, vec![0xCCu8; wal_len as usize]).unwrap();
    write_wal_parity_sidecar(&other).unwrap();
    fs::copy(parity_sidecar_path(&other), &sidecar).unwrap();

    let reopened2 = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened2.state_merkle_root(), expected_root);
    drop(reopened2);
    assert_eq!(verify_and_heal_wal_file(&wal).unwrap(), 0);
    let _ = fs::remove_dir_all(&dir);
}

/// Regression lock for `WAL Audit C-1` & `H-5`: `commit_group` rolls back in-memory state and
/// `next_seq` bit-for-bit via `LedgerUndoLog` when disk commit fails, and `rollback_group` cleanly
/// reverts an uncommitted group.
#[test]
fn commit_group_failure_and_rollback_restore_exact_state_via_undo_log_c1_h5() {
    let dir = env::temp_dir().join(format!("xcr_wal_h5_group_rb_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");

    let (a, rec_a) = account_record(0x31, 100);
    let (b, rec_b) = account_record(0x32, 200);
    let (c, rec_c) = account_record(0x33, 300);

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(rec_a).unwrap();
    let root_before = ledger.state_merkle_root();
    let seq_before = ledger.record_count();

    // 1. Explicit `rollback_group` restores state bit-for-bit.
    ledger.begin_group();
    ledger.append(rec_b.clone()).unwrap();
    ledger.append(rec_c.clone()).unwrap();
    assert!(ledger.accounts.contains_key(&b) && ledger.accounts.contains_key(&c));
    assert_ne!(ledger.state_merkle_root(), root_before);
    ledger.rollback_group();
    assert!(!ledger.accounts.contains_key(&b) && !ledger.accounts.contains_key(&c));
    assert_eq!(ledger.state_merkle_root(), root_before);
    assert_eq!(ledger.record_count(), seq_before);

    // 2. Disk failure during multi-frame `commit_group` (directory blocking `.pending` path)
    // rolls back in-memory state and `next_seq` bit-for-bit!
    let pending = crate::ledger::group_pending_path(&wal);
    fs::create_dir(&pending).unwrap();
    ledger.begin_group();
    ledger.append(rec_b.clone()).unwrap();
    ledger.append(rec_c.clone()).unwrap();
    assert!(ledger.commit_group().is_err());
    assert!(!ledger.accounts.contains_key(&b) && !ledger.accounts.contains_key(&c));
    assert_eq!(ledger.state_merkle_root(), root_before);
    assert_eq!(ledger.record_count(), seq_before);
    fs::remove_dir(&pending).unwrap();

    // 3. Single-frame group commits cleanly in one `sync_data()` without creating `.pending`, and
    // a subsequent reopen matches exact state.
    ledger.begin_group();
    ledger.append(rec_b).unwrap();
    ledger.commit_group().unwrap();
    assert!(!pending.exists());
    assert!(ledger.accounts.contains_key(&a) && ledger.accounts.contains_key(&b));
    let root_after = ledger.state_merkle_root();
    drop(ledger);

    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_after);
    assert!(reopened.accounts.contains_key(&a) && reopened.accounts.contains_key(&b));
    assert!(!reopened.accounts.contains_key(&c));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn persistent_ledger_cold_state_eviction_promotion_and_lossless_streaming_compaction() {
    let dir = env::temp_dir().join(format!("xcr_wal_cold_state_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");
    let disk_dir = dir.join("disk_state");

    let mut ledger = PersistentLedger::open_with_disk_state(
        &wal,
        &disk_dir,
        crate::DiskStateStoreConfig {
            memtable_flush_bytes: 16 * 1024,
            max_sstables: 4,
            ..crate::DiskStateStoreConfig::default()
        },
    )
    .unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(5),
            minted_emission: Amount::from_credits(10_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();

    let mut addrs = Vec::new();
    for i in 0..40u8 {
        let kp = Keypair::from_seed(
            SignatureScheme::AccountSchnorr25519,
            [i.wrapping_add(1); 32],
        );
        let mut st = AccountState::new(Amount::from_credits(100).unwrap(), NO_LIMIT);
        st.nonce = u64::from(i);
        st.current_day = u64::from(i / 4);
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: st,
            })
            .unwrap();
        addrs.push(kp.address());
    }
    ledger
        .append_snapshot_nosync(WalRecord::SnapshotPqPool {
            nullifiers: Vec::new(),
            notes: vec![vec![0xAB; 48], vec![0xCD; 48]],
            roots: vec![Hash32::from_bytes([0xEE; 32])],
            frontier: vec![0x77; 128],
            pool_balance: Amount::from_bits(500),
        })
        .unwrap();
    ledger.flush_wal().unwrap();

    let root_before = ledger.state_merkle_root();
    let total_before = ledger.total_live_accounted_bits();

    // Flush all cold state and verify streaming range reads + staging sync ingestion.
    let spill = ledger.flush_cold_state_to_disk().unwrap();
    assert_eq!(spill.accounts_written, 40);
    assert_eq!(spill.pq_notes_written, 2);

    let page = ledger
        .snapshot_range_stream(Some(crate::COLD_ACCOUNT_PREFIX), Some(b"acct;"), 15)
        .unwrap();
    assert_eq!(page.entries.len(), 15);
    assert!(page.has_more);

    let staged = ledger
        .stage_verified_sync_records(
            99,
            vec![
                (b"sync:k1".to_vec(), b"v1".to_vec()),
                (b"sync:k2".to_vec(), b"v2".to_vec()),
            ],
        )
        .unwrap()
        .unwrap();
    assert_eq!(staged.entry_count, 2);

    // Pin the hottest account and evict 30 cold accounts out of hot RAM.
    // `cold_eviction_enabled` defaults to `false` on `open_with_disk_state` (`RB1-CRIT-04`).
    assert!(!ledger.cold_eviction_enabled());
    ledger.set_cold_eviction_enabled(true);
    let mut pinned = BTreeSet::new();
    pinned.insert(addrs[39]);
    let evicted = ledger.evict_cold_accounts_keeping_hot(10, &pinned).unwrap();
    assert_eq!(evicted, 30);
    assert_eq!(ledger.accounts.len(), 10);
    assert!(ledger.accounts.contains_key(&addrs[39]));
    // State Merkle root & conservation totals remain bit-for-bit identical!
    assert_eq!(ledger.state_merkle_root(), root_before);
    assert_eq!(ledger.total_live_accounted_bits(), total_before);

    // Cold account lookup & promotion from DiskStateStore works seamlessly.
    let cold_addr = addrs[0];
    assert!(!ledger.accounts.contains_key(&cold_addr));
    let cold_loaded = ledger
        .load_account_cold_or_hot(&cold_addr)
        .unwrap()
        .unwrap();
    assert_eq!(
        cold_loaded.state.balance,
        Amount::from_credits(100).unwrap()
    );
    assert_eq!(
        ledger.load_pq_pool_note_cold_or_hot(1).unwrap().as_deref(),
        Some(&[0xCD; 48][..])
    );

    // Streaming compaction MUST remain 100% lossless even while 29 accounts are cold-evicted!
    assert!(ledger.promote_cold_account(&cold_addr).unwrap());
    assert!(!ledger.promote_cold_account(&cold_addr).unwrap());
    assert_eq!(ledger.accounts.len(), 11);
    let compacted_records = ledger.compact_checkpoint_streaming().unwrap();
    assert!(compacted_records >= 40);
    assert_eq!(ledger.state_merkle_root(), root_before);

    // Append a fresh post-compaction record to verify seq rebasing after zero-reload compaction!
    let kp_new = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xF9; 32]);
    let seq_after = ledger
        .append(WalRecord::UpsertAccount {
            address: kp_new.address(),
            public_key: kp_new.public_key(),
            state: AccountState::new(Amount::from_credits(50).unwrap(), NO_LIMIT),
        })
        .unwrap();
    assert_eq!(seq_after, compacted_records + 1);
    let root_after_new = ledger.state_merkle_root();
    drop(ledger);

    // Reopen fresh WAL from disk: ALL 41 accounts (hot + previously cold-evicted + post-compact)
    // replay with bit-for-bit identical Merkle root!
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.accounts.len(), 41);
    assert_eq!(reopened.state_merkle_root(), root_after_new);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn streaming_cow_disk_snapshot_serves_verified_pages_in_o_chunk_ram() {
    let dir = env::temp_dir().join(format!("xcr_wal_cow_snap_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");
    let snap_path = dir.join("epoch_10.xcrsnp");

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(10),
            minted_emission: Amount::from_credits(5_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for i in 0..80u8 {
        let kp = Keypair::from_seed(
            SignatureScheme::AccountSchnorr25519,
            [i.wrapping_add(10); 32],
        );
        ledger
            .append_nosync(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(Amount::from_credits(10).unwrap(), NO_LIMIT),
            })
            .unwrap();
    }
    ledger.flush_wal().unwrap();

    // Small 2 KiB page size forces multiple pages for 80 accounts.
    let handle = ledger
        .create_disk_snapshot(&snap_path, b"commit-10".to_vec(), 2048)
        .unwrap();
    assert_eq!(handle.header().epoch, EpochId(10));
    assert_eq!(handle.header().state_root, ledger.state_merkle_root());
    assert!(handle.page_count() >= 3);

    // Stream all pages back via `open_streaming_snapshot_reader` and decode every `WalRecord`.
    let mut reader = crate::open_streaming_snapshot_reader(&snap_path).unwrap();
    let mut decoded_total = 0u64;
    let mut pages_seen = 0u64;
    while let Some((idx, page_bytes)) = reader.next_page().unwrap() {
        assert_eq!(idx, pages_seen);
        let recs = crate::DiskSnapshotHandle::decode_wal_record_page(&page_bytes).unwrap();
        assert!(!recs.is_empty());
        decoded_total += recs.len() as u64;
        pages_seen += 1;
    }
    assert_eq!(pages_seen, handle.page_count());
    assert_eq!(decoded_total, handle.header().item_count);
    assert!(decoded_total >= 81);

    // Tampering a byte in page 0 MUST be caught by SHA3-256 verification on `read_page`.
    let mut corrupted = fs::read(&snap_path).unwrap();
    corrupted[0] ^= 0xFF;
    let bad_path = dir.join("corrupt.xcrsnp");
    fs::write(&bad_path, &corrupted).unwrap();
    let bad_handle = crate::DiskSnapshotHandle::open(&bad_path).unwrap();
    assert!(bad_handle.read_page(0).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn batched_async_wal_group_commit_buffers_flushes_and_interleaves_monotonically() {
    use std::time::Duration;

    let dir = env::temp_dir().join(format!("xcr_wal_group_batch_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    let file_len_before = fs::metadata(&wal).unwrap().len();

    // Buffer 10 records with zero disk writes / zero fsyncs.
    let mut batch = Vec::new();
    for i in 1..=10u8 {
        let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [i; 32]);
        batch.push(WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: AccountState::new(Amount::from_credits(10).unwrap(), NO_LIMIT),
        });
    }
    let buffered = ledger.append_group_buffered(batch).unwrap();
    assert_eq!(buffered, 10);
    assert_eq!(ledger.pending_group_commit_len().0, 10);
    assert!(ledger.should_flush_pending_group_commit(5, 1_000_000, Duration::from_secs(60)));
    // File length on disk has NOT grown yet!
    assert_eq!(fs::metadata(&wal).unwrap().len(), file_len_before);

    // Buffered atomic operation commits into the same pending buffer; rollback leaves it clean.
    let err_res: io::Result<()> = ledger.execute_atomic_operation_buffered(|staged| {
        let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xA1; 32]);
        staged.append_nosync(WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: AccountState::new(Amount::from_credits(5).unwrap(), NO_LIMIT),
        })?;
        Err(io::Error::other("simulated failure"))
    });
    assert!(err_res.is_err());
    assert_eq!(ledger.pending_group_commit_len().0, 10);

    ledger
        .execute_atomic_operation_buffered(|staged| {
            let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xA2; 32]);
            staged.append_nosync(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(Amount::from_credits(5).unwrap(), NO_LIMIT),
            })?;
            Ok(())
        })
        .unwrap();
    assert_eq!(ledger.pending_group_commit_len().0, 11);

    // Single flush writes all 11 records + 1 sync_data().
    let flushed = ledger.flush_pending_group_commit().unwrap();
    assert_eq!(flushed, 11);
    assert_eq!(ledger.pending_group_commit_len(), (0, 0));
    assert!(fs::metadata(&wal).unwrap().len() > file_len_before);

    // Interleave: buffer 2 more, then execute a synchronous `append()` (e.g. consensus seal)
    // and verify the buffered frames drain BEFORE the sync frame with contiguous sequence numbers!
    let kp_b = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xB1; 32]);
    let kp_s = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xB2; 32]);
    ledger
        .append_group_buffered(vec![WalRecord::UpsertAccount {
            address: kp_b.address(),
            public_key: kp_b.public_key(),
            state: AccountState::new(Amount::from_credits(7).unwrap(), NO_LIMIT),
        }])
        .unwrap();
    assert_eq!(ledger.pending_group_commit_len().0, 1);
    ledger
        .append(WalRecord::UpsertAccount {
            address: kp_s.address(),
            public_key: kp_s.public_key(),
            state: AccountState::new(Amount::from_credits(8).unwrap(), NO_LIMIT),
        })
        .unwrap();
    assert_eq!(ledger.pending_group_commit_len(), (0, 0));

    // Compact via streaming compaction, buffer 1 more, flush, and reopen to verify end-to-end.
    ledger.compact_checkpoint_streaming().unwrap();
    let kp_post = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xB3; 32]);
    ledger
        .append_group_buffered(vec![WalRecord::UpsertAccount {
            address: kp_post.address(),
            public_key: kp_post.public_key(),
            state: AccountState::new(Amount::from_credits(9).unwrap(), NO_LIMIT),
        }])
        .unwrap();
    assert_eq!(ledger.flush_pending_group_commit().unwrap(), 1);
    let expected_root = ledger.state_merkle_root();
    drop(ledger);

    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.accounts.len(), 14);
    assert_eq!(reopened.state_merkle_root(), expected_root);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_c01_cold_evicted_node_vs_full_ram_node_bit_identical_parity_no_wipe_no_resurrection() {
    use xcr_primitives::DigestWidth;

    let dir = env::temp_dir().join(format!("xcr_wal_c_c01_parity_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let ram_wal = dir.join("ram.wal");
    let cold_wal = dir.join("cold.wal");
    let cold_disk = dir.join("cold_disk");

    let mut full_ram = PersistentLedger::open(&ram_wal).unwrap();
    let mut cold_node = PersistentLedger::open_with_disk_state(
        &cold_wal,
        &cold_disk,
        crate::DiskStateStoreConfig {
            memtable_flush_bytes: 8 * 1024,
            max_sstables: 2,
            sync_on_write: false,
        },
    )
    .unwrap();

    // Guard check: `full_ram` has no disk store -> safe no-op returning Ok(0).
    assert!(!full_ram.cold_eviction_enabled());
    assert_eq!(
        full_ram
            .evict_cold_accounts_keeping_hot(1, &BTreeSet::new())
            .unwrap(),
        0
    );

    // Seed identical Epoch 5 settlement + 30 accounts on BOTH nodes.
    let settle = WalRecord::RecordEpochSettlement {
        epoch: EpochId(5),
        minted_emission: Amount::from_credits(100_000).unwrap(),
        worker_fees: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: Vec::new(),
    };
    full_ram.append(settle.clone()).unwrap();
    cold_node.append(settle).unwrap();

    let mut keypairs = Vec::new();
    for i in 0..30u8 {
        let kp = Keypair::from_seed(
            SignatureScheme::AccountSchnorr25519,
            [i.wrapping_add(11); 32],
        );
        let mut st = AccountState::new(Amount::from_credits(100).unwrap(), NO_LIMIT);
        st.nonce = u64::from(i) + 1;
        st.current_day = u64::from(i / 5);
        let rec = WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: st,
        };
        full_ram.append_nosync(rec.clone()).unwrap();
        cold_node.append_nosync(rec).unwrap();
        keypairs.push(kp);
    }
    full_ram.flush_wal().unwrap();
    cold_node.flush_wal().unwrap();

    // Guard check: explicitly disabling cold eviction makes eviction a safe no-op.
    cold_node.set_cold_eviction_enabled(false);
    assert!(!cold_node.cold_eviction_enabled());
    assert_eq!(
        cold_node
            .evict_cold_accounts_keeping_hot(5, &BTreeSet::new())
            .unwrap(),
        0
    );
    assert_eq!(cold_node.accounts.len(), 30);

    // Re-enable cold eviction and evict 25 accounts out of hot RAM on `cold_node`.
    cold_node.set_cold_eviction_enabled(true);
    let mut pinned = BTreeSet::new();
    pinned.insert(keypairs[29].address());
    let evicted = cold_node
        .evict_cold_accounts_keeping_hot(5, &pinned)
        .unwrap();
    assert_eq!(evicted, 25);
    assert_eq!(cold_node.accounts.len(), 5);
    assert_eq!(full_ram.accounts.len(), 30);

    // Pick 4 cold-evicted accounts on `cold_node`:
    let cold_addrs: Vec<Address> = keypairs
        .iter()
        .map(Keypair::address)
        .filter(|a| !cold_node.accounts.contains_key(a))
        .collect();
    assert_eq!(cold_addrs.len(), 25);
    let cold_upsert_kp = keypairs
        .iter()
        .find(|kp| kp.address() == cold_addrs[0])
        .unwrap();
    let cold_fastpay_addr = cold_addrs[1];
    let cold_archive_stub_addr = cold_addrs[2];
    let cold_archive_root_only_addr = cold_addrs[3];

    let assert_full_parity = |label: &str, ram: &PersistentLedger, cold: &PersistentLedger| {
        assert_eq!(
            cold.state_merkle_root(),
            ram.state_merkle_root(),
            "{label}: state_merkle_root diverged!"
        );
        assert_eq!(
            cold.state_commitment(DigestWidth::Bits384),
            ram.state_commitment(DigestWidth::Bits384),
            "{label}: 384-bit commitment diverged!"
        );
        assert_eq!(
            cold.state_commitment(DigestWidth::Bits512),
            ram.state_commitment(DigestWidth::Bits512),
            "{label}: 512-bit commitment diverged!"
        );
        assert_eq!(
            cold.state_commitment_true_384_hot_and_cold().unwrap(),
            ram.state_commitment_true_384(),
            "{label}: true 384-bit commitment diverged!"
        );
        assert_eq!(
            cold.total_live_accounted_bits(),
            ram.total_live_accounted_bits(),
            "{label}: total_live_accounted_bits diverged!"
        );
        assert_eq!(
            cold.total_account_count_hot_and_cold().unwrap(),
            ram.accounts.len() as u64,
            "{label}: total account count diverged!"
        );
        for w in [
            DigestWidth::Bits256,
            DigestWidth::Bits384,
            DigestWidth::Bits512,
        ] {
            assert_eq!(
                cold.digest_accounts_for_width(w).unwrap(),
                ram.digest_accounts_for_width(w).unwrap(),
                "{label}: digest_accounts_for_width({w:?}) diverged!"
            );
        }
        // Disk snapshots (`XCRSNP01`) MUST produce bit-identical `snapshot_digest` & page streams!
        let snap_ram_path = dir.join(format!("snap_ram_{label}.xcrsnp"));
        let snap_cold_path = dir.join(format!("snap_cold_{label}.xcrsnp"));
        let snap_ram = ram
            .create_disk_snapshot(&snap_ram_path, b"parity".to_vec(), 2048)
            .unwrap();
        let snap_cold = cold
            .create_disk_snapshot(&snap_cold_path, b"parity".to_vec(), 2048)
            .unwrap();
        assert_eq!(
            snap_cold.header().snapshot_digest,
            snap_ram.header().snapshot_digest,
            "{label}: XCRSNP01 snapshot_digest diverged!"
        );
        assert_eq!(snap_cold.page_count(), snap_ram.page_count());
        for p in 0..snap_ram.page_count() {
            assert_eq!(
                snap_cold.read_page(p).unwrap(),
                snap_ram.read_page(p).unwrap(),
                "{label}: XCRSNP01 page {p} bytes diverged!"
            );
        }
    };

    // Checkpoint 1: Immediate post-eviction parity.
    assert_full_parity("post_evict", &full_ram, &cold_node);

    // Checkpoint 2: Upsert balance/reward onto a cold-evicted account WITHOUT manual promotion!
    // Must promote automatically -> zero balance wipe, zero double-count, zero duplicate state_tree leaf!
    let prev_upsert = cold_node
        .load_account_cold_or_hot(&cold_upsert_kp.address())
        .unwrap()
        .unwrap();
    let mut updated_st = prev_upsert.state.clone();
    updated_st.balance = updated_st
        .balance
        .checked_add(Amount::from_credits(75).unwrap())
        .unwrap();
    updated_st.nonce += 1;
    let upsert_rec = WalRecord::UpsertAccount {
        address: cold_upsert_kp.address(),
        public_key: cold_upsert_kp.public_key(),
        state: updated_st,
    };
    full_ram.append(upsert_rec.clone()).unwrap();
    cold_node.append(upsert_rec).unwrap();
    assert_eq!(
        cold_node
            .load_account_cold_or_hot(&cold_upsert_kp.address())
            .unwrap()
            .unwrap()
            .state
            .balance,
        Amount::from_credits(175).unwrap()
    );
    assert_full_parity("post_cold_upsert", &full_ram, &cold_node);

    // Checkpoint 3: Fast-pay spend from a cold-evicted account WITHOUT manual promotion!
    let stealth_dst = Address::from_bytes([0xDD; 32]);
    let fp_rec = WalRecord::RecordFastFinality {
        tx_id: Hash32::from_bytes([0x41; 32]),
        sender: cold_fastpay_addr,
        new_nonce: 99,
        new_balance: Amount::from_credits(80).unwrap(),
        new_daily_spent: Amount::from_credits(20).unwrap(),
        day_index: 1,
        recipient_stealth: stealth_dst,
        stealth_amount: Amount::from_credits(20).unwrap(),
        fee_worker: Amount::ZERO,
        fee_burned: Amount::ZERO,
        nullifier: Some(Hash32::from_bytes([0x42; 32])),
        epoch: EpochId(6),
    };
    full_ram.append(fp_rec.clone()).unwrap();
    cold_node.append(fp_rec).unwrap();
    assert_full_parity("post_cold_fastpay", &full_ram, &cold_node);

    // Checkpoint 4: Archive cold-evicted accounts via BOTH `archive_accounts` (`WithStub`) AND
    // `WalRecord::ArchiveRootOnly`, then compact `DiskStateStore` + `compact_checkpoint_streaming()`!
    let batch_ram = full_ram
        .archive_accounts(&[cold_archive_stub_addr], EpochId(2_000_000), false)
        .unwrap()
        .expect("full_ram must archive account");
    let batch_cold = cold_node
        .archive_accounts(&[cold_archive_stub_addr], EpochId(2_000_000), false)
        .unwrap()
        .expect("cold_node must automatically promote & archive cold account");
    assert_eq!(batch_cold.tree.root(), batch_ram.tree.root());

    let (root_only_rec, _, _) = full_ram
        .archive_root_only_plan(
            &[cold_archive_root_only_addr],
            EpochId(2_000_001),
            Amount::from_credits(1).unwrap(),
            false,
        )
        .unwrap()
        .expect("full_ram must plan root-only archival");
    full_ram.append(root_only_rec.clone()).unwrap();
    cold_node.append(root_only_rec).unwrap();

    // Compact DiskStateStore and assert ZERO resurrection of either archived cold account!
    cold_node.disk_state_store().unwrap().compact().unwrap();
    assert_eq!(
        cold_node
            .load_account_cold_or_hot(&cold_archive_stub_addr)
            .unwrap(),
        None,
        "archived cold account (WithStub) resurrected in DiskStateStore!"
    );
    assert_eq!(
        cold_node
            .load_account_cold_or_hot(&cold_archive_root_only_addr)
            .unwrap(),
        None,
        "archived cold account (RootOnly) resurrected in DiskStateStore!"
    );
    assert_full_parity("post_cold_archive", &full_ram, &cold_node);

    // Unconditional pre-swap state_merkle_root + 384-bit verification inside streaming compaction!
    full_ram.compact_checkpoint_streaming().unwrap();
    cold_node.compact_checkpoint_streaming().unwrap();
    assert_full_parity("post_compaction", &full_ram, &cold_node);

    // Reopen BOTH WALs from disk: ZERO resurrection, bit-identical state roots & 28 live accounts!
    let expected_root = full_ram.state_merkle_root();
    let expected_true_384 = full_ram.state_commitment_true_384();
    drop(full_ram);
    drop(cold_node);

    let ram_reopened = PersistentLedger::open(&ram_wal).unwrap();
    let cold_reopened = PersistentLedger::open(&cold_wal).unwrap();
    assert_eq!(ram_reopened.accounts.len(), 28);
    assert_eq!(cold_reopened.accounts.len(), 28);
    assert!(!cold_reopened.accounts.contains_key(&cold_archive_stub_addr));
    assert!(
        !cold_reopened
            .accounts
            .contains_key(&cold_archive_root_only_addr)
    );
    assert_eq!(cold_reopened.state_merkle_root(), expected_root);
    assert_eq!(cold_reopened.state_commitment_true_384(), expected_true_384);
    assert_eq!(
        cold_reopened.accounts[&cold_upsert_kp.address()]
            .state
            .balance,
        Amount::from_credits(175).unwrap()
    );
    assert_eq!(
        cold_reopened.accounts[&cold_fastpay_addr].state.balance,
        Amount::from_credits(80).unwrap()
    );

    // Checkpoint 5: `adopt_staged_wal_verified` unconditionally rejects mismatched state root
    // or 384-bit commitment BEFORE swapping, leaving live WAL untouched!
    let mut target_ledger = PersistentLedger::open(dir.join("target.wal")).unwrap();
    let orig_root = target_ledger.state_merkle_root();
    let staged_copy = dir.join("staged_copy.wal");
    fs::copy(&cold_wal, &staged_copy).unwrap();

    let wrong_root = Hash32::from_bytes([0xFF; 32]);
    assert!(
        target_ledger
            .adopt_staged_wal_verified(&staged_copy, wrong_root, None)
            .is_err()
    );
    assert_eq!(target_ledger.state_merkle_root(), orig_root);

    let mut wrong_384 = expected_true_384;
    wrong_384[0] ^= 0x01;
    assert!(
        target_ledger
            .adopt_staged_wal_verified(&staged_copy, expected_root, Some(wrong_384))
            .is_err()
    );
    assert_eq!(target_ledger.state_merkle_root(), orig_root);

    target_ledger
        .adopt_staged_wal_verified(&staged_copy, expected_root, Some(expected_true_384))
        .unwrap();
    assert_eq!(target_ledger.state_merkle_root(), expected_root);
    assert_eq!(target_ledger.state_commitment_true_384(), expected_true_384);

    drop(ram_reopened);
    drop(cold_reopened);
    drop(target_ledger);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn group_commit_tracks_nosync_and_buffered_sink_batches_sync_now_true_rb1_m1() {
    use std::time::Duration;

    let dir = env::temp_dir().join(format!("xcr_wal_group_sync_now_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let kp1 = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xC1; 32]);
    let kp2 = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xC2; 32]);
    let kp3 = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xC3; 32]);

    // 1. `append_nosync` MUST make `should_flush_pending_group_commit` trigger and return the
    //    real flushed count from `flush_pending_group_commit()`.
    ledger
        .append_nosync(WalRecord::UpsertAccount {
            address: kp1.address(),
            public_key: kp1.public_key(),
            state: AccountState::new(Amount::from_credits(10).unwrap(), NO_LIMIT),
        })
        .unwrap();
    assert!(ledger.should_flush_pending_group_commit(1, 1_000_000, Duration::from_secs(60)));
    assert_eq!(ledger.flush_pending_group_commit().unwrap(), 1);
    assert!(!ledger.should_flush_pending_group_commit(1, 1, Duration::ZERO));

    // 2. `RB1-M1`: `with_engine_and_buffered_sink` MUST buffer BOTH `sync_now = false` AND
    //    `sync_now = true` (e.g. `apply_certified_fast_pay_into_wal`) into `pending_batch_bytes`
    //    without writing or fsyncing until `flush_pending_group_commit()` / `sync_durably()`!
    let len_before = fs::metadata(&wal).unwrap().len();
    ledger
        .with_engine_and_buffered_sink(|engine, sink| {
            engine.validate_and_append_batch(
                sink,
                vec![WalRecord::UpsertAccount {
                    address: kp2.address(),
                    public_key: kp2.public_key(),
                    state: AccountState::new(Amount::from_credits(20).unwrap(), NO_LIMIT),
                }],
                false,
            )
        })
        .unwrap();
    assert_eq!(ledger.pending_group_commit_len().0, 1);
    assert_eq!(fs::metadata(&wal).unwrap().len(), len_before);

    ledger
        .with_engine_and_buffered_sink(|engine, sink| {
            engine.validate_and_append_batch(
                sink,
                vec![WalRecord::OpenSeal {
                    epoch: EpochId(1),
                    time_unix: 1_798_761_660,
                }],
                true,
            )
        })
        .unwrap();
    assert_eq!(
        ledger.pending_group_commit_len().0,
        2,
        "RB1-M1: sync_now = true inside with_engine_and_buffered_sink must stay buffered for group commit"
    );
    assert!(ledger.pending_group_commit_len().1 > 0);
    assert_eq!(
        fs::metadata(&wal).unwrap().len(),
        len_before,
        "RB1-M1: buffered group commit must not write to credit.wal before flush"
    );

    // Flushing persists both buffered frames in one write + fsync.
    assert_eq!(ledger.flush_pending_group_commit().unwrap(), 2);
    assert_eq!(ledger.pending_group_commit_len(), (0, 0));
    let len_after_flush = fs::metadata(&wal).unwrap().len();
    assert!(len_after_flush > len_before);

    // 3. Synchronous `with_engine_and_sink` (`PersistentWalSink`) STILL writes and fsyncs
    //    immediately on `sync_now = true` (write-before-sign durability preserved!).
    ledger
        .with_engine_and_sink(|engine, sink| {
            engine.validate_and_append_batch(
                sink,
                vec![WalRecord::UpsertAccount {
                    address: kp3.address(),
                    public_key: kp3.public_key(),
                    state: AccountState::new(Amount::from_credits(30).unwrap(), NO_LIMIT),
                }],
                true,
            )
        })
        .unwrap();
    assert_eq!(ledger.pending_group_commit_len(), (0, 0));
    assert!(fs::metadata(&wal).unwrap().len() > len_after_flush);

    let root = ledger.state_merkle_root();
    drop(ledger);

    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.accounts.len(), 3);
    assert_eq!(reopened.state_merkle_root(), root);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn open_with_disk_state_purges_stale_archived_and_presync_cold_accounts_rb1_crit_04() {
    let dir = env::temp_dir().join(format!(
        "xcr_wal_rb1_crit_04_crash_resurrect_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");
    let disk_dir = dir.join("disk_state");

    let cfg = crate::DiskStateStoreConfig {
        memtable_flush_bytes: 8 * 1024,
        max_sstables: 4,
        sync_on_write: false,
    };

    let mut ledger = PersistentLedger::open_with_disk_state(&wal, &disk_dir, cfg).unwrap();
    // Default invariant: `cold_eviction_enabled` MUST be `false` by default!
    assert!(!ledger.cold_eviction_enabled());

    let settle = WalRecord::RecordEpochSettlement {
        epoch: EpochId(1),
        minted_emission: Amount::from_credits(1_000).unwrap(),
        worker_fees: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: Vec::new(),
    };
    ledger.append(settle).unwrap();

    let live_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xA1; 32]);
    let stale_archived_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xA2; 32]);
    let stale_presync_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xA3; 32]);

    ledger
        .append(WalRecord::UpsertAccount {
            address: live_kp.address(),
            public_key: live_kp.public_key(),
            state: AccountState::new(Amount::from_credits(50).unwrap(), NO_LIMIT),
        })
        .unwrap();

    // Simulate a crash between WAL commit/swap and `DiskStateStore` purge/tombstone by injecting
    // stale `b"acct:*"` entries directly into `DiskStateStore` for accounts absent from `credit.wal`.
    let store = ledger.disk_state_store().unwrap().clone();
    let stale_archived_state = StoredAccount {
        public_key: stale_archived_kp.public_key(),
        state: AccountState::new(Amount::from_credits(77).unwrap(), NO_LIMIT),
    };
    let stale_presync_state = StoredAccount {
        public_key: stale_presync_kp.public_key(),
        state: AccountState::new(Amount::from_credits(88).unwrap(), NO_LIMIT),
    };
    store
        .try_put_batch(&[
            xcr_state::store::BatchOp::Put(
                crate::ledger::cold_account_key(&stale_archived_kp.address()).to_vec(),
                crate::ledger::encode_cold_account(
                    stale_archived_kp.address(),
                    &stale_archived_state,
                ),
            ),
            xcr_state::store::BatchOp::Put(
                crate::ledger::cold_account_key(&stale_presync_kp.address()).to_vec(),
                crate::ledger::encode_cold_account(
                    stale_presync_kp.address(),
                    &stale_presync_state,
                ),
            ),
        ])
        .unwrap();
    drop(store);
    drop(ledger);

    // Reopen via `open_with_disk_state`: stale `b"acct:*"` keys MUST be purged automatically!
    let mut reopened = PersistentLedger::open_with_disk_state(&wal, &disk_dir, cfg).unwrap();
    assert!(!reopened.cold_eviction_enabled());
    assert!(
        reopened
            .load_account_cold_or_hot(&stale_archived_kp.address())
            .unwrap()
            .is_none(),
        "stale archived cold account must be purged on open_with_disk_state"
    );
    assert!(
        reopened
            .load_account_cold_or_hot(&stale_presync_kp.address())
            .unwrap()
            .is_none(),
        "stale pre-sync cold account must be purged on open_with_disk_state"
    );
    assert_eq!(reopened.total_account_count_hot_and_cold().unwrap(), 1);

    // Even after enabling cold eviction and evicting the live account, stale keys never resurrect
    // across `for_each_account_hot_and_cold` or `compact_checkpoint_streaming`!
    reopened.set_cold_eviction_enabled(true);
    let evicted = reopened
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .unwrap();
    assert_eq!(evicted, 1);
    assert_eq!(reopened.total_account_count_hot_and_cold().unwrap(), 1);
    reopened.compact_checkpoint_streaming().unwrap();
    assert_eq!(reopened.total_account_count_hot_and_cold().unwrap(), 1);

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn promote_cold_accounts_for_dormancy_sweep_skips_protected_cold_accounts_rb1_crit_04() {
    let dir = env::temp_dir().join(format!(
        "xcr_wal_rb1_crit_04_dormancy_skip_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");
    let disk_dir = dir.join("disk_state");

    let cfg = crate::DiskStateStoreConfig {
        memtable_flush_bytes: 8 * 1024,
        max_sstables: 4,
        sync_on_write: false,
    };
    let mut ledger = PersistentLedger::open_with_disk_state(&wal, &disk_dir, cfg).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();

    // Seed 6 empty accounts: first 4 touched at epoch 1 (protected/excluded), last 2 touched at
    // epoch 2 (archivable). Evict all 6 to DiskStateStore.
    let mut kps = Vec::new();
    for i in 0..6u8 {
        let kp = Keypair::from_seed(
            SignatureScheme::AccountSchnorr25519,
            [i.wrapping_add(0x41); 32],
        );
        let mut st = AccountState::new(Amount::ZERO, NO_LIMIT);
        st.last_touched_epoch = EpochId(if i < 4 { 1 } else { 2 });
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: st,
            })
            .unwrap();
        kps.push(kp);
    }

    let mut excluded = BTreeSet::new();
    for kp in &kps[..4] {
        excluded.insert(kp.address());
    }
    // Also protect kps[0] via on-chain handle so even with empty `excluded` it tests on-chain protection.
    ledger.set_cold_eviction_enabled(true);
    let evicted = ledger
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .unwrap();
    assert_eq!(evicted, 6);
    assert_eq!(ledger.accounts.len(), 0);

    // With max_select = 2, the 4 excluded older cold accounts MUST NOT starve the 2 archivable
    // newer cold accounts!
    let promoted = ledger
        .promote_cold_accounts_for_dormancy_sweep_excluding(100, 10, 5, 0, 0, 2, &excluded)
        .unwrap();
    assert!(promoted >= 2);
    let victims = ledger.select_dormant_archivable_bucketed(100, 10, 5, 0, 0, 2, &excluded);
    assert_eq!(victims.len(), 2);
    assert!(victims.contains(&kps[4].address()));
    assert!(victims.contains(&kps[5].address()));

    drop(ledger);
    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`S1-07`): when `purge_stale_cold_accounts_in_disk_store()` fails AFTER the atomic
/// WAL swap in `import_synced_state_ordered` or `adopt_staged_wal`, `self` MUST ALREADY hold the
/// swapped state matching disk, `self.wal_file` MUST be `Some(...)` (never zombie `None`), and
/// `self.wal_lock` MUST remain exclusively held (a concurrent `PersistentLedger::open` MUST fail
/// with `WouldBlock`)!
#[test]
fn post_swap_purge_error_never_drops_wal_lock_or_leaves_zombie_wal_file_s1_07() {
    let dir = env::temp_dir().join(format!("xcr_wal_s1_07_lock_zombie_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Case 1: `import_synced_state_ordered` with post-swap `DiskStateStore` read failure.
    {
        let wal_path = dir.join("import_case.wal");
        let disk_dir = dir.join("import_disk");
        let cfg = crate::DiskStateStoreConfig {
            memtable_flush_bytes: 1024 * 1024,
            max_sstables: 16,
            sync_on_write: false,
        };
        let mut ledger = PersistentLedger::open_with_disk_state(&wal_path, &disk_dir, cfg).unwrap();

        let kp_old = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x11; 32]);
        let kp_new = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x22; 32]);
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp_old.address(),
                public_key: kp_old.public_key(),
                state: AccountState::new(Amount::from_credits(10).unwrap(), NO_LIMIT),
            })
            .unwrap();
        // Flush a cold account into an SSTable, then corrupt its data block so
        // `purge_stale_cold_accounts_in_disk_store()` returns `Err(InvalidData)` AFTER swap!
        let _ = ledger.flush_cold_state_to_disk().unwrap();
        let store = ledger.disk_state_store().unwrap().clone();
        store.flush().unwrap();
        let sst_file = disk_dir.join("sst-1.dat");
        let mut sst_bytes = fs::read(&sst_file).unwrap();
        sst_bytes[0] ^= 0xFF;
        fs::write(&sst_file, &sst_bytes).unwrap();

        let mut new_accounts = BTreeMap::new();
        new_accounts.insert(
            kp_new.address(),
            StoredAccount {
                public_key: kp_new.public_key(),
                state: AccountState::new(Amount::from_credits(55).unwrap(), NO_LIMIT),
            },
        );
        let err = ledger
            .import_synced_state(
                EpochId(42),
                Amount::from_credits(55).unwrap(),
                Amount::ZERO,
                new_accounts,
                BTreeMap::new(),
                BTreeSet::new(),
                BTreeSet::new(),
            )
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // `S1-07` invariants:
        assert!(
            ledger.wal_file.is_some(),
            "wal_file must stay Some after post-swap purge error"
        );
        assert!(
            ledger.wal_lock.is_some(),
            "wal_lock must NEVER be dropped on post-swap purge error"
        );
        let lock_err = PersistentLedger::open(&wal_path).err().unwrap();
        assert_eq!(
            lock_err.kind(),
            std::io::ErrorKind::WouldBlock,
            "exclusive OS WAL lock must still be held after post-swap purge error"
        );
        // RAM state MUST match the newly swapped disk WAL and remain writable!
        assert_eq!(ledger.latest_epoch, EpochId(42));
        assert!(ledger.accounts.contains_key(&kp_new.address()));
        assert!(!ledger.accounts.contains_key(&kp_old.address()));
        let kp_after = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x33; 32]);
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp_after.address(),
                public_key: kp_after.public_key(),
                state: AccountState::new(Amount::from_credits(7).unwrap(), NO_LIMIT),
            })
            .unwrap();
        let expected_root = ledger.state_merkle_root();
        drop(ledger);

        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), expected_root);
        assert_eq!(reopened.latest_epoch, EpochId(42));
        assert!(reopened.accounts.contains_key(&kp_after.address()));
    }

    // Case 2: `adopt_staged_wal` with post-swap `DiskStateStore` read failure.
    {
        let wal_path = dir.join("adopt_case.wal");
        let staged_path = dir.join("adopt_staged.wal");
        let disk_dir = dir.join("adopt_disk");
        let cfg = crate::DiskStateStoreConfig {
            memtable_flush_bytes: 1024 * 1024,
            max_sstables: 16,
            sync_on_write: false,
        };

        let kp_staged = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x44; 32]);
        let staged_root = {
            let mut staged = PersistentLedger::open(&staged_path).unwrap();
            staged
                .append(WalRecord::RecordEpochSettlement {
                    epoch: EpochId(77),
                    minted_emission: Amount::from_credits(99).unwrap(),
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: Vec::new(),
                })
                .unwrap();
            staged
                .append(WalRecord::UpsertAccount {
                    address: kp_staged.address(),
                    public_key: kp_staged.public_key(),
                    state: AccountState::new(Amount::from_credits(99).unwrap(), NO_LIMIT),
                })
                .unwrap();
            staged.state_merkle_root()
        };

        let mut ledger = PersistentLedger::open_with_disk_state(&wal_path, &disk_dir, cfg).unwrap();
        let kp_old = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x55; 32]);
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp_old.address(),
                public_key: kp_old.public_key(),
                state: AccountState::new(Amount::from_credits(12).unwrap(), NO_LIMIT),
            })
            .unwrap();
        let _ = ledger.flush_cold_state_to_disk().unwrap();
        ledger.disk_state_store().unwrap().flush().unwrap();
        let sst_file = disk_dir.join("sst-1.dat");
        let mut sst_bytes = fs::read(&sst_file).unwrap();
        sst_bytes[0] ^= 0xFF;
        fs::write(&sst_file, &sst_bytes).unwrap();

        let err = ledger.adopt_staged_wal(&staged_path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(ledger.wal_file.is_some());
        assert!(ledger.wal_lock.is_some());
        assert_eq!(
            PersistentLedger::open(&wal_path).err().unwrap().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(ledger.latest_epoch, EpochId(77));
        assert_eq!(ledger.state_merkle_root(), staged_root);
        drop(ledger);

        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), staged_root);
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`S3-03`): proves `stream_contract_snapshot_records` produces the exact canonical
/// record-for-record sequence as `LedgerState::contract_snapshot_records` (streaming in bounded
/// per-table chunks without allocating one giant contract `Vec<WalRecord>`) AND that
/// `compact_checkpoint_streaming` verifies the written checkpoint file in `O(1)` RAM with zero
/// second `LedgerState` reload while preserving exact 256-bit and 384-bit state commitments.
#[test]
fn stream_contract_snapshot_records_matches_canonical_vec_and_compact_streaming_o1_s3_03() {
    use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
    use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
    use xcr_state::archival::{ArchivedBatchRoot, RetiredEraRecord};

    let dir = env::temp_dir().join(format!(
        "xcr_wal_s3_03_stream_compact_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let kp_a = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xA1; 32]);
    let kp_b = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xB2; 32]);
    let asset_id = Hash32::from_bytes([0x77; 32]);
    let anchor_tx = Hash32::from_bytes([0x88; 32]);

    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(9),
            minted_emission: Amount::from_credits(500).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::from_credits(10).unwrap(),
            payouts: vec![(kp_a.address(), Amount::from_credits(5).unwrap())],
        })
        .unwrap();
    ledger
        .append_batch(vec![
            WalRecord::UpsertAccount {
                address: kp_a.address(),
                public_key: kp_a.public_key(),
                state: AccountState::new(Amount::from_credits(200).unwrap(), NO_LIMIT),
            },
            WalRecord::UpsertAccount {
                address: kp_b.address(),
                public_key: kp_b.public_key(),
                state: AccountState::new(Amount::from_credits(150).unwrap(), NO_LIMIT),
            },
            WalRecord::RecordFastFinality {
                tx_id: anchor_tx,
                sender: kp_a.address(),
                new_nonce: 1,
                new_balance: Amount::from_credits(190).unwrap(),
                new_daily_spent: Amount::from_credits(10).unwrap(),
                day_index: 1,
                recipient_stealth: Address::from_bytes([0x99; 32]),
                stealth_amount: Amount::from_credits(10).unwrap(),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: Some(anchor_tx),
                epoch: EpochId(9),
            },
            WalRecord::UpsertVault {
                owner: kp_a.address(),
                timelock_ms: 86_400_000,
                balance: Amount::from_credits(25).unwrap(),
                guardian_threshold: 1,
                pq_guardian_root: Hash32::from_bytes([0x12; 32]),
            },
            WalRecord::UpsertLiquidityPool {
                tx_id: anchor_tx,
                pool: Some(StoredLiquidityPool::constant_product(
                    asset_id,
                    Amount::from_credits(50).unwrap(),
                    10_000,
                    20_000,
                )),
                lp_updates: (0..40u8)
                    .map(|i| {
                        (
                            Address::from_bytes([i + 1; 32]),
                            asset_id,
                            100 + u128::from(i),
                        )
                    })
                    .collect(),
                order_updates: (0..40u64)
                    .map(|i| StoredOrder {
                        order_id: domain_hash("XCR.TEST.S303.ORD", &[&i.to_le_bytes()]),
                        seq_priority: i + 1,
                        maker: kp_a.address(),
                        asset_id,
                        is_sell_asset: true,
                        remaining_units: 10 + i,
                        price_bits_per_unit: 5_000 + u128::from(i),
                        escrowed_xcr: Amount::ZERO,
                        closed: false,
                    })
                    .collect(),
                asset_updates: (0..40u8)
                    .map(|i| {
                        (
                            Address::from_bytes([i + 1; 32]),
                            asset_id,
                            50 + u64::from(i),
                        )
                    })
                    .collect(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            WalRecord::RecordExtensionEntry {
                entry: ExtensionRegistryEntry::new(
                    Hash32::from_bytes([0xE1; 32]),
                    0x03,
                    Hash32::from_bytes([0xE2; 32]),
                    kp_a.address(),
                    Amount::from_bits(1_000),
                ),
            },
            WalRecord::UpsertSwapOffer {
                offer: AtomicSwapOffer {
                    offer_id: Hash32::from_bytes([0xF1; 32]),
                    maker_address: kp_b.address(),
                    maker_pubkey: kp_b.public_key(),
                    xcr_amount: Amount::from_bits(2_000),
                    counter_asset: "BTC".to_owned(),
                    counter_amount: "0.01".to_owned(),
                    hashlock: Hash32::from_bytes([0xF2; 32]),
                    timelock_secs: 7_200,
                    expiry_unix: 2_500_000_000,
                    signature_bytes: vec![0x33; 64],
                },
            },
            WalRecord::RecordArchivedBatchRoot {
                batch: ArchivedBatchRoot {
                    epoch: EpochId(8),
                    root: Hash32::from_bytes([0xC1; 32]),
                    leaf_count: 3,
                    total_archived_bits: 999,
                },
            },
            WalRecord::Archive(ArchiveRecord::StateSnapshot {
                root_only_min_post_archive_nonce: 0,
                root_only_archive_epoch_waterline: EpochId(8),
                dust_swept_bits: 555,
                next_archive_seq: 4,
                retired_era_archives: vec![RetiredEraRecord {
                    era: 0,
                    frozen_note_root: Hash32::from_bytes([0xC2; 32]),
                    retired_at_epoch: 5,
                    unspent_archive_root: Hash32::from_bytes([0xC3; 32]),
                    evicted_nullifier_count: 11,
                    retired_backup_root_384: [0xC9; 48],
                }],
                pq_pool_frozen_era_roots: vec![Hash32::from_bytes([0xC4; 32])],
                pq_pool_era_retired_at: vec![(0, 5)],
                retired_era_backup_roots_384: vec![(0, [0xC9; 48])],
            }),
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema: 2_500_000,
                last_verified_work: 900_000,
                last_distributed_bits: 77_777,
            },
        ])
        .unwrap();

    // 1. Streaming contract snapshot via `LedgerState::for_each_contract_snapshot_record` (`HI-16` / `DM-A3`)
    //    MUST match `LedgerState::contract_snapshot_records` record-for-record.
    let anchor = ledger.default_snapshot_anchor();
    let expected_vec = ledger.contract_snapshot_records(anchor);
    let mut streamed_vec = Vec::new();
    ledger
        .for_each_contract_snapshot_record(anchor, |rec| -> io::Result<()> {
            streamed_vec.push(rec);
            Ok(())
        })
        .unwrap();
    assert_eq!(streamed_vec, expected_vec);

    // 2. Streaming O(1)-RAM compaction verifies written file via streaming verifier + SHA-256
    //    digest, keeps `wal_file` open and `wal_lock` held, and reopens bit-identically!
    let expected_root = ledger.state_merkle_root();
    let expected_384 = ledger.state_commitment_true_384();
    let written_count = ledger.compact_checkpoint_streaming().unwrap();
    assert!(written_count > 0);
    assert!(ledger.wal_file.is_some());
    assert!(ledger.wal_lock.is_some());
    assert_eq!(ledger.state_merkle_root(), expected_root);
    assert_eq!(ledger.state_commitment_true_384(), expected_384);
    drop(ledger);

    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    assert_eq!(reopened.state_commitment_true_384(), expected_384);
    assert_eq!(reopened.book_orders.len(), 40);
    assert_eq!(reopened.amm_lp_shares.len(), 40);
    assert_eq!(reopened.asset_balances.len(), 40);

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`EX-05`): `PersistentLedger::prune_closed_contracts` MUST NEVER mutate
/// `free_transfers_used_today`, `state_tree`, `state_merkle_root()`, or
/// `state_commitment_true_384()` without a WAL record, while still pruning closed non-consensus
/// contract metadata.
#[test]
fn ex05_prune_closed_contracts_preserves_free_transfers_and_state_commitments() {
    let dir = env::temp_dir().join(format!(
        "xcr_wal_ex05_prune_root_preserving_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let alice = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x1A; 32]);
    let tx_id = Hash32::from_bytes([0x2B; 32]);
    ledger
        .append_batch(vec![
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(2),
                minted_emission: Amount::from_credits(100).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            WalRecord::UpsertAccount {
                address: alice.address(),
                public_key: alice.public_key(),
                state: AccountState::new(Amount::from_credits(100).unwrap(), NO_LIMIT),
            },
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id,
                oracle_report: None,
                free_slot: Some((alice.address(), 10, 2)),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            WalRecord::UpsertGroupPledge {
                tx_id: Hash32::from_bytes([0x2C; 32]),
                group_pledge: StoredGroupPledge {
                    group_pledge_id: Hash32::from_bytes([0x2D; 32]),
                    creator: alice.address(),
                    beneficiary: alice.address(),
                    title: "Closed".to_owned(),
                    goal_amount: Amount::from_credits(5).unwrap(),
                    deadline_unix: 1_000,
                    status: 1,
                    pledges: vec![(alice.address(), Amount::from_credits(5).unwrap())],
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
        ])
        .unwrap();

    let root_before = ledger.state_merkle_root();
    let wide_before = ledger.state_commitment_true_384();
    assert_eq!(
        ledger.free_transfers_used_today.get(&(alice.address(), 10)),
        Some(&2)
    );

    // Advance well past day 10 AND past 30-day closed-contract retention:
    // Closed GroupPledge is pruned, while `free_transfers_used_today`, `state_merkle_root()`,
    // and `state_commitment_true_384()` stay 100% BIT-IDENTICAL!
    let evicted = ledger.prune_closed_contracts(50 * 86_400, 3_600);
    assert_eq!(evicted, 1);
    assert!(ledger.group_pledges.is_empty());
    assert_eq!(
        ledger.free_transfers_used_today.get(&(alice.address(), 10)),
        Some(&2)
    );
    assert_eq!(ledger.state_merkle_root(), root_before);
    assert_eq!(ledger.state_commitment_true_384(), wide_before);

    // Reopen WAL to prove bit-identical replay with zero unlogged RAM divergence!
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_before);
    assert_eq!(reopened.state_commitment_true_384(), wide_before);
    assert_eq!(
        reopened
            .free_transfers_used_today
            .get(&(alice.address(), 10)),
        Some(&2)
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`HI-16`): tampering a cold-evicted account's nonce or daily limit inside
/// `DiskStateStore` while preserving the exact total balance sum MUST cause
/// `compact_checkpoint_streaming` to refuse swapping `credit.wal` via per-account
/// `account_leaf_hash` Merkle verification against `state_tree`.
#[test]
fn hi16_compact_checkpoint_streaming_rejects_tampered_cold_account_nonce_and_limit() {
    let dir = env::temp_dir().join(format!("xcr_wal_hi16_cold_tamper_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");
    let disk_dir = dir.join("disk_state");

    let cfg = crate::DiskStateStoreConfig {
        memtable_flush_bytes: 8 * 1024,
        max_sstables: 4,
        sync_on_write: false,
    };
    let mut ledger = PersistentLedger::open_with_disk_state(&wal, &disk_dir, cfg).unwrap();
    let kp_hot = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x41; 32]);
    let kp_cold = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x42; 32]);
    ledger
        .append_batch(vec![
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(3),
                minted_emission: Amount::from_credits(200).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            WalRecord::UpsertAccount {
                address: kp_hot.address(),
                public_key: kp_hot.public_key(),
                state: AccountState::new(Amount::from_credits(100).unwrap(), NO_LIMIT),
            },
            WalRecord::UpsertAccount {
                address: kp_cold.address(),
                public_key: kp_cold.public_key(),
                state: AccountState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(10).unwrap(),
                ),
            },
        ])
        .unwrap();

    ledger.set_cold_eviction_enabled(true);
    let evicted = ledger
        .evict_cold_accounts_keeping_hot(1, &BTreeSet::from([kp_hot.address()]))
        .unwrap();
    assert_eq!(evicted, 1);
    assert!(!ledger.accounts.contains_key(&kp_cold.address()));

    let original_wal_bytes = fs::read(&wal).unwrap();
    let original_root = ledger.state_merkle_root();

    // Tamper `kp_cold`'s nonce AND daily_limit directly in `DiskStateStore` while keeping
    // `balance == 100 XCR` (exact same balance sum!).
    let mut tampered = ledger
        .load_account_cold_or_hot(&kp_cold.address())
        .unwrap()
        .unwrap();
    tampered.state.nonce = 999;
    tampered.state.daily_limit = Amount::from_credits(99).unwrap();
    let raw_key = crate::ledger::cold_account_key(&kp_cold.address()).to_vec();
    let raw_val = crate::ledger::encode_cold_account(kp_cold.address(), &tampered);
    ledger
        .disk_state_store()
        .unwrap()
        .try_put(raw_key, raw_val)
        .unwrap();

    let err = ledger.compact_checkpoint_streaming().expect_err(
        "HI-16: tampered cold account nonce/limit must fail Merkle leaf pre-swap check",
    );
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    // Original `credit.wal` must remain untouched!
    assert_eq!(fs::read(&wal).unwrap(), original_wal_bytes);
    assert_eq!(ledger.state_merkle_root(), original_root);

    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), original_root);
    assert_eq!(reopened.accounts[&kp_cold.address()].state.nonce, 0);
    assert_eq!(
        reopened.accounts[&kp_cold.address()].state.daily_limit,
        Amount::from_credits(10).unwrap()
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`CR-17`): `evict_cold_accounts_keeping_hot` MUST exclude active handle owners,
/// open book-order makers, and accounts with active contract references from cold eviction.
#[test]
fn cr17_evict_cold_accounts_excludes_handles_open_orders_and_active_contracts() {
    let dir = env::temp_dir().join(format!(
        "xcr_wal_cr17_evict_protections_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");
    let disk_dir = dir.join("disk_state");

    let cfg = crate::DiskStateStoreConfig {
        memtable_flush_bytes: 8 * 1024,
        max_sstables: 4,
        sync_on_write: false,
    };
    let mut ledger = PersistentLedger::open_with_disk_state(&wal, &disk_dir, cfg).unwrap();
    let kp_handle = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x61; 32]);
    let kp_maker = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x62; 32]);
    let kp_contract = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x63; 32]);
    let kp_idle = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x64; 32]);

    ledger
        .append_batch(vec![
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_credits(400).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            WalRecord::UpsertAccount {
                address: kp_handle.address(),
                public_key: kp_handle.public_key(),
                state: AccountState::new(Amount::from_credits(100).unwrap(), NO_LIMIT),
            },
            WalRecord::UpsertAccount {
                address: kp_maker.address(),
                public_key: kp_maker.public_key(),
                state: AccountState::new(Amount::from_credits(100).unwrap(), NO_LIMIT),
            },
            WalRecord::UpsertAccount {
                address: kp_contract.address(),
                public_key: kp_contract.public_key(),
                state: AccountState::new(Amount::from_credits(100).unwrap(), NO_LIMIT),
            },
            WalRecord::UpsertAccount {
                address: kp_idle.address(),
                public_key: kp_idle.public_key(),
                state: AccountState::new(Amount::from_credits(100).unwrap(), NO_LIMIT),
            },
            WalRecord::UpsertHandle {
                tx_id: Hash32::from_bytes([0x71; 32]),
                handle: StoredOnchainHandle {
                    name: "alice.xcr".to_owned(),
                    owner: kp_handle.address(),
                    owner_pubkey: kp_handle.public_key(),
                    stealth_uri: String::new(),
                    owner_since_epoch: 1,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            WalRecord::UpsertOrderBook {
                tx_id: Hash32::from_bytes([0x72; 32]),
                order_updates: vec![StoredOrder {
                    order_id: Hash32::from_bytes([0x73; 32]),
                    seq_priority: 1,
                    maker: kp_maker.address(),
                    asset_id: Hash32::from_bytes([0x74; 32]),
                    is_sell_asset: true,
                    remaining_units: 10,
                    price_bits_per_unit: 1_000,
                    escrowed_xcr: Amount::ZERO,
                    closed: false,
                }],
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id: Hash32::from_bytes([0x75; 32]),
                held_payment: Some(StoredHeldPayment {
                    claim_id: Hash32::from_bytes([0x76; 32]),
                    sender: kp_contract.address(),
                    recipient: kp_handle.address(),
                    amount: Amount::from_credits(1).unwrap(),
                    expiry_unix: 2_000_000_000,
                    closed: false,
                }),
                drop_entry: None,
                auto_onboard_account: None,
                asset_supply_update: None,
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                total_burned_delta: Amount::ZERO,
            },
        ])
        .unwrap();

    ledger.set_cold_eviction_enabled(true);
    let evicted = ledger
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .unwrap();
    assert_eq!(evicted, 1, "only idle unreferenced account may be evicted");
    assert!(!ledger.accounts.contains_key(&kp_idle.address()));
    assert!(ledger.accounts.contains_key(&kp_handle.address()));
    assert!(ledger.accounts.contains_key(&kp_maker.address()));
    assert!(ledger.accounts.contains_key(&kp_contract.address()));

    drop(ledger);
    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`CR-16`): proves `pool_merkle_index` persists > 4,096 shielded-pool note
/// commitments across sliding hot window + WAL compaction + reopen and computes exact 32-level
/// Merkle paths for notes `#0`, `#2,048`, and `#4,104` in `O(32)` disk lookups / `O(1)` RAM.
#[test]
fn cr16_pool_merkle_index_serves_verified_witnesses_past_4096_notes_and_after_compaction() {
    let dir = env::temp_dir().join(format!(
        "xcr_wal_cr16_pool_merkle_4105_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");

    let merge_sha = |l: &[u8; 32], r: &[u8; 32]| -> io::Result<[u8; 32]> {
        Ok(domain_hash("XCR.TEST.CR16.MMR", &[l, r]).0)
    };
    let mut empty_roots = [[0u8; 32]; crate::POOL_MERKLE_DEPTH + 1];
    for d in 0..crate::POOL_MERKLE_DEPTH {
        empty_roots[d + 1] = merge_sha(&empty_roots[d], &empty_roots[d]).unwrap();
    }

    let total_notes = 4_105u64;
    let mut expected_cms: Vec<[u8; 32]> = Vec::with_capacity(total_notes as usize);
    {
        let mut ledger = PersistentLedger::open(&wal).unwrap();
        // Append 4,105 notes across 257 batched UpsertPqPool records (16 notes per record + tail).
        let mut idx = 0u64;
        while idx < total_notes {
            let chunk_len = (total_notes - idx).min(16);
            let mut notes = Vec::with_capacity(chunk_len as usize);
            for j in 0..chunk_len {
                let pos = idx + j;
                let cm = domain_hash("XCR.TEST.CR16.LEAF", &[&pos.to_le_bytes()]).0;
                expected_cms.push(cm);
                let mut note_bytes = Vec::with_capacity(48);
                note_bytes.extend_from_slice(&cm);
                note_bytes.extend_from_slice(&pos.to_le_bytes());
                note_bytes.extend_from_slice(&[0xAB; 8]);
                notes.push(note_bytes);
            }
            let tx_id = domain_hash("XCR.TEST.CR16.TX", &[&idx.to_le_bytes()]);
            ledger
                .append_nosync(WalRecord::UpsertPqPool {
                    tx_id,
                    nullifiers: Vec::new(),
                    notes,
                    roots: Vec::new(),
                    frontier: Vec::new(),
                    new_pool_balance: Amount::ZERO,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })
                .unwrap();
            idx += chunk_len;
        }
        ledger.flush_wal().unwrap();
        assert_eq!(ledger.pq_pool_total_notes, total_notes);
        assert!(
            ledger.pq_pool_notes_window_start > 0,
            "hot window must have slid past 4,096 notes"
        );

        let verify_witnesses = |l: &PersistentLedger| {
            let (root, witnesses) = l
                .build_pq_pool_merkle_witnesses(
                    0,
                    total_notes,
                    &[0, 2_048, 4_104],
                    &empty_roots,
                    merge_sha,
                )
                .unwrap()
                .expect("persistent MMR must produce witnesses past 4,096 notes");
            assert_eq!(witnesses.len(), 3);
            for (pos, leaf_cm, siblings) in witnesses {
                assert_eq!(leaf_cm, expected_cms[pos as usize]);
                assert_eq!(siblings.len(), crate::POOL_MERKLE_DEPTH);
                let mut acc = leaf_cm;
                for (d, sib) in siblings.iter().enumerate() {
                    acc = if ((pos >> d) & 1) == 1 {
                        merge_sha(sib, &acc).unwrap()
                    } else {
                        merge_sha(&acc, sib).unwrap()
                    };
                }
                assert_eq!(acc, root, "witness at pos {pos} must verify to era root");
            }
        };

        verify_witnesses(&ledger);

        // Compact WAL (which drops notes < 9 from credit.wal!) and verify witnesses STILL verify
        // both before and after restart!
        ledger.compact_checkpoint_streaming().unwrap();
        verify_witnesses(&ledger);
        drop(ledger);

        let reopened = PersistentLedger::open(&wal).unwrap();
        assert_eq!(reopened.pq_pool_total_notes, total_notes);
        assert!(reopened.pq_pool_notes_window_start > 0);
        verify_witnesses(&reopened);
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`RB2-E1`): archiving a previously cold-evicted account via `ArchiveRootOnly`
/// inside `with_engine_and_sink` (both direct AND inside `begin_group() -> commit_group()`)
/// MUST persist its `DiskStateStore` delete tombstone so `compact_checkpoint_streaming()`
/// (`HI-16`) succeeds cleanly without `InvalidData` or account resurrection, AND committing
/// `> 4,096` shielded-pool notes inside one `with_engine_and_sink` closure preserves note `#0`
/// in `.pool_notes.e0` across compaction and reopen.
#[test]
fn rb2_e1_with_engine_and_sink_tombstones_archived_cold_accounts_and_indexes_over_4096_pool_notes()
{
    let dir = env::temp_dir().join(format!(
        "xcr_wal_rb2_e1_sink_tombstone_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");
    let disk_dir = dir.join("disk_state");

    let cfg = crate::DiskStateStoreConfig {
        memtable_flush_bytes: 8 * 1024,
        max_sstables: 4,
        sync_on_write: false,
    };

    let mut ledger = PersistentLedger::open_with_disk_state(&wal, &disk_dir, cfg).unwrap();
    ledger.set_cold_eviction_enabled(true);

    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();

    let keep_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xE1; 32]);
    let direct_arch_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xE2; 32]);
    let grouped_arch_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xE3; 32]);

    for (kp, bal, day) in [
        (&keep_kp, 100, 10),
        (&direct_arch_kp, 50, 1),
        (&grouped_arch_kp, 60, 2),
    ] {
        let mut st = AccountState::new(Amount::from_credits(bal).unwrap(), NO_LIMIT);
        st.current_day = day;
        st.last_touched_epoch = EpochId(1);
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: st,
            })
            .unwrap();
    }

    // Evict `direct_arch_kp` and `grouped_arch_kp` to cold `DiskStateStore`, keeping `keep_kp` hot.
    let mut pinned = BTreeSet::new();
    pinned.insert(keep_kp.address());
    assert_eq!(
        ledger.evict_cold_accounts_keeping_hot(1, &pinned).unwrap(),
        2
    );
    assert!(!ledger.accounts.contains_key(&direct_arch_kp.address()));
    assert!(!ledger.accounts.contains_key(&grouped_arch_kp.address()));

    // 1. Direct `with_engine_and_sink` committing `ArchiveRootOnly` on promoted `direct_arch_kp`:
    assert!(
        ledger
            .promote_cold_account(&direct_arch_kp.address())
            .unwrap()
    );
    let (direct_rec, _, _) = ledger
        .archive_root_only_plan(
            &[direct_arch_kp.address()],
            EpochId(100),
            Amount::from_bits(1_000),
            true,
        )
        .unwrap()
        .expect("archival plan for direct_arch_kp");
    ledger
        .with_engine_and_sink(|engine, sink| {
            engine.validate_and_append_batch(sink, vec![direct_rec], true)
        })
        .unwrap();
    assert!(!ledger.accounts.contains_key(&direct_arch_kp.address()));
    assert!(
        ledger
            .load_account_cold_or_hot(&direct_arch_kp.address())
            .unwrap()
            .is_none(),
        "RB2-E1: direct with_engine_and_sink ArchiveRootOnly must tombstone cold DiskStateStore"
    );

    // 2. Grouped `begin_group() -> with_engine_and_sink -> commit_group()` (the exact SealCommitTx
    //    pattern!) committing `ArchiveRootOnly` on promoted `grouped_arch_kp`:
    assert!(
        ledger
            .promote_cold_account(&grouped_arch_kp.address())
            .unwrap()
    );
    let (grouped_rec, _, _) = ledger
        .archive_root_only_plan(
            &[grouped_arch_kp.address()],
            EpochId(101),
            Amount::from_bits(1_000),
            true,
        )
        .unwrap()
        .expect("archival plan for grouped_arch_kp");
    ledger.begin_group();
    ledger
        .with_engine_and_sink(|engine, sink| {
            engine.begin_stage().map_err(|e| e.widen())?;
            engine.validate_and_append_batch(
                sink,
                vec![
                    WalRecord::OpenSeal {
                        epoch: EpochId(101),
                        time_unix: 1_798_761_660,
                    },
                    grouped_rec,
                ],
                false,
            )?;
            engine.commit_stage_into(sink, true)
        })
        .unwrap();
    // Before commit_group, cold copy must NOT have been deleted yet; after commit_group it MUST be tombstoned!
    ledger.commit_group().unwrap();
    assert!(!ledger.accounts.contains_key(&grouped_arch_kp.address()));
    assert!(
        ledger
            .load_account_cold_or_hot(&grouped_arch_kp.address())
            .unwrap()
            .is_none(),
        "RB2-E1: grouped with_engine_and_sink ArchiveRootOnly must tombstone cold DiskStateStore on commit_group"
    );

    // 3. `HI-16` streaming compaction MUST succeed cleanly with zero `InvalidData` and zero
    //    resurrection!
    let root_before_compact = ledger.state_merkle_root();
    ledger.compact_checkpoint_streaming().unwrap();
    assert_eq!(ledger.state_merkle_root(), root_before_compact);

    // 4. Committing > 4,096 shielded-pool notes inside ONE `with_engine_and_sink` closure must
    //    persist note #0 into `.pool_notes.e0` even though it is immediately evicted from hot RAM!
    let merge_sha = |l: &[u8; 32], r: &[u8; 32]| -> io::Result<[u8; 32]> {
        Ok(domain_hash("XCR.TEST.RB2E1.MMR", &[l, r]).0)
    };
    let mut empty_roots = [[0u8; 32]; crate::POOL_MERKLE_DEPTH + 1];
    for d in 0..crate::POOL_MERKLE_DEPTH {
        empty_roots[d + 1] = merge_sha(&empty_roots[d], &empty_roots[d]).unwrap();
    }
    let total_notes = 4_105u64;
    let mut expected_cm0 = [0u8; 32];
    let mut expected_last = [0u8; 32];
    let mut recs = Vec::new();
    let mut pos = 0u64;
    while pos < total_notes {
        let end = (pos + 64).min(total_notes);
        let mut notes = Vec::with_capacity((end - pos) as usize);
        for p in pos..end {
            let cm = domain_hash("XCR.TEST.RB2E1.LEAF", &[&p.to_le_bytes()]).0;
            if p == 0 {
                expected_cm0 = cm;
            }
            if p == total_notes - 1 {
                expected_last = cm;
            }
            let mut enc = Vec::with_capacity(48);
            enc.extend_from_slice(&cm);
            enc.extend_from_slice(&p.to_le_bytes());
            enc.extend_from_slice(&[0x55; 8]);
            notes.push(enc);
        }
        recs.push(WalRecord::UpsertPqPool {
            tx_id: domain_hash("XCR.TEST.RB2E1.TX", &[&pos.to_le_bytes()]),
            nullifiers: Vec::new(),
            notes,
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        });
        pos = end;
    }
    ledger
        .with_engine_and_sink(|engine, sink| engine.validate_and_append_batch(sink, recs, true))
        .unwrap();
    assert_eq!(ledger.pq_pool_total_notes, total_notes);
    assert!(ledger.pq_pool_notes_window_start > 0);
    ledger.compact_checkpoint_streaming().unwrap();

    let final_root = ledger.state_merkle_root();
    drop(ledger);

    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), final_root);
    assert!(!reopened.accounts.contains_key(&direct_arch_kp.address()));
    assert!(!reopened.accounts.contains_key(&grouped_arch_kp.address()));
    assert!(reopened.accounts.contains_key(&keep_kp.address()));
    let (mmr_root, witnesses) = reopened
        .build_pq_pool_merkle_witnesses(
            0,
            total_notes,
            &[0, total_notes - 1],
            &empty_roots,
            merge_sha,
        )
        .unwrap()
        .expect("witnesses past 4,096 notes from with_engine_and_sink must survive compaction");
    assert_eq!(witnesses.len(), 2);
    assert_eq!(witnesses[0].1, expected_cm0);
    assert_eq!(witnesses[1].1, expected_last);
    for (p, leaf_cm, sibs) in witnesses {
        let mut acc = leaf_cm;
        for (d, sib) in sibs.iter().enumerate() {
            acc = if ((p >> d) & 1) == 1 {
                merge_sha(sib, &acc).unwrap()
            } else {
                merge_sha(&acc, sib).unwrap()
            };
        }
        assert_eq!(acc, mmr_root);
    }

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`RB2-H1`): verifies all 3 pool Merkle witness index durability invariants:
/// (a) open-stage and open-group calls to `sync_pool_merkle_mmr` / `build_pq_pool_merkle_witnesses`
///     refuse to flush uncommitted notes and leave `.pool_notes`/`.pool_mmr` untouched on rollback,
/// (b) extra unflushed notes in `.pool_notes.e0`/`.pool_mmr.e0` and stray `.e1` files are
///     reconciled & truncated cleanly on `PersistentLedger::open`, and
/// (c) a corrupt `.pool_mmr.e0` header auto-rebuilds cleanly from `.pool_notes.e0`.
#[test]
fn rb2_h1_pool_merkle_index_open_group_guard_startup_reconcile_and_corrupt_mmr_rebuild() {
    use std::io::Write as _;

    let dir = env::temp_dir().join(format!("xcr_wal_rb2_h1_pool_index_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("credit.wal");

    let merge_sha = |l: &[u8; 32], r: &[u8; 32]| -> io::Result<[u8; 32]> {
        Ok(domain_hash("XCR.TEST.RB2H1.MMR", &[l, r]).0)
    };
    let mut empty_roots = [[0u8; 32]; crate::POOL_MERKLE_DEPTH + 1];
    for d in 0..crate::POOL_MERKLE_DEPTH {
        empty_roots[d + 1] = merge_sha(&empty_roots[d], &empty_roots[d]).unwrap();
    }
    let make_note = |tag: u8, pos: u64| -> ([u8; 32], Vec<u8>) {
        let cm = domain_hash("XCR.TEST.RB2H1.LEAF", &[&[tag], &pos.to_le_bytes()]).0;
        let mut enc = Vec::with_capacity(48);
        enc.extend_from_slice(&cm);
        enc.extend_from_slice(&pos.to_le_bytes());
        enc.extend_from_slice(&[tag; 8]);
        (cm, enc)
    };
    let notes_e0 = crate::pool_merkle_index::pool_notes_path(&wal, 0);
    let mmr_e0 = crate::pool_merkle_index::pool_mmr_path(&wal, 0);
    let notes_e1 = crate::pool_merkle_index::pool_notes_path(&wal, 1);
    let mmr_e1 = crate::pool_merkle_index::pool_mmr_path(&wal, 1);

    let (cm0, note0) = make_note(0x10, 0);
    let (cm1_real, note1_real) = make_note(0x20, 1);
    let (_cm1_fake, note1_fake) = make_note(0xEE, 1);
    let (cm2_real, note2_real) = make_note(0x30, 2);

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger
        .append(WalRecord::UpsertPqPool {
            tx_id: domain_hash("XCR.TEST.RB2H1.TX", &[b"0"]),
            nullifiers: Vec::new(),
            notes: vec![note0],
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let _ = ledger
        .build_pq_pool_merkle_witnesses(0, 1, &[0], &empty_roots, merge_sha)
        .unwrap()
        .unwrap();
    let notes_len_after_1 = fs::metadata(&notes_e0).unwrap().len();
    let mmr_len_after_1 = fs::metadata(&mmr_e0).unwrap().len();
    assert_eq!(notes_len_after_1, 16 + 32);
    assert_eq!(
        mmr_len_after_1,
        16 + crate::pool_merkle_index::mmr_size(1) * 32
    );

    // (a) Open WAL group + uncommitted note at local_pos = 1: witness/MMR helpers MUST refuse
    //     to mutate `.pool_notes.e0`/`.pool_mmr.e0`, and rollback_group() leaves disk untouched!
    ledger.begin_group();
    ledger
        .append(WalRecord::UpsertPqPool {
            tx_id: domain_hash("XCR.TEST.RB2H1.TX", &[b"fake1"]),
            nullifiers: Vec::new(),
            notes: vec![note1_fake.clone()],
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(
        ledger
            .build_pq_pool_merkle_witnesses(0, 2, &[0, 1], &empty_roots, merge_sha)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        ledger
            .sync_pool_merkle_mmr(0, 2, merge_sha)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    ledger.sync_pool_note_commitments().unwrap();
    assert_eq!(fs::metadata(&notes_e0).unwrap().len(), notes_len_after_1);
    assert_eq!(fs::metadata(&mmr_e0).unwrap().len(), mmr_len_after_1);
    ledger.rollback_group();
    assert_eq!(fs::metadata(&notes_e0).unwrap().len(), notes_len_after_1);
    assert_eq!(fs::metadata(&mmr_e0).unwrap().len(), mmr_len_after_1);

    // Same check for an open stage (`begin_stage` -> `abort_stage`).
    ledger.begin_stage().unwrap();
    ledger
        .append(WalRecord::UpsertPqPool {
            tx_id: domain_hash("XCR.TEST.RB2H1.TX", &[b"fake1_stage"]),
            nullifiers: Vec::new(),
            notes: vec![note1_fake],
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(
        ledger
            .build_pq_pool_merkle_witnesses(0, 2, &[1], &empty_roots, merge_sha)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    ledger.abort_stage().unwrap();
    assert_eq!(fs::metadata(&notes_e0).unwrap().len(), notes_len_after_1);
    assert_eq!(fs::metadata(&mmr_e0).unwrap().len(), mmr_len_after_1);

    // Commit REAL note #1 at local_pos = 1 and verify witnesses succeed cleanly!
    ledger
        .append(WalRecord::UpsertPqPool {
            tx_id: domain_hash("XCR.TEST.RB2H1.TX", &[b"real1"]),
            nullifiers: Vec::new(),
            notes: vec![note1_real],
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let (root_2, w2) = ledger
        .build_pq_pool_merkle_witnesses(0, 2, &[0, 1], &empty_roots, merge_sha)
        .unwrap()
        .unwrap();
    assert_eq!(w2[0].1, cm0);
    assert_eq!(w2[1].1, cm1_real);
    drop(ledger);

    // (b) Inject an extra unflushed note #2 into `.pool_notes.e0` and `.pool_mmr.e0` plus stray
    //     `.pool_notes.e1`/`.pool_mmr.e1` files before reopen -> `open_internal` reconciles and
    //     truncates cleanly!
    {
        let mut nf = fs::OpenOptions::new().append(true).open(&notes_e0).unwrap();
        nf.write_all(&[0xEE; 32]).unwrap();
        let mut mf = fs::OpenOptions::new().append(true).open(&mmr_e0).unwrap();
        mf.write_all(&[0xEE; 32]).unwrap();
        fs::write(&notes_e1, b"XCRPNCM1\x01\x00\x00\x00\x00\x00\x00\x00").unwrap();
        fs::write(&mmr_e1, b"XCRPMMR1\x01\x00\x00\x00\x00\x00\x00\x00").unwrap();
    }
    assert_eq!(fs::metadata(&notes_e0).unwrap().len(), 16 + 3 * 32);
    let mut reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.pq_pool_total_notes, 2);
    assert_eq!(fs::metadata(&notes_e0).unwrap().len(), 16 + 2 * 32);
    assert_eq!(
        fs::metadata(&mmr_e0).unwrap().len(),
        16 + crate::pool_merkle_index::mmr_size(2) * 32
    );
    assert!(
        !notes_e1.exists(),
        "stray .pool_notes.e1 must be deleted on open"
    );
    assert!(
        !mmr_e1.exists(),
        "stray .pool_mmr.e1 must be deleted on open"
    );

    // Append real note #2 at pos 2 and confirm exact witness verification.
    reopened
        .append(WalRecord::UpsertPqPool {
            tx_id: domain_hash("XCR.TEST.RB2H1.TX", &[b"real2"]),
            nullifiers: Vec::new(),
            notes: vec![note2_real],
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let (root_3, w3) = reopened
        .build_pq_pool_merkle_witnesses(0, 3, &[0, 1, 2], &empty_roots, merge_sha)
        .unwrap()
        .unwrap();
    assert_ne!(root_3, root_2);
    assert_eq!(w3[2].1, cm2_real);

    // (c) Corrupt `.pool_mmr.e0` header -> both runtime rebuild AND reopen auto-rebuild cleanly
    //     from `.pool_notes.e0`!
    fs::write(&mmr_e0, b"BADMAGIC\xFF\xFF\xFF\xFF\x00\x00\x00\x00garbage").unwrap();
    let (rebuilt_rt_root, rebuilt_rt_w) = reopened
        .build_pq_pool_merkle_witnesses(0, 3, &[0, 1, 2], &empty_roots, merge_sha)
        .unwrap()
        .expect("runtime corrupt .pool_mmr header must auto-rebuild from .pool_notes");
    assert_eq!(rebuilt_rt_root, root_3);
    assert_eq!(rebuilt_rt_w, w3);

    drop(reopened);
    fs::write(&mmr_e0, b"CORRUPT!\x99\x00\x00\x00\x00\x00\x00\x00").unwrap();
    let reopened2 = PersistentLedger::open(&wal).unwrap();
    let (rebuilt_open_root, rebuilt_open_w) = reopened2
        .build_pq_pool_merkle_witnesses(0, 3, &[0, 1, 2], &empty_roots, merge_sha)
        .unwrap()
        .expect("post-open corrupt .pool_mmr header must auto-rebuild from .pool_notes");
    assert_eq!(rebuilt_open_root, root_3);
    assert_eq!(rebuilt_open_w, w3);

    drop(reopened2);
    let _ = fs::remove_dir_all(&dir);
}
