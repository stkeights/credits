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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! `key_records` through the ledger store: an account's key record is logged, committed through
//! its Account's slot, survives a restart, a compaction, a snapshot, an archive and a revival,
//! and counts as spending from the Account.

use std::env;
use std::fs;
use std::path::PathBuf;

use xcr_contracts::key_rotation::{KeyRecord, key_record_commitment};
use xcr_contracts::keys::account_keypair;
use xcr_crypto::{HybridKeyBundle, Keypair, PublicKey, domain_hash};
use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32};
use xcr_state::{StoredOnchainHandle, WalRecord};

use crate::*;

fn xcr(n: u64) -> Amount {
    Amount::from_credits(u128::from(n)).unwrap()
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_keyrec_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn bundle(kp: &mut Keypair) -> HybridKeyBundle {
    kp.sign_publishing_key_bundle(b"bundle")
        .unwrap()
        .hybrid_key_bundle()
        .unwrap()
        .clone()
}

fn open_account(ledger: &mut PersistentLedger, address: Address, key: PublicKey, balance: Amount) {
    let next_epoch = if ledger.settled_any {
        EpochId(ledger.latest_epoch.0.saturating_add(1))
    } else {
        EpochId(0)
    };
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: next_epoch,
            minted_emission: balance,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address,
            public_key: key,
            state: AccountState::new(balance, xcr(25)),
        })
        .unwrap();
}

fn rotate(ledger: &mut PersistentLedger, address: Address, record: KeyRecord, fee: Amount) {
    let balance = ledger.accounts[&address].state.balance;
    ledger
        .append(WalRecord::SetKeyRecord {
            tx_id: Some(domain_hash(
                "XCR.TEST.ROTATE",
                &[&record.generation.to_le_bytes()],
            )),
            address,
            record,
            fee_burned: fee,
            account_updates: vec![(address, balance.checked_sub(fee).unwrap())],
        })
        .unwrap();
}

/// Proves CLAIM-SAFE-04b: what a key change does to the ledger, and that it goes everywhere the
/// Account goes.
#[test]
fn a_key_record_moves_the_account_bundle_and_handles_to_the_new_key_and_travels() {
    let dir = temp_dir("travels");
    let path = dir.join("ledger.wal");
    let mut ledger = PersistentLedger::open(&path).unwrap();
    let mut first = account_keypair(&[0x11; 32]);
    let mut second = account_keypair(&[0x22; 32]);
    let addr = first.address();
    open_account(&mut ledger, addr, first.public_key(), xcr(9));
    ledger
        .append(WalRecord::PublishKeyBundle {
            address: addr,
            bundle: bundle(&mut first),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertHandle {
            tx_id: domain_hash("XCR.TEST.HANDLE", &[b"alice"]),
            handle: StoredOnchainHandle {
                name: "alice".to_owned(),
                owner: addr,
                owner_pubkey: first.public_key(),
                stealth_uri: "address/private:demo".to_owned(),
                owner_since_epoch: 7,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_before = ledger.state_merkle_root();
    // With no record, the slot is zero and nothing has changed.
    assert_eq!(ledger.key_commitment(&addr), Hash32::ZERO);
    assert_eq!(ledger.accounts[&addr].state.aux_commitment, Hash32::ZERO);

    let record = KeyRecord {
        generation: 1,
        active_pubkey: second.public_key(),
        escape_root: None,
        escape_signed_only: false,
    };
    let change = WalRecord::SetKeyRecord {
        tx_id: Some(Hash32::from_bytes([1; 32])),
        address: addr,
        record,
        fee_burned: Amount::ZERO,
        account_updates: Vec::new(),
    };
    // A key change spends from the Account even when it charges nothing: a seal must reserve it.
    assert_eq!(ledger.debited_accounts_of(&change), vec![addr]);
    rotate(&mut ledger, addr, record, Amount::from_bits(10));
    let sp = &ledger.accounts[&addr];
    assert_eq!(sp.public_key, second.public_key());
    assert_eq!(
        sp.state.aux_commitment,
        key_record_commitment(&addr, Some(&record))
    );
    assert_ne!(ledger.state_merkle_root(), root_before);
    // The first key's bundle is gone, so the new key can publish its own.
    assert!(!ledger.key_bundles.contains_key(&addr));
    let new_bundle = bundle(&mut second);
    assert!(ledger.key_bundle_fits(&addr, &new_bundle));
    ledger
        .append(WalRecord::PublishKeyBundle {
            address: addr,
            bundle: new_bundle,
        })
        .unwrap();
    // The handle names the new key.
    assert_eq!(ledger.handles["alice"].owner_pubkey, second.public_key());
    let root = ledger.state_merkle_root();

    // Restart, then compaction.
    drop(ledger);
    let mut ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.key_records[&addr], record);
    assert_eq!(ledger.state_merkle_root(), root);
    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let ledger = PersistentLedger::open(&path).unwrap();
    assert_eq!(ledger.key_records[&addr], record);
    assert!(ledger.key_bundles.contains_key(&addr));
    assert_eq!(ledger.state_merkle_root(), root);

    // A joining node that imports the Account and the snapshot records holds the same record
    // and the same Account (nullifiers and the rest of the state come by their own sync items).
    let mut joiner = PersistentLedger::open(dir.join("joiner.wal")).unwrap();
    let sp = ledger.accounts[&addr].clone();
    joiner
        .append(WalRecord::UpsertAccount {
            address: addr,
            public_key: sp.public_key,
            state: sp.state,
        })
        .unwrap();
    for rec in ledger.contract_snapshot_records(None) {
        let bytes = rec.to_tagged_bytes();
        joiner
            .append(WalRecord::from_tagged_bytes(&bytes).unwrap())
            .unwrap();
    }
    assert_eq!(joiner.key_records[&addr], record);
    assert_eq!(joiner.accounts[&addr], ledger.accounts[&addr]);
    assert_eq!(joiner.key_commitment(&addr), ledger.key_commitment(&addr));
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-SAFE-04b: the record outlives the Account (`docs/KEY_ROTATION_PLAN.md` §4, problems
/// 4 and 6): an archived rotated account comes back under its active key, and an Account created
/// again at the address by a payment never answers to the first key.
#[test]
fn a_rotated_account_survives_archiving_and_never_returns_to_its_first_key() {
    let dir = temp_dir("archive");
    let mut ledger = PersistentLedger::open(dir.join("ledger.wal")).unwrap();
    let first = account_keypair(&[0x31; 32]);
    let second = account_keypair(&[0x32; 32]);
    let third = account_keypair(&[0x33; 32]);
    let addr = first.address();
    open_account(&mut ledger, addr, first.public_key(), xcr(9));
    let r1 = KeyRecord {
        generation: 1,
        active_pubkey: second.public_key(),
        escape_root: None,
        escape_signed_only: false,
    };
    rotate(&mut ledger, addr, r1, Amount::ZERO);
    let batch = ledger
        .archive_accounts(&[addr], EpochId(5), false)
        .unwrap()
        .unwrap();
    assert!(!ledger.accounts.contains_key(&addr));
    // The record stays while the Account is archived.
    assert_eq!(ledger.key_records[&addr], r1);
    let (leaf, proof) = batch.tree.prove(&addr).unwrap();
    assert_eq!(leaf.public_key, second.public_key());
    assert_eq!(leaf.aux_commitment, key_record_commitment(&addr, Some(&r1)));

    // Something pays into the address and writes an Account under the first key: the Account
    // takes the record's key and commitment instead.
    open_account(&mut ledger, addr, first.public_key(), xcr(1));
    assert_eq!(ledger.accounts[&addr].public_key, second.public_key());
    assert_eq!(
        ledger.accounts[&addr].state.aux_commitment,
        key_record_commitment(&addr, Some(&r1))
    );
    // The account rotates again from its hot Account; the archived leaf names an older key,
    // and the revival still comes back under the current one.
    let r2 = KeyRecord {
        generation: 2,
        active_pubkey: third.public_key(),
        ..r1
    };
    rotate(&mut ledger, addr, r2, Amount::ZERO);
    ledger
        .revive_archived_account(batch.tree.root(), &leaf, &proof, None)
        .unwrap();
    let sp = &ledger.accounts[&addr];
    assert_eq!(sp.public_key, third.public_key());
    assert_eq!(
        sp.state.aux_commitment,
        key_record_commitment(&addr, Some(&r2))
    );
    assert_eq!(sp.state.balance, xcr(10));
    let _ = fs::remove_dir_all(&dir);
}
