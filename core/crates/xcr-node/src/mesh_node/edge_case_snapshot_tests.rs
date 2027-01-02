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

// Edge-case locks for pin_seal_snapshot / build_sync_items / digest_seal_snapshot correctness.

use super::*;
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_primitives::{AccountState, Amount};
use xcr_wal_store::PersistentLedger;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr_edge_snap_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn digest_of(items: &[SyncItem]) -> Hash32 {
    let mut digest = SnapshotDigest::new();
    for item in items {
        digest.add(item);
    }
    digest.finish()
}

fn seeded_ledger(
    dir: &std::path::Path,
) -> (PersistentLedger, Address, Hash32, Hash32, Hash32, Hash32) {
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x71; 32]);
    let addr = kp.address();
    ledger
        .append(WalRecord::UpsertAccount {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(5).unwrap(),
                Amount::from_bits(u128::from(u64::MAX)),
            ),
        })
        .unwrap();

    let n1 = Hash32::from_bytes([0xa1; 32]);
    let n2 = Hash32::from_bytes([0xa2; 32]);
    let t1 = Hash32::from_bytes([0xb1; 32]);
    let t2 = Hash32::from_bytes([0xb2; 32]);
    ledger.spent_nullifiers.insert(n1);
    ledger.spent_nullifiers.insert(n2);
    ledger.finalized_txs.insert(t1);
    ledger.finalized_txs.insert(t2);
    (ledger, addr, n1, n2, t1, t2)
}

fn seal_body() -> SyncItem {
    SyncItem::SealBody {
        epoch: EpochId(3),
        ops: vec![Hash32::from_bytes([9; 32])],
        reserves: SealReserves::default(),
        settled_fees: Amount::from_bits(7),
        shares: Vec::new(),
    }
}

/// `build_sync_items` must carry every spent nullifier and finalized tx present on the ledger.
#[test]
fn build_sync_items_includes_all_nullifiers_and_finalized_txs() {
    let dir = temp_dir("complete");
    let (ledger, addr, n1, n2, t1, t2) = seeded_ledger(&dir);
    let items = build_sync_items(
        EpochId(4),
        Hash32::from_bytes([3; 32]),
        &SecurityEndurancePool::default(),
        11,
        1_700_000_000,
        &ledger,
        seal_body(),
    );

    let nullifiers: Vec<_> = items
        .iter()
        .filter_map(|i| match i {
            SyncItem::SpentNullifier(h) => Some(*h),
            _ => None,
        })
        .collect();
    let finalized: Vec<_> = items
        .iter()
        .filter_map(|i| match i {
            SyncItem::FinalizedTx(h) => Some(*h),
            _ => None,
        })
        .collect();
    assert!(nullifiers.contains(&n1) && nullifiers.contains(&n2));
    assert!(finalized.contains(&t1) && finalized.contains(&t2));
    assert!(
        items
            .iter()
            .any(|i| matches!(i, SyncItem::Account { address, .. } if *address == addr)),
        "account must appear in the snapshot"
    );
    assert!(matches!(items.first(), Some(SyncItem::Header { .. })));
    assert!(matches!(items.get(1), Some(SyncItem::SealBody { .. })));

    // Digest is order-sensitive: swapping two nullifier items changes the attested root.
    let d0 = digest_of(&items);
    let mut swapped = items.clone();
    let i = swapped
        .iter()
        .position(|i| matches!(i, SyncItem::SpentNullifier(h) if *h == n1))
        .unwrap();
    let j = swapped
        .iter()
        .position(|i| matches!(i, SyncItem::SpentNullifier(h) if *h == n2))
        .unwrap();
    swapped.swap(i, j);
    assert_ne!(digest_of(&swapped), d0);
    let _ = fs::remove_dir_all(&dir);
}

/// Incremental `digest_seal_snapshot` must match digesting the materialized item list, including
/// accounts and finalized txs (seal-path already covers nullifier-only streaming).
#[test]
fn incremental_digest_matches_materialized_items_with_accounts_and_txs() {
    let dir = temp_dir("incr");
    let (ledger, _, _, _, _, _) = seeded_ledger(&dir);
    let body = seal_body();
    let pool = SecurityEndurancePool::default();
    let streamed = digest_seal_snapshot(
        EpochId(4),
        Hash32::from_bytes([3; 32]),
        &pool,
        11,
        1_700_000_000,
        &ledger,
        &body,
    );
    let items = build_sync_items(
        EpochId(4),
        Hash32::from_bytes([3; 32]),
        &pool,
        11,
        1_700_000_000,
        &ledger,
        body,
    );
    assert_eq!(streamed, digest_of(&items));
    let _ = fs::remove_dir_all(&dir);
}

/// Dropping a nullifier from the snapshot must change the attested root vs the full pin.
#[test]
fn omitting_a_nullifier_changes_the_attested_snapshot_root() {
    let items = vec![
        SyncItem::Header {
            active_epoch: EpochId(2),
            settled_epoch: EpochId(1),
            active_epoch_seed: Hash32::from_bytes([1; 32]),
            circulating_supply: Amount::from_bits(100),
            total_burned: Amount::ZERO,
            endurance_balance: Amount::ZERO,
            unsettled_fee_bits: 0,
            seal_time_unix: 1,
        },
        SyncItem::SpentNullifier(Hash32::from_bytes([1; 32])),
        SyncItem::SpentNullifier(Hash32::from_bytes([2; 32])),
        SyncItem::FinalizedTx(Hash32::from_bytes([3; 32])),
    ];
    let ledger_root = Hash32::from_bytes([9; 32]);
    let full = attested_snapshot_root(&ledger_root, &digest_of(&items));
    let mut omitted = items.clone();
    omitted.remove(2);
    assert_ne!(
        attested_snapshot_root(&ledger_root, &digest_of(&omitted)),
        full
    );
}
