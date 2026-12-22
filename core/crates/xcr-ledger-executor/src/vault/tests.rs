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

use super::*;
use xcr_contracts::vault::sign_guardian_cancel;
use xcr_crypto::{EphemeralLeafStore, Keypair, SignatureScheme};
use xcr_primitives::{AccountState, MIN_BASE_FEE_BITS};
use xcr_primitives::{Amount, Hash32};
use xcr_wal_store::StoredGuardianKey;
use xcr_wal_store::WalRecord;

fn temp_ledger(tag: &str) -> (std::path::PathBuf, PersistentLedger) {
    let dir = std::env::temp_dir().join(format!("xcr_vault_legacy_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    (dir, ledger)
}

fn sign_hybrid(kp: &mut Keypair, digest: &Hash32) -> Vec<u8> {
    xcr_contracts::vault::sign_vault_owner(kp, digest)
}

#[test]
fn safety_vault_deposit_queue_and_wots_guardian_emergency_cancel_conserve_supply() {
    let (dir, mut ledger) = temp_ledger("vault_wots");
    let rules = crate::test_genesis_rules();
    let mut owner_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
    let thief_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
    let mut guardian_kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x33; 32]);
    let mut leaf_store = EphemeralLeafStore::default();

    let minted = Amount::from_credits(1_000).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: minted,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: owner_kp.address(),
            public_key: owner_kp.public_key(),
            state: AccountState::new(minted, Amount::from_credits(25).unwrap()),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: thief_kp.address(),
            public_key: thief_kp.public_key(),
            state: AccountState::new(Amount::ZERO, Amount::from_credits(25).unwrap()),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertGuardianKey {
            tx_id: Hash32([0x99; 32]),
            key: StoredGuardianKey {
                owner: owner_kp.address(),
                generation: 1,
                root: guardian_kp.public_key().merkle_root,
                active_from_unix: 100,
                previous_root: Hash32::ZERO,
            },
        })
        .unwrap();

    let mut fees = 0i128;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS * 16);

    // 1. Deposit 800 XCR into Safety Vault (even though Account daily_limit is 25 XCR!).
    let dep_amt = Amount::from_credits(800).unwrap();
    let dep_salt = [1u8; 16];
    let dep_id = vault_deposit_digest(
        &crate::test_chain(),
        &owner_kp.address(),
        dep_amt,
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        &dep_salt,
    );
    let (_, m1, _) = execute_vault_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id: dep_id,
            owner: owner_kp.address(),
            owner_pubkey: owner_kp.public_key(),
            amount: dep_amt,
            timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            fee,
            salt: dep_salt,
            sig: sign_hybrid(&mut owner_kp, &dep_id),
        }),
        &mut ledger,
        &mut fees,
        EpochId(1),
        1_000,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(m1);
    assert_eq!(ledger.vaults[&owner_kp.address()].balance, dep_amt);

    // 2. Queue a 500 XCR withdrawal to thief_kp.
    let q_amt = Amount::from_credits(500).unwrap();
    let q_salt = [2u8; 16];
    let q_id = vault_queue_withdrawal_digest(
        &crate::test_chain(),
        &owner_kp.address(),
        &thief_kp.address(),
        q_amt,
        fee,
        &q_salt,
    );
    let (_, m2, _) = execute_vault_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
            tx_id: q_id,
            owner: owner_kp.address(),
            owner_pubkey: owner_kp.public_key(),
            destination: thief_kp.address(),
            amount: q_amt,
            fee,
            salt: q_salt,
            sig: sign_hybrid(&mut owner_kp, &q_id),
        }),
        &mut ledger,
        &mut fees,
        EpochId(1),
        1_010,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(m2);
    assert_eq!(
        ledger.vaults[&owner_kp.address()].balance,
        Amount::from_credits(300).unwrap()
    );
    assert_eq!(ledger.vaults[&owner_kp.address()].pending.len(), 1);

    // 3. WOTS+ Guardian key emergency-cancels withdrawal #1 with 0 fee!
    let c_salt = [3u8; 16];
    let c_id =
        vault_emergency_cancel_digest(&crate::test_chain(), &owner_kp.address(), 1, true, &c_salt);
    let (g_pk, g_sig) = sign_guardian_cancel(&mut guardian_kp, &mut leaf_store, &c_id).unwrap();
    let (_, m3, _) = execute_vault_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
            tx_id: c_id,
            owner: owner_kp.address(),
            withdrawal_id: 1,
            actor_pubkey: g_pk,
            is_guardian_wots: true,
            salt: c_salt,
            sig: g_sig,
        }),
        &mut ledger,
        &mut fees,
        EpochId(1),
        1_020,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(m3);
    assert_eq!(ledger.vaults[&owner_kp.address()].balance, dep_amt);
    assert!(ledger.vaults[&owner_kp.address()].pending.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression (`DA-C3 F-01E`): matured Safety Vault withdrawal settlement into a cold-evicted
/// `destination` (both through `settle_matured_vault_withdrawals` and through
/// `promote_cold_accounts_for_seal_sweeps` + `xcr_state_transition::vault::settle_matured`), plus
/// queuing a withdrawal to a cold-evicted `destination` (`VaultQueueWithdrawal`), MUST produce
/// bit-identical balances and `state_merkle_root()` vs full-RAM execution!
#[test]
fn da_c3_f01e_matured_safety_vault_withdrawal_into_cold_evicted_destination_matches_full_ram() {
    use std::collections::BTreeSet;
    use xcr_consensus::NetworkProfile;
    use xcr_wal_store::disk_state_store::DiskStateStoreConfig;

    let chain = crate::test_chain();
    let rules = crate::test_genesis_rules();
    let dir_ram =
        std::env::temp_dir().join(format!("xcr_vault_da_c3_f01e_ram_{}", std::process::id()));
    let dir_cold =
        std::env::temp_dir().join(format!("xcr_vault_da_c3_f01e_cold_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_ram);
    let _ = std::fs::remove_dir_all(&dir_cold);
    std::fs::create_dir_all(&dir_ram).unwrap();
    std::fs::create_dir_all(&dir_cold).unwrap();

    let mut ram_ledger = PersistentLedger::open(dir_ram.join("credit.wal")).unwrap();
    let mut cold_ledger = PersistentLedger::open_with_disk_state(
        dir_cold.join("credit.wal"),
        dir_cold.join("cold_kv"),
        DiskStateStoreConfig {
            memtable_flush_bytes: 1024,
            max_sstables: 4,
            sync_on_write: false,
        },
    )
    .unwrap();
    cold_ledger.set_cold_eviction_enabled(true);

    let mut owner_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    let dest_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x72; 32]);
    let owner_init = Amount::from_credits(500).unwrap();
    let dest_init = Amount::from_credits(10).unwrap();

    let seed_records = vec![
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(510).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
        WalRecord::UpsertAccount {
            address: owner_kp.address(),
            public_key: owner_kp.public_key(),
            state: AccountState::new(owner_init, Amount::from_credits(500).unwrap()),
        },
        WalRecord::UpsertAccount {
            address: dest_kp.address(),
            public_key: dest_kp.public_key(),
            state: AccountState::new(dest_init, Amount::from_credits(500).unwrap()),
        },
    ];
    ram_ledger.append_batch(seed_records.clone()).unwrap();
    cold_ledger.append_batch(seed_records).unwrap();

    let exec = crate::LedgerExecutor::new(chain, NetworkProfile::LocalDevnet);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS * 16);
    let dep_amt = Amount::from_credits(100).unwrap();
    let dep_salt = [0x81; 16];
    let dep_id = vault_deposit_digest(
        &chain,
        &owner_kp.address(),
        dep_amt,
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        &dep_salt,
    );
    let dep_req = NodeRpcRequest::VaultDeposit(VaultDepositWire {
        tx_id: dep_id,
        owner: owner_kp.address(),
        owner_pubkey: owner_kp.public_key(),
        amount: dep_amt,
        timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        salt: dep_salt,
        sig: sign_hybrid(&mut owner_kp, &dep_id),
    });
    assert!(
        exec.execute_rpc_at(&mut ram_ledger, &dep_req, EpochId(1), 1_000, &rules)
            .unwrap()
            .mutated
    );
    assert!(
        exec.execute_rpc_at(&mut cold_ledger, &dep_req, EpochId(1), 1_000, &rules)
            .unwrap()
            .mutated
    );
    assert_eq!(
        ram_ledger.state_merkle_root(),
        cold_ledger.state_merkle_root()
    );

    // Evict `dest_kp` to cold disk BEFORE queuing the withdrawal to verify `VaultQueueWithdrawal`
    // promotes `w.destination` too!
    let evicted = cold_ledger
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .unwrap();
    assert!(evicted >= 1);
    assert!(
        !cold_ledger.accounts.contains_key(&dest_kp.address()),
        "destination must be cold-evicted before VaultQueueWithdrawal"
    );

    let wd1_amt = Amount::from_credits(25).unwrap();
    let wd1_salt = [0x82; 16];
    let wd1_id = vault_queue_withdrawal_digest(
        &chain,
        &owner_kp.address(),
        &dest_kp.address(),
        wd1_amt,
        fee,
        &wd1_salt,
    );
    let wd1_req = NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
        tx_id: wd1_id,
        owner: owner_kp.address(),
        owner_pubkey: owner_kp.public_key(),
        destination: dest_kp.address(),
        amount: wd1_amt,
        fee,
        salt: wd1_salt,
        sig: sign_hybrid(&mut owner_kp, &wd1_id),
    });
    let ram_q1 = exec
        .execute_rpc_at(&mut ram_ledger, &wd1_req, EpochId(1), 1_010, &rules)
        .unwrap();
    let cold_q1 = exec
        .execute_rpc_at(&mut cold_ledger, &wd1_req, EpochId(1), 1_010, &rules)
        .unwrap();
    assert!(ram_q1.mutated && cold_q1.mutated);
    assert_eq!(ram_q1.response, cold_q1.response);
    assert_eq!(
        ram_ledger.state_merkle_root(),
        cold_ledger.state_merkle_root()
    );

    // Path A: Evict `dest_kp` to cold disk AGAIN, then settle the matured withdrawal via
    // `settle_matured_vault_withdrawals`!
    let _ = cold_ledger
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .unwrap();
    assert!(
        !cold_ledger.accounts.contains_key(&dest_kp.address()),
        "destination must be cold-evicted before matured settlement"
    );
    let unlock_ms_1 = ram_ledger.vaults[&owner_kp.address()].pending[0].unlock_at_ms;
    let rel_ram = settle_matured_vault_withdrawals(&mut ram_ledger, unlock_ms_1).unwrap();
    let rel_cold = settle_matured_vault_withdrawals(&mut cold_ledger, unlock_ms_1).unwrap();
    assert_eq!(rel_ram, 1);
    assert_eq!(rel_cold, 1);
    assert_eq!(
        cold_ledger.accounts[&dest_kp.address()].state.balance,
        dest_init.checked_add(wd1_amt).unwrap(),
        "DA-C3 F-01E: matured vault withdrawal MUST credit cold-evicted destination, not bounce back"
    );
    assert_eq!(
        cold_ledger.accounts[&dest_kp.address()].state.balance,
        ram_ledger.accounts[&dest_kp.address()].state.balance
    );
    assert_eq!(
        ram_ledger.state_merkle_root(),
        cold_ledger.state_merkle_root(),
        "DA-C3 F-01E: matured vault settlement into cold destination must match full-RAM bit-for-bit"
    );

    // Path B: Queue a second withdrawal, evict `dest_kp` to cold disk, and verify
    // `promote_cold_accounts_for_seal_sweeps` promotes `w.destination` before `settle_matured`!
    let wd2_amt = Amount::from_credits(15).unwrap();
    let wd2_salt = [0x83; 16];
    let wd2_id = vault_queue_withdrawal_digest(
        &chain,
        &owner_kp.address(),
        &dest_kp.address(),
        wd2_amt,
        fee,
        &wd2_salt,
    );
    let wd2_req = NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
        tx_id: wd2_id,
        owner: owner_kp.address(),
        owner_pubkey: owner_kp.public_key(),
        destination: dest_kp.address(),
        amount: wd2_amt,
        fee,
        salt: wd2_salt,
        sig: sign_hybrid(&mut owner_kp, &wd2_id),
    });
    assert!(
        exec.execute_rpc_at(&mut ram_ledger, &wd2_req, EpochId(2), 2_000, &rules)
            .unwrap()
            .mutated
    );
    assert!(
        exec.execute_rpc_at(&mut cold_ledger, &wd2_req, EpochId(2), 2_000, &rules)
            .unwrap()
            .mutated
    );
    let _ = cold_ledger
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .unwrap();
    assert!(!cold_ledger.accounts.contains_key(&dest_kp.address()));

    let promoted =
        crate::hygiene::promote_cold_accounts_for_seal_sweeps(&mut cold_ledger, &BTreeSet::new())
            .unwrap();
    assert!(promoted >= 1);
    assert!(
        cold_ledger.accounts.contains_key(&dest_kp.address()),
        "promote_cold_accounts_for_seal_sweeps must promote pending vault withdrawal destinations"
    );
    let unlock_ms_2 = ram_ledger.vaults[&owner_kp.address()].pending[0].unlock_at_ms;
    let (recs_ram, rel2_ram) =
        xcr_state_transition::vault::settle_matured(&ram_ledger, unlock_ms_2);
    let (recs_cold, rel2_cold) =
        xcr_state_transition::vault::settle_matured(&cold_ledger, unlock_ms_2);
    assert_eq!(rel2_ram, 1);
    assert_eq!(rel2_cold, 1);
    ram_ledger.append_batch(recs_ram).unwrap();
    cold_ledger.append_batch(recs_cold).unwrap();
    assert_eq!(
        ram_ledger.state_merkle_root(),
        cold_ledger.state_merkle_root(),
        "DA-C3 F-01E: seal sweep settlement after promote_cold_accounts_for_seal_sweeps must match full-RAM bit-for-bit"
    );

    drop(ram_ledger);
    drop(cold_ledger);
    let _ = std::fs::remove_dir_all(&dir_ram);
    let _ = std::fs::remove_dir_all(&dir_cold);
}
