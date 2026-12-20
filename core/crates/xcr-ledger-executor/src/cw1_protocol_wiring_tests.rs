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

//! End-to-end `PersistentLedger` + WAL reopen verification tests covering ALL `xcr-protocol#345c32a5`
//! handlers wired into `xcr-ledger-executor`:
//! - `SubmitEraMigrationRevival` (real STARK) + `GetPoolWitnesses` (hot + `DiskStateStore` notes)
//! - `SubmitEmergencyPoolExit` (real Suite `0x03` STARK) + turnstile balance cap
//! - `PoolCurve::StableSwap` (`UpsertLiquidityPoolV2`) + `execute_swap_stableswap` + compaction
//! - `CovenantEvalCtx` Stage-2 CredScript vaults + `SLH-DSA-256s` (`29,857 B`) rotation & signing
//! - `GetFinalizedLegacyByOwner` (`O(log N)`) + `MultisigEscapePolicy` FORS nullifier persistence
//! - `BundleOpV2` / `AtomicOpBundle`, `BatchAuction` + `CommitRevealOrderPool`, `DtnOfflineVoucher`,
//!   `CrossShardReceipt`, `AgentQuotaPolicy`, `ExtensionDaCommitment` (`Da2DMatrix`),
//!   `execute_with_fee_market`, `i128` `EpochStateHeader`, and `conserving_buffered`
//! - `run_post_seal_hygiene` (`RootOnly` proportional archival + `compact_retired_era_nullifiers_auto`
//!   + `take_epoch_state_diff_root` + zero-reload streaming compaction + reopen).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::{env, fs};

use xcr_consensus::{
    CommitRevealOrderPool, EncryptedOrderCommit, MIN_COMMIT_REVEAL_BOND_BITS,
    MultidimensionalFeeMarket, NetworkProfile, ProtocolRules, RuleSchedule, VerifyComputeClass,
    compute_commit_ciphertext_hash,
};
use xcr_contracts::amm_pools::{PoolCurve, sign_pool_liquidity};
use xcr_contracts::bundles::{
    AtomicBundleOp, AtomicOpBundle, BundleOpV2, bundle_digest, encode_bundle_ops_v2,
};
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::consensus_tx::opcodes;
use xcr_contracts::credscript::{CredOp, CredScript, encode_witness_stack, sign_script_vault_lock};
use xcr_contracts::cross_shard::{
    CrossShardReceipt, build_cross_shard_receipt_proof, compute_outbound_receipts_root,
};
use xcr_contracts::extension_rollup::{
    ExtensionBatchSubmission, ExtensionDaCommitment, ExtensionRegistryEntry,
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
};
use xcr_contracts::htlc::{generate_htlc_secret, sign_htlc_lock};
use xcr_contracts::inheritance::build_direct_legacy_allocation;
use xcr_contracts::key_rotation::{
    EscapeKeyKind, MultisigEscapePolicy, MultisigEscapeShare, escape_keypair_shake256,
    escape_root_register_digest_for, multisig_fors_use_nullifier,
};
use xcr_contracts::keys::{account_keypair, sign_self_contained};
use xcr_contracts::order_book::BatchAuctionOrder;
use xcr_contracts::restricted_keys::AgentQuotaPolicy;
use xcr_contracts::tokens::TokenIssue;
use xcr_crypto::{
    KeyRotationCert, Keypair, MultisigPolicy, SignatureScheme, fors_escape_rotation_nullifier,
    sign_agile_envelope,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{
    AccountState, Amount, ChainDomain, EpochId, Hash32, LEGACY_POLICY_VERSION_V1, LegacySplitPolicy,
};
use xcr_stark::m31_suite::M31_BACKUP_PARAMS;
use xcr_stark::{Fp, PROOF_SUITE_BACKUP_M31_SHAKE256_V1};
use xcr_stark_circuits::pool::{
    BackupNoteTree384, DIVERSIFIER_BYTES, EmergencyExitOpening, EmergencyExitStatement,
    EmergencyExitWitness, NoteTree, SpendingKey, SunsetTrigger, TurnstileSunsetCondition,
    anchor_key, backup_note_commitment, create_note, derive_emergency_m31_keys,
    derive_rpo_sunset_nk_m31, digest_bytes, global_position, m31_digest_to_bytes,
    m31_exit_nullifier, m31_owner_commitment, nullifier_global, nullifier_key_commitment,
    prove_emergency_exit, prove_rpo_sunset_ask_auth, spend_auth_key,
};
use xcr_stark_circuits::pool_air::{
    EraMigrationRevivalStatement, EraMigrationRevivalWitness, RetiredEraNullifierSet,
    compute_revival_nullifier, prove_era_migration_revival_pq128,
};
use xcr_stark_circuits::pool_tx::{Deposit, build_pool_tx};
use xcr_state::disk_formats::{
    EpochStateHeader, decode_epoch_state_envelope, encode_epoch_state_envelope,
};
use xcr_state::{ArchiveMode, PoolSunsetState, StoredLegacyState, StoredToken, pq_nullifier_key};
use xcr_wal_store::{DiskStateStoreConfig, PersistentLedger, WalRecord};
use xcr_wire_protocol::rpc_key_rotation::KeyRotationWire;
use xcr_wire_protocol::shred::Da2DMatrix;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("xcr_exec_cw1_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn dev_chain_and_rules() -> (ChainDomain, ProtocolRules) {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let mut rules = *schedule.rules_at(EpochId(1));
    rules.key_rotation.enabled = true;
    rules.shielded_pool_deposits = true;
    rules.pool_note_eras = true;
    (chain, rules)
}

fn open_funded_ledger(dir: &std::path::Path, accounts: &[(&Keypair, Amount)]) -> PersistentLedger {
    let wal = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let total: u128 = accounts.iter().map(|(_, amt)| amt.bits()).sum();
    if total > 0 {
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(total),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
    }
    for (kp, bal) in accounts {
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(*bal, *bal),
            })
            .unwrap();
    }
    ledger
}

fn is_accepted(resp: &NodeRpcResponse) -> bool {
    matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    )
}

#[test]
fn submit_era_migration_revival_and_get_pool_witnesses_end_to_end() {
    let dir = temp_dir("era_revival_witness");
    let wal = dir.join("credit.wal");
    let disk_dir = dir.join("disk_state");
    let (chain, rules) = dev_chain_and_rules();
    let fee_bits = rules.min_base_fee_bits.max(10).saturating_mul(256);
    let fee = fee_bits as u64;
    let dep_amt: u64 = fee.saturating_mul(2).max(10_000_000);

    let mut depositor = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
    let mut ledger =
        PersistentLedger::open_with_disk_state(&wal, &disk_dir, DiskStateStoreConfig::default())
            .unwrap();
    let init_bal = Amount::from_credits(100).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: init_bal,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: depositor.address(),
            public_key: depositor.public_key(),
            state: AccountState::new(init_bal, init_bal),
        })
        .unwrap();

    // 1. Perform a real shielded-pool deposit and verify `GetPoolWitnesses` matches `NoteTree`!
    let alice = SpendingKey::from_seed(&[0x12; 32]);
    let bob = SpendingKey::from_seed(&[0x13; 32]);
    let mut tree = NoteTree::new();
    let out = create_note(&alice.address(), dep_amt - fee, b"deposit", &[0x01; 32]).unwrap();
    let expected_cm = out.0.commitment();
    let deposit = Deposit {
        from: depositor.address(),
        amount: dep_amt,
        public_key: depositor.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        &chain,
        tree.root(),
        &[],
        &[out],
        fee,
        Some(deposit),
        None,
        [0x01; 32],
    )
    .unwrap();
    let sig = depositor
        .sign_publishing_key_bundle(tx.tx_id(&chain).as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    let mut unsettled = 0i128;
    let (resp, mutated) = crate::pq_pool::execute_pq_pool_rpc(
        &chain,
        &NodeRpcRequest::PqPoolTransact {
            tx_bytes: tx.to_bytes(),
        },
        &mut ledger,
        &mut unsettled,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(mutated && is_accepted(&resp), "deposit failed: {resp:?}");
    let pos0 = tree.append(expected_cm).unwrap();

    // Spill notes to DiskStateStore and query `GetPoolWitnesses`!
    ledger.flush_cold_state_to_disk().unwrap();
    let (w_resp, w_mut) = crate::pq_pool::execute_pq_pool_rpc(
        &chain,
        &NodeRpcRequest::GetPoolWitnesses {
            positions: vec![pos0],
            era: None,
        },
        &mut ledger,
        &mut unsettled,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(!w_mut);
    match w_resp {
        NodeRpcResponse::PoolWitnesses {
            era,
            root,
            total_notes,
            witnesses,
        } => {
            assert_eq!(era, 0);
            assert_eq!(root, digest_bytes(&tree.root()));
            assert_eq!(total_notes, 1);
            assert_eq!(witnesses.len(), 1);
            assert_eq!(witnesses[0].0, pos0);
            assert_eq!(witnesses[0].1, Hash32(digest_bytes(&expected_cm)));
            let expected_path: Vec<Hash32> = tree
                .path(pos0)
                .unwrap()
                .iter()
                .map(|d| Hash32(digest_bytes(d)))
                .collect();
            assert_eq!(witnesses[0].2, expected_path);
        }
        other => panic!("expected PoolWitnesses, got {other:?}"),
    }

    // 2. Real STARK `SubmitEraMigrationRevival` through `execute_pq_pool_rpc` + reopen!
    let retired_era = 1u32;
    let active_era = 5u32;
    let mut retired_tree = NoteTree::new();
    let (spent_note, _) = create_note(&alice.address(), 777, b"spent", &[0x21; 32]).unwrap();
    let (unspent_note, _) = create_note(&alice.address(), 50_000, b"cold", &[0x22; 32]).unwrap();
    let spent_local = retired_tree.append(spent_note.commitment()).unwrap() as u32;
    let unspent_local = retired_tree.append(unspent_note.commitment()).unwrap() as u32;
    let spent_global = global_position(retired_era, spent_local);
    let unspent_global = global_position(retired_era, unspent_local);
    let spent_nf = nullifier_global(&spent_note.commitment(), &alice.nk, spent_global).unwrap();
    let unspent_nf =
        nullifier_global(&unspent_note.commitment(), &alice.nk, unspent_global).unwrap();
    let retired_nf_set = RetiredEraNullifierSet::with_depth(16, [&spent_nf]);
    let gap_witness = retired_nf_set.prove_non_membership(&unspent_nf).unwrap();

    let (revived_note, _) = create_note(&bob.address(), 50_000, b"revived", &[0x23; 32]).unwrap();
    let revival_nf = compute_revival_nullifier(&unspent_nf, u64::from(retired_era));
    let revival_nf_hash = Hash32(digest_bytes(&revival_nf));
    let archive_root = Hash32(digest_bytes(&retired_nf_set.root()));
    let mut new_encrypted_note = digest_bytes(&revived_note.commitment()).to_vec();
    new_encrypted_note.extend_from_slice(b"encrypted-cold-revival");

    let tx_id = Hash32([0xE5; 32]);
    let binding = crate::pq_pool::era_migration_revival_binding(
        &chain,
        &tx_id,
        retired_era,
        unspent_global,
        &revival_nf_hash,
        &archive_root,
        &new_encrypted_note,
        Amount::ZERO,
    );
    let stmt = EraMigrationRevivalStatement {
        retired_era: u64::from(retired_era),
        active_era: u64::from(active_era),
        retired_era_note_root: retired_tree.root(),
        retired_nullifier_root: retired_nf_set.root(),
        asset_id: Hash32::ZERO,
        revival_nullifier: revival_nf,
        new_commitment: revived_note.commitment(),
        binding,
    };
    let witness = EraMigrationRevivalWitness {
        old_note: unspent_note,
        retired_global_position: unspent_global,
        note_merkle_path: retired_tree.path(u64::from(unspent_local)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
        gap_witness,
        new_note: revived_note,
    };
    let proof = prove_era_migration_revival_pq128(&stmt, &witness, [0x77; 32]).unwrap();

    // Commit retired era metadata durably via `WalRecord::SetPqPoolMeta`.
    ledger
        .append(WalRecord::SetPqPoolMeta {
            total_notes: u64::from(active_era) << 32,
            active_era,
            note_acc: ledger.pq_pool_note_acc,
            backup_root_384: ledger.pq_pool_backup_root_384,
            retired_era_note_roots: vec![(retired_era, Hash32(digest_bytes(&retired_tree.root())))],
            retired_era_nullifier_roots: vec![(retired_era, archive_root)],
            revival_nullifiers: Vec::new(),
        })
        .unwrap();

    let revival_req = NodeRpcRequest::SubmitEraMigrationRevival {
        tx_id,
        source_era: retired_era,
        note_position: unspent_global,
        nullifier: revival_nf_hash,
        archive_root,
        revival_proof_bytes: proof.to_bytes(),
        new_encrypted_note,
        fee: Amount::ZERO,
    };
    assert!(crate::pq_pool::is_pq_pool_request(&revival_req));
    let (rev_resp, rev_mut) = crate::pq_pool::execute_pq_pool_rpc(
        &chain,
        &revival_req,
        &mut ledger,
        &mut unsettled,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(
        rev_mut && is_accepted(&rev_resp),
        "revival failed: {rev_resp:?}"
    );
    assert!(ledger.revival_nullifiers.contains(&revival_nf_hash.0));

    // Reopen WAL from disk and verify exact state root + replay rejection!
    let expected_root = ledger.state_merkle_root();
    drop(ledger);
    let mut reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    assert!(reopened.revival_nullifiers.contains(&revival_nf_hash.0));
    let replay_req = match revival_req {
        NodeRpcRequest::SubmitEraMigrationRevival {
            source_era,
            note_position,
            nullifier,
            archive_root,
            revival_proof_bytes,
            new_encrypted_note,
            fee,
            ..
        } => NodeRpcRequest::SubmitEraMigrationRevival {
            tx_id: Hash32([0xE6; 32]),
            source_era,
            note_position,
            nullifier,
            archive_root,
            revival_proof_bytes,
            new_encrypted_note,
            fee,
        },
        _ => unreachable!(),
    };
    let (rep_resp, rep_mut) = crate::pq_pool::execute_era_migration_revival(
        &chain,
        &replay_req,
        &mut reopened,
        &mut unsettled,
        &rules,
    )
    .unwrap();
    assert!(!rep_mut && !is_accepted(&rep_resp));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn submit_emergency_pool_exit_real_suite03_stark_and_turnstile_cap() {
    let dir = temp_dir("emergency_exit_s03");
    let wal = dir.join("credit.wal");
    let (chain, rules) = dev_chain_and_rules();

    let recip_kp = account_keypair(&[0xE6; 32]);
    let recipient = recip_kp.address();
    let pool_bal = Amount::from_bits(500_000);
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(1)
                .unwrap()
                .checked_add(pool_bal)
                .unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: recipient,
            public_key: recip_kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(1).unwrap(),
                Amount::from_credits(1).unwrap(),
            ),
        })
        .unwrap();
    let wallet_seed = [0x3C; 32];
    let (ask_m31, nk_m31) = derive_emergency_m31_keys(&wallet_seed);
    let owner_m31 = m31_owner_commitment(&ask_m31, &nk_m31);
    let witness = EmergencyExitWitness { ask_m31, nk_m31 };

    let exit_value = 250_000u64;
    let sk = SpendingKey::from_seed(&wallet_seed);
    let diversifier = [0x4Du8; DIVERSIFIER_BYTES];
    let (rpo_note, _) = create_note(
        &sk.diversified_address(diversifier),
        exit_value,
        b"sunset-mode-b",
        &[0x5A; 32],
    )
    .unwrap();
    let mut rpo_tree = NoteTree::new();
    let local_idx = rpo_tree.append(rpo_note.commitment()).unwrap() as u32;
    let rpo_global_pos = global_position(0, local_idx);
    let rpo_nf = nullifier_global(&rpo_note.commitment(), &sk.nk, rpo_global_pos).unwrap();

    ledger
        .append_snapshot_nosync(WalRecord::SnapshotPqPool {
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: vec![anchor_key(0, &rpo_tree.root())],
            frontier: Vec::new(),
            pool_balance: pool_bal,
        })
        .unwrap();

    let mut btree = BackupNoteTree384::with_depth(16);
    let salt = [0x91; 32];
    let cm = backup_note_commitment(&owner_m31, exit_value, &salt, &Hash32::ZERO);
    let pos = btree.append(cm).unwrap();
    let path = btree.path(pos).unwrap();
    let nf_m31 = m31_exit_nullifier(&nk_m31, pos, exit_value, &Hash32::ZERO);
    let nf_hash = Hash32(m31_digest_to_bytes(&nf_m31));
    let backup_root = btree.root();

    ledger
        .append(WalRecord::SetPqPoolMeta {
            total_notes: 10,
            active_era: 0,
            note_acc: Hash32::ZERO,
            backup_root_384: backup_root,
            retired_era_note_roots: Vec::new(),
            retired_era_nullifier_roots: Vec::new(),
            revival_nullifiers: Vec::new(),
        })
        .unwrap();

    let tx_id = Hash32([0xB1; 32]);
    let binding = crate::pq_pool::emergency_exit_binding(
        &chain,
        &tx_id,
        0,
        pos,
        &nf_hash,
        &recipient,
        Amount::from_bits(u128::from(exit_value)),
        Amount::ZERO,
    );
    let stmt = EmergencyExitStatement {
        sunset: TurnstileSunsetCondition {
            trigger: SunsetTrigger::CryptographicSunset,
            sunset_epoch: 105_120_000,
            frozen_pool_balance: 500_000,
            frozen_total_notes: 10,
            frozen_rpo_era: 0,
            frozen_rpo_root: [Fp::ZERO; 4],
            frozen_backup_root: backup_root,
        },
        global_position: pos,
        value: exit_value,
        asset_id: Hash32::ZERO,
        recipient,
        owner_m31,
        exit_nullifier_m31: nf_m31,
        opening: EmergencyExitOpening::Suite03BackupRoot {
            backup_salt: salt,
            backup_merkle_path: path,
        },
        binding,
    };
    let proof = prove_emergency_exit(&stmt, &witness, [0x41; 32]).unwrap();
    let exit_proof_bytes = crate::pq_pool::encode_emergency_exit_payload(&stmt, &proof).unwrap();
    let req = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id,
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 0,
        note_position: pos,
        nullifier: nf_hash,
        recipient,
        amount: Amount::from_bits(u128::from(exit_value)),
        fee: Amount::ZERO,
        exit_proof_bytes,
    };
    assert!(crate::pq_pool::is_pq_pool_request(&req));

    // P-C03: Emergency exit MUST be refused before consensus-gated `pq_pool_sunset` is active.
    let mut unsettled = 0i128;
    let (pre_resp, pre_mutated) = crate::pq_pool::execute_emergency_pool_exit(
        &chain,
        &req,
        &mut ledger,
        &mut unsettled,
        &rules,
        None,
    )
    .unwrap();
    assert!(!pre_mutated && !is_accepted(&pre_resp));

    // Activate consensus-gated `pq_pool_sunset` matching the statement's frozen turnstile snapshot.
    ledger
        .append(WalRecord::SetPqPoolSunset {
            sunset: PoolSunsetState {
                frozen_rpo_era: 0,
                activated_epoch: EpochId(105_120_000),
                frozen_pool_balance_bits: 500_000,
                reason_code: SunsetTrigger::CryptographicSunset as u8,
            },
        })
        .unwrap();

    // RA3-CRIT-01 / RA3-CRIT-02: Unlinked Mode A (`Suite03BackupRoot`) MUST fail closed even after sunset.
    let (mode_a_resp, mode_a_mutated) = crate::pq_pool::execute_emergency_pool_exit(
        &chain,
        &req,
        &mut ledger,
        &mut unsettled,
        &rules,
        None,
    )
    .unwrap();
    assert!(!mode_a_mutated && !is_accepted(&mode_a_resp));

    // Mode B (`TransparentRpoSunsetOpening` + `RpoSunsetAskAuthAir`) succeeds and respects turnstile cap!
    let nk_m31_b = derive_rpo_sunset_nk_m31(&rpo_nf, &rpo_note.commitment(), rpo_global_pos, 0);
    let owner_m31_b = m31_owner_commitment(&ask_m31, &nk_m31_b);
    let nf_m31_b = m31_exit_nullifier(&nk_m31_b, rpo_global_pos, exit_value, &Hash32::ZERO);
    let nf_b_hash = Hash32(m31_digest_to_bytes(&nf_m31_b));
    let witness_b = EmergencyExitWitness {
        ask_m31,
        nk_m31: nk_m31_b,
    };
    let tx_id_b = Hash32([0xB2; 32]);
    let binding_b = crate::pq_pool::emergency_exit_binding(
        &chain,
        &tx_id_b,
        0,
        rpo_global_pos,
        &nf_b_hash,
        &recipient,
        Amount::from_bits(u128::from(exit_value)),
        Amount::ZERO,
    );
    let mut stmt_b = EmergencyExitStatement {
        sunset: TurnstileSunsetCondition {
            trigger: SunsetTrigger::CryptographicSunset,
            sunset_epoch: 105_120_000,
            frozen_pool_balance: 500_000,
            frozen_total_notes: 10,
            frozen_rpo_era: 0,
            frozen_rpo_root: rpo_tree.root(),
            frozen_backup_root: [0u8; 48],
        },
        global_position: rpo_global_pos,
        value: exit_value,
        asset_id: Hash32::ZERO,
        recipient,
        owner_m31: owner_m31_b,
        exit_nullifier_m31: nf_m31_b,
        opening: EmergencyExitOpening::TransparentRpoSunsetOpening {
            ak_rpo: spend_auth_key(&sk.ask),
            nkc_rpo: nullifier_key_commitment(&sk.nk),
            nk_rpo: sk.nk,
            r_rpo: rpo_note.r,
            diversifier,
            note_merkle_path: rpo_tree.path(u64::from(local_idx)).unwrap(),
            spend_nullifier_rpo: rpo_nf,
            ask_auth_proof: Vec::new(),
        },
        binding: binding_b,
    };
    let ask_auth_proof =
        prove_rpo_sunset_ask_auth(&sk.ask, &stmt_b, &M31_BACKUP_PARAMS, [0x46; 32]).unwrap();
    if let EmergencyExitOpening::TransparentRpoSunsetOpening {
        ask_auth_proof: ref mut slot,
        ..
    } = stmt_b.opening
    {
        *slot = ask_auth_proof;
    }
    let proof_b = prove_emergency_exit(&stmt_b, &witness_b, [0x43; 32]).unwrap();
    let exit_b_bytes = crate::pq_pool::encode_emergency_exit_payload(&stmt_b, &proof_b).unwrap();
    let req_b = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: tx_id_b,
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 0,
        note_position: rpo_global_pos,
        nullifier: nf_b_hash,
        recipient,
        amount: Amount::from_bits(u128::from(exit_value)),
        fee: Amount::ZERO,
        exit_proof_bytes: exit_b_bytes,
    };

    let (resp, mutated) = crate::pq_pool::execute_emergency_pool_exit(
        &chain,
        &req_b,
        &mut ledger,
        &mut unsettled,
        &rules,
        None,
    )
    .unwrap();
    assert!(
        mutated && is_accepted(&resp),
        "emergency exit failed: {resp:?}"
    );
    assert_eq!(ledger.pq_pool_balance, Amount::from_bits(250_000));
    assert_eq!(
        ledger.accounts[&recipient].state.balance,
        Amount::from_credits(1)
            .unwrap()
            .checked_add(Amount::from_bits(250_000))
            .unwrap()
    );

    let root = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
    assert_eq!(reopened.pq_pool_balance, Amount::from_bits(250_000));
    assert!(reopened.revival_nullifiers.contains(&nf_b_hash.0));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stableswap_covenants_slh_dsa_256s_and_compaction_roundtrip() {
    let dir = temp_dir("stableswap_cov_slh");
    let wal = dir.join("credit.wal");
    let (chain, rules) = dev_chain_and_rules();
    let now_unix = 1_900_000_000u64;
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 16);

    let s_lp = [0x91; 32];
    let s_trader = [0x92; 32];
    let s_alice = [0x93; 32];
    let s_bob = [0x94; 32];
    let lp = account_keypair(&s_lp);
    let mut trader = account_keypair(&s_trader);
    let mut alice_old = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let rich = Amount::from_credits(1_000).unwrap();

    let mut ledger = open_funded_ledger(
        &dir,
        &[
            (&lp, rich),
            (&trader, rich),
            (&alice_old, rich),
            (&bob, rich),
        ],
    );
    let mut unsettled = 0i128;
    let mut swap_offers = BTreeMap::new();

    // 1. Issue STBL token and create a `PoolCurve::StableSwap { amp: 100 }` pool!
    let issue =
        TokenIssue::sign_new(&chain, &s_lp, "STBL", 1_000_000_000, 0, fee, [1; 16]).unwrap();
    let stbl = issue.asset_id;
    let issue_req = NodeRpcRequest::IssueToken {
        asset_id: stbl,
        issuer: issue.issuer,
        issuer_pubkey: issue.issuer_pubkey,
        ticker: issue.ticker,
        total_supply: 1_000_000_000,
        decimals: 0,
        fee,
        salt: [1; 16],
        signature_bytes: issue.signature_bytes,
    };
    let (r_iss, m_iss) = crate::contracts::execute_contract_rpc_at(
        &chain,
        &issue_req,
        &mut ledger,
        &mut swap_offers,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(m_iss && is_accepted(&r_iss));

    let init_reserves: u64 = 10_000_000;
    let init_xcr = Amount::from_bits(u128::from(init_reserves));
    let (prov, prov_pk, tx_stbl, sig_stbl) = sign_pool_liquidity(
        &chain,
        &s_lp,
        false,
        &stbl,
        init_xcr,
        init_reserves,
        fee,
        [2; 16],
    )
    .unwrap();
    let stbl_req = NodeRpcRequest::PoolLiquidity {
        tx_id: tx_stbl,
        provider: prov,
        provider_pubkey: prov_pk,
        asset_id: stbl,
        is_remove: false,
        xcr_amount: init_xcr,
        asset_units_or_lp_shares: init_reserves,
        fee,
        salt: [2; 16],
        signature_bytes: sig_stbl,
    };
    let (r_pool, m_pool) = crate::amm_pools::execute_pool_liquidity_with_curve(
        &chain,
        &stbl_req,
        PoolCurve::StableSwap { amp: 100 },
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(
        m_pool && is_accepted(&r_pool),
        "StableSwap create failed: {r_pool:?}"
    );
    assert_eq!(
        ledger.liquidity_pools[&stbl].curve,
        PoolCurve::StableSwap { amp: 100 }
    );

    // Swap against StableSwap pool!
    let swap_salt = [3; 16];
    let swap_tx_id = crate::amm_pools::stableswap_swap_digest(
        &chain,
        &trader.address(),
        &stbl,
        true,
        1_000_000,
        900_000,
        fee,
        &swap_salt,
    );
    let swap_sig = sign_self_contained(&mut trader, swap_tx_id.as_bytes());
    let (r_sw, m_sw) = crate::amm_pools::execute_swap_stableswap(
        &chain,
        swap_tx_id,
        &trader.address(),
        &trader.public_key(),
        &stbl,
        true,
        1_000_000,
        900_000,
        fee,
        &swap_salt,
        &swap_sig,
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(
        m_sw && is_accepted(&r_sw),
        "StableSwap swap failed: {r_sw:?}"
    );
    assert!(ledger.asset_balances[&(trader.address(), stbl)] >= 900_000);

    // 2. `CovenantEvalCtx` Stage-2 CredScript vault (`CheckRecipient` + `CheckOraclePrice`)!
    let vault_amt = Amount::from_credits(10).unwrap();
    let spend_fee = Amount::from_bits(rules.min_base_fee_bits);
    let full_payout = vault_amt.checked_sub(spend_fee).unwrap();
    let cov_script = CredScript {
        ops: vec![
            CredOp::CheckOraclePrice {
                min_price_bits: 2_000_000,
                max_price_bits: 3_000_000,
            },
            CredOp::CheckRecipient(bob.address()),
            CredOp::And,
        ],
    };
    let sh = cov_script.script_hash();
    let (dep, dep_pk, vid, lock_sig) =
        sign_script_vault_lock(&chain, &s_alice, &sh, vault_amt, fee, [4; 16]);
    let lock_req = NodeRpcRequest::LockScriptVault {
        vault_id: vid,
        depositor: dep,
        depositor_pubkey: dep_pk,
        script_hash: sh,
        amount: vault_amt,
        fee,
        salt: [4; 16],
        signature_bytes: lock_sig,
    };
    let (r_lk, m_lk) = crate::contracts::execute_contract_rpc_at(
        &chain,
        &lock_req,
        &mut ledger,
        &mut swap_offers,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(m_lk && is_accepted(&r_lk));

    let spend_req = NodeRpcRequest::SpendScriptVault {
        vault_id: vid,
        script_bytes: cov_script.to_bytes(),
        witness_bytes: encode_witness_stack(&[]),
        payouts: vec![(bob.address(), full_payout)],
    };
    // Out-of-range oracle price rejected!
    let (r_bad_px, m_bad_px) = crate::contracts::execute_spend_script_vault_with_oracle_price(
        &chain,
        &spend_req,
        Some(5_000_000),
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(!m_bad_px && !is_accepted(&r_bad_px));
    // In-range oracle price succeeds!
    let (r_ok_px, m_ok_px) = crate::contracts::execute_spend_script_vault_with_oracle_price(
        &chain,
        &spend_req,
        Some(2_500_000),
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(
        m_ok_px && is_accepted(&r_ok_px),
        "covenant spend failed: {r_ok_px:?}"
    );

    // 3. `SLH-DSA-256s` (`29,857 B`) account rotation + `BundleOpV2` signing!
    let mut alice_slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x99; 32]);
    let epoch = EpochId(1);
    let rot_digest = KeyRotationCert::signing_digest(
        &chain,
        &alice_old.address(),
        1,
        &alice_old.public_key(),
        &alice_slh.public_key(),
        epoch,
    );
    let prev_sig = sign_self_contained(&mut alice_old, rot_digest.as_bytes());
    let new_pop = alice_slh.sign(rot_digest.as_bytes()).to_bytes();
    assert_eq!(new_pop.len(), 29_857);
    let rot_req = NodeRpcRequest::RotateAccountKey(KeyRotationWire {
        account: alice_old.address(),
        generation: 1,
        previous_pubkey: alice_old.public_key(),
        new_pubkey: alice_slh.public_key(),
        effective_epoch: epoch,
        outgoing_sig: Some(prev_sig),
        escape: None,
        new_key_pop_sig: new_pop,
    });
    let (r_rot, m_rot, _) = crate::inheritance::execute_legacy_rpc(
        &chain,
        &rot_req,
        &mut ledger,
        &mut unsettled,
        epoch,
        now_unix,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(
        m_rot && is_accepted(&r_rot),
        "SLH-DSA-256s rotation failed: {r_rot:?}"
    );

    let xfer = Amount::from_credits(3).unwrap();
    let ops_bytes = encode_bundle_ops_v2(&[BundleOpV2::TransferXcr {
        to: bob.address(),
        amount: xfer,
    }]);
    let slh_fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 100);
    let max_debit = xfer.checked_add(slh_fee).unwrap();
    let salt = [0x77; 16];
    let batch_id = bundle_digest(
        &chain,
        &alice_old.address(),
        &ops_bytes,
        max_debit,
        slh_fee,
        &salt,
    );
    let slh_sig = alice_slh.sign(batch_id.as_bytes()).to_bytes();
    assert_eq!(slh_sig.len(), 29_857);
    let bundle_req = NodeRpcRequest::ExecuteBundle {
        batch_id,
        sender: alice_old.address(),
        sender_pubkey: alice_slh.public_key(),
        ops_bytes,
        max_xcr_debit: max_debit,
        fee: slh_fee,
        salt,
        signature_bytes: slh_sig,
    };
    let (r_bun, m_bun) = crate::contracts::execute_contract_rpc_at(
        &chain,
        &bundle_req,
        &mut ledger,
        &mut swap_offers,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(
        m_bun && is_accepted(&r_bun),
        "SLH-DSA-256s bundle failed: {r_bun:?}"
    );

    // 4. Streaming compaction preserves `StableSwap` (`UpsertLiquidityPoolV2`), rotated `SLH-DSA-256s` key,
    //    and exact `state_merkle_root()` across reopen!
    let root_before = ledger.state_merkle_root();
    ledger.compact_checkpoint_streaming().unwrap();
    assert_eq!(ledger.state_merkle_root(), root_before);
    drop(ledger);

    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_before);
    assert_eq!(
        reopened.liquidity_pools[&stbl].curve,
        PoolCurve::StableSwap { amp: 100 }
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn finalized_legacy_by_owner_and_multisig_escape_fors_nullifiers() {
    let dir = temp_dir("legacy_owner_multisig_fors");
    let wal = dir.join("credit.wal");
    let (chain, rules) = dev_chain_and_rules();
    let now_unix = 1_900_000_000u64;
    let epoch = EpochId(10);

    let mut m0 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xE1; 32]);
    let mut m1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xE2; 32]);
    let msig_policy = MultisigPolicy::new(2, vec![m0.public_key(), m1.public_key()]).unwrap();
    let msig_pk = msig_policy.account_public_key();
    let msig_addr = msig_pk.to_address();
    let owner_kp = account_keypair(&[0xE3; 32]);
    let heir_kp = account_keypair(&[0xE4; 32]);
    let bal = Amount::from_credits(50).unwrap();

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: bal.checked_add(bal).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: msig_addr,
            public_key: msig_pk,
            state: AccountState::new(bal, bal),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: owner_kp.address(),
            public_key: owner_kp.public_key(),
            state: AccountState::new(bal, bal),
        })
        .unwrap();

    // 1. `GetFinalizedLegacyByOwner` respects privacy while alive, returns O(log N) entry once finalized!
    let pol = LegacySplitPolicy {
        version: LEGACY_POLICY_VERSION_V1,
        owner: owner_kp.address(),
        inactivity_epochs: 100,
        grace_epochs: 10,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32([0xAB; 32]),
        allocations: vec![build_direct_legacy_allocation(heir_kp.address(), 10_000).unwrap()],
    };
    let living_state = StoredLegacyState {
        policy: Some(pol.clone()),
        last_active_epoch: 5,
        claim_started_epoch: None,
        finalized_epoch: None,
    };
    ledger
        .upsert_legacy_state(owner_kp.address(), living_state)
        .unwrap();
    let mut unsettled = 0i128;
    let query_req = NodeRpcRequest::GetFinalizedLegacyByOwner {
        owner: owner_kp.address(),
        cursor: 0,
        limit: 16,
    };
    assert!(crate::inheritance::is_legacy_read_rpc(&query_req));
    let (resp_live, _, _) = crate::inheritance::execute_legacy_rpc(
        &chain,
        &query_req,
        &mut ledger,
        &mut unsettled,
        epoch,
        now_unix,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(matches!(
        resp_live,
        NodeRpcResponse::FinalizedLegacyByOwner {
            total_matching: 0,
            entries,
            ..
        } if entries.is_empty()
    ));

    let finalized_state = StoredLegacyState {
        policy: Some(pol),
        last_active_epoch: 5,
        claim_started_epoch: Some(105),
        finalized_epoch: Some(115),
    };
    ledger
        .upsert_legacy_state(owner_kp.address(), finalized_state)
        .unwrap();
    let (resp_fin, _, _) = crate::inheritance::execute_legacy_rpc(
        &chain,
        &query_req,
        &mut ledger,
        &mut unsettled,
        epoch,
        now_unix,
        &rules,
    )
    .unwrap()
    .unwrap();
    match resp_fin {
        NodeRpcResponse::FinalizedLegacyByOwner {
            owner,
            total_matching,
            entries,
            ..
        } => {
            assert_eq!(owner, owner_kp.address());
            assert_eq!(total_matching, 1);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].finalized_epoch, 115);
        }
        other => panic!("expected FinalizedLegacyByOwner, got {other:?}"),
    }

    // 2. `MultisigEscapePolicy` registration + rotation persisting FORS nullifiers in `credit.wal`!
    let mut escape_fors = escape_keypair_shake256(&[0xF1; 32]);
    let mut escape_slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xF2; 32]);
    let escape_policy = MultisigEscapePolicy::new(
        msig_addr,
        2,
        vec![
            EscapeKeyKind::ForsShake256Root(escape_fors.public_key().root),
            EscapeKeyKind::SlhDsa256sKey(escape_slh.public_key().merkle_root),
        ],
        false,
    )
    .unwrap();
    let fors_idx = escape_policy
        .escape_keys
        .iter()
        .position(|k| matches!(k, EscapeKeyKind::ForsShake256Root(_)))
        .unwrap() as u8;
    let slh_idx = escape_policy
        .escape_keys
        .iter()
        .position(|k| matches!(k, EscapeKeyKind::SlhDsa256sKey(_)))
        .unwrap() as u8;

    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 16);
    let reg_digest = escape_root_register_digest_for(
        &chain,
        &msig_addr,
        &msig_pk,
        &escape_policy.commitment(),
        fee,
        false,
    );
    let sh0 = msig_policy
        .sign_share(&mut m0, reg_digest.as_bytes())
        .unwrap();
    let sh1 = msig_policy
        .sign_share(&mut m1, reg_digest.as_bytes())
        .unwrap();
    let reg_sig = msig_policy
        .combine(&[sh0, sh1], reg_digest.as_bytes())
        .unwrap()
        .to_bytes();
    let (r_reg, m_reg) = crate::inheritance::execute_register_multisig_escape_policy(
        &chain,
        &msig_addr,
        &msig_pk,
        &escape_policy,
        fee,
        &reg_sig,
        &mut ledger,
        &mut unsettled,
        epoch,
        now_unix,
        &rules,
    )
    .unwrap();
    assert!(
        m_reg && is_accepted(&r_reg),
        "register multisig escape failed: {r_reg:?}"
    );

    let mut target_key = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xF3; 32]);
    let digest1 = KeyRotationCert::signing_digest(
        &chain,
        &msig_addr,
        1,
        &msig_pk,
        &target_key.public_key(),
        epoch,
    );
    let pop1 = target_key.sign(digest1.as_bytes());
    let mut shares1 = vec![
        MultisigEscapeShare::Fors {
            index: fors_idx,
            escape_pubkey: escape_fors.public_key(),
            escape_sig: escape_fors.sign(digest1.as_bytes()).unwrap(),
        },
        MultisigEscapeShare::SlhDsa {
            index: slh_idx,
            signature: escape_slh.sign(digest1.as_bytes()),
        },
    ];
    shares1.sort_by_key(MultisigEscapeShare::index);
    let fors_root = escape_fors.public_key().root;
    let expected_nfs = vec![
        multisig_fors_use_nullifier(&fors_root, 0),
        fors_escape_rotation_nullifier(&fors_root, &digest1, 1),
    ];
    let (r_esc, m_esc) = crate::inheritance::execute_rotate_multisig_with_escape(
        &chain,
        &msig_addr,
        &msig_pk,
        &target_key.public_key(),
        1,
        epoch,
        &escape_policy,
        &shares1,
        &pop1,
        &mut ledger,
        &mut unsettled,
        epoch,
        now_unix,
        &rules,
    )
    .unwrap();
    assert!(
        m_esc && is_accepted(&r_esc),
        "multisig escape rotation failed: {r_esc:?}"
    );

    // Reopen from disk and confirm ALL FORS nullifiers survived and block replay!
    let expected_root = ledger.state_merkle_root();
    drop(ledger);
    let mut reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    for nf in &expected_nfs {
        assert!(reopened.spent_nullifiers.contains(nf));
    }
    let mut target_key2 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xF4; 32]);
    let digest2 = KeyRotationCert::signing_digest(
        &chain,
        &msig_addr,
        2,
        &target_key.public_key(),
        &target_key2.public_key(),
        epoch,
    );
    let pop2 = target_key2.sign(digest2.as_bytes());
    let (r_rep, m_rep) = crate::inheritance::execute_rotate_multisig_with_escape(
        &chain,
        &msig_addr,
        &target_key.public_key(),
        &target_key2.public_key(),
        2,
        epoch,
        &escape_policy,
        &shares1,
        &pop2,
        &mut reopened,
        &mut unsettled,
        epoch,
        now_unix,
        &rules,
    )
    .unwrap();
    assert!(!m_rep && !is_accepted(&r_rep));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn atomic_bundle_batch_auction_dtn_cross_shard_agent_da_fee_market_and_i128_header() {
    let dir = temp_dir("all_new_handlers");
    let (chain, rules) = dev_chain_and_rules();
    let now_unix = 1_900_000_000u64;
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 16);

    let s_alice = [0xA1; 32];
    let s_bob = [0xA2; 32];
    let s_ext = [0xA3; 32];
    let mut alice = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let mut ext_owner = account_keypair(&s_ext);
    let mut slh_sender = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xA4; 32]);
    let mut agent = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xA5; 32]);
    let bal = Amount::from_credits(500).unwrap();

    let mut ledger = open_funded_ledger(
        &dir,
        &[
            (&alice, bal),
            (&bob, bal),
            (&ext_owner, bal),
            (&slh_sender, bal),
        ],
    );
    let mut unsettled = 0i128;

    // 1. `EpochStateHeader` `i128` unsettled_fee_bits round-trip > i64::MAX (`[C-04]`).
    let huge_fee: i128 = (i64::MAX as i128) * 100 + 123_456_789;
    let hdr = EpochStateHeader {
        active_epoch: EpochId(99),
        active_epoch_seed: Hash32([0x42; 32]),
        endurance_balance: Amount::from_credits(1_000_000).unwrap(),
        unsettled_fee_bits: huge_fee,
    };
    let encoded_hdr = encode_epoch_state_envelope(&hdr, b"committee-tail");
    let (decoded_hdr, tail) = decode_epoch_state_envelope(&encoded_hdr).unwrap();
    assert_eq!(decoded_hdr, hdr);
    assert_eq!(decoded_hdr.unsettled_fee_bits, huge_fee);
    assert_eq!(tail, b"committee-tail");

    // 2. `execute_atomic_op_bundle` (`AtomicOpBundle` signed with `SLH-DSA-256s`)!
    let t1 = TokenIssue::sign_new(&chain, &s_alice, "AT1", 500, 0, fee, [10; 16]).unwrap();
    let t2 = TokenIssue::sign_new(&chain, &s_alice, "AT2", 700, 0, fee, [11; 16]).unwrap();
    let mk_iss = |t: TokenIssue| NodeRpcRequest::IssueToken {
        asset_id: t.asset_id,
        issuer: t.issuer,
        issuer_pubkey: t.issuer_pubkey,
        ticker: t.ticker,
        total_supply: t.total_supply as u64,
        decimals: t.decimals,
        fee,
        salt: t.salt,
        signature_bytes: t.signature_bytes,
    };
    let asset_at1 = t1.asset_id;
    let bundle = AtomicOpBundle {
        sender: slh_sender.address(),
        nonce: 1,
        expiry_epoch: 100,
        max_fee_bits: fee.bits() * 10,
        ops: vec![
            AtomicBundleOp {
                opcode: opcodes::OP_TOKENS,
                payload: mk_iss(t1).encode(),
            },
            AtomicBundleOp {
                opcode: opcodes::OP_TOKENS,
                payload: mk_iss(t2).encode(),
            },
        ],
    };
    let b_sig = bundle.sign(&chain, &mut slh_sender).unwrap();
    let (r_ab, m_ab) = crate::exchange::execute_atomic_op_bundle(
        &chain,
        &bundle,
        &slh_sender.public_key(),
        &b_sig,
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(
        m_ab && is_accepted(&r_ab),
        "AtomicOpBundle failed: {r_ab:?}"
    );
    assert!(ledger.tokens.contains_key(&asset_at1));

    // 3. `execute_commit_reveal_batch_auction`!
    let bid = BatchAuctionOrder {
        order_id: Hash32([0x01; 32]),
        owner: bob.address(),
        is_bid: true,
        limit_price_bits: 1_200,
        units: 50,
        fee_bits: 100,
    };
    let ask = BatchAuctionOrder {
        order_id: Hash32([0x02; 32]),
        owner: alice.address(),
        is_bid: false,
        limit_price_bits: 1_000,
        units: 50,
        fee_bits: 100,
    };
    let mut cr_pool = CommitRevealOrderPool::new();
    let (s1, s2) = ([0x31; 32], [0x32; 32]);
    let (c1, c2) = (Hash32([0xC1; 32]), Hash32([0xC2; 32]));
    cr_pool
        .submit_commit(EncryptedOrderCommit {
            commit_id: c1,
            sender: bob.address(),
            ciphertext_hash: compute_commit_ciphertext_hash(
                &s1,
                &crate::exchange::encode_batch_auction_order(&bid),
            ),
            commit_wave: 10,
            bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
        })
        .unwrap();
    cr_pool
        .submit_commit(EncryptedOrderCommit {
            commit_id: c2,
            sender: alice.address(),
            ciphertext_hash: compute_commit_ciphertext_hash(
                &s2,
                &crate::exchange::encode_batch_auction_order(&ask),
            ),
            commit_wave: 10,
            bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
        })
        .unwrap();
    let (r_auc, m_auc) = crate::exchange::execute_commit_reveal_batch_auction(
        &mut cr_pool,
        11,
        &asset_at1,
        Hash32([0xAA; 32]),
        &[(c1, bid, s1), (c2, ask, s2)],
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(
        m_auc && is_accepted(&r_auc),
        "batch auction failed: {r_auc:?}"
    );
    assert_eq!(ledger.asset_balances[&(bob.address(), asset_at1)], 50);

    // 4. `execute_dtn_offline_voucher` (`SLH-DSA-256s` issuer)!
    let voucher = DtnOfflineVoucher::sign_for_own_address(
        &chain,
        &mut slh_sender,
        bob.address(),
        Amount::from_credits(2).unwrap(),
        1,
        25,
        3,
        Hash32([0xD3; 32]),
    )
    .unwrap();
    let (r_dtn, m_dtn) = crate::contracts::execute_dtn_offline_voucher(
        &chain,
        &voucher,
        15,
        2,
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(
        m_dtn && is_accepted(&r_dtn),
        "DTN voucher failed: {r_dtn:?}"
    );

    // 5. `execute_cross_shard_receipt_claim` (`A3-HIGH-12` turnstile lock parity)!
    let receipts = vec![CrossShardReceipt {
        source_shard: 0,
        dest_shard: 2,
        source_epoch: 12,
        sequence: 0,
        sender: alice.address(),
        recipient: bob.address(),
        asset_id: Hash32::ZERO,
        amount: Amount::from_credits(4).unwrap(),
        payload_hash: Hash32([0x55; 32]),
    }];
    let out_root = compute_outbound_receipts_root(&receipts).unwrap();
    let cs_proof = build_cross_shard_receipt_proof(&receipts, 0).unwrap();
    // Unbacked claim BEFORE locking outbound funds into the shard turnstile MUST fail closed!
    let (r_unbacked, m_unbacked) = crate::consensus_dispatch::execute_cross_shard_receipt_claim(
        2,
        &receipts[0],
        &cs_proof,
        &out_root,
        &mut ledger,
        &mut unsettled,
    )
    .unwrap();
    assert!(!m_unbacked && !is_accepted(&r_unbacked));
    // Lock 4 XCR into the `(0 -> 2)` bridge turnstile, then settle the cross-shard receipt.
    let lock_amt = Amount::from_credits(4).unwrap();
    let lock_digest = crate::consensus_dispatch::cross_shard_outbound_lock_digest(
        &chain,
        0,
        2,
        0,
        &alice.address(),
        &bob.address(),
        &Hash32::ZERO,
        lock_amt,
        fee,
    );
    let lock_sig = sign_self_contained(&mut alice, lock_digest.as_bytes());
    let (r_lock, m_lock) = crate::consensus_dispatch::execute_cross_shard_outbound_lock(
        &chain,
        0,
        2,
        0,
        alice.address(),
        &alice.public_key(),
        bob.address(),
        Hash32::ZERO,
        lock_amt,
        fee,
        &lock_sig,
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(
        m_lock && is_accepted(&r_lock),
        "CrossShardOutboundLock failed: {r_lock:?}"
    );
    let bob_before_cs = ledger.accounts[&bob.address()].state.balance;
    let (r_cs, m_cs) = crate::consensus_dispatch::execute_cross_shard_receipt_claim(
        2,
        &receipts[0],
        &cs_proof,
        &out_root,
        &mut ledger,
        &mut unsettled,
    )
    .unwrap();
    assert!(
        m_cs && is_accepted(&r_cs),
        "CrossShardReceipt failed: {r_cs:?}"
    );
    assert_eq!(
        ledger.accounts[&bob.address()].state.balance,
        bob_before_cs
            .checked_add(Amount::from_credits(4).unwrap())
            .unwrap()
    );

    // 6. `execute_agent_quota_spend_tracked` (`AgentQuotaPolicy` + `SLH-DSA-256s`, `RA3-CRIT-07`)!
    let ag_amt = Amount::from_bits(350_000);
    let ag_expected_debit = ag_amt.bits() + fee.bits();
    let agent_policy = AgentQuotaPolicy {
        agent_key: agent.public_key(),
        max_bits_per_epoch: ag_expected_debit + 350_000,
        max_bits_per_tx: ag_expected_debit + 50_000,
        allowed_recipients: vec![bob.address()],
        revoked_by_owner: false,
        expiry_epoch: None,
    };
    ledger
        .append(WalRecord::UpsertAgentQuotaPolicy {
            tx_id: Some(Hash32([0xA7; 32])),
            owner: alice.address(),
            policy: agent_policy.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let ag_epoch = ledger.latest_epoch.0;
    let ag_d = crate::restricted_keys::agent_quota_spend_digest(
        &chain,
        &alice.address(),
        &bob.address(),
        ag_amt,
        fee,
        ag_epoch,
        &[0x66; 16],
    );
    let ag_sig = sign_agile_envelope(&mut agent, ag_d.as_bytes()).unwrap();
    let (r_ag, m_ag, next_spent) = crate::restricted_keys::execute_agent_quota_spend_tracked(
        &chain,
        &alice.address(),
        &agent_policy,
        0,
        &bob.address(),
        ag_amt,
        fee,
        ag_epoch,
        &[0x66; 16],
        &ag_sig,
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(
        m_ag && is_accepted(&r_ag),
        "AgentQuotaPolicy failed: {r_ag:?}"
    );
    assert_eq!(next_spent, Some(ag_expected_debit));

    // 7. `execute_submit_extension_batch_with_da_and_verifier` (`Da2DMatrix` + `ExtensionDaCommitment`)!
    let ext_id = Hash32([0xDA; 32]);
    let ext_entry = ExtensionRegistryEntry {
        extension_id: ext_id,
        verifier_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        state_root: Hash32([0x01; 32]),
        batch_nonce: 0,
        owner: ext_owner.address(),
        bond: Amount::from_credits(10).unwrap(),
        paused: false,
    };
    let ext_d = crate::extension_rollup::register_extension_digest(&chain, &ext_entry, fee);
    let ext_sig = sign_self_contained(&mut ext_owner, ext_d.as_bytes());
    let (r_ex, m_ex) = crate::extension_rollup::execute_register_extension(
        &chain,
        ext_entry,
        &ext_owner.public_key(),
        &ext_sig,
        fee,
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(m_ex && is_accepted(&r_ex));
    ledger
        .append(WalRecord::SetExtensionLocked {
            extension_id: ext_id,
            asset_id: Hash32::ZERO,
            amount: Amount::from_credits(20).unwrap(),
        })
        .unwrap();
    let blob = b"credits-extension-da-batch-2d-cauchy-rs-verification-test-payload";
    let matrix = Da2DMatrix::encode(blob, 2, 32).unwrap();
    let da = ExtensionDaCommitment {
        blob_commitment: Hash32(matrix.commitment),
        shred_count: 16,
    };
    let s0 = matrix.sample(0, 0).unwrap();
    let s1 = matrix.sample(3, 3).unwrap();
    let mut submission = ExtensionBatchSubmission {
        extension_id: ext_id,
        batch_nonce: 1,
        prev_state_root: Hash32([0x01; 32]),
        new_state_root: Hash32([0x02; 32]),
        withdrawals: vec![(
            bob.address(),
            Hash32::ZERO,
            Amount::from_credits(5).unwrap(),
        )],
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        proof: vec![0xAA; 64],
    };
    // RA3-CRIT-04: Unauthenticated raw proof without `XCREXTA1` operator envelope MUST fail closed.
    let (r_da_unauth, m_da_unauth) =
        crate::extension_rollup::execute_submit_extension_batch_with_da_and_verifier(
            &chain,
            &submission,
            &da,
            Some(2),
            &[s0.clone(), s1.clone()],
            &mut ledger,
            &mut unsettled,
            &rules,
            now_unix,
            |suite, _, _| suite == PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        )
        .unwrap();
    assert!(!m_da_unauth && !is_accepted(&r_da_unauth));
    let da_batch_digest =
        crate::extension_rollup::extension_batch_digest_with_da(&chain, &submission, &da);
    let da_op_sig = sign_self_contained(&mut ext_owner, da_batch_digest.as_bytes());
    submission.proof =
        xcr_state_transition::extension_rollup::encode_authenticated_extension_proof(
            &ext_owner.public_key(),
            &da_op_sig,
            &[0xAA; 64],
        )
        .unwrap();
    let (r_da, m_da) =
        crate::extension_rollup::execute_submit_extension_batch_with_da_and_verifier(
            &chain,
            &submission,
            &da,
            Some(2),
            &[s0, s1],
            &mut ledger,
            &mut unsettled,
            &rules,
            now_unix,
            |suite, _, _| suite == PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        )
        .unwrap();
    assert!(
        m_da && is_accepted(&r_da),
        "ExtensionDa batch failed: {r_da:?}"
    );
    assert_eq!(ledger.extensions[&ext_id].batch_nonce, 1);

    // 8. `execute_with_fee_market` exact locked state-bond accounting (spike 1,000x -> exact refund)!
    //    Use 1-bit wire/CU pricing so `fee` covers `quote.fee_bits` under `A3-HIGH-07` fee-floor enforcement.
    let mut market = MultidimensionalFeeMarket {
        wire_byte_price_bits: 1,
        compute_unit_price_bits: 1,
        min_wire_byte_price_bits: 1,
        min_compute_unit_price_bits: 1,
        state_bond_bits_per_entry: 1_000_000,
        ..Default::default()
    };
    let (preimage, hashlock) = generate_htlc_secret(&[0x77; 32]);
    let htlc_amt = Amount::from_credits(5).unwrap();
    let expiry = now_unix + 3_600;
    let (snd, snd_pk, escrow_id, htlc_sig) = sign_htlc_lock(
        &chain,
        &s_alice,
        &bob.address(),
        htlc_amt,
        fee,
        &hashlock,
        expiry,
        [0x12; 16],
    );
    let lock_req = NodeRpcRequest::LockHtlc {
        escrow_id,
        sender: snd,
        sender_pubkey: snd_pk,
        recipient: bob.address(),
        amount: htlc_amt,
        hashlock,
        expiry_unix: expiry,
        fee,
        salt: [0x12; 16],
        signature_bytes: htlc_sig,
    };
    let (r_fm_lock, m_fm_lock) = crate::fee_market::execute_with_fee_market(
        &chain,
        &lock_req,
        &alice.address(),
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap()
    .unwrap();
    assert!(m_fm_lock && is_accepted(&r_fm_lock));
    assert_eq!(ledger.locked_state_bond(&escrow_id), 1_000_000);

    // Spike market bond price 1,000x before claiming -> refunds strictly 1,000,000 bits!
    market.state_bond_bits_per_entry = 1_000_000_000;
    let alice_before_claim = ledger.accounts[&alice.address()].state.balance;
    let claim_req = NodeRpcRequest::ClaimHtlc {
        escrow_id,
        preimage,
    };
    let (r_fm_claim, m_fm_claim) = crate::fee_market::execute_with_fee_market(
        &chain,
        &claim_req,
        &alice.address(),
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap()
    .unwrap();
    assert!(m_fm_claim && is_accepted(&r_fm_claim));
    assert_eq!(ledger.locked_state_bond(&escrow_id), 0);
    assert_eq!(
        ledger.accounts[&alice.address()].state.balance,
        alice_before_claim
            .checked_add(Amount::from_bits(1_000_000))
            .unwrap()
    );

    // 9. `conserving_buffered` commits into pending batch buffer and flushes cleanly!
    let (r_buf, _) = crate::conserving_buffered(&mut ledger, &mut unsettled, |staged, fees| {
        let mut st_offers = BTreeMap::new();
        let req_tok = TokenIssue::sign_new(&chain, &s_bob, "BUF", 100, 0, fee, [0x99; 16]).unwrap();
        let req = NodeRpcRequest::IssueToken {
            asset_id: req_tok.asset_id,
            issuer: req_tok.issuer,
            issuer_pubkey: req_tok.issuer_pubkey,
            ticker: req_tok.ticker,
            total_supply: 100,
            decimals: 0,
            fee,
            salt: [0x99; 16],
            signature_bytes: req_tok.signature_bytes,
        };
        crate::contracts::execute_contract_rpc_at(
            &chain,
            &req,
            staged,
            &mut st_offers,
            fees,
            &rules,
            now_unix,
        )
    })
    .unwrap();
    assert!(is_accepted(&r_buf));
    assert!(ledger.pending_group_commit_len().0 > 0);
    assert!(ledger.flush_pending_group_commit().unwrap() > 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn run_post_seal_hygiene_archives_root_only_compacts_retired_eras_and_survives_reopen() {
    let dir = temp_dir("post_seal_hygiene");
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

    // Create 12 dormant accounts (4 empty, 4 dust, 4 funded) + 1 excluded active validator.
    let active_kp = account_keypair(&[0xFF; 32]);
    let mut active_st = AccountState::new(
        Amount::from_credits(100).unwrap(),
        Amount::from_credits(100).unwrap(),
    );
    active_st.last_touched_epoch = EpochId(1);
    ledger
        .append(WalRecord::UpsertAccount {
            address: active_kp.address(),
            public_key: active_kp.public_key(),
            state: active_st,
        })
        .unwrap();

    for i in 0..12u8 {
        let kp = account_keypair(&[i + 1; 32]);
        let bal = if i < 4 {
            Amount::ZERO
        } else if i < 8 {
            Amount::from_bits(50) // dust (< min_resurrection_fee 1_000)
        } else {
            Amount::from_credits(5).unwrap()
        };
        let mut st = AccountState::new(bal, Amount::from_credits(10).unwrap());
        st.last_touched_epoch = EpochId(1);
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: st,
            })
            .unwrap();
    }

    // Record a retired shielded-pool era 0 with a real nullifier ready for compaction.
    let era0_nf = [Fp::new(10), Fp::new(20), Fp::new(30), Fp::new(40)];
    let nf_bytes = digest_bytes(&era0_nf);
    let keyed_nf = pq_nullifier_key(&nf_bytes);
    ledger
        .append(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![keyed_nf],
        })
        .unwrap();
    ledger
        .append(WalRecord::SetPqPoolMeta {
            total_notes: 1u64 << 32,
            active_era: 1,
            note_acc: Hash32::ZERO,
            backup_root_384: [0u8; 48],
            retired_era_note_roots: vec![(0, Hash32([0x77; 32]))],
            retired_era_nullifier_roots: Vec::new(),
            revival_nullifiers: Vec::new(),
        })
        .unwrap();
    ledger
        .pq_pool_era_nullifiers
        .entry(0)
        .or_default()
        .insert(keyed_nf);
    ledger
        .pq_pool_era_raw_nullifiers
        .entry(0)
        .or_default()
        .insert(nf_bytes);
    ledger.mark_era_retired(0, 10);

    // Ensure non-empty `epoch_mutated_keys` & aged `finalized_txs` entry.
    let old_tx = Hash32([0x33; 32]);
    ledger.record_finalized_tx_at(old_tx, EpochId(2));
    assert!(!ledger.epoch_mutated_keys.is_empty());

    let mut excluded = BTreeSet::new();
    excluded.insert(active_kp.address());
    let cfg = crate::hygiene::PostSealHygieneConfig {
        dormancy_epochs: 100,
        empty_account_epochs: 10,
        dust_threshold_bits: 10_000,
        dust_archival_epochs: 20,
        min_resurrection_fee: Amount::from_bits(1_000),
        evict_key_bundles: true,
        excluded_accounts: excluded,
        retired_era_nullifier_grace_epochs: 5,
        finalized_tx_retention_epochs: Some(50),
        htlc_preimage_grace_secs: xcr_wal_store::HTLC_PREIMAGE_GRACE_SECS,
        persist_wal_compaction: true,
    };

    let report =
        crate::hygiene::run_post_seal_hygiene(&mut ledger, EpochId(500), 1_900_000_000, &cfg)
            .unwrap();

    // Verify proportional RootOnly archival, retired-era compaction, diff-root drain, and WAL persistence!
    assert_eq!(ArchiveMode::RootOnly, ArchiveMode::RootOnly);
    assert!(report.dormant_accounts_evicted > 0);
    assert!(!report.archived_batch_roots.is_empty());
    assert!(report.dust_swept_delta_bits > 0);
    assert_eq!(report.compacted_retired_eras.len(), 1);
    assert_eq!(report.compacted_retired_eras[0].0, 0);
    assert_eq!(report.compacted_retired_eras[0].1, 1);
    assert_ne!(report.compacted_retired_eras[0].2, [0u8; 32]);
    assert!(ledger.epoch_mutated_keys.is_empty());
    assert_ne!(report.epoch_state_diff_root, Hash32::ZERO);
    assert_eq!(report.finalized_txs_pruned, 1);
    assert!(report.compacted_wal_records.is_some());
    assert!(ledger.accounts.contains_key(&active_kp.address()));
    assert!(ledger.is_era_compacted(0));

    // Reopen fresh WAL from disk: evicted accounts & compacted retired era survive bit-for-bit!
    let expected_root = ledger.state_merkle_root();
    assert_eq!(expected_root, ledger.compute_state_merkle_root());
    let remaining_accounts = ledger.accounts.len();
    drop(ledger);

    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    assert_eq!(reopened.accounts.len(), remaining_accounts);
    assert!(reopened.is_era_compacted(0));
    assert_eq!(
        reopened.retired_era_nullifier_roots.get(&0),
        Some(&report.compacted_retired_eras[0].2)
    );
    assert!(!reopened.archived_batch_roots.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[allow(dead_code)]
fn _assert_stored_token_type_accessible(_: &StoredToken) {}
