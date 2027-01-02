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

//! End-to-end integration tests for:
//! 1. `hygiene.rs` (`C-C02` consensus-only WAL-atomic `ArchiveRootOnly` archival ignoring
//!    node-local keys, fail-closed non-zero `retired_era_note_roots` compaction, and zero
//!    `epoch_mutated_keys` leaks on both error and completion).
//! 2. `LedgerExecutor::execute_rpc_at` / `execute_rpc_at_with_env` across ALL Stage-2 additive
//!    protocol RPCs (`tags 102..=119`) and hardened orphan RPCs (`219`, `228`, `254`), verifying
//!    durable WAL persistence, replay bit-identical `state_merkle_root()`, monetary conservation,
//!    and adversarial input rejection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use xcr_consensus::{
    CommitRevealOrderPool, KeyRotationRules, MIN_COMMIT_REVEAL_BOND_BITS,
    MultidimensionalFeeMarket, NetworkProfile, ProtocolRules, RuleSchedule,
    compute_commit_ciphertext_hash,
};
use xcr_contracts::amm_pools::sign_pool_liquidity;
use xcr_contracts::bundles::{AtomicBundleOp, AtomicOpBundle};
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::consensus_tx::{
    CONSENSUS_TX_VERSION_V1, ConsensusTx, consensus_chain_id_hash, opcodes,
};
use xcr_contracts::cross_shard::{
    CrossShardReceipt, build_cross_shard_receipt_proof, compute_outbound_receipts_root,
};
use xcr_contracts::extension_rollup::{
    ExtensionDaCommitment, ExtensionRegistryEntry, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
};
use xcr_contracts::htlc::sign_htlc_lock;
use xcr_contracts::key_rotation::{
    EscapeKeyKind, MultisigEscapePolicy, MultisigEscapeShare, escape_keypair_shake256,
    escape_root_register_digest_for,
};
use xcr_contracts::keys::{account_keypair, sign_self_contained};
use xcr_contracts::order_book::BatchAuctionOrder;
use xcr_contracts::restricted_keys::AgentQuotaPolicy;
use xcr_contracts::tokens::TokenIssue;
use xcr_crypto::{KeyRotationCert, Keypair, MultisigPolicy, SignatureScheme};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId, Hash32};
use xcr_stark::Fp;
use xcr_stark_circuits::pool::digest_bytes;
use xcr_state::archival::{
    ArchivedAccountLeaf, DormantArchiveTree, archival_revival_signing_digest,
};
use xcr_state::pq_nullifier_key;
use xcr_state_transition::orders::{
    SignedBatchAuctionOrder, batch_auction_order_digest, encode_batch_auction_order,
};
use xcr_state_transition::restricted_keys::{
    agent_quota_policy_register_digest, agent_quota_policy_revoke_digest, agent_quota_spend_digest,
};
use xcr_wal_store::{PersistentLedger, WalRecord};

use crate::executor::{
    LedgerExecutor, RpcExecutionEnv, agent_quota_policy_epoch_salt, batch_auction_commit_id,
    batch_auction_reveal_nullifier, decode_archive_inclusion_proof, decode_batch_auction_order,
    decode_da_2d_cell_samples, decode_multisig_escape_shares, decode_signed_batch_auction_order,
    encode_archive_inclusion_proof, encode_da_2d_cell_samples, encode_multisig_escape_shares,
    encode_salted_agent_quota_policy, encode_signed_batch_auction_order, is_stage2_rpc_request,
    promote_cold_accounts_for_rpc,
};
use crate::hygiene::{
    ConsensusExcludedAccounts, PostSealHygieneConfig, archive_dormant_root_only_consensus,
    has_eligible_retired_pool_eras, run_post_seal_hygiene_consensus,
    tidy_ledger_after_seal_consensus_only,
};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr_fb3_exec_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn dev_chain_and_rules() -> (ChainDomain, ProtocolRules) {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let mut rules = *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(0));
    rules.key_rotation = KeyRotationRules {
        enabled: true,
        max_future_epochs: 10,
        max_age_epochs: 1_000,
        escape_signed_only: false,
    };
    (chain, rules)
}

fn open_funded_ledger(dir: &Path, accounts: &[(&Keypair, Amount)]) -> PersistentLedger {
    let wal = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let total: u128 = accounts.iter().map(|(_, amt)| amt.bits()).sum();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_bits(total),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for &(kp, bal) in accounts {
        let mut st = AccountState::new(bal, bal);
        st.last_touched_epoch = EpochId(1);
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: st,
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
fn hygiene_c_c02_consensus_archival_emits_wal_ignores_local_keys_and_survives_replay() {
    let dir_a = temp_dir("hygiene_node_a");
    let dir_b = temp_dir("hygiene_node_b");
    let dir_c = temp_dir("hygiene_tidy_default");
    let wal_a = dir_a.join("credit.wal");
    let wal_b = dir_b.join("credit.wal");

    let committee_kp = account_keypair(&[0xC0; 32]);
    let local_a_kp = account_keypair(&[0xA1; 32]);
    let local_b_kp = account_keypair(&[0xB2; 32]);
    let dust_kp = account_keypair(&[0xD3; 32]);
    let empty_kp = account_keypair(&[0xE4; 32]);
    let protected_kp = account_keypair(&[0xF5; 32]);

    let setup_node = |dir: &Path| -> PersistentLedger {
        let mut ledger = open_funded_ledger(
            dir,
            &[
                (&committee_kp, Amount::from_credits(50).unwrap()),
                (&local_a_kp, Amount::from_credits(10).unwrap()),
                (&local_b_kp, Amount::from_credits(12).unwrap()),
                (&dust_kp, Amount::from_bits(250)),
                (&empty_kp, Amount::ZERO),
                (&protected_kp, Amount::from_credits(8).unwrap()),
            ],
        );
        // Protect `protected_kp` via an active owner-bound state bond (covered automatically by
        // `LedgerState::collect_protected_accounts` without needing caller exclusion).
        let bal_after_bond = ledger.accounts[&protected_kp.address()]
            .state
            .balance
            .checked_sub(Amount::from_bits(1_000))
            .unwrap();
        let mut st = AccountState::new(bal_after_bond, bal_after_bond);
        st.last_touched_epoch = EpochId(1);
        ledger
            .append_batch(vec![
                WalRecord::UpsertAccount {
                    address: protected_kp.address(),
                    public_key: protected_kp.public_key(),
                    state: st,
                },
                WalRecord::SetStateBondLockWithOwner {
                    object_id: Hash32([0x99; 32]),
                    owner: protected_kp.address(),
                    locked_bond_bits: 1_000,
                },
            ])
            .unwrap();
        ledger
    };

    let mut ledger_a = setup_node(&dir_a);
    let mut ledger_b = setup_node(&dir_b);
    let supply_before = crate::conserved_bits(&ledger_a, 0).unwrap();
    let records_before = ledger_a.record_count();

    // Node A puts its own `local_a_kp` into legacy `cfg.excluded_accounts`;
    // Node B puts its own `local_b_kp` into legacy `cfg.excluded_accounts`.
    // Consensus-only archival MUST ignore node-local keys completely and produce bit-identical
    // state roots!
    let local_cfg_a = PostSealHygieneConfig {
        dormancy_epochs: 100,
        empty_account_epochs: 10,
        dust_threshold_bits: 10_000,
        dust_archival_epochs: 20,
        min_resurrection_fee: Amount::from_bits(1_000),
        evict_key_bundles: true,
        excluded_accounts: BTreeSet::from([local_a_kp.address()]),
        retired_era_nullifier_grace_epochs: 5,
        finalized_tx_retention_epochs: Some(50),
        htlc_preimage_grace_secs: xcr_wal_store::HTLC_PREIMAGE_GRACE_SECS,
        // Disable streaming WAL compaction to prove `WalRecord::ArchiveRootOnly` alone
        // persists every archival mutation durably across crash/reopen!
        persist_wal_compaction: false,
    };
    let local_cfg_b = PostSealHygieneConfig {
        excluded_accounts: BTreeSet::from([local_b_kp.address()]),
        ..local_cfg_a.clone()
    };

    let consensus_excluded =
        ConsensusExcludedAccounts::from_consensus_inputs([committee_kp.address()], []);

    // `EX-05`: `run_post_seal_hygiene_consensus` is STRICTLY root-preserving (zero duplicate
    // archival outside `EpochSealCommitPlan::commit_into`).
    let pre_root_a = ledger_a.state_merkle_root();
    let pre_root_b = ledger_b.state_merkle_root();
    let rep_a = run_post_seal_hygiene_consensus(
        &mut ledger_a,
        EpochId(500),
        1_900_000_000,
        &local_cfg_a,
        &consensus_excluded,
    )
    .unwrap();
    let rep_b = run_post_seal_hygiene_consensus(
        &mut ledger_b,
        EpochId(500),
        1_900_000_000,
        &local_cfg_b,
        &consensus_excluded,
    )
    .unwrap();

    // Bit-identical root-preserving hygiene output despite divergent node-local keys!
    assert_eq!(rep_a, rep_b);
    assert_eq!(ledger_a.state_merkle_root(), pre_root_a);
    assert_eq!(ledger_b.state_merkle_root(), pre_root_b);
    assert_eq!(rep_a.dormant_accounts_evicted, 0);
    assert!(rep_a.archived_batch_roots.is_empty());
    assert!(rep_a.compacted_retired_eras.is_empty());
    assert_eq!(rep_a.compacted_wal_records, None);
    assert!(ledger_a.epoch_mutated_keys.is_empty());

    // Explicit `archive_dormant_root_only_consensus` ignores node-local `excluded_accounts`,
    // emits atomic `WalRecord::ArchiveRootOnly`, and produces bit-identical roots across nodes!
    let (roots_a, dust_a, evicted_a) = archive_dormant_root_only_consensus(
        &mut ledger_a,
        EpochId(500),
        &local_cfg_a,
        &consensus_excluded,
    )
    .unwrap();
    let (roots_b, dust_b, evicted_b) = archive_dormant_root_only_consensus(
        &mut ledger_b,
        EpochId(500),
        &local_cfg_b,
        &consensus_excluded,
    )
    .unwrap();
    assert_eq!(roots_a, roots_b);
    assert_eq!(dust_a, dust_b);
    assert_eq!(evicted_a, evicted_b);
    assert_eq!(ledger_a.state_merkle_root(), ledger_b.state_merkle_root());
    assert_eq!(
        ledger_a.state_merkle_root(),
        ledger_a.compute_state_merkle_root()
    );
    assert!(evicted_a >= 4);
    assert!(
        ledger_a.record_count() > records_before,
        "RootOnly archival MUST emit atomic WalRecord::ArchiveRootOnly frames to WAL"
    );

    // Both node-local dormant accounts were archived; committee & on-chain protected stayed hot.
    assert!(!ledger_a.accounts.contains_key(&local_a_kp.address()));
    assert!(!ledger_a.accounts.contains_key(&local_b_kp.address()));
    assert!(!ledger_a.accounts.contains_key(&dust_kp.address()));
    assert!(!ledger_a.accounts.contains_key(&empty_kp.address()));
    assert!(ledger_a.accounts.contains_key(&committee_kp.address()));
    assert!(ledger_a.accounts.contains_key(&protected_kp.address()));
    assert_eq!(crate::conserved_bits(&ledger_a, 0), Some(supply_before));

    // Reopen fresh WAL from disk WITHOUT streaming compaction: WalRecord::ArchiveRootOnly replay
    // must recover the bit-identical `state_merkle_root()`!
    let expected_root = ledger_a.state_merkle_root();
    let expected_archived_batches = ledger_a.archived_batch_roots.clone();
    let expected_dust = ledger_a.dust_swept_bits;
    drop(ledger_a);
    drop(ledger_b);

    let reopened_a = PersistentLedger::open(&wal_a).unwrap();
    let reopened_b = PersistentLedger::open(&wal_b).unwrap();
    assert_eq!(reopened_a.state_merkle_root(), expected_root);
    assert_eq!(reopened_b.state_merkle_root(), expected_root);
    assert_eq!(reopened_a.archived_batch_roots, expected_archived_batches);
    assert_eq!(reopened_a.dust_swept_bits, expected_dust);
    assert_eq!(crate::conserved_bits(&reopened_a, 0), Some(supply_before));

    // Also verify `tidy_ledger_after_seal_consensus_only` default entrypoint is strictly
    // root-preserving (`EX-05`) and drains `epoch_mutated_keys`.
    let mut ledger_c = setup_node(&dir_c);
    let root_c_before = ledger_c.state_merkle_root();
    let tidy_rep = tidy_ledger_after_seal_consensus_only(
        &mut ledger_c,
        EpochId(50_000),
        1_900_000_000,
        &consensus_excluded,
        false,
    )
    .unwrap();
    assert_eq!(tidy_rep.dormant_accounts_evicted, 0);
    assert_eq!(ledger_c.state_merkle_root(), root_c_before);
    assert!(ledger_c.epoch_mutated_keys.is_empty());

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&dir_c);
}

#[test]
fn hygiene_retired_era_compaction_fails_closed_without_note_root_and_never_leaks_epoch_mutated_keys()
 {
    let dir = temp_dir("hygiene_retired_era");
    let wal = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal).unwrap();

    // Seed an active era 1 with retired era 0.
    let era0_nf = [Fp::new(101), Fp::new(202), Fp::new(303), Fp::new(404)];
    let nf_bytes = digest_bytes(&era0_nf);
    let keyed_nf = pq_nullifier_key(&nf_bytes);
    ledger
        .append(WalRecord::RecordPqPoolEraNullifiers {
            era: 0,
            keyed_nullifiers: vec![keyed_nf],
            raw_nullifiers: vec![Hash32(nf_bytes)],
        })
        .unwrap();
    ledger
        .append(WalRecord::SetPqPoolMeta {
            total_notes: 1u64 << 32,
            active_era: 1,
            note_acc: Hash32::ZERO,
            backup_root_384: [0u8; 48],
            retired_era_note_roots: Vec::new(),
            retired_era_nullifier_roots: Vec::new(),
            revival_nullifiers: Vec::new(),
        })
        .unwrap();
    ledger.mark_era_retired(0, 10);
    assert!(!ledger.epoch_mutated_keys.is_empty());

    let cfg = PostSealHygieneConfig {
        retired_era_nullifier_grace_epochs: 5,
        persist_wal_compaction: true,
        ..PostSealHygieneConfig::default()
    };
    let excluded = ConsensusExcludedAccounts::empty();

    // `EX-05`: `run_post_seal_hygiene_consensus` NEVER performs unlogged retired-era compaction
    // outside `EpochSealCommitPlan::commit_into`, preserves `state_merkle_root()` bit-for-bit,
    // and ALWAYS drains `epoch_mutated_keys`.
    let root_before = ledger.state_merkle_root();
    let rep_missing =
        run_post_seal_hygiene_consensus(&mut ledger, EpochId(50), 1_900_000_000, &cfg, &excluded)
            .unwrap();
    assert!(rep_missing.compacted_retired_eras.is_empty());
    assert_eq!(ledger.state_merkle_root(), root_before);
    assert!(
        ledger.epoch_mutated_keys.is_empty(),
        "epoch_mutated_keys must always be drained"
    );
    assert!(!ledger.is_era_compacted(0));

    // Even when `retired_era_note_roots[0]` IS populated, post-seal hygiene stays strictly
    // root-preserving because retired-era compaction runs atomically in `EpochSealCommitPlan`!
    ledger
        .append(WalRecord::SetPqPoolMeta {
            total_notes: 1u64 << 32,
            active_era: 1,
            note_acc: Hash32::ZERO,
            backup_root_384: [0u8; 48],
            retired_era_note_roots: vec![(0, Hash32([0x55; 32]))],
            retired_era_nullifier_roots: Vec::new(),
            revival_nullifiers: Vec::new(),
        })
        .unwrap();
    let root_with_meta = ledger.state_merkle_root();
    let report =
        run_post_seal_hygiene_consensus(&mut ledger, EpochId(50), 1_900_000_000, &cfg, &excluded)
            .unwrap();
    assert!(report.compacted_retired_eras.is_empty());
    assert_eq!(ledger.state_merkle_root(), root_with_meta);
    assert!(ledger.epoch_mutated_keys.is_empty());
    assert!(!ledger.is_era_compacted(0));

    let root = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn execute_rpc_at_stableswap_batch_auction_atomic_bundle_and_fee_market_4d() {
    let dir = temp_dir("exec_stage2_market");
    let wal = dir.join("credit.wal");
    let (chain, rules) = dev_chain_and_rules();
    let epoch = EpochId(25);
    let now_unix = 1_900_000_000u64;
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 32);

    let s_alice = [0x11; 32];
    let s_bob = [0x22; 32];
    let mut alice = account_keypair(&s_alice);
    let mut bob = account_keypair(&s_bob);
    let mut slh_sender = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x23; 32]);
    let mut ledger = open_funded_ledger(
        &dir,
        &[
            (&alice, Amount::from_credits(500).unwrap()),
            (&bob, Amount::from_credits(500).unwrap()),
            (&slh_sender, Amount::from_credits(500).unwrap()),
        ],
    );
    let supply_initial = crate::conserved_bits(&ledger, 0).unwrap();

    let market_4d = MultidimensionalFeeMarket::default();
    let executor =
        LedgerExecutor::for_network(NetworkProfile::LocalDevnet).with_fee_market_4d(market_4d);
    let mut unsettled = 0i128;
    let mut cr_pool = CommitRevealOrderPool::new();
    let mut env = RpcExecutionEnv {
        unsettled_fee_bits: &mut unsettled,
        stealth_announcements: None,
        data_dir: None,
        reserved_stealth: None,
        commit_reveal_pool: Some(&mut cr_pool),
        certified_source_shard_roots: None,
    };

    // 1. Issue token `USDX` through unified `execute_rpc_at_with_env`.
    let tok =
        TokenIssue::sign_new(&chain, &s_alice, "USDX", 100_000_000, 2, fee, [0x01; 16]).unwrap();
    let asset_id = tok.asset_id;
    let issue_req = NodeRpcRequest::IssueToken {
        asset_id: tok.asset_id,
        issuer: tok.issuer,
        issuer_pubkey: tok.issuer_pubkey,
        ticker: tok.ticker,
        total_supply: tok.total_supply as u64,
        decimals: tok.decimals,
        fee,
        salt: tok.salt,
        signature_bytes: tok.signature_bytes,
    };
    let out = executor
        .execute_rpc_at_with_env(&mut ledger, &issue_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out.mutated && is_accepted(&out.response),
        "{:?}",
        out.response
    );
    assert_eq!(
        crate::conserved_bits(&ledger, *env.unsettled_fee_bits),
        Some(supply_initial)
    );

    // 2. Tag 103: `PoolLiquidityWithCurve` (`curve_kind = 1` StableSwap { amp: 100 }),
    //    authenticated via `pool_liquidity_with_curve_digest_u128` + `u128` LP units!
    let liq_salt = [0x02; 16];
    let liq_units = 10_000_000u128;
    let liq_xcr = Amount::from_bits(liq_units);
    let liq_tx = xcr_contracts::amm_pools::pool_liquidity_with_curve_digest_u128(
        &chain,
        false,
        &alice.address(),
        &asset_id,
        liq_xcr,
        liq_units,
        1,
        100,
        fee,
        &liq_salt,
    );
    let liq_sig = sign_self_contained(&mut alice, liq_tx.as_bytes());
    let liq_req = NodeRpcRequest::PoolLiquidityWithCurve {
        is_remove: false,
        tx_id: liq_tx,
        provider: alice.address(),
        provider_pubkey: alice.public_key(),
        asset_id,
        xcr_amount: liq_xcr,
        asset_units_or_lp_shares: liq_units,
        curve_kind: 1,
        stableswap_amp: 100,
        fee,
        salt: liq_salt,
        signature_bytes: liq_sig.clone(),
    };
    assert!(is_stage2_rpc_request(&liq_req));

    // Legacy `sign_pool_liquidity` digest (without curve binding) MUST be rejected on Tag 103!
    let (_, _, legacy_tx, legacy_sig) = sign_pool_liquidity(
        &chain,
        &s_alice,
        false,
        &asset_id,
        liq_xcr,
        liq_units as u64,
        fee,
        liq_salt,
    )
    .unwrap();
    let legacy_signed_curve_req = NodeRpcRequest::PoolLiquidityWithCurve {
        is_remove: false,
        tx_id: legacy_tx,
        provider: alice.address(),
        provider_pubkey: alice.public_key(),
        asset_id,
        xcr_amount: liq_xcr,
        asset_units_or_lp_shares: liq_units,
        curve_kind: 1,
        stableswap_amp: 100,
        fee,
        salt: liq_salt,
        signature_bytes: legacy_sig,
    };
    let out_legacy_sig = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &legacy_signed_curve_req,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(!out_legacy_sig.mutated && !is_accepted(&out_legacy_sig.response));

    let out_liq = executor
        .execute_rpc_at_with_env(&mut ledger, &liq_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_liq.mutated && is_accepted(&out_liq.response),
        "{:?}",
        out_liq.response
    );
    assert_eq!(
        ledger.liquidity_pools[&asset_id].curve,
        xcr_contracts::amm_pools::PoolCurve::StableSwap { amp: 100 }
    );

    // Invalid curve kind rejected fail-closed!
    let bad_curve = NodeRpcRequest::PoolLiquidityWithCurve {
        is_remove: false,
        tx_id: Hash32([0x99; 32]),
        provider: alice.address(),
        provider_pubkey: alice.public_key(),
        asset_id,
        xcr_amount: liq_xcr,
        asset_units_or_lp_shares: liq_units,
        curve_kind: 99,
        stableswap_amp: 100,
        fee,
        salt: liq_salt,
        signature_bytes: liq_sig,
    };
    let out_bad_curve = executor
        .execute_rpc_at_with_env(&mut ledger, &bad_curve, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_bad_curve.mutated && !is_accepted(&out_bad_curve.response));

    // 3. Tag 104: `SwapStableSwap`.
    let swap_salt = [0x03; 16];
    let swap_in = 100_000u128;
    let swap_tx = crate::amm_pools::stableswap_swap_digest(
        &chain,
        &bob.address(),
        &asset_id,
        true,
        swap_in,
        1,
        fee,
        &swap_salt,
    );
    let swap_req = NodeRpcRequest::SwapStableSwap {
        tx_id: swap_tx,
        trader: bob.address(),
        trader_pubkey: bob.public_key(),
        pool_key: asset_id,
        is_buy_asset: true,
        amount_in: swap_in,
        min_out: 1,
        fee,
        salt: swap_salt,
        signature_bytes: sign_self_contained(&mut bob, swap_tx.as_bytes()),
    };
    let out_swap = executor
        .execute_rpc_at_with_env(&mut ledger, &swap_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_swap.mutated && is_accepted(&out_swap.response),
        "{:?}",
        out_swap.response
    );
    assert!(
        ledger
            .asset_balances
            .get(&(bob.address(), asset_id))
            .copied()
            .unwrap_or(0)
            > 0
    );

    // 4. Tags 105, 106, 107: `SubmitBatchAuctionCommit` -> `RevealBatchAuctionOrder` ->
    //    `ClearBatchAuction` + Tag 118 `GetFeeMarket4D` observing live locked bond!
    let auction_id = Hash32([0xA7; 32]);
    let bid_order = BatchAuctionOrder {
        order_id: Hash32([0xB1; 32]),
        owner: bob.address(),
        is_bid: true,
        limit_price_bits: 10_000,
        units: 50,
        fee_bits: fee.bits(),
    };
    let ask_order = BatchAuctionOrder {
        order_id: Hash32([0xA1; 32]),
        owner: alice.address(),
        is_bid: false,
        limit_price_bits: 9_000,
        units: 50,
        fee_bits: fee.bits(),
    };
    let bid_bytes = encode_batch_auction_order(&bid_order).to_vec();
    let _ask_bytes = encode_batch_auction_order(&ask_order).to_vec();
    assert_eq!(decode_batch_auction_order(&bid_bytes), Some(bid_order));

    let commit_salt = [0x5A; 32];
    let bond_fee = Amount::from_bits(MIN_COMMIT_REVEAL_BOND_BITS.max(fee.bits()));
    let ct_hash = compute_commit_ciphertext_hash(&commit_salt, &bid_bytes);
    let commit_wave = epoch.0;
    let commit_id = batch_auction_commit_id(
        &chain,
        &bob.address(),
        &asset_id,
        commit_wave,
        &ct_hash,
        bond_fee,
    );
    let commit_sig = sign_self_contained(&mut bob, commit_id.as_bytes());
    let expected_refundable_bond = bond_fee
        .checked_sub(
            xcr_state_transition::orders::batch_auction_commit_protocol_fee(
                commit_sig.len(),
                &xcr_state_transition::Ctx::new(&rules, now_unix),
            ),
        )
        .unwrap();
    let commit_req = NodeRpcRequest::SubmitBatchAuctionCommit {
        commit_id,
        owner: bob.address(),
        owner_pubkey: bob.public_key(),
        asset_id,
        commit_wave,
        ciphertext_hash: ct_hash,
        bond_fee,
        signature_bytes: commit_sig,
    };
    let out_commit = executor
        .execute_rpc_at_with_env(&mut ledger, &commit_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_commit.mutated && is_accepted(&out_commit.response),
        "{:?}",
        out_commit.response
    );
    assert_eq!(
        ledger.locked_state_bond(&commit_id),
        expected_refundable_bond.bits()
    );

    // Tag 118: `GetFeeMarket4D` returns exact 4D prices and live `locked_bond_bits`!
    let fm_obj_req = NodeRpcRequest::GetFeeMarket4D {
        account: None,
        object_id: Some(commit_id),
    };
    let out_fm_obj = executor
        .execute_rpc_at_with_env(&mut ledger, &fm_obj_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_fm_obj.mutated);
    assert_eq!(
        out_fm_obj.response,
        NodeRpcResponse::FeeMarket4DInfo {
            epoch,
            compute_price_bits: market_4d.compute_unit_price_bits,
            bandwidth_price_bits: market_4d.wire_byte_price_bits,
            state_growth_price_bits: market_4d.state_bond_bits_per_entry,
            verify_price_bits: market_4d.compute_unit_price_bits,
            state_bond_per_byte_bits: market_4d.state_bond_bits_per_entry,
            locked_bond_bits: expected_refundable_bond.bits(),
        }
    );
    let fm_acct_req = NodeRpcRequest::GetFeeMarket4D {
        account: Some(bob.address()),
        object_id: None,
    };
    let out_fm_acct = executor
        .execute_rpc_at_with_env(&mut ledger, &fm_acct_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(matches!(
        out_fm_acct.response,
        NodeRpcResponse::FeeMarket4DInfo { locked_bond_bits, .. }
            if locked_bond_bits == expected_refundable_bond.bits()
    ));

    // Wrong salt on reveal (at next epoch `epoch + 1`) MUST fail closed and keep commit intact!
    let reveal_epoch = EpochId(epoch.0 + 1);
    let bad_reveal = NodeRpcRequest::RevealBatchAuctionOrder {
        commit_id,
        asset_id,
        auction_id,
        reveal_wave: reveal_epoch.0,
        order_bytes: bid_bytes.clone(),
        salt: [0xFF; 32],
    };
    let out_bad_rev = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &bad_reveal,
            reveal_epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(!out_bad_rev.mutated && !is_accepted(&out_bad_rev.response));
    assert_eq!(
        ledger.locked_state_bond(&commit_id),
        expected_refundable_bond.bits()
    );

    // Honest reveal at `reveal_epoch` refunds bond atomically and consumes commit!
    let good_reveal = NodeRpcRequest::RevealBatchAuctionOrder {
        commit_id,
        asset_id,
        auction_id,
        reveal_wave: reveal_epoch.0,
        order_bytes: bid_bytes.clone(),
        salt: commit_salt,
    };
    let out_rev = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &good_reveal,
            reveal_epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(
        out_rev.mutated && is_accepted(&out_rev.response),
        "{:?}",
        out_rev.response
    );
    assert_eq!(ledger.locked_state_bond(&commit_id), 0);

    // Tag 107: `ClearBatchAuction` clears cryptographically signed crossing bid & ask atomically!
    let bid_digest = batch_auction_order_digest(&chain, &asset_id, &auction_id, &bid_order);
    let ask_digest = batch_auction_order_digest(&chain, &asset_id, &auction_id, &ask_order);
    let signed_bid = SignedBatchAuctionOrder {
        order: bid_order,
        owner_pubkey: bob.public_key(),
        signature_bytes: sign_self_contained(&mut bob, bid_digest.as_bytes()),
    };
    let signed_ask = SignedBatchAuctionOrder {
        order: ask_order,
        owner_pubkey: alice.public_key(),
        signature_bytes: sign_self_contained(&mut alice, ask_digest.as_bytes()),
    };
    let signed_bid_bytes = encode_signed_batch_auction_order(&signed_bid).unwrap();
    let signed_ask_bytes = encode_signed_batch_auction_order(&signed_ask).unwrap();
    assert_eq!(
        decode_signed_batch_auction_order(&signed_bid_bytes),
        Some(signed_bid)
    );
    let clear_req = NodeRpcRequest::ClearBatchAuction {
        asset_id,
        auction_id,
        orders: vec![signed_bid_bytes, signed_ask_bytes],
    };
    let out_clear = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &clear_req,
            reveal_epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(
        out_clear.mutated && is_accepted(&out_clear.response),
        "{:?}",
        out_clear.response
    );

    // 5. Tag 108: `SubmitAtomicOpBundle` (2-op atomic bundle issuing two tokens all-or-nothing).
    let t1 = TokenIssue::sign_new(&chain, &s_alice, "AB1", 500, 0, fee, [0x10; 16]).unwrap();
    let t2 = TokenIssue::sign_new(&chain, &s_alice, "AB2", 700, 0, fee, [0x11; 16]).unwrap();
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
    let t1_id = t1.asset_id;
    let t2_id = t2.asset_id;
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
    let bundle_req = NodeRpcRequest::SubmitAtomicOpBundle {
        bundle_bytes: bundle.encode().unwrap(),
        sender_pubkey: slh_sender.public_key(),
        signature_bytes: b_sig,
    };
    let out_bundle = executor
        .execute_rpc_at_with_env(&mut ledger, &bundle_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_bundle.mutated && is_accepted(&out_bundle.response),
        "{:?}",
        out_bundle.response
    );
    assert!(ledger.tokens.contains_key(&t1_id) && ledger.tokens.contains_key(&t2_id));

    // Conservation & full WAL replay bit-identical state root!
    assert_eq!(
        crate::conserved_bits(&ledger, *env.unsettled_fee_bits),
        Some(supply_initial)
    );
    let expected_root = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn execute_rpc_at_agent_quota_revive_multisig_escape_cross_shard_extension_and_orphans() {
    let dir = temp_dir("exec_stage2_full");
    let wal = dir.join("credit.wal");
    let (chain, rules) = dev_chain_and_rules();
    let epoch = EpochId(200);
    let now_unix = 1_900_000_000u64;
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 32);

    let s_owner = [0x31; 32];
    let mut owner = account_keypair(&s_owner);
    let mut agent = account_keypair(&[0x32; 32]);
    let bob = account_keypair(&[0x33; 32]);
    let mut sleeper = account_keypair(&[0x34; 32]);
    let mut dtn_issuer = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x35; 32]);

    // 2-of-2 HybridMultisig account for tags 113 & 114.
    let mut m0 = account_keypair(&[0x41; 32]);
    let mut m1 = account_keypair(&[0x42; 32]);
    let msig_policy = MultisigPolicy::new(2, vec![m0.public_key(), m1.public_key()]).unwrap();
    let msig_pk = msig_policy.account_public_key();
    let msig_addr = msig_pk.to_address();

    let mut ledger = open_funded_ledger(
        &dir,
        &[
            (&owner, Amount::from_credits(200).unwrap()),
            (&bob, Amount::from_credits(50).unwrap()),
            (&sleeper, Amount::from_credits(20).unwrap()),
            (&dtn_issuer, Amount::from_credits(50).unwrap()),
        ],
    );
    // Add multisig account with matching minted supply.
    let msig_bal = Amount::from_credits(50).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch,
            minted_emission: msig_bal,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    let mut msig_st = AccountState::new(msig_bal, msig_bal);
    msig_st.last_touched_epoch = EpochId(2);
    ledger
        .append(WalRecord::UpsertAccount {
            address: msig_addr,
            public_key: msig_pk,
            state: msig_st,
        })
        .unwrap();

    let executor = LedgerExecutor::for_network(NetworkProfile::LocalDevnet);
    let mut unsettled = 0i128;
    let supply_before_cross_shard = crate::conserved_bits(&ledger, unsettled).unwrap();
    let mut env = RpcExecutionEnv::with_fees(&mut unsettled);

    // ------------------------------------------------------------------
    // 1. Tags 109 & 110: `UpsertAgentQuotaPolicy` + `ExecuteAgentQuotaSpend`
    // ------------------------------------------------------------------
    let agent_spend_amt = Amount::from_bits(250_000);
    let agent_expected_debit = agent_spend_amt.bits() + fee.bits();
    let policy = AgentQuotaPolicy {
        agent_key: agent.public_key(),
        max_bits_per_epoch: agent_expected_debit + 250_000,
        max_bits_per_tx: agent_expected_debit + 50_000,
        allowed_recipients: vec![bob.address()],
        revoked_by_owner: false,
        expiry_epoch: None,
    };
    let policy_bytes = policy.encode().unwrap();
    let reg_salt = agent_quota_policy_epoch_salt(epoch, &owner.address(), &agent.address(), false);
    let reg_pol_id =
        agent_quota_policy_register_digest(&chain, &owner.address(), &policy, fee, &reg_salt);
    let owner_pol_sig = sign_self_contained(&mut owner, reg_pol_id.as_bytes());
    let upsert_req = NodeRpcRequest::UpsertAgentQuotaPolicy {
        tx_id: reg_pol_id,
        owner: owner.address(),
        owner_pubkey: owner.public_key(),
        policy_bytes: policy_bytes.clone(),
        fee,
        signature_bytes: owner_pol_sig.clone(),
    };
    let out_pol = executor
        .execute_rpc_at_with_env(&mut ledger, &upsert_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_pol.mutated && is_accepted(&out_pol.response),
        "{:?}",
        out_pol.response
    );
    assert!(
        ledger
            .agent_quota_policy(&owner.address(), &agent.address())
            .is_some()
    );

    // Tampered policy bytes with original tx_id MUST be rejected!
    let mut tampered_policy = policy.clone();
    tampered_policy.max_bits_per_epoch = 999_999_999;
    let bad_upsert = NodeRpcRequest::UpsertAgentQuotaPolicy {
        tx_id: reg_pol_id,
        owner: owner.address(),
        owner_pubkey: owner.public_key(),
        policy_bytes: tampered_policy.encode().unwrap(),
        fee,
        signature_bytes: owner_pol_sig,
    };
    let out_bad_pol = executor
        .execute_rpc_at_with_env(&mut ledger, &bad_upsert, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_bad_pol.mutated && !is_accepted(&out_bad_pol.response));

    // Wrong epoch (attempting to bypass per-epoch quota cap) MUST be rejected!
    let spend_salt = [0x71; 16];
    let bad_epoch_id = agent_quota_spend_digest(
        &chain,
        &owner.address(),
        &bob.address(),
        Amount::from_bits(200_000),
        fee,
        epoch.0 + 1,
        &spend_salt,
    );
    let bad_epoch_spend = NodeRpcRequest::ExecuteAgentQuotaSpend {
        tx_id: bad_epoch_id,
        owner: owner.address(),
        agent_pubkey: agent.public_key(),
        recipient: bob.address(),
        amount: Amount::from_bits(200_000),
        fee,
        epoch: epoch.0 + 1,
        salt: spend_salt,
        agent_signature_bytes: sign_self_contained(&mut agent, bad_epoch_id.as_bytes()),
    };
    let out_bad_ep = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &bad_epoch_spend,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(!out_bad_ep.mutated && !is_accepted(&out_bad_ep.response));

    // Valid agent spend at active `epoch` succeeds and updates persisted spend bucket!
    let spend_id = agent_quota_spend_digest(
        &chain,
        &owner.address(),
        &bob.address(),
        Amount::from_bits(250_000),
        fee,
        epoch.0,
        &spend_salt,
    );
    let spend_req = NodeRpcRequest::ExecuteAgentQuotaSpend {
        tx_id: spend_id,
        owner: owner.address(),
        agent_pubkey: agent.public_key(),
        recipient: bob.address(),
        amount: Amount::from_bits(250_000),
        fee,
        epoch: epoch.0,
        salt: spend_salt,
        agent_signature_bytes: sign_self_contained(&mut agent, spend_id.as_bytes()),
    };
    let out_spend = executor
        .execute_rpc_at_with_env(&mut ledger, &spend_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_spend.mutated && is_accepted(&out_spend.response),
        "{:?}",
        out_spend.response
    );
    assert_eq!(
        ledger.agent_quota_epoch_spent(&owner.address(), &agent.address(), epoch),
        agent_expected_debit
    );

    // Revoke policy via tag 109 (`revoked_by_owner = true`) -> blocks further spends!
    let mut rev_policy = policy.clone();
    rev_policy.revoked_by_owner = true;
    let rev_salt = agent_quota_policy_epoch_salt(epoch, &owner.address(), &agent.address(), true);
    let rev_pol_id = agent_quota_policy_revoke_digest(
        &chain,
        &owner.address(),
        &agent.address(),
        fee,
        &rev_salt,
    );
    let rev_req = NodeRpcRequest::UpsertAgentQuotaPolicy {
        tx_id: rev_pol_id,
        owner: owner.address(),
        owner_pubkey: owner.public_key(),
        policy_bytes: rev_policy.encode().unwrap(),
        fee,
        signature_bytes: sign_self_contained(&mut owner, rev_pol_id.as_bytes()),
    };
    let out_rev_pol = executor
        .execute_rpc_at_with_env(&mut ledger, &rev_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_rev_pol.mutated && is_accepted(&out_rev_pol.response),
        "{:?}",
        out_rev_pol.response
    );

    let spend2_salt = [0x72; 16];
    let spend2_id = agent_quota_spend_digest(
        &chain,
        &owner.address(),
        &bob.address(),
        Amount::from_bits(10_000),
        fee,
        epoch.0,
        &spend2_salt,
    );
    let spend2_req = NodeRpcRequest::ExecuteAgentQuotaSpend {
        tx_id: spend2_id,
        owner: owner.address(),
        agent_pubkey: agent.public_key(),
        recipient: bob.address(),
        amount: Amount::from_bits(10_000),
        fee,
        epoch: epoch.0,
        salt: spend2_salt,
        agent_signature_bytes: sign_self_contained(&mut agent, spend2_id.as_bytes()),
    };
    let out_spend2 = executor
        .execute_rpc_at_with_env(&mut ledger, &spend2_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_spend2.mutated && !is_accepted(&out_spend2.response));

    // ------------------------------------------------------------------
    // 2. Tag 119: `ReviveArchivedAccount` after consensus WAL-atomic archival!
    // ------------------------------------------------------------------
    let sleeper_before = ledger.accounts[&sleeper.address()].clone();
    let expected_seq = ledger.next_archive_seq;
    let arch_cfg = PostSealHygieneConfig {
        dormancy_epochs: 100,
        empty_account_epochs: 0,
        dust_threshold_bits: 0,
        dust_archival_epochs: 0,
        min_resurrection_fee: Amount::from_bits(1_000),
        evict_key_bundles: true,
        excluded_accounts: BTreeSet::new(),
        ..PostSealHygieneConfig::default()
    };
    let keep_hot = ConsensusExcludedAccounts::from_consensus_inputs(
        [
            owner.address(),
            bob.address(),
            dtn_issuer.address(),
            msig_addr,
        ],
        [],
    );
    let (batch_roots, _, evicted_cnt) =
        archive_dormant_root_only_consensus(&mut ledger, epoch, &arch_cfg, &keep_hot).unwrap();
    assert_eq!(evicted_cnt, 1);
    assert_eq!(batch_roots.len(), 1);
    assert!(!ledger.accounts.contains_key(&sleeper.address()));

    let archived_leaf = ArchivedAccountLeaf {
        address: sleeper.address(),
        public_key: sleeper_before.public_key,
        balance: sleeper_before.state.balance,
        nonce: sleeper_before.state.nonce,
        daily_limit: sleeper_before.state.daily_limit,
        archived_at_epoch: epoch,
        archive_seq: expected_seq,
        aux_commitment: sleeper_before.state.aux_commitment,
    };
    let tree = DormantArchiveTree::build(vec![archived_leaf]);
    assert_eq!(tree.root(), batch_roots[0].root);
    let (proved_leaf, inclusion_proof) = tree.prove(&sleeper.address()).unwrap();
    let proof_bytes = encode_archive_inclusion_proof(&inclusion_proof).unwrap();
    assert_eq!(
        decode_archive_inclusion_proof(&proof_bytes),
        Some(inclusion_proof)
    );

    let revive_digest = archival_revival_signing_digest(&chain, &tree.root(), &proved_leaf);
    let revive_sig = sign_self_contained(&mut sleeper, revive_digest.as_bytes());
    let revival_nf = proved_leaf.revival_nullifier(&tree.root());
    // `HI-14`: Non-zero `fee` on `ReviveArchivedAccount` MUST be rejected fail-closed!
    let bad_fee_revive_req = NodeRpcRequest::ReviveArchivedAccount {
        tx_id: revival_nf,
        archive_root: tree.root(),
        leaf_bytes: proved_leaf.to_bytes().to_vec(),
        inclusion_proof_bytes: proof_bytes.clone(),
        key_bundle_bytes: sleeper.hybrid_key_bundle().unwrap().to_bytes(),
        auth_signature_bytes: revive_sig.clone(),
        fee: Amount::from_bits(1_000),
    };
    let out_revive_bad_fee = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &bad_fee_revive_req,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(
        !out_revive_bad_fee.mutated && !is_accepted(&out_revive_bad_fee.response),
        "HI-14: ReviveArchivedAccount with non-zero fee must be rejected: {:?}",
        out_revive_bad_fee.response
    );
    assert!(!ledger.accounts.contains_key(&sleeper.address()));

    let revive_req = NodeRpcRequest::ReviveArchivedAccount {
        tx_id: revival_nf,
        archive_root: tree.root(),
        leaf_bytes: proved_leaf.to_bytes().to_vec(),
        inclusion_proof_bytes: proof_bytes,
        key_bundle_bytes: sleeper.hybrid_key_bundle().unwrap().to_bytes(),
        auth_signature_bytes: revive_sig,
        fee: Amount::ZERO,
    };
    let out_revive = executor
        .execute_rpc_at_with_env(&mut ledger, &revive_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_revive.mutated && is_accepted(&out_revive.response),
        "{:?}",
        out_revive.response
    );
    assert_eq!(
        ledger.accounts[&sleeper.address()].state.balance,
        Amount::from_credits(20).unwrap()
    );
    // Replay of the exact same revival MUST be rejected!
    let out_revive_dup = executor
        .execute_rpc_at_with_env(&mut ledger, &revive_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_revive_dup.mutated && !is_accepted(&out_revive_dup.response));

    // ------------------------------------------------------------------
    // 3. Tags 113 & 114: `RegisterMultisigEscapePolicy` + `RotateMultisigWithEscape`
    // ------------------------------------------------------------------
    let mut escape_fors = escape_keypair_shake256(&[0xE1; 32]);
    let mut escape_slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xE2; 32]);
    let esc_policy = MultisigEscapePolicy::new(
        msig_addr,
        2,
        vec![
            EscapeKeyKind::ForsShake256Root(escape_fors.public_key().root),
            EscapeKeyKind::SlhDsa256sKey(escape_slh.public_key().merkle_root),
        ],
        false,
    )
    .unwrap();
    let fors_idx = esc_policy
        .escape_keys
        .iter()
        .position(|k| matches!(k, EscapeKeyKind::ForsShake256Root(_)))
        .unwrap() as u8;
    let slh_idx = esc_policy
        .escape_keys
        .iter()
        .position(|k| matches!(k, EscapeKeyKind::SlhDsa256sKey(_)))
        .unwrap() as u8;

    let reg_esc_fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 64);
    let reg_esc_digest = escape_root_register_digest_for(
        &chain,
        &msig_addr,
        &msig_pk,
        &esc_policy.commitment(),
        reg_esc_fee,
        false,
    );
    let s0 = msig_policy
        .sign_share(&mut m0, reg_esc_digest.as_bytes())
        .unwrap();
    let s1 = msig_policy
        .sign_share(&mut m1, reg_esc_digest.as_bytes())
        .unwrap();
    let reg_esc_sig = msig_policy
        .combine(&[s0, s1], reg_esc_digest.as_bytes())
        .unwrap()
        .to_bytes();
    // S1-01 regression: raw multisig signature without FORS member PoP envelope MUST be rejected!
    let raw_no_pop_req = NodeRpcRequest::RegisterMultisigEscapePolicy {
        account: msig_addr,
        presented_pubkey: msig_pk,
        policy_bytes: esc_policy.encode(),
        fee: reg_esc_fee,
        multisig_sig_bytes: reg_esc_sig.clone(),
    };
    let out_no_pop = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &raw_no_pop_req,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(
        !out_no_pop.mutated && !is_accepted(&out_no_pop.response),
        "S1-01: FORS escape member registration without PoP envelope must be rejected: {:?}",
        out_no_pop.response
    );

    struct MemForsSink(u32);
    impl xcr_crypto::DurableForsSink for MemForsSink {
        type Error = &'static str;
        fn persist_used_signatures_bytes(
            &mut self,
            _root: Hash32,
            next_count: u32,
            _max_count: u32,
            _encoded_state: &[u8],
        ) -> Result<(), Self::Error> {
            self.0 = next_count;
            Ok(())
        }
    }
    let mut fors_sink = MemForsSink(0);
    let mut fors_guard = xcr_crypto::ForsLeafGuard::new_for_key(escape_fors.public_key().root, 0);
    let fors_pop_bytes = xcr_contracts::key_rotation::sign_escape_root_pop_durable(
        &chain,
        &msig_addr,
        &mut escape_fors,
        &mut fors_guard,
        &mut fors_sink,
    )
    .unwrap();
    let reg_esc_sig_with_pops =
        xcr_contracts::key_rotation::encode_multisig_escape_reg_sig_with_pops(
            &reg_esc_sig,
            &[xcr_contracts::key_rotation::MultisigEscapeMemberPop {
                member_index: fors_idx,
                pop_sig_bytes: fors_pop_bytes,
            }],
        )
        .unwrap();
    let reg_esc_req = NodeRpcRequest::RegisterMultisigEscapePolicy {
        account: msig_addr,
        presented_pubkey: msig_pk,
        policy_bytes: esc_policy.encode(),
        fee: reg_esc_fee,
        multisig_sig_bytes: reg_esc_sig_with_pops,
    };
    let out_reg_esc = executor
        .execute_rpc_at_with_env(&mut ledger, &reg_esc_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_reg_esc.mutated && is_accepted(&out_reg_esc.response),
        "{:?}",
        out_reg_esc.response
    );

    let mut replacement_key = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xE3; 32]);
    let rot_digest = KeyRotationCert::signing_digest(
        &chain,
        &msig_addr,
        1,
        &msig_pk,
        &replacement_key.public_key(),
        epoch,
    );
    let pop_sig = replacement_key.sign(rot_digest.as_bytes());
    let mut shares = vec![
        MultisigEscapeShare::Fors {
            index: fors_idx,
            escape_pubkey: escape_fors.public_key(),
            escape_sig: escape_fors.sign(rot_digest.as_bytes()).unwrap(),
        },
        MultisigEscapeShare::SlhDsa {
            index: slh_idx,
            signature: escape_slh.sign(rot_digest.as_bytes()),
        },
    ];
    shares.sort_by_key(MultisigEscapeShare::index);
    let shares_bytes = encode_multisig_escape_shares(&shares).unwrap();
    assert_eq!(decode_multisig_escape_shares(&shares_bytes), Some(shares));

    let rot_req = NodeRpcRequest::RotateMultisigWithEscape {
        account: msig_addr,
        previous_pubkey: msig_pk,
        new_pubkey: replacement_key.public_key(),
        generation: 1,
        effective_epoch: epoch,
        policy_bytes: esc_policy.encode(),
        escape_shares_bytes: shares_bytes,
        new_key_pop_sig: pop_sig.to_bytes(),
    };
    let out_rot = executor
        .execute_rpc_at_with_env(&mut ledger, &rot_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_rot.mutated && is_accepted(&out_rot.response),
        "{:?}",
        out_rot.response
    );
    assert_eq!(
        ledger.key_records[&msig_addr].active_pubkey,
        replacement_key.public_key()
    );

    // ------------------------------------------------------------------
    // 4. Tag 116: `RegisterExtensionRollup` (verifying P-C06 conservation fix!)
    // ------------------------------------------------------------------
    let ext_id = Hash32([0xE6; 32]);
    let ext_entry = ExtensionRegistryEntry::new(
        ext_id,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        Hash32([0x01; 32]),
        owner.address(),
        Amount::from_credits(5).unwrap(),
    );
    let ext_digest = crate::extension_rollup::register_extension_digest(&chain, &ext_entry, fee);
    let reg_ext_req = NodeRpcRequest::RegisterExtensionRollup {
        entry_bytes: ext_entry.encode(),
        owner_pubkey: owner.public_key(),
        fee,
        signature_bytes: sign_self_contained(&mut owner, ext_digest.as_bytes()),
    };
    let out_ext = executor
        .execute_rpc_at_with_env(&mut ledger, &reg_ext_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_ext.mutated && is_accepted(&out_ext.response),
        "{:?}",
        out_ext.response
    );
    assert!(ledger.extensions.contains_key(&ext_id));

    // Tag 117: `SubmitExtensionBatchWithDa` rejects invalid DA payload fail-closed.
    assert_eq!(
        decode_da_2d_cell_samples(&encode_da_2d_cell_samples(&[]).unwrap()),
        Some(Vec::new())
    );
    let bad_da_req = NodeRpcRequest::SubmitExtensionBatchWithDa {
        submission_bytes: vec![0xDE, 0xAD],
        da_commitment_bytes: ExtensionDaCommitment::default().encode().to_vec(),
        matrix_k: None,
        da_samples_bytes: Vec::new(),
    };
    let out_bad_da = executor
        .execute_rpc_at_with_env(&mut ledger, &bad_da_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_bad_da.mutated && !is_accepted(&out_bad_da.response));

    // ------------------------------------------------------------------
    // 5. Tag 102 (`SubmitConsensusTx`), Tag 111 (`ClaimDtnOfflineVoucher`),
    //    Tag 112 (`ClaimHtlcBtcSpv`), Tags 219/228/254 (hardened orphan RPCs)
    // ------------------------------------------------------------------
    let htlc_preimage = [0x66; 32];
    let htlc_hashlock = Hash32(xcr_crypto::sha256(&htlc_preimage));
    let htlc_expiry = now_unix + 3_600;
    let htlc_amt = Amount::from_credits(1).unwrap();
    let htlc_salt = [0x44; 16];
    let (_, _, htlc_id, htlc_sig) = sign_htlc_lock(
        &chain,
        &s_owner,
        &bob.address(),
        htlc_amt,
        fee,
        &htlc_hashlock,
        htlc_expiry,
        htlc_salt,
    );
    let lock_req = NodeRpcRequest::LockHtlc {
        escrow_id: htlc_id,
        sender: owner.address(),
        sender_pubkey: owner.public_key(),
        recipient: bob.address(),
        amount: htlc_amt,
        hashlock: htlc_hashlock,
        expiry_unix: htlc_expiry,
        fee,
        salt: htlc_salt,
        signature_bytes: htlc_sig,
    };
    let ctx_tx = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        opcode: opcodes::OP_HTLC,
        shard_id: 0,
        chain_id_hash: consensus_chain_id_hash(&chain),
        expiry_epoch: EpochId(epoch.0 + 100),
        fee_cap: fee,
        payload: lock_req.encode(),
        access_list: None,
        builder_tip: None,
        paymaster_voucher: None,
        extensions: Vec::new(),
    };
    let submit_ctx_req = NodeRpcRequest::SubmitConsensusTx {
        tx_bytes: ctx_tx.encode().unwrap(),
    };
    let out_ctx = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &submit_ctx_req,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(
        out_ctx.mutated && is_accepted(&out_ctx.response),
        "{:?}",
        out_ctx.response
    );
    assert!(ledger.htlcs.contains_key(&htlc_id));

    // Tag 112: `ClaimHtlcBtcSpv` rejects missing anchor / malformed witness fail-closed!
    let bad_spv_req = NodeRpcRequest::ClaimHtlcBtcSpv {
        escrow_id: htlc_id,
        preimage: htlc_preimage,
        witness_bytes: vec![0x01, 0x02],
        expected_prev_block_hash_le: None,
        raw_btc_tx: Vec::new(),
    };
    let out_spv = executor
        .execute_rpc_at_with_env(&mut ledger, &bad_spv_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_spv.mutated && !is_accepted(&out_spv.response));

    // Tag 111: `ClaimDtnOfflineVoucher` settles valid signed voucher!
    let voucher = DtnOfflineVoucher::sign_for_own_address(
        &chain,
        &mut dtn_issuer,
        bob.address(),
        Amount::from_credits(1).unwrap(),
        epoch.0,
        epoch.0 + 100,
        5,
        Hash32([0xD7; 32]),
    )
    .unwrap();
    let dtn_req = NodeRpcRequest::ClaimDtnOfflineVoucher {
        voucher_bytes: voucher.encode(),
        hop_count: 1,
    };
    let out_dtn = executor
        .execute_rpc_at_with_env(&mut ledger, &dtn_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_dtn.mutated && is_accepted(&out_dtn.response),
        "{:?}",
        out_dtn.response
    );

    // Tags 219, 228, 254 routed through unified `execute_rpc_at_with_env` fail closed on invalid/unarmed inputs!
    let bad_holder = NodeRpcRequest::SubmitHolderSignal {
        signal_bytes: vec![0x01, 0x02, 0x03],
    };
    let out_holder = executor
        .execute_rpc_at_with_env(&mut ledger, &bad_holder, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_holder.mutated && !is_accepted(&out_holder.response));

    let bad_exit = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: Hash32([0x28; 32]),
        proof_suite_id: 0x03,
        era: 0,
        note_position: 0,
        nullifier: Hash32([0x29; 32]),
        recipient: bob.address(),
        amount: Amount::from_bits(1_000),
        fee: Amount::ZERO,
        exit_proof_bytes: vec![0xAA; 16],
    };
    let out_exit = executor
        .execute_rpc_at_with_env(&mut ledger, &bad_exit, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_exit.mutated && !is_accepted(&out_exit.response));

    let bad_era_rev = NodeRpcRequest::SubmitEraMigrationRevival {
        tx_id: Hash32([0x54; 32]),
        source_era: 0,
        note_position: 0,
        nullifier: Hash32([0x55; 32]),
        archive_root: Hash32([0x56; 32]),
        revival_proof_bytes: vec![0xBB; 16],
        new_encrypted_note: vec![0xCC; 64],
        fee: Amount::ZERO,
    };
    let out_era_rev = executor
        .execute_rpc_at_with_env(&mut ledger, &bad_era_rev, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_era_rev.mutated && !is_accepted(&out_era_rev.response));

    // All supply-conserving operations up to here preserved total supply bit-for-bit!
    assert_eq!(
        crate::conserved_bits(&ledger, *env.unsettled_fee_bits),
        Some(supply_before_cross_shard)
    );

    // ------------------------------------------------------------------
    // 6. Tag 115: `ClaimCrossShardReceipt` (hard bridge turnstile + exact conservation!)
    // ------------------------------------------------------------------
    let inbound_amt = Amount::from_credits(3).unwrap();
    let receipt = CrossShardReceipt {
        source_shard: 1,
        dest_shard: 0,
        source_epoch: 199,
        sequence: 0,
        sender: owner.address(),
        recipient: bob.address(),
        asset_id: Hash32::ZERO,
        amount: inbound_amt,
        payload_hash: Hash32([0x15; 32]),
    };
    let receipts = vec![receipt];
    let outbound_root = compute_outbound_receipts_root(&receipts).unwrap();
    let rproof = build_cross_shard_receipt_proof(&receipts, 0).unwrap();
    let cs_req = NodeRpcRequest::ClaimCrossShardReceipt {
        dest_shard: 0,
        receipt_bytes: receipt.encode(),
        proof_bytes: rproof.encode().unwrap(),
        expected_source_outbound_root: outbound_root,
    };
    // Unbacked claim BEFORE locking outbound funds into the `(1 -> 0)` bridge turnstile MUST fail closed!
    let out_cs_unbacked = executor
        .execute_rpc_at_with_env(&mut ledger, &cs_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_cs_unbacked.mutated && !is_accepted(&out_cs_unbacked.response));

    // Lock 3 XCR into the `(1 -> 0)` shard turnstile, then claim via `ClaimCrossShardReceipt`!
    let lock_digest = crate::consensus_dispatch::cross_shard_outbound_lock_digest(
        &chain,
        1,
        0,
        0,
        &owner.address(),
        &bob.address(),
        &Hash32::ZERO,
        inbound_amt,
        fee,
    );
    let lock_sig = sign_self_contained(&mut owner, lock_digest.as_bytes());
    let (r_lock, m_lock) = crate::consensus_dispatch::execute_cross_shard_outbound_lock(
        &chain,
        1,
        0,
        0,
        owner.address(),
        &owner.public_key(),
        bob.address(),
        Hash32::ZERO,
        inbound_amt,
        fee,
        &lock_sig,
        &mut ledger,
        env.unsettled_fee_bits,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(m_lock && is_accepted(&r_lock), "{r_lock:?}");

    let bob_before_cs = ledger.accounts[&bob.address()].state.balance;
    let mut certified_roots = BTreeMap::new();
    certified_roots.insert((1u32, 199u64), outbound_root);
    env.certified_source_shard_roots = Some(&certified_roots);
    let out_cs = executor
        .execute_rpc_at_with_env(&mut ledger, &cs_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(
        out_cs.mutated && is_accepted(&out_cs.response),
        "{:?}",
        out_cs.response
    );
    assert_eq!(
        ledger.accounts[&bob.address()].state.balance,
        bob_before_cs.checked_add(inbound_amt).unwrap()
    );
    assert_eq!(
        crate::conserved_bits(&ledger, *env.unsettled_fee_bits),
        Some(supply_before_cross_shard)
    );
    // Replay rejected!
    let out_cs_dup = executor
        .execute_rpc_at_with_env(&mut ledger, &cs_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_cs_dup.mutated && !is_accepted(&out_cs_dup.response));

    // Reopen fresh WAL from disk: every Stage-2 mutation survives bit-for-bit!
    let final_root = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), final_root);
    assert_eq!(
        reopened.key_records[&msig_addr].active_pubkey,
        replacement_key.public_key()
    );
    assert!(reopened.extensions.contains_key(&ext_id));
    assert!(reopened.accounts.contains_key(&sleeper.address()));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rb1_crit_01_clear_batch_auction_rejects_unsigned_forged_orders() {
    let dir = temp_dir("rb1_crit_01_unsigned_auction");
    let (chain, rules) = dev_chain_and_rules();
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 64);
    let now_unix = 1_900_000_000u64;
    let epoch = EpochId(25);

    let alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
    let s_attacker = [0x42u8; 32];
    let mut attacker = account_keypair(&s_attacker);

    let mut ledger = open_funded_ledger(
        &dir,
        &[
            (&alice, Amount::from_credits(500).unwrap()),
            (&attacker, Amount::from_credits(500).unwrap()),
        ],
    );
    let executor = LedgerExecutor::for_network(NetworkProfile::LocalDevnet);
    let mut unsettled = 0i128;
    let mut env = RpcExecutionEnv::with_fees(&mut unsettled);

    // Attacker mints worthless token `JUNK`.
    let tok =
        TokenIssue::sign_new(&chain, &s_attacker, "JUNK", 10_000, 0, fee, [0x77; 16]).unwrap();
    let asset_id = tok.asset_id;
    let issue_req = NodeRpcRequest::IssueToken {
        asset_id: tok.asset_id,
        issuer: tok.issuer,
        issuer_pubkey: tok.issuer_pubkey,
        ticker: tok.ticker,
        total_supply: tok.total_supply as u64,
        decimals: tok.decimals,
        fee,
        salt: tok.salt,
        signature_bytes: tok.signature_bytes,
    };
    let out_iss = executor
        .execute_rpc_at_with_env(&mut ledger, &issue_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(out_iss.mutated && is_accepted(&out_iss.response));

    let alice_bal_before = ledger.accounts[&alice.address()].state.balance;
    let attacker_bal_before = ledger.accounts[&attacker.address()].state.balance;
    let auction_id = Hash32([0x99; 32]);

    // Forged Alice bid willing to pay 100 XCR for 1 unit of JUNK + Attacker ask.
    let forged_alice_bid = BatchAuctionOrder {
        order_id: Hash32([0xB9; 32]),
        owner: alice.address(),
        is_bid: true,
        limit_price_bits: Amount::from_credits(100).unwrap().bits(),
        units: 1,
        fee_bits: fee.bits(),
    };
    let attacker_ask = BatchAuctionOrder {
        order_id: Hash32([0xA9; 32]),
        owner: attacker.address(),
        is_bid: false,
        limit_price_bits: Amount::from_credits(100).unwrap().bits(),
        units: 1,
        fee_bits: fee.bits(),
    };

    // 1. Raw unsigned 113-byte payloads MUST be rejected with zero balance mutation!
    let unsigned_req = NodeRpcRequest::ClearBatchAuction {
        asset_id,
        auction_id,
        orders: vec![
            encode_batch_auction_order(&forged_alice_bid).to_vec(),
            encode_batch_auction_order(&attacker_ask).to_vec(),
        ],
    };
    let out_unsigned = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &unsigned_req,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(!out_unsigned.mutated && !is_accepted(&out_unsigned.response));
    assert_eq!(
        ledger.accounts[&alice.address()].state.balance,
        alice_bal_before
    );
    assert_eq!(
        ledger.accounts[&attacker.address()].state.balance,
        attacker_bal_before
    );

    // 2. Forged signature (attacker signs Alice's bid) MUST also be rejected with zero balance mutation!
    let bid_digest = batch_auction_order_digest(&chain, &asset_id, &auction_id, &forged_alice_bid);
    let ask_digest = batch_auction_order_digest(&chain, &asset_id, &auction_id, &attacker_ask);
    let forged_signed_bid = SignedBatchAuctionOrder {
        order: forged_alice_bid,
        owner_pubkey: alice.public_key(),
        signature_bytes: sign_self_contained(&mut attacker, bid_digest.as_bytes()),
    };
    let valid_signed_ask = SignedBatchAuctionOrder {
        order: attacker_ask,
        owner_pubkey: attacker.public_key(),
        signature_bytes: sign_self_contained(&mut attacker, ask_digest.as_bytes()),
    };
    let forged_req = NodeRpcRequest::ClearBatchAuction {
        asset_id,
        auction_id,
        orders: vec![
            encode_signed_batch_auction_order(&forged_signed_bid).unwrap(),
            encode_signed_batch_auction_order(&valid_signed_ask).unwrap(),
        ],
    };
    let out_forged = executor
        .execute_rpc_at_with_env(&mut ledger, &forged_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    // Forged Alice bid is rejected by signature verification, leaving only attacker's ask with
    // zero crossing volume and zero ledger mutation!
    assert!(
        !out_forged.mutated,
        "forged bid must never mutate state: {:?}",
        out_forged.response
    );
    assert_eq!(
        ledger.accounts[&alice.address()].state.balance,
        alice_bal_before
    );
    assert_eq!(
        ledger.accounts[&attacker.address()].state.balance,
        attacker_bal_before
    );

    // 3. Submitting only forged signed order(s) MUST be explicitly rejected (`accepted == false`)!
    let all_forged_req = NodeRpcRequest::ClearBatchAuction {
        asset_id,
        auction_id,
        orders: vec![encode_signed_batch_auction_order(&forged_signed_bid).unwrap()],
    };
    let out_all_forged = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &all_forged_req,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(!out_all_forged.mutated && !is_accepted(&out_all_forged.response));
    assert_eq!(
        ledger.accounts[&alice.address()].state.balance,
        alice_bal_before
    );
    assert_eq!(
        ledger.accounts[&attacker.address()].state.balance,
        attacker_bal_before
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rb1_crit_02_claim_cross_shard_receipt_blocks_unverified_root_and_wrong_shard() {
    let dir = temp_dir("rb1_crit_02_bridge_drain");
    let (chain, rules) = dev_chain_and_rules();
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 64);
    let now_unix = 1_900_000_000u64;
    let epoch = EpochId(30);

    let mut honest = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
    let attacker = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x52; 32]);

    let mut ledger = open_funded_ledger(
        &dir,
        &[
            (&honest, Amount::from_credits(500).unwrap()),
            (&attacker, Amount::from_credits(10).unwrap()),
        ],
    );
    let executor = LedgerExecutor::for_network(NetworkProfile::LocalDevnet).with_shard(0);
    let mut unsettled = 0i128;

    // Lock 10 XCR into the `(1 -> 0)` bridge turnstile.
    let locked_amt = Amount::from_credits(10).unwrap();
    let lock_digest = crate::consensus_dispatch::cross_shard_outbound_lock_digest(
        &chain,
        1,
        0,
        0,
        &honest.address(),
        &honest.address(),
        &Hash32::ZERO,
        locked_amt,
        fee,
    );
    let lock_sig = sign_self_contained(&mut honest, lock_digest.as_bytes());
    let (r_lock, m_lock) = crate::consensus_dispatch::execute_cross_shard_outbound_lock(
        &chain,
        1,
        0,
        0,
        honest.address(),
        &honest.public_key(),
        honest.address(),
        Hash32::ZERO,
        locked_amt,
        fee,
        &lock_sig,
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(m_lock && is_accepted(&r_lock));

    let attacker_before = ledger.accounts[&attacker.address()].state.balance;
    let forged_receipt = CrossShardReceipt {
        source_shard: 1,
        dest_shard: 0,
        source_epoch: 29,
        sequence: 77,
        sender: honest.address(),
        recipient: attacker.address(),
        asset_id: Hash32::ZERO,
        amount: locked_amt,
        payload_hash: Hash32([0xEE; 32]),
    };
    let forged_proof = build_cross_shard_receipt_proof(&[forged_receipt], 0).unwrap();

    // 1. Fabricated self-certified root (`expected_source_outbound_root = receipt_root`) with
    //    no certified root in `RpcExecutionEnv` MUST fail closed!
    let forged_root = compute_outbound_receipts_root(&[forged_receipt]).unwrap();
    let forged_req = NodeRpcRequest::ClaimCrossShardReceipt {
        dest_shard: 0,
        receipt_bytes: forged_receipt.encode(),
        proof_bytes: forged_proof.encode().unwrap(),
        expected_source_outbound_root: forged_root,
    };
    let mut env = RpcExecutionEnv::with_fees(&mut unsettled);
    let out_no_root = executor
        .execute_rpc_at_with_env(&mut ledger, &forged_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_no_root.mutated && !is_accepted(&out_no_root.response));
    assert!(
        format!("{:?}", out_no_root.response)
            .contains("unverified source shard outbound root: no certified root for (source_shard, source_epoch)"),
        "{:?}",
        out_no_root.response
    );
    assert_eq!(
        ledger.accounts[&attacker.address()].state.balance,
        attacker_before
    );

    // 2. Fabricated root mismatching a real certified root MUST fail closed!
    let mut certified = BTreeMap::new();
    certified.insert((1u32, 29u64), Hash32([0x77; 32]));
    {
        let mut env2 = RpcExecutionEnv::with_fees(&mut unsettled);
        env2.certified_source_shard_roots = Some(&certified);
        let out_bad_root = executor
            .execute_rpc_at_with_env(&mut ledger, &forged_req, epoch, now_unix, &rules, &mut env2)
            .unwrap();
        assert!(!out_bad_root.mutated && !is_accepted(&out_bad_root.response));
        assert_eq!(
            ledger.accounts[&attacker.address()].state.balance,
            attacker_before
        );
    }

    // 3. Wrong `dest_shard != executor.shard_id` MUST fail closed even with a matching certified root!
    let mut wrong_shard_receipt = forged_receipt;
    wrong_shard_receipt.dest_shard = 2;
    let wrong_shard_proof = build_cross_shard_receipt_proof(&[wrong_shard_receipt], 0).unwrap();
    let wrong_shard_root = compute_outbound_receipts_root(&[wrong_shard_receipt]).unwrap();
    certified.insert((1u32, 29u64), wrong_shard_root);
    let mut env3 = RpcExecutionEnv::with_fees(&mut unsettled);
    env3.certified_source_shard_roots = Some(&certified);
    let wrong_shard_req = NodeRpcRequest::ClaimCrossShardReceipt {
        dest_shard: 2,
        receipt_bytes: wrong_shard_receipt.encode(),
        proof_bytes: wrong_shard_proof.encode().unwrap(),
        expected_source_outbound_root: wrong_shard_root,
    };
    let out_wrong_shard = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &wrong_shard_req,
            epoch,
            now_unix,
            &rules,
            &mut env3,
        )
        .unwrap();
    assert!(!out_wrong_shard.mutated && !is_accepted(&out_wrong_shard.response));
    assert_eq!(
        ledger.accounts[&attacker.address()].state.balance,
        attacker_before
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rb1_crit_03_commit_reveal_blocks_mitm_replay_missing_pool_and_forged_wave() {
    let dir = temp_dir("rb1_crit_03_commit_reveal");
    let (chain, rules) = dev_chain_and_rules();
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 64);
    let now_unix = 1_900_000_000u64;
    let epoch = EpochId(40);

    let s_alice = [0x61u8; 32];
    let mut alice = account_keypair(&s_alice);
    let mut ledger = open_funded_ledger(&dir, &[(&alice, Amount::from_credits(500).unwrap())]);
    let executor = LedgerExecutor::for_network(NetworkProfile::LocalDevnet);
    let mut unsettled = 0i128;

    let tok = TokenIssue::sign_new(&chain, &s_alice, "CRX", 10_000, 0, fee, [0x18; 16]).unwrap();
    let asset_id = tok.asset_id;
    {
        let mut env_iss = RpcExecutionEnv::with_fees(&mut unsettled);
        let issue_req = NodeRpcRequest::IssueToken {
            asset_id: tok.asset_id,
            issuer: tok.issuer,
            issuer_pubkey: tok.issuer_pubkey,
            ticker: tok.ticker,
            total_supply: tok.total_supply as u64,
            decimals: tok.decimals,
            fee,
            salt: tok.salt,
            signature_bytes: tok.signature_bytes,
        };
        assert!(
            executor
                .execute_rpc_at_with_env(
                    &mut ledger,
                    &issue_req,
                    epoch,
                    now_unix,
                    &rules,
                    &mut env_iss
                )
                .unwrap()
                .mutated
        );
    }

    let order = BatchAuctionOrder {
        order_id: Hash32([0xB2; 32]),
        owner: alice.address(),
        is_bid: true,
        limit_price_bits: 10_000,
        units: 10,
        fee_bits: fee.bits(),
    };
    let order_bytes = encode_batch_auction_order(&order).to_vec();
    let salt = [0x3C; 32];
    let ct_hash = compute_commit_ciphertext_hash(&salt, &order_bytes);
    let bond_fee = Amount::from_bits(MIN_COMMIT_REVEAL_BOND_BITS.max(fee.bits()));
    let commit_id = batch_auction_commit_id(
        &chain,
        &alice.address(),
        &asset_id,
        epoch.0,
        &ct_hash,
        bond_fee,
    );
    let valid_sig = sign_self_contained(&mut alice, commit_id.as_bytes());
    let alice_bal_before = ledger.accounts[&alice.address()].state.balance;

    // 1. WAL-state-driven commit-reveal (`RB4-HIGH-01`): `commit_reveal_pool == None` STILL
    //    rejects invalid digests / MITM / forged waves cleanly before locking any bond, while
    //    honest commit + next-epoch reveal works deterministically without RAM pool state.
    let mut pool = CommitRevealOrderPool::new();
    let mut env = RpcExecutionEnv {
        unsettled_fee_bits: &mut unsettled,
        stealth_announcements: None,
        data_dir: None,
        reserved_stealth: None,
        commit_reveal_pool: Some(&mut pool),
        certified_source_shard_roots: None,
    };

    // 2. MITM `bond_fee` overwrite MUST be rejected before debiting Alice!
    let mitm_req = NodeRpcRequest::SubmitBatchAuctionCommit {
        commit_id,
        owner: alice.address(),
        owner_pubkey: alice.public_key(),
        asset_id,
        commit_wave: epoch.0,
        ciphertext_hash: ct_hash,
        bond_fee: Amount::from_credits(100).unwrap(),
        signature_bytes: valid_sig.clone(),
    };
    let out_mitm = executor
        .execute_rpc_at_with_env(&mut ledger, &mitm_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_mitm.mutated && !is_accepted(&out_mitm.response));
    assert_eq!(
        ledger.accounts[&alice.address()].state.balance,
        alice_bal_before
    );

    // 3. Cross-protocol arbitrary digest replay (caller signs an unrelated digest `fake_id`) MUST be rejected!
    let fake_id = Hash32([0xDE; 32]);
    let replay_req = NodeRpcRequest::SubmitBatchAuctionCommit {
        commit_id: fake_id,
        owner: alice.address(),
        owner_pubkey: alice.public_key(),
        asset_id,
        commit_wave: epoch.0,
        ciphertext_hash: ct_hash,
        bond_fee,
        signature_bytes: sign_self_contained(&mut alice, fake_id.as_bytes()),
    };
    let out_replay = executor
        .execute_rpc_at_with_env(&mut ledger, &replay_req, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(!out_replay.mutated && !is_accepted(&out_replay.response));

    // 4. Forged `commit_wave != now_epoch` MUST be rejected!
    let bad_wave_id = batch_auction_commit_id(
        &chain,
        &alice.address(),
        &asset_id,
        epoch.0 + 5,
        &ct_hash,
        bond_fee,
    );
    let bad_wave_req = NodeRpcRequest::SubmitBatchAuctionCommit {
        commit_id: bad_wave_id,
        owner: alice.address(),
        owner_pubkey: alice.public_key(),
        asset_id,
        commit_wave: epoch.0 + 5,
        ciphertext_hash: ct_hash,
        bond_fee,
        signature_bytes: sign_self_contained(&mut alice, bad_wave_id.as_bytes()),
    };
    let out_bad_wave = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &bad_wave_req,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(!out_bad_wave.mutated && !is_accepted(&out_bad_wave.response));

    // 5. Honest commit succeeds, then caller-forged `reveal_wave != now_epoch` MUST be rejected!
    let expected_refundable_bond = bond_fee
        .checked_sub(
            xcr_state_transition::orders::batch_auction_commit_protocol_fee(
                valid_sig.len(),
                &xcr_state_transition::Ctx::new(&rules, now_unix),
            ),
        )
        .unwrap();
    let good_commit = NodeRpcRequest::SubmitBatchAuctionCommit {
        commit_id,
        owner: alice.address(),
        owner_pubkey: alice.public_key(),
        asset_id,
        commit_wave: epoch.0,
        ciphertext_hash: ct_hash,
        bond_fee,
        signature_bytes: valid_sig,
    };
    let out_ok = executor
        .execute_rpc_at_with_env(&mut ledger, &good_commit, epoch, now_unix, &rules, &mut env)
        .unwrap();
    assert!(out_ok.mutated && is_accepted(&out_ok.response));

    // Caller tries to reveal during `epoch` by fabricating `reveal_wave = epoch + 1` -> REJECTED!
    let forged_reveal = NodeRpcRequest::RevealBatchAuctionOrder {
        commit_id,
        asset_id,
        auction_id: Hash32([0xA8; 32]),
        reveal_wave: epoch.0 + 1,
        order_bytes: order_bytes.clone(),
        salt,
    };
    let out_forged_rev = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &forged_reveal,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(!out_forged_rev.mutated && !is_accepted(&out_forged_rev.response));
    assert_eq!(
        ledger.locked_state_bond(&commit_id),
        expected_refundable_bond.bits()
    );

    // Honest reveal at `epoch + 1` succeeds and refunds bond!
    let out_honest_rev = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &forged_reveal,
            EpochId(epoch.0 + 1),
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(out_honest_rev.mutated && is_accepted(&out_honest_rev.response));
    assert_eq!(ledger.locked_state_bond(&commit_id), 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rb1_crit_04_cold_evicted_accounts_never_wiped_by_register_and_match_dormancy_archival() {
    let dir = temp_dir("rb1_crit_04_cold_executor");
    let wal_ram = dir.join("ram.wal");
    let wal_cold = dir.join("cold.wal");
    let disk_dir = dir.join("disk_state");
    let (chain, rules) = dev_chain_and_rules();
    let now_unix = 1_900_000_000u64;

    let alice_seed = [0x71u8; 32];
    let alice = account_keypair(&alice_seed);
    let dormant1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x72; 32]);
    let dormant2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x73; 32]);
    let protected = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x74; 32]);

    let mut ram = PersistentLedger::open(&wal_ram).unwrap();
    let mut cold = PersistentLedger::open_with_disk_state(
        &wal_cold,
        &disk_dir,
        xcr_wal_store::DiskStateStoreConfig::default(),
    )
    .unwrap();

    let seed_records = vec![
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
        WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: AccountState::new(
                Amount::from_credits(250).unwrap(),
                Amount::from_credits(250).unwrap(),
            ),
        },
        WalRecord::UpsertAccount {
            address: protected.address(),
            public_key: protected.public_key(),
            state: {
                let mut s = AccountState::new(Amount::ZERO, Amount::ZERO);
                s.last_touched_epoch = EpochId(1);
                s
            },
        },
        WalRecord::UpsertAccount {
            address: dormant1.address(),
            public_key: dormant1.public_key(),
            state: {
                let mut s = AccountState::new(Amount::ZERO, Amount::ZERO);
                s.last_touched_epoch = EpochId(2);
                s
            },
        },
        WalRecord::UpsertAccount {
            address: dormant2.address(),
            public_key: dormant2.public_key(),
            state: {
                let mut s = AccountState::new(Amount::ZERO, Amount::ZERO);
                s.last_touched_epoch = EpochId(3);
                s
            },
        },
    ];
    ram.append_batch(seed_records.clone()).unwrap();
    cold.append_batch(seed_records).unwrap();

    // Evict ALL accounts on `cold` into `DiskStateStore`.
    cold.set_cold_eviction_enabled(true);
    assert_eq!(
        cold.evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
            .unwrap(),
        4
    );
    assert!(cold.accounts.is_empty());

    // 1. Re-registering cold-evicted `alice` MUST promote her first and NEVER wipe her 250 XCR!
    let executor = LedgerExecutor::for_network(NetworkProfile::LocalDevnet);
    let (reg_addr, reg_pk, reg_sig) =
        xcr_sdk::sign_account_registration(&chain, &alice_seed, Amount::ZERO, Amount::ZERO);
    assert_eq!(reg_addr, alice.address());
    let reg_req = NodeRpcRequest::RegisterAccount {
        address: reg_addr,
        public_key: reg_pk,
        grant_from_miner: Amount::ZERO,
        daily_limit: Amount::ZERO,
        signature: reg_sig,
    };
    let out_reg = executor
        .execute_rpc_at(&mut cold, &reg_req, EpochId(5), now_unix, &rules)
        .unwrap();
    assert!(
        !out_reg.mutated,
        "existing cold account must not be re-registered"
    );
    assert_eq!(
        cold.load_account_cold_or_hot(&alice.address())
            .unwrap()
            .unwrap()
            .state
            .balance,
        Amount::from_credits(250).unwrap()
    );

    // 2. Evict again and run `archive_dormant_root_only_consensus` on BOTH `ram` and `cold`:
    //    `cold` MUST promote dormant cold accounts (skipping `protected`) and reach the exact
    //    bit-identical `state_merkle_root()` as `ram`!
    let _ = cold
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .unwrap();
    let cfg = PostSealHygieneConfig {
        dormancy_epochs: 100,
        empty_account_epochs: 10,
        dust_threshold_bits: 0,
        dust_archival_epochs: 0,
        persist_wal_compaction: false,
        ..PostSealHygieneConfig::default()
    };
    let excluded = ConsensusExcludedAccounts::from_consensus_inputs([protected.address()], []);
    let (_, _, evicted_ram) =
        archive_dormant_root_only_consensus(&mut ram, EpochId(50), &cfg, &excluded).unwrap();
    let (_, _, evicted_cold) =
        archive_dormant_root_only_consensus(&mut cold, EpochId(50), &cfg, &excluded).unwrap();
    assert_eq!(evicted_ram, evicted_cold);
    assert!(evicted_cold >= 2);
    assert_eq!(cold.state_merkle_root(), ram.state_merkle_root());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rb1_crit_05_hygiene_skips_unbacked_retired_era_compaction_and_rolls_back_on_error() {
    let dir = temp_dir("rb1_crit_05_hygiene_rollback");
    let wal = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal).unwrap();

    let nf0 = digest_bytes(&[Fp::new(11), Fp::new(22), Fp::new(33), Fp::new(44)]);
    let keyed0 = pq_nullifier_key(&nf0);
    let nf1 = digest_bytes(&[Fp::new(55), Fp::new(66), Fp::new(77), Fp::new(88)]);
    let keyed1 = pq_nullifier_key(&nf1);
    ledger
        .append(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![keyed0, keyed1],
        })
        .unwrap();
    ledger
        .append(WalRecord::SetPqPoolMeta {
            total_notes: 2u64 << 32,
            active_era: 2,
            note_acc: Hash32::ZERO,
            backup_root_384: [0u8; 48],
            retired_era_note_roots: vec![(0, Hash32([0x11; 32])), (1, Hash32([0x22; 32]))],
            retired_era_nullifier_roots: Vec::new(),
            revival_nullifiers: Vec::new(),
        })
        .unwrap();
    ledger.compact_checkpoint_streaming().unwrap();

    // Populate Era 0 completely (keyed + raw RPO nullifier) so Era 0 is eligible.
    ledger
        .pq_pool_era_nullifiers
        .entry(0)
        .or_default()
        .insert(keyed0);
    ledger
        .pq_pool_era_raw_nullifiers
        .entry(0)
        .or_default()
        .insert(nf0);
    ledger.pq_pool_raw_nullifiers.insert(nf0);
    ledger.mark_era_retired(0, 10);
    ledger.recompute_state_tree();
    let root_before_false = ledger.state_merkle_root();

    // 1. `persist_wal_compaction = false`: MUST skip in-RAM retired-era compaction cleanly so
    //    RAM never diverges from WAL!
    let cfg_no_wal = PostSealHygieneConfig {
        retired_era_nullifier_grace_epochs: 5,
        persist_wal_compaction: false,
        ..PostSealHygieneConfig::default()
    };
    let rep_no_wal = run_post_seal_hygiene_consensus(
        &mut ledger,
        EpochId(50),
        1_900_000_000,
        &cfg_no_wal,
        &ConsensusExcludedAccounts::empty(),
    )
    .unwrap();
    assert!(rep_no_wal.compacted_retired_eras.is_empty());
    assert!(!ledger.is_era_compacted(0));
    assert_eq!(ledger.state_merkle_root(), root_before_false);

    // 2. Open WAL group with `persist_wal_compaction = true`: MUST also skip retired-era compaction!
    ledger.begin_group();
    let cfg_wal = PostSealHygieneConfig {
        retired_era_nullifier_grace_epochs: 5,
        persist_wal_compaction: true,
        ..PostSealHygieneConfig::default()
    };
    let rep_group = run_post_seal_hygiene_consensus(
        &mut ledger,
        EpochId(50),
        1_900_000_000,
        &cfg_wal,
        &ConsensusExcludedAccounts::empty(),
    )
    .unwrap();
    assert!(rep_group.compacted_retired_eras.is_empty());
    assert!(!ledger.is_era_compacted(0));
    ledger.abort_group().unwrap();

    // 3. `EX-05`: Even with `persist_wal_compaction = true` and a retired era missing its raw RPO
    //    nullifier, `run_post_seal_hygiene_consensus` NEVER performs unlogged retired-era
    //    compaction (delegated strictly to WAL-atomic `EpochSealCommitPlan::commit_into`) and
    //    leaves `state_merkle_root()` bit-identical!
    ledger
        .pq_pool_era_nullifiers
        .entry(1)
        .or_default()
        .insert(keyed1);
    ledger.mark_era_retired(1, 10);
    ledger.recompute_state_tree();
    let root_before_hygiene = ledger.state_merkle_root();

    let rep_strict = run_post_seal_hygiene_consensus(
        &mut ledger,
        EpochId(50),
        1_900_000_000,
        &cfg_wal,
        &ConsensusExcludedAccounts::empty(),
    )
    .unwrap();
    assert!(rep_strict.compacted_retired_eras.is_empty());
    assert!(!ledger.is_era_compacted(0));
    assert!(!ledger.is_era_compacted(1));
    assert!(ledger.spent_nullifiers.contains(&keyed0));
    assert_eq!(
        ledger.state_merkle_root(),
        root_before_hygiene,
        "EX-05: run_post_seal_hygiene_consensus must keep state_merkle_root() bit-identical"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rb1_med_02_and_low_02_agent_quota_re_revoke_and_explicit_da_enforcement() {
    let dir = temp_dir("rb1_med_02_low_02");
    let (chain, rules) = dev_chain_and_rules();
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 64);
    let now_unix = 1_900_000_000u64;
    let epoch = EpochId(60);

    let mut owner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x81; 32]);
    let agent = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x82; 32]);
    let bob = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x83; 32]);
    let mut ledger = open_funded_ledger(&dir, &[(&owner, Amount::from_credits(500).unwrap())]);
    let executor = LedgerExecutor::for_network(NetworkProfile::LocalDevnet);
    let mut unsettled = 0i128;
    let mut env = RpcExecutionEnv::with_fees(&mut unsettled);

    // RB1-MED-02: Register -> Revoke -> Re-register -> Revoke AGAIN at the EXACT SAME standard
    // `fee` inside the SAME epoch using unique non-zero salts (and also across epochs via
    // epoch-bound salt) MUST succeed without colliding with the prior burned nullifier!
    let policy = AgentQuotaPolicy {
        agent_key: agent.public_key(),
        max_bits_per_epoch: 1_000_000,
        max_bits_per_tx: 500_000,
        allowed_recipients: vec![bob.address()],
        revoked_by_owner: false,
        expiry_epoch: None,
    };
    let mut rev_policy = policy.clone();
    rev_policy.revoked_by_owner = true;

    for (round, salt_byte) in [(1u8, 0x11u8), (2u8, 0x22u8)] {
        let reg_salt = [salt_byte; 16];
        let reg_id =
            agent_quota_policy_register_digest(&chain, &owner.address(), &policy, fee, &reg_salt);
        let reg_req = NodeRpcRequest::UpsertAgentQuotaPolicy {
            tx_id: reg_id,
            owner: owner.address(),
            owner_pubkey: owner.public_key(),
            policy_bytes: encode_salted_agent_quota_policy(&policy, &reg_salt).unwrap(),
            fee,
            signature_bytes: sign_self_contained(&mut owner, reg_id.as_bytes()),
        };
        let out_reg = executor
            .execute_rpc_at_with_env(&mut ledger, &reg_req, epoch, now_unix, &rules, &mut env)
            .unwrap();
        assert!(
            out_reg.mutated && is_accepted(&out_reg.response),
            "round {round} register failed: {:?}",
            out_reg.response
        );
        assert!(
            !ledger
                .agent_quota_policy(&owner.address(), &agent.address())
                .unwrap()
                .revoked_by_owner
        );

        let rev_salt = [salt_byte.wrapping_add(0x80); 16];
        let rev_id = agent_quota_policy_revoke_digest(
            &chain,
            &owner.address(),
            &agent.address(),
            fee,
            &rev_salt,
        );
        let rev_req = NodeRpcRequest::UpsertAgentQuotaPolicy {
            tx_id: rev_id,
            owner: owner.address(),
            owner_pubkey: owner.public_key(),
            policy_bytes: encode_salted_agent_quota_policy(&rev_policy, &rev_salt).unwrap(),
            fee,
            signature_bytes: sign_self_contained(&mut owner, rev_id.as_bytes()),
        };
        let out_rev = executor
            .execute_rpc_at_with_env(&mut ledger, &rev_req, epoch, now_unix, &rules, &mut env)
            .unwrap();
        assert!(
            out_rev.mutated && is_accepted(&out_rev.response),
            "round {round} revoke failed: {:?}",
            out_rev.response
        );
        assert!(
            ledger
                .agent_quota_policy(&owner.address(), &agent.address())
                .unwrap()
                .revoked_by_owner
        );
    }

    // RB1-LOW-02: `SubmitExtensionBatchWithDa` with missing or empty DA commitment MUST fail
    // closed instead of silently falling back to `execute_submit_extension_batch`!
    let ext_id = Hash32([0xE9; 32]);
    let ext_entry = ExtensionRegistryEntry::new(
        ext_id,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        Hash32([0x01; 32]),
        owner.address(),
        Amount::from_credits(5).unwrap(),
    );
    let ext_digest = crate::extension_rollup::register_extension_digest(&chain, &ext_entry, fee);
    let reg_ext = NodeRpcRequest::RegisterExtensionRollup {
        entry_bytes: ext_entry.encode(),
        owner_pubkey: owner.public_key(),
        fee,
        signature_bytes: sign_self_contained(&mut owner, ext_digest.as_bytes()),
    };
    assert!(
        executor
            .execute_rpc_at_with_env(&mut ledger, &reg_ext, epoch, now_unix, &rules, &mut env)
            .unwrap()
            .mutated
    );

    let dummy_sub = xcr_contracts::extension_rollup::ExtensionBatchSubmission {
        extension_id: ext_id,
        batch_nonce: 1,
        prev_state_root: Hash32([0x01; 32]),
        new_state_root: Hash32([0x02; 32]),
        withdrawals: Vec::new(),
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        proof: vec![0xAA; 64],
    };
    let sub_bytes =
        crate::extension_rollup::encode_extension_batch_payload(&dummy_sub, None).unwrap();
    let missing_da_req = NodeRpcRequest::SubmitExtensionBatchWithDa {
        submission_bytes: sub_bytes.clone(),
        da_commitment_bytes: Vec::new(),
        matrix_k: Some(2),
        da_samples_bytes: Vec::new(),
    };
    let out_missing_da = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &missing_da_req,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(!out_missing_da.mutated && !is_accepted(&out_missing_da.response));
    assert!(
        format!("{:?}", out_missing_da.response).contains("ExtensionDaCommitment"),
        "{:?}",
        out_missing_da.response
    );

    let empty_da_req = NodeRpcRequest::SubmitExtensionBatchWithDa {
        submission_bytes: sub_bytes,
        da_commitment_bytes: ExtensionDaCommitment::default().encode().to_vec(),
        matrix_k: None,
        da_samples_bytes: Vec::new(),
    };
    let out_empty_da = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &empty_da_req,
            epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(!out_empty_da.mutated && !is_accepted(&out_empty_da.response));
    assert!(
        format!("{:?}", out_empty_da.response).contains("non-empty ExtensionDaCommitment"),
        "{:?}",
        out_empty_da.response
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rb4_crit_01_batch_auction_reveal_never_poisons_arbitrary_order_id_nullifier() {
    let dir = temp_dir("rb4_crit_01_nullifier_poison");
    let (chain, rules) = dev_chain_and_rules();
    let epoch = EpochId(40);
    let now_unix = 1_900_000_000u64;
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 32);

    let s_attacker = [0x61; 32];
    let s_victim = [0x62; 32];
    let mut attacker = account_keypair(&s_attacker);
    let victim = account_keypair(&s_victim);
    let mut ledger = open_funded_ledger(
        &dir,
        &[
            (&attacker, Amount::from_credits(200).unwrap()),
            (&victim, Amount::from_credits(200).unwrap()),
        ],
    );
    let executor = LedgerExecutor::for_network(NetworkProfile::LocalDevnet);
    let mut unsettled = 0i128;

    let tok =
        TokenIssue::sign_new(&chain, &s_attacker, "POIS", 1_000_000, 0, fee, [0x44; 16]).unwrap();
    let asset_id = tok.asset_id;
    let issue_req = NodeRpcRequest::IssueToken {
        asset_id: tok.asset_id,
        issuer: tok.issuer,
        issuer_pubkey: tok.issuer_pubkey,
        ticker: tok.ticker,
        total_supply: tok.total_supply as u64,
        decimals: tok.decimals,
        fee,
        salt: tok.salt,
        signature_bytes: tok.signature_bytes,
    };
    {
        let mut env = RpcExecutionEnv::with_fees(&mut unsettled);
        assert!(
            executor
                .execute_rpc_at_with_env(&mut ledger, &issue_req, epoch, now_unix, &rules, &mut env)
                .unwrap()
                .mutated
        );
    }

    // Victim's legitimate CrossShardReceipt nullifier (which an attacker previously bricked by
    // placing it in `BatchAuctionOrder::order_id` at 0 net fee!).
    let inbound_amt = Amount::from_credits(5).unwrap();
    let receipt = CrossShardReceipt {
        source_shard: 1,
        dest_shard: 0,
        source_epoch: 7,
        sequence: 0,
        sender: attacker.address(),
        recipient: victim.address(),
        asset_id: Hash32::ZERO,
        amount: inbound_amt,
        payload_hash: Hash32([0x17; 32]),
    };
    let target_nullifier = receipt.receipt_nullifier();

    // Lock 5 XCR into the `(1 -> 0)` bridge turnstile with strict monetary conservation so the
    // victim can genuinely claim `receipt` after the attacker's reveal.
    let lock_digest = crate::consensus_dispatch::cross_shard_outbound_lock_digest(
        &chain,
        1,
        0,
        0,
        &attacker.address(),
        &victim.address(),
        &Hash32::ZERO,
        inbound_amt,
        fee,
    );
    let lock_sig = sign_self_contained(&mut attacker, lock_digest.as_bytes());
    let (r_lock, m_lock) = crate::consensus_dispatch::execute_cross_shard_outbound_lock(
        &chain,
        1,
        0,
        0,
        attacker.address(),
        &attacker.public_key(),
        victim.address(),
        Hash32::ZERO,
        inbound_amt,
        fee,
        &lock_sig,
        &mut ledger,
        &mut unsettled,
        &rules,
        now_unix,
    )
    .unwrap();
    assert!(m_lock && is_accepted(&r_lock), "{r_lock:?}");

    let receipts = vec![receipt];
    let source_root = compute_outbound_receipts_root(&receipts).unwrap();
    let proof = build_cross_shard_receipt_proof(&receipts, 0).unwrap();
    let mut certified_roots = BTreeMap::new();
    certified_roots.insert((1u32, 7u64), source_root);

    let poisoned_order = BatchAuctionOrder {
        order_id: target_nullifier,
        owner: attacker.address(),
        is_bid: true,
        limit_price_bits: 10_000,
        units: 5,
        fee_bits: fee.bits(),
    };
    let order_bytes = encode_batch_auction_order(&poisoned_order).to_vec();
    let salt = [0x99; 32];
    let ct_hash = compute_commit_ciphertext_hash(&salt, &order_bytes);
    let bond_fee = Amount::from_bits(MIN_COMMIT_REVEAL_BOND_BITS.max(fee.bits()));
    let commit_id = batch_auction_commit_id(
        &chain,
        &attacker.address(),
        &asset_id,
        epoch.0,
        &ct_hash,
        bond_fee,
    );
    let commit_req = NodeRpcRequest::SubmitBatchAuctionCommit {
        commit_id,
        owner: attacker.address(),
        owner_pubkey: attacker.public_key(),
        asset_id,
        commit_wave: epoch.0,
        ciphertext_hash: ct_hash,
        bond_fee,
        signature_bytes: sign_self_contained(&mut attacker, commit_id.as_bytes()),
    };
    let mut env = RpcExecutionEnv::with_fees(&mut unsettled);
    assert!(
        executor
            .execute_rpc_at_with_env(&mut ledger, &commit_req, epoch, now_unix, &rules, &mut env)
            .unwrap()
            .mutated
    );

    let reveal_epoch = EpochId(epoch.0 + 1);
    let reveal_req = NodeRpcRequest::RevealBatchAuctionOrder {
        commit_id,
        asset_id,
        auction_id: Hash32([0xA9; 32]),
        reveal_wave: reveal_epoch.0,
        order_bytes,
        salt,
    };
    let out_rev = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &reveal_req,
            reveal_epoch,
            now_unix,
            &rules,
            &mut env,
        )
        .unwrap();
    assert!(out_rev.mutated && is_accepted(&out_rev.response));

    // RB4-CRIT-01: Domain-separated `reveal_nullifier` MUST be recorded, and attacker-chosen
    // `target_nullifier` MUST NOT appear in `spent_nullifiers`!
    let expected_reveal_nf = batch_auction_reveal_nullifier(&chain, &commit_id);
    assert!(ledger.spent_nullifiers.contains(&expected_reveal_nf));
    assert!(
        !ledger.spent_nullifiers.contains(&target_nullifier),
        "RB4-CRIT-01: RevealBatchAuctionOrder MUST NEVER insert arbitrary order.order_id into spent_nullifiers"
    );

    // Proof of impact elimination: Victim's `CrossShardReceipt` using `target_nullifier` still
    // claims cleanly and credits the victim!
    let claim_req = NodeRpcRequest::ClaimCrossShardReceipt {
        dest_shard: 0,
        receipt_bytes: receipt.encode(),
        proof_bytes: proof.encode().unwrap(),
        expected_source_outbound_root: source_root,
    };
    let mut claim_env = RpcExecutionEnv {
        unsettled_fee_bits: &mut unsettled,
        stealth_announcements: None,
        data_dir: None,
        reserved_stealth: None,
        commit_reveal_pool: None,
        certified_source_shard_roots: Some(&certified_roots),
    };
    let victim_before = ledger.accounts[&victim.address()].state.balance;
    let out_claim = executor
        .execute_rpc_at_with_env(
            &mut ledger,
            &claim_req,
            reveal_epoch,
            now_unix,
            &rules,
            &mut claim_env,
        )
        .unwrap();
    assert!(
        out_claim.mutated && is_accepted(&out_claim.response),
        "victim CrossShardReceipt MUST remain claimable: {:?}",
        out_claim.response
    );
    assert_eq!(
        ledger.accounts[&victim.address()].state.balance,
        victim_before
            .checked_add(Amount::from_credits(5).unwrap())
            .unwrap()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rb4_high_01_batch_auction_commit_reveal_atomic_stage_restart_sync_and_window_bounds() {
    let dir = temp_dir("rb4_high_01_atomic_restart");
    let (chain, rules) = dev_chain_and_rules();
    let epoch = EpochId(50);
    let now_unix = 1_900_000_000u64;
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 32);

    let s_alice = [0x71; 32];
    let mut alice = account_keypair(&s_alice);
    let executor = LedgerExecutor::for_network(NetworkProfile::LocalDevnet);

    // Two identical nodes: `ledger_a` keeps a live RAM pool and executes inside
    // `PersistentLedger::execute_atomic_operation` (`has_open_stage() == true`);
    // `ledger_b` drops & recreates an empty `CommitRevealOrderPool::default()` between epochs
    // (simulating full node restart or snapshot sync), and `ledger_c` passes `commit_reveal_pool: None`.
    let dir_a = dir.join("node_a");
    let dir_b = dir.join("node_b");
    let dir_c = dir.join("node_c");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&dir_c).unwrap();
    let mut ledger_a = open_funded_ledger(&dir_a, &[(&alice, Amount::from_credits(200).unwrap())]);
    let mut ledger_b = open_funded_ledger(&dir_b, &[(&alice, Amount::from_credits(200).unwrap())]);
    let mut ledger_c = open_funded_ledger(&dir_c, &[(&alice, Amount::from_credits(200).unwrap())]);

    let tok =
        TokenIssue::sign_new(&chain, &s_alice, "SYNC", 1_000_000, 0, fee, [0x77; 16]).unwrap();
    let asset_id = tok.asset_id;
    let issue_req = NodeRpcRequest::IssueToken {
        asset_id: tok.asset_id,
        issuer: tok.issuer,
        issuer_pubkey: tok.issuer_pubkey,
        ticker: tok.ticker,
        total_supply: tok.total_supply as u64,
        decimals: tok.decimals,
        fee,
        salt: tok.salt,
        signature_bytes: tok.signature_bytes,
    };
    for led in [&mut ledger_a, &mut ledger_b, &mut ledger_c] {
        let mut u = 0i128;
        let mut env = RpcExecutionEnv::with_fees(&mut u);
        assert!(
            executor
                .execute_rpc_at_with_env(led, &issue_req, epoch, now_unix, &rules, &mut env)
                .unwrap()
                .mutated
        );
    }

    let alice_bal_before = ledger_a.accounts[&alice.address()].state.balance;
    let order = BatchAuctionOrder {
        order_id: Hash32([0x51; 32]),
        owner: alice.address(),
        is_bid: true,
        limit_price_bits: 12_000,
        units: 20,
        fee_bits: fee.bits(),
    };
    let order_bytes = encode_batch_auction_order(&order).to_vec();
    let salt = [0x88; 32];
    let ct_hash = compute_commit_ciphertext_hash(&salt, &order_bytes);
    let bond_fee = Amount::from_bits(MIN_COMMIT_REVEAL_BOND_BITS.max(fee.bits()));
    let commit_id = batch_auction_commit_id(
        &chain,
        &alice.address(),
        &asset_id,
        epoch.0,
        &ct_hash,
        bond_fee,
    );
    let commit_sig = sign_self_contained(&mut alice, commit_id.as_bytes());
    let commit_proto_fee = xcr_state_transition::orders::batch_auction_commit_protocol_fee(
        commit_sig.len(),
        &xcr_state_transition::Ctx::new(&rules, now_unix),
    );
    let expected_refundable_bond = bond_fee.checked_sub(commit_proto_fee).unwrap();
    let commit_req = NodeRpcRequest::SubmitBatchAuctionCommit {
        commit_id,
        owner: alice.address(),
        owner_pubkey: alice.public_key(),
        asset_id,
        commit_wave: epoch.0,
        ciphertext_hash: ct_hash,
        bond_fee,
        signature_bytes: commit_sig,
    };

    // 1. Node A executes commit inside `execute_atomic_operation` (`has_open_stage() == true`)!
    let mut pool_a = CommitRevealOrderPool::new();
    let mut u_a = 0i128;
    let out_a_commit = ledger_a
        .execute_atomic_operation(|staged| {
            assert!(
                staged.engine().has_open_stage(),
                "test precondition: execute_atomic_operation opens a WAL stage"
            );
            let mut env_a = RpcExecutionEnv {
                unsettled_fee_bits: &mut u_a,
                stealth_announcements: None,
                data_dir: None,
                reserved_stealth: None,
                commit_reveal_pool: Some(&mut pool_a),
                certified_source_shard_roots: None,
            };
            executor.execute_rpc_at_with_env(
                staged,
                &commit_req,
                epoch,
                now_unix,
                &rules,
                &mut env_a,
            )
        })
        .unwrap();
    assert!(out_a_commit.mutated && is_accepted(&out_a_commit.response));
    assert!(
        pool_a.get(&commit_id).is_some(),
        "local telemetry pool MUST update even inside open WAL stage"
    );

    // 2. Node B commits with a pool, then drops & recreates `CommitRevealOrderPool::default()`
    //    AND reopens its WAL from disk (full node restart simulation!).
    {
        let mut pool_b_old = CommitRevealOrderPool::new();
        let mut u_b = 0i128;
        let mut env_b = RpcExecutionEnv {
            unsettled_fee_bits: &mut u_b,
            stealth_announcements: None,
            data_dir: None,
            reserved_stealth: None,
            commit_reveal_pool: Some(&mut pool_b_old),
            certified_source_shard_roots: None,
        };
        assert!(
            executor
                .execute_rpc_at_with_env(
                    &mut ledger_b,
                    &commit_req,
                    epoch,
                    now_unix,
                    &rules,
                    &mut env_b
                )
                .unwrap()
                .mutated
        );
    }
    drop(ledger_b);
    let mut ledger_b = PersistentLedger::open(dir_b.join("credit.wal")).unwrap();
    let mut pool_b_restarted = CommitRevealOrderPool::default();

    // 3. Node C commits with `commit_reveal_pool: None`.
    let mut u_c = 0i128;
    {
        let mut env_c = RpcExecutionEnv::with_fees(&mut u_c);
        assert!(
            executor
                .execute_rpc_at_with_env(
                    &mut ledger_c,
                    &commit_req,
                    epoch,
                    now_unix,
                    &rules,
                    &mut env_c
                )
                .unwrap()
                .mutated
        );
    }

    assert_eq!(ledger_a.state_merkle_root(), ledger_b.state_merkle_root());
    assert_eq!(ledger_a.state_merkle_root(), ledger_c.state_merkle_root());

    // 4. Same-epoch reveal (`E`) MUST be deterministically rejected without refunding bond!
    let same_epoch_rev = NodeRpcRequest::RevealBatchAuctionOrder {
        commit_id,
        asset_id,
        auction_id: Hash32([0xB5; 32]),
        reveal_wave: epoch.0,
        order_bytes: order_bytes.clone(),
        salt,
    };
    {
        let mut u_tmp = 0i128;
        let mut env_tmp = RpcExecutionEnv::with_fees(&mut u_tmp);
        let out_same = executor
            .execute_rpc_at_with_env(
                &mut ledger_b,
                &same_epoch_rev,
                epoch,
                now_unix,
                &rules,
                &mut env_tmp,
            )
            .unwrap();
        assert!(!out_same.mutated && !is_accepted(&out_same.response));
        assert_eq!(
            ledger_b.locked_state_bond(&commit_id),
            expected_refundable_bond.bits()
        );
    }

    // 5. Expired late reveal (`E + 2`) MUST be deterministically rejected without refunding bond!
    let late_epoch = EpochId(epoch.0 + 2);
    let late_rev = NodeRpcRequest::RevealBatchAuctionOrder {
        commit_id,
        asset_id,
        auction_id: Hash32([0xB5; 32]),
        reveal_wave: late_epoch.0,
        order_bytes: order_bytes.clone(),
        salt,
    };
    {
        let mut u_tmp = 0i128;
        let mut env_tmp = RpcExecutionEnv::with_fees(&mut u_tmp);
        let out_late = executor
            .execute_rpc_at_with_env(
                &mut ledger_b,
                &late_rev,
                late_epoch,
                now_unix,
                &rules,
                &mut env_tmp,
            )
            .unwrap();
        assert!(!out_late.mutated && !is_accepted(&out_late.response));
        assert_eq!(
            ledger_b.locked_state_bond(&commit_id),
            expected_refundable_bond.bits()
        );
    }

    // 6. Next-epoch reveal (`E + 1`) succeeds across ALL three nodes:
    //    - Node A inside `execute_atomic_operation` (`has_open_stage() == true`)
    //    - Node B with empty restarted `CommitRevealOrderPool::default()` after WAL reload
    //    - Node C with `commit_reveal_pool: None`
    //    and all three converge on the EXACT same `state_merkle_root()` and refund `bond_fee`!
    let reveal_epoch = EpochId(epoch.0 + 1);
    let reveal_req = NodeRpcRequest::RevealBatchAuctionOrder {
        commit_id,
        asset_id,
        auction_id: Hash32([0xB5; 32]),
        reveal_wave: reveal_epoch.0,
        order_bytes,
        salt,
    };
    let out_a_rev = ledger_a
        .execute_atomic_operation(|staged| {
            let mut env_a = RpcExecutionEnv {
                unsettled_fee_bits: &mut u_a,
                stealth_announcements: None,
                data_dir: None,
                reserved_stealth: None,
                commit_reveal_pool: Some(&mut pool_a),
                certified_source_shard_roots: None,
            };
            executor.execute_rpc_at_with_env(
                staged,
                &reveal_req,
                reveal_epoch,
                now_unix,
                &rules,
                &mut env_a,
            )
        })
        .unwrap();
    assert!(out_a_rev.mutated && is_accepted(&out_a_rev.response));

    let mut u_b2 = 0i128;
    let mut env_b2 = RpcExecutionEnv {
        unsettled_fee_bits: &mut u_b2,
        stealth_announcements: None,
        data_dir: None,
        reserved_stealth: None,
        commit_reveal_pool: Some(&mut pool_b_restarted),
        certified_source_shard_roots: None,
    };
    let out_b_rev = executor
        .execute_rpc_at_with_env(
            &mut ledger_b,
            &reveal_req,
            reveal_epoch,
            now_unix,
            &rules,
            &mut env_b2,
        )
        .unwrap();
    assert!(out_b_rev.mutated && is_accepted(&out_b_rev.response));

    let mut env_c2 = RpcExecutionEnv::with_fees(&mut u_c);
    let out_c_rev = executor
        .execute_rpc_at_with_env(
            &mut ledger_c,
            &reveal_req,
            reveal_epoch,
            now_unix,
            &rules,
            &mut env_c2,
        )
        .unwrap();
    assert!(out_c_rev.mutated && is_accepted(&out_c_rev.response));

    assert_eq!(ledger_a.state_merkle_root(), ledger_b.state_merkle_root());
    assert_eq!(ledger_a.state_merkle_root(), ledger_c.state_merkle_root());
    for led in [&ledger_a, &ledger_b, &ledger_c] {
        assert_eq!(led.locked_state_bond(&commit_id), 0);
        assert_eq!(
            led.accounts[&alice.address()].state.balance,
            alice_bal_before.checked_sub(commit_proto_fee).unwrap()
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rb4_med_01_has_eligible_retired_pool_eras_matches_compaction_predicate() {
    let mut state = xcr_state::LedgerState::new();
    let grace = PostSealHygieneConfig::default().retired_era_nullifier_grace_epochs;
    assert!(!has_eligible_retired_pool_eras(&state, EpochId(0)));
    assert!(!has_eligible_retired_pool_eras(
        &state,
        EpochId(grace + 100)
    ));

    // Era 0 retired at epoch 100, while active era is still 0 -> NOT eligible (`era < active_era` fails).
    state.pq_pool_active_era = 0;
    state.pq_pool_era_retired_at.insert(0, 100);
    assert!(!has_eligible_retired_pool_eras(
        &state,
        EpochId(100 + grace)
    ));

    // Active era advances to 1: era 0 is NOT eligible 1 epoch before grace ends, IS eligible at
    // exact grace boundary and beyond!
    state.pq_pool_active_era = 1;
    assert!(!has_eligible_retired_pool_eras(
        &state,
        EpochId(100 + grace - 1)
    ));
    assert!(has_eligible_retired_pool_eras(&state, EpochId(100 + grace)));
    assert!(has_eligible_retired_pool_eras(
        &state,
        EpochId(100 + grace + 50)
    ));
}

#[test]
fn rb4_low_01_promote_cold_accounts_coverage_and_recursion_depth_cap() {
    let dir = temp_dir("rb4_low_01_cold_promote");
    let wal = dir.join("cold.wal");
    let disk_dir = dir.join("disk_state");
    let (chain, _rules) = dev_chain_and_rules();

    let kp_ms = account_keypair(&[0x81; 32]);
    let kp_bundle_sender = account_keypair(&[0x82; 32]);
    let kp_bundle_recip_xcr = account_keypair(&[0x83; 32]);
    let kp_bundle_recip_tok = account_keypair(&[0x84; 32]);
    let kp_atomic_recip = account_keypair(&[0x85; 32]);
    let kp_depth_ok = account_keypair(&[0x86; 32]);
    let kp_depth_deep = account_keypair(&[0x87; 32]);

    let mut ledger = PersistentLedger::open_with_disk_state(
        &wal,
        &disk_dir,
        xcr_wal_store::DiskStateStoreConfig::default(),
    )
    .unwrap();
    for kp in [
        &kp_ms,
        &kp_bundle_sender,
        &kp_bundle_recip_xcr,
        &kp_bundle_recip_tok,
        &kp_atomic_recip,
        &kp_depth_ok,
        &kp_depth_deep,
    ] {
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(50).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            })
            .unwrap();
    }
    // Evict all accounts to cold DiskStateStore!
    ledger.set_cold_eviction_enabled(true);
    let evicted = ledger
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .unwrap();
    assert_eq!(evicted, 7);
    assert!(ledger.has_cold_evicted_accounts());

    // 1. Tag 113 `RegisterMultisigEscapePolicy` promotes `account`.
    let ms_req = NodeRpcRequest::RegisterMultisigEscapePolicy {
        account: kp_ms.address(),
        presented_pubkey: kp_ms.public_key(),
        policy_bytes: Vec::new(),
        fee: Amount::from_bits(1_000),
        multisig_sig_bytes: Vec::new(),
    };
    let promoted_ms = promote_cold_accounts_for_rpc(&chain, &mut ledger, &ms_req).unwrap();
    assert!(promoted_ms.contains(&kp_ms.address()));
    assert!(ledger.accounts.contains_key(&kp_ms.address()));

    // 2. Tag 219 `SubmitHolderSignal` is handled cleanly without panic or false promotion.
    let holder_req = NodeRpcRequest::SubmitHolderSignal {
        signal_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let promoted_holder = promote_cold_accounts_for_rpc(&chain, &mut ledger, &holder_req).unwrap();
    assert!(promoted_holder.is_empty());

    // 3. `ExecuteBundle` promotes sender + inner `TransferXcr` and `TransferAsset` recipients!
    let ops_bytes = xcr_contracts::bundles::encode_bundle_ops_v2(&[
        xcr_contracts::bundles::BundleOpV2::TransferXcr {
            to: kp_bundle_recip_xcr.address(),
            amount: Amount::from_bits(5_000),
        },
        xcr_contracts::bundles::BundleOpV2::TransferAsset {
            asset_id: Hash32([0x33; 32]),
            to: kp_bundle_recip_tok.address(),
            units: 10,
        },
    ]);
    let exec_bundle_req = NodeRpcRequest::ExecuteBundle {
        batch_id: Hash32([0x44; 32]),
        sender: kp_bundle_sender.address(),
        sender_pubkey: kp_bundle_sender.public_key(),
        ops_bytes,
        max_xcr_debit: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(1_000),
        salt: [0x12; 16],
        signature_bytes: Vec::new(),
    };
    let promoted_bundle =
        promote_cold_accounts_for_rpc(&chain, &mut ledger, &exec_bundle_req).unwrap();
    assert!(promoted_bundle.contains(&kp_bundle_sender.address()));
    assert!(promoted_bundle.contains(&kp_bundle_recip_xcr.address()));
    assert!(promoted_bundle.contains(&kp_bundle_recip_tok.address()));

    // 4. `SubmitAtomicOpBundle` promotes inner operation recipients!
    let inner_send = NodeRpcRequest::SendToken {
        xfer_id: Hash32([0x55; 32]),
        sender: kp_bundle_sender.address(),
        sender_pubkey: kp_bundle_sender.public_key(),
        recipient: kp_atomic_recip.address(),
        asset_id: Hash32([0x33; 32]),
        units: 5,
        fee: Amount::from_bits(1_000),
        salt: [0x13; 16],
        signature_bytes: Vec::new(),
    };
    let atomic_bundle = AtomicOpBundle {
        sender: kp_bundle_sender.address(),
        nonce: 1,
        expiry_epoch: 100,
        max_fee_bits: 100_000,
        ops: vec![AtomicBundleOp {
            opcode: opcodes::OP_TOKEN_PAYMENTS,
            payload: inner_send.encode(),
        }],
    };
    let atomic_req = NodeRpcRequest::SubmitAtomicOpBundle {
        bundle_bytes: atomic_bundle.encode().unwrap(),
        sender_pubkey: kp_bundle_sender.public_key(),
        signature_bytes: Vec::new(),
    };
    let promoted_atomic = promote_cold_accounts_for_rpc(&chain, &mut ledger, &atomic_req).unwrap();
    assert!(promoted_atomic.contains(&kp_atomic_recip.address()));

    // 5. Recursion depth guard (`MAX_COLD_PROMOTE_RECURSION_DEPTH = 4`):
    //    - Nesting 2 `SubmitConsensusTx` layers around `GetAccount` (`depth = 0 -> 1 -> 2`)
    //      promotes `kp_depth_ok` cleanly.
    //    - Deeply nesting 12 `SubmitConsensusTx` layers terminates cleanly at depth 4 without
    //      stack overflow (and leaves `kp_depth_deep` cold because it sits beyond depth 4!).
    let wrap_consensus = |inner: NodeRpcRequest, layers: usize| -> NodeRpcRequest {
        let mut req = inner;
        for _ in 0..layers {
            let tx = ConsensusTx {
                version: CONSENSUS_TX_VERSION_V1,
                opcode: opcodes::OP_TOKENS,
                shard_id: 0,
                chain_id_hash: consensus_chain_id_hash(&chain),
                expiry_epoch: EpochId(100),
                fee_cap: Amount::from_bits(10_000),
                payload: req.encode(),
                access_list: None,
                builder_tip: None,
                paymaster_voucher: None,
                extensions: Vec::new(),
            };
            req = NodeRpcRequest::SubmitConsensusTx {
                tx_bytes: tx.encode().unwrap(),
            };
        }
        req
    };

    let shallow_nested = wrap_consensus(
        NodeRpcRequest::GetAccount {
            address: kp_depth_ok.address(),
        },
        2,
    );
    let promoted_shallow =
        promote_cold_accounts_for_rpc(&chain, &mut ledger, &shallow_nested).unwrap();
    assert!(promoted_shallow.contains(&kp_depth_ok.address()));

    let deep_nested = wrap_consensus(
        NodeRpcRequest::GetAccount {
            address: kp_depth_deep.address(),
        },
        12,
    );
    let promoted_deep = promote_cold_accounts_for_rpc(&chain, &mut ledger, &deep_nested).unwrap();
    assert!(
        !promoted_deep.contains(&kp_depth_deep.address()),
        "RB4-LOW-01: recursion depth cap (4) MUST halt before layer 12 without stack overflow"
    );
    assert!(!ledger.accounts.contains_key(&kp_depth_deep.address()));

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`CR-17` & `DM-B4`): proves with `cold_eviction_enabled = true` that:
/// 1. `hygiene::evict_cold_accounts` protects active handle owners, open book-order makers, and
///    active contract-referenced accounts while evicting idle accounts.
/// 2. Even when referenced accounts ARE cold-evicted in `DiskStateStore` (e.g., cold-booted or
///    snapshot-synced node), handle expiry (`release_abandoned_handles_at_epoch`), cancellable
///    send settlement (`settle_due_cancellable_sends`), orderbook crossing (`PlaceOrder` and
///    `BestPriceSwap`), `VetoGroupPledge`, and `OP_VERIFY_EXTENSION_BATCH` inside
///    `SubmitConsensusTx` promote every required account and produce 100% bit-identical
///    `state_merkle_root()` on cold-evicted vs full-RAM nodes!
#[test]
fn cr17_cold_evicted_sweeps_orderbook_veto_and_extension_match_full_ram_bit_for_bit() {
    use crate::exchange::HANDLE_SWEEP_EVERY_EPOCHS;
    use xcr_contracts::cancellable_sends::sign_cancellable_send;
    use xcr_contracts::extension_rollup::ExtensionBatchSubmission;
    use xcr_contracts::group_pledges::sign_group_pledge_join;
    use xcr_contracts::milestone_pledges::{
        Tranche, sign_group_pledge_veto, sign_milestone_pledge_create,
    };
    use xcr_contracts::order_book::LimitOrder;
    use xcr_contracts::smart_order_router::sign_best_price_swap;
    use xcr_contracts::tokens::sign_token_send;
    use xcr_state::StoredOnchainHandle;

    let dir = temp_dir("cr17_cold_parity");
    let wal_ram = dir.join("ram.wal");
    let wal_cold = dir.join("cold.wal");
    let disk_dir = dir.join("disk_state");
    let (chain, rules) = dev_chain_and_rules();
    let executor = LedgerExecutor::for_network(NetworkProfile::LocalDevnet);
    let now_unix = 1_900_000_000u64;
    let epoch = EpochId(10);
    let fee = Amount::from_bits(rules.min_base_fee_bits.max(10_000) * 64);

    let s_alice = [0xA1u8; 32];
    let s_bob = [0xB2u8; 32];
    let s_carol = [0xC3u8; 32];
    let s_maker1 = [0xD4u8; 32];
    let s_maker2 = [0xE5u8; 32];
    let s_taker = [0xF6u8; 32];
    let s_creator = [0x17u8; 32];
    let s_benef = [0x28u8; 32];
    let s_backer1 = [0x39u8; 32];
    let s_backer2 = [0x4Au8; 32];
    let s_ext_owner = [0x5Bu8; 32];
    let s_withdraw_recip = [0x6Cu8; 32];
    let s_idle = [0x7Du8; 32];

    let alice = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let carol = account_keypair(&s_carol);
    let maker1 = account_keypair(&s_maker1);
    let maker2 = account_keypair(&s_maker2);
    let taker = account_keypair(&s_taker);
    let creator = account_keypair(&s_creator);
    let benef = account_keypair(&s_benef);
    let backer1 = account_keypair(&s_backer1);
    let backer2 = account_keypair(&s_backer2);
    let ext_owner = account_keypair(&s_ext_owner);
    let withdraw_recip = account_keypair(&s_withdraw_recip);
    let idle = account_keypair(&s_idle);

    let initial_accounts = [
        (&alice, Amount::from_credits(500).unwrap()),
        (&bob, Amount::ZERO),
        (&carol, Amount::from_credits(10).unwrap()),
        (&maker1, Amount::from_credits(100).unwrap()),
        (&maker2, Amount::from_credits(100).unwrap()),
        (&taker, Amount::from_credits(500).unwrap()),
        (&creator, Amount::from_credits(100).unwrap()),
        (&benef, Amount::from_credits(10).unwrap()),
        (&backer1, Amount::from_credits(200).unwrap()),
        (&backer2, Amount::from_credits(200).unwrap()),
        (&ext_owner, Amount::from_credits(200).unwrap()),
        (&withdraw_recip, Amount::from_credits(5).unwrap()),
        (&idle, Amount::from_credits(1).unwrap()),
    ];
    let total_minted = initial_accounts
        .iter()
        .fold(Amount::ZERO, |acc, (_, b)| acc.checked_add(*b).unwrap());

    let mut seed = vec![WalRecord::RecordEpochSettlement {
        epoch: EpochId(1),
        minted_emission: total_minted,
        worker_fees: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: Vec::new(),
    }];
    for (kp, bal) in &initial_accounts {
        let mut st = AccountState::new(*bal, Amount::from_credits(1_000).unwrap());
        st.last_touched_epoch = EpochId(1);
        seed.push(WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: st,
        });
    }
    // Seed handles: funded `alice` owns `@alice.xcr`, empty abandoned `bob` owns `@bob.xcr`.
    seed.push(WalRecord::UpsertHandle {
        tx_id: Hash32([0xA1; 32]),
        handle: StoredOnchainHandle {
            name: "alice.xcr".to_owned(),
            owner: alice.address(),
            owner_pubkey: alice.public_key(),
            stealth_uri: String::new(),
            owner_since_epoch: 1,
        },
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    });
    seed.push(WalRecord::UpsertHandle {
        tx_id: Hash32([0xB2; 32]),
        handle: StoredOnchainHandle {
            name: "bob.xcr".to_owned(),
            owner: bob.address(),
            owner_pubkey: bob.public_key(),
            stealth_uri: String::new(),
            owner_since_epoch: 1,
        },
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    });

    let mut ram = PersistentLedger::open(&wal_ram).unwrap();
    let mut cold = PersistentLedger::open_with_disk_state(
        &wal_cold,
        &disk_dir,
        xcr_wal_store::DiskStateStoreConfig::default(),
    )
    .unwrap();
    ram.append_batch(seed.clone()).unwrap();
    cold.append_batch(seed).unwrap();
    cold.set_cold_eviction_enabled(true);

    // Helper: run an RPC on BOTH `ram` and `cold` and assert accepted + bit-identical root.
    let mut fees_ram = 0i128;
    let mut fees_cold = 0i128;
    let exec_both = |ram: &mut PersistentLedger,
                     cold: &mut PersistentLedger,
                     fees_ram: &mut i128,
                     fees_cold: &mut i128,
                     req: &NodeRpcRequest,
                     ep: EpochId,
                     ts: u64| {
        let mut env_r = RpcExecutionEnv::with_fees(fees_ram);
        let mut env_c = RpcExecutionEnv::with_fees(fees_cold);
        let out_r = executor
            .execute_rpc_at_with_env(ram, req, ep, ts, &rules, &mut env_r)
            .unwrap();
        let out_c = executor
            .execute_rpc_at_with_env(cold, req, ep, ts, &rules, &mut env_c)
            .unwrap();
        assert!(
            out_r.mutated && is_accepted(&out_r.response),
            "ram rejected: {:?}",
            out_r.response
        );
        assert!(
            out_c.mutated && is_accepted(&out_c.response),
            "cold rejected: {:?}",
            out_c.response
        );
        assert_eq!(cold.state_merkle_root(), ram.state_merkle_root());
    };

    // Evict idle accounts first so `cold.has_cold_evicted_accounts() == true`.
    let evicted0 = crate::hygiene::evict_cold_accounts(&mut cold, 0, &BTreeSet::new()).unwrap();
    assert!(evicted0 >= 1);
    assert!(cold.has_cold_evicted_accounts());
    // Active handle owners MUST stay protected from eviction!
    assert!(cold.accounts.contains_key(&alice.address()));
    assert!(cold.accounts.contains_key(&bob.address()));
    assert!(!cold.accounts.contains_key(&idle.address()));

    // Helper: flush all hot accounts durably into `DiskStateStore` and remove `addrs` from hot
    // RAM so they are genuinely cold-evicted in `DiskStateStore` (simulating a cold-booted or
    // snapshot-loaded node) while testing sweep & RPC cold-promotion parity!
    let spill_and_evict = |cold: &mut PersistentLedger, addrs: &[xcr_primitives::Address]| {
        cold.flush_cold_state_to_disk().unwrap();
        for addr in addrs {
            cold.accounts.remove(addr);
        }
    };

    // ------------------------------------------------------------------
    // 1. Handle expiry sweep (`release_abandoned_handles_at_epoch`):
    //    Simulate a cold-booted node where both handle owners were cold-evicted in `DiskStateStore`.
    // ------------------------------------------------------------------
    spill_and_evict(&mut cold, &[alice.address(), bob.address()]);
    let sweep_epoch = EpochId(
        (1 + rules.handle_expiry.total_epochs() + 10).div_ceil(HANDLE_SWEEP_EVERY_EPOCHS)
            * HANDLE_SWEEP_EVERY_EPOCHS,
    );
    let freed_ram = crate::exchange::release_abandoned_handles_at_epoch(
        &rules,
        &mut ram,
        sweep_epoch.0,
        now_unix,
    )
    .unwrap();
    let freed_cold = crate::exchange::release_abandoned_handles_at_epoch(
        &rules,
        &mut cold,
        sweep_epoch.0,
        now_unix,
    )
    .unwrap();
    assert_eq!(freed_ram.len(), 1);
    assert_eq!(freed_cold.len(), 1);
    assert!(ram.handles.contains_key("alice.xcr"));
    assert!(cold.handles.contains_key("alice.xcr"));
    assert!(!ram.handles.contains_key("bob.xcr"));
    assert!(!cold.handles.contains_key("bob.xcr"));
    assert_eq!(cold.state_merkle_root(), ram.state_merkle_root());

    // ------------------------------------------------------------------
    // 2. Cancellable send settlement (`settle_due_cancellable_sends`):
    //    Cold-evict recipient `carol` before settlement sweep!
    // ------------------------------------------------------------------
    let csend = sign_cancellable_send(
        &chain,
        &s_alice,
        &carol.address(),
        Amount::from_credits(5).unwrap(),
        now_unix + 60,
        fee,
        [0x21; 16],
    )
    .unwrap();
    let csend_req = NodeRpcRequest::CreateCancellableSend {
        send_id: csend.send_id,
        sender: csend.sender,
        sender_pubkey: csend.sender_pubkey,
        recipient: csend.recipient,
        amount: csend.amount,
        cancel_until_unix: csend.cancel_until_unix,
        fee: csend.fee,
        salt: csend.salt,
        sig: csend.sig,
    };
    exec_both(
        &mut ram,
        &mut cold,
        &mut fees_ram,
        &mut fees_cold,
        &csend_req,
        epoch,
        now_unix,
    );
    spill_and_evict(&mut cold, &[carol.address()]);
    let settle_at = now_unix + 60 + rules.cancel_window.settle_grace_secs + 10;
    let settled_ram =
        crate::cancellable_sends::settle_due_cancellable_sends(&mut ram, &rules, settle_at)
            .unwrap();
    let settled_cold =
        crate::cancellable_sends::settle_due_cancellable_sends(&mut cold, &rules, settle_at)
            .unwrap();
    assert_eq!(settled_ram, 1);
    assert_eq!(settled_cold, 1);
    assert_eq!(
        cold.accounts[&carol.address()].state.balance,
        ram.accounts[&carol.address()].state.balance
    );
    assert_eq!(cold.state_merkle_root(), ram.state_merkle_root());

    // ------------------------------------------------------------------
    // 3. Orderbook crossing (`PlaceOrder` & `BestPriceSwap`):
    //    Issue token, transfer to `maker1` and `maker2`, post resting Asks, cold-evict makers,
    //    then cross both via `PlaceOrder` and `BestPriceSwap`!
    // ------------------------------------------------------------------
    let tok = TokenIssue::sign_new(&chain, &s_alice, "GOLD", 1_000, 0, fee, [0x31; 16]).unwrap();
    let asset_id = tok.asset_id;
    let issue_req = NodeRpcRequest::IssueToken {
        asset_id,
        issuer: tok.issuer,
        issuer_pubkey: tok.issuer_pubkey,
        ticker: tok.ticker,
        decimals: tok.decimals,
        total_supply: tok.total_supply as u64,
        fee: tok.fee,
        salt: tok.salt,
        signature_bytes: tok.signature_bytes,
    };
    exec_both(
        &mut ram,
        &mut cold,
        &mut fees_ram,
        &mut fees_cold,
        &issue_req,
        epoch,
        now_unix,
    );
    for (recip, salt) in [
        (maker1.address(), [0x32; 16]),
        (maker2.address(), [0x33; 16]),
    ] {
        let (snd, spk, xid, xsig) =
            sign_token_send(&chain, &s_alice, &asset_id, &recip, 200, fee, salt);
        let send_tok_req = NodeRpcRequest::SendToken {
            xfer_id: xid,
            asset_id,
            sender: snd,
            sender_pubkey: spk,
            recipient: recip,
            units: 200,
            fee,
            salt,
            signature_bytes: xsig,
        };
        exec_both(
            &mut ram,
            &mut cold,
            &mut fees_ram,
            &mut fees_cold,
            &send_tok_req,
            epoch,
            now_unix,
        );
    }

    let ask1 = LimitOrder::sign_new(
        &chain,
        &s_maker1,
        asset_id,
        true,
        50,
        10_000_000_000,
        false,
        fee,
        [0x34; 16],
    )
    .unwrap();
    let ask1_req = NodeRpcRequest::PlaceOrder {
        order_id: ask1.order_id,
        maker: ask1.maker,
        maker_pubkey: ask1.maker_pubkey,
        asset_id: ask1.asset_id,
        is_sell_asset: true,
        asset_units: ask1.asset_units,
        price_bits_per_unit: ask1.price_bits_per_unit,
        immediate_or_cancel: false,
        fee: ask1.fee,
        salt: ask1.salt,
        signature_bytes: ask1.signature_bytes,
    };
    exec_both(
        &mut ram,
        &mut cold,
        &mut fees_ram,
        &mut fees_cold,
        &ask1_req,
        epoch,
        now_unix,
    );

    let ask2 = LimitOrder::sign_new(
        &chain,
        &s_maker2,
        asset_id,
        true,
        50,
        20_000_000_000,
        false,
        fee,
        [0x35; 16],
    )
    .unwrap();
    let ask2_req = NodeRpcRequest::PlaceOrder {
        order_id: ask2.order_id,
        maker: ask2.maker,
        maker_pubkey: ask2.maker_pubkey,
        asset_id: ask2.asset_id,
        is_sell_asset: true,
        asset_units: ask2.asset_units,
        price_bits_per_unit: ask2.price_bits_per_unit,
        immediate_or_cancel: false,
        fee: ask2.fee,
        salt: ask2.salt,
        signature_bytes: ask2.signature_bytes,
    };
    exec_both(
        &mut ram,
        &mut cold,
        &mut fees_ram,
        &mut fees_cold,
        &ask2_req,
        epoch,
        now_unix,
    );

    // Cold-evict BOTH resting makers from hot RAM before crossing!
    spill_and_evict(&mut cold, &[maker1.address(), maker2.address()]);

    // 3a. Crossing `PlaceOrder` hits cold-evicted `maker1`.
    let cross_bid = LimitOrder::sign_new(
        &chain,
        &s_taker,
        asset_id,
        false,
        50,
        10_000_000_000,
        true,
        fee,
        [0x36; 16],
    )
    .unwrap();
    let cross_bid_req = NodeRpcRequest::PlaceOrder {
        order_id: cross_bid.order_id,
        maker: cross_bid.maker,
        maker_pubkey: cross_bid.maker_pubkey,
        asset_id: cross_bid.asset_id,
        is_sell_asset: false,
        asset_units: cross_bid.asset_units,
        price_bits_per_unit: cross_bid.price_bits_per_unit,
        immediate_or_cancel: true,
        fee: cross_bid.fee,
        salt: cross_bid.salt,
        signature_bytes: cross_bid.signature_bytes,
    };
    exec_both(
        &mut ram,
        &mut cold,
        &mut fees_ram,
        &mut fees_cold,
        &cross_bid_req,
        epoch,
        now_unix,
    );
    assert!(cold.accounts.contains_key(&maker1.address()));

    // 3b. `BestPriceSwap` hits cold-evicted `maker2`.
    let (sw_t, sw_pk, sw_tx, sw_sig) = sign_best_price_swap(
        &chain,
        &s_taker,
        &asset_id,
        true,
        1_000_000_000_000,
        50,
        fee,
        [0x37; 16],
    )
    .unwrap();
    let swap_req = NodeRpcRequest::BestPriceSwap {
        tx_id: sw_tx,
        trader: sw_t,
        trader_pubkey: sw_pk,
        asset_id,
        is_buy_asset: true,
        amount_in_bits_or_units: 1_000_000_000_000,
        min_out_units_or_bits: 50,
        fee,
        salt: [0x37; 16],
        signature_bytes: sw_sig,
    };
    exec_both(
        &mut ram,
        &mut cold,
        &mut fees_ram,
        &mut fees_cold,
        &swap_req,
        epoch,
        now_unix,
    );
    assert!(cold.accounts.contains_key(&maker2.address()));

    // ------------------------------------------------------------------
    // 4. `VetoGroupPledge`:
    //    Fund milestone pledge with `backer1` + `backer2`, cold-evict `backer2` & `creator` &
    //    `benef`, then trigger veto refund -> all backers refunded with bit-identical root!
    // ------------------------------------------------------------------
    let tranches = vec![
        Tranche {
            share_bps: 5_000,
            unlock_unix: 0,
        },
        Tranche {
            share_bps: 5_000,
            unlock_unix: now_unix + 1_000,
        },
    ];
    let (mp_creator, mp_pk, mp_id, mp_sig) = sign_milestone_pledge_create(
        &chain,
        &s_creator,
        &benef.address(),
        "Cold parity pledge",
        Amount::from_credits(40).unwrap(),
        now_unix + 200,
        &tranches,
        fee,
        [0x41; 16],
    )
    .unwrap();
    let create_mp_req = NodeRpcRequest::CreateMilestonePledge {
        group_pledge_id: mp_id,
        creator: mp_creator,
        creator_pubkey: mp_pk,
        beneficiary: benef.address(),
        title: "Cold parity pledge".to_owned(),
        goal_amount: Amount::from_credits(40).unwrap(),
        deadline_unix: now_unix + 200,
        tranches: tranches
            .iter()
            .map(|t| (t.share_bps, t.unlock_unix))
            .collect(),
        fee,
        salt: [0x41; 16],
        signature_bytes: mp_sig,
    };
    exec_both(
        &mut ram,
        &mut cold,
        &mut fees_ram,
        &mut fees_cold,
        &create_mp_req,
        epoch,
        now_unix,
    );
    for (seed, amt, salt) in [
        (&s_backer1, Amount::from_credits(25).unwrap(), [0x42; 16]),
        (&s_backer2, Amount::from_credits(15).unwrap(), [0x43; 16]),
    ] {
        let (b_addr, b_pk, pid, psig) =
            sign_group_pledge_join(&chain, seed, &mp_id, amt, fee, salt);
        let join_req = NodeRpcRequest::JoinGroupPledge {
            pledge_id: pid,
            group_pledge_id: mp_id,
            backer: b_addr,
            backer_pubkey: b_pk,
            amount: amt,
            fee,
            salt,
            signature_bytes: psig,
        };
        exec_both(
            &mut ram,
            &mut cold,
            &mut fees_ram,
            &mut fees_cold,
            &join_req,
            epoch,
            now_unix,
        );
    }

    // Settle the first milestone tranche at funding (also verifying `settle_milestone_pledges`
    // promotes cold-evicted `benef` bit-identically!), then cold-evict `backer2` (non-acting
    // pledge backer!), `creator`, and `benef` before `backer1` casts the >50% veto that
    // immediately refunds ALL backers!
    spill_and_evict(&mut cold, &[benef.address()]);
    let mp_settled_ram = crate::contracts::settle_milestone_pledges(&mut ram, now_unix).unwrap();
    let mp_settled_cold = crate::contracts::settle_milestone_pledges(&mut cold, now_unix).unwrap();
    assert_eq!(mp_settled_ram, mp_settled_cold);
    assert!(mp_settled_ram > 0);
    assert_eq!(cold.state_merkle_root(), ram.state_merkle_root());

    spill_and_evict(
        &mut cold,
        &[backer2.address(), creator.address(), benef.address()],
    );
    let (v_addr, v_pk, vid, vsig) =
        sign_group_pledge_veto(&chain, &s_backer1, &mp_id, false, fee, [0x44; 16]);
    let veto_req = NodeRpcRequest::VetoGroupPledge {
        veto_id: vid,
        group_pledge_id: mp_id,
        backer: v_addr,
        backer_pubkey: v_pk,
        withdraw: false,
        fee,
        salt: [0x44; 16],
        signature_bytes: vsig,
    };
    exec_both(
        &mut ram,
        &mut cold,
        &mut fees_ram,
        &mut fees_cold,
        &veto_req,
        epoch,
        now_unix,
    );
    assert!(cold.accounts.contains_key(&backer2.address()));
    assert_eq!(
        cold.accounts[&backer2.address()].state.balance,
        ram.accounts[&backer2.address()].state.balance
    );

    // ------------------------------------------------------------------
    // 5. `OP_VERIFY_EXTENSION_BATCH` inside `SubmitConsensusTx`:
    //    Promote BOTH `ext.owner` and withdrawal recipients from `DiskStateStore`!
    // ------------------------------------------------------------------
    let ext_id = Hash32([0xE7; 32]);
    let ext_entry = ExtensionRegistryEntry::new(
        ext_id,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        Hash32([0x22; 32]),
        ext_owner.address(),
        Amount::from_credits(10).unwrap(),
    );
    let mut ext_owner_kp = account_keypair(&s_ext_owner);
    let reg_ext_digest =
        crate::extension_rollup::register_extension_digest(&chain, &ext_entry, fee);
    let reg_ext_sig = sign_self_contained(&mut ext_owner_kp, reg_ext_digest.as_bytes());
    let reg_ext_req = NodeRpcRequest::RegisterExtensionRollup {
        entry_bytes: ext_entry.encode(),
        owner_pubkey: ext_owner.public_key(),
        fee,
        signature_bytes: reg_ext_sig,
    };
    exec_both(
        &mut ram,
        &mut cold,
        &mut fees_ram,
        &mut fees_cold,
        &reg_ext_req,
        epoch,
        now_unix,
    );

    // Evict `withdraw_recip` naturally (no contract references it yet) & spill `ext_owner` cold.
    let _ = crate::hygiene::evict_cold_accounts(&mut cold, 0, &BTreeSet::new()).unwrap();
    spill_and_evict(&mut cold, &[ext_owner.address(), withdraw_recip.address()]);
    assert!(!cold.accounts.contains_key(&ext_owner.address()));
    assert!(!cold.accounts.contains_key(&withdraw_recip.address()));

    let sub = ExtensionBatchSubmission {
        extension_id: ext_id,
        batch_nonce: 1,
        prev_state_root: Hash32([0x22; 32]),
        new_state_root: Hash32([0x33; 32]),
        withdrawals: vec![(
            withdraw_recip.address(),
            Hash32::ZERO,
            Amount::from_credits(1).unwrap(),
        )],
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        proof: vec![0xAA; 16],
    };
    let ext_ctx = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        opcode: opcodes::OP_VERIFY_EXTENSION_BATCH,
        shard_id: 0,
        chain_id_hash: consensus_chain_id_hash(&chain),
        expiry_epoch: EpochId(epoch.0 + 100),
        fee_cap: fee,
        payload: crate::extension_rollup::encode_extension_batch_payload(&sub, None).unwrap(),
        access_list: None,
        builder_tip: None,
        paymaster_voucher: None,
        extensions: Vec::new(),
    };
    let ext_submit_req = NodeRpcRequest::SubmitConsensusTx {
        tx_bytes: ext_ctx.encode().unwrap(),
    };
    let promoted = promote_cold_accounts_for_rpc(&chain, &mut cold, &ext_submit_req).unwrap();
    assert!(promoted.contains(&ext_owner.address()));
    assert!(promoted.contains(&withdraw_recip.address()));
    assert!(cold.accounts.contains_key(&ext_owner.address()));
    assert!(cold.accounts.contains_key(&withdraw_recip.address()));

    let _ = fs::remove_dir_all(&dir);
}
