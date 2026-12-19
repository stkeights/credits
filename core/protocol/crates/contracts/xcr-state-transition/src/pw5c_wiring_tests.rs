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

//! Comprehensive end-to-end integration tests for PW5c `xcr-state-transition` wiring:
//! - `[E-03]` `AccountRef::Index` retirement in consensus (`BuilderTip`)
//! - `[E-04]` `SLH-DSA-256s` (`0x07`, 29,857 B) account rotation + contract signing
//! - `[S2-CRIT-3]` `CredScript` Stage-2 covenants (`CheckRecipient`, `CheckMinAmount`,
//!   `CheckLockEpochs`, `CheckOraclePrice`) + v2 introspection
//! - `[H-02]`/`[E-05]`/`[E-06]` PQ-MASP native turnstile, `pool_shard_id`, `u64` era positions,
//!   `SubmitEraMigrationRevival` (real STARK), and `SubmitEmergencyPoolExit` (real Suite `0x03` STARK)
//! - `[C-05]` `MultisigEscapePolicy` FORS nullifier persistence & replay rejection
//! - `[C-01]` Exact locked state-bond accounting (`MultidimensionalFeeMarket`)
//! - `[E-07]`/`[M-03]`/`[H-05]`/`[H-06]`/`[H-07]` `PoolCurve::StableSwap`, `BundleOpV2` (`u128`
//!   prices), `AtomicOpBundle`, `BatchAuction` + `CommitRevealOrderPool`, `BtcSpvClaimWitness`,
//!   `DtnOfflineVoucher`, `CrossShardReceipt`, `AgentQuotaPolicy`, and `Da2DMatrix` /
//!   `ExtensionDaCommitment` + `ConsensusTx` dispatch.

use alloc::borrow::ToOwned;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::{
    CommitRevealOrderPool, EncryptedOrderCommit, MIN_COMMIT_REVEAL_BOND_BITS,
    MultidimensionalFeeMarket, NetworkProfile, RuleSchedule, VerifyComputeClass,
    compute_commit_ciphertext_hash,
};
use xcr_contracts::amm_pools::{PoolCurve, sign_pool_liquidity, stableswap_invariant_d};
use xcr_contracts::bundles::{
    AtomicBundleOp, AtomicOpBundle, BundleOpV2, OP_ATOMIC_BUNDLE, bundle_digest,
    encode_bundle_ops_v2,
};
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::consensus_tx::{
    BuilderTip, CONSENSUS_TX_VERSION_V1, ConsensusTx, consensus_chain_id_hash, opcodes,
};
use xcr_contracts::credscript::{
    CredOp, CredScript, CredWitnessItem, encode_witness_stack, sign_script_vault_lock,
};
use xcr_contracts::cross_shard::{
    CrossShardReceipt, build_cross_shard_receipt_proof, compute_outbound_receipts_root,
};
use xcr_contracts::extension_rollup::{
    ExtensionBatchSubmission, ExtensionDaCommitment, ExtensionRegistryEntry,
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
};
use xcr_contracts::htlc::{
    BTC_HEADER_BYTES, BtcSpvClaimWitness, btc_header_hash_le, expand_btc_compact_target,
    generate_htlc_secret, sign_htlc_lock,
};
use xcr_contracts::key_rotation::{
    EscapeKeyKind, MultisigEscapePolicy, MultisigEscapeShare, escape_keypair_shake256,
    escape_root_register_digest_for,
};
use xcr_contracts::keys::{account_keypair, sign_self_contained};
use xcr_contracts::oracle_feeds::{ORACLE_REPORTER_BOND_BITS, sign_price_report};
use xcr_contracts::order_book::{BatchAuctionOrder, LimitOrder};
use xcr_contracts::restricted_keys::AgentQuotaPolicy;
use xcr_contracts::smart_order_router::sign_best_price_swap;
use xcr_contracts::tokens::TokenIssue;
use xcr_crypto::{
    KeyRotationCert, Keypair, MultisigPolicy, SignatureScheme, sha256, sign_agile_envelope,
};
use xcr_primitives::{AccountState, Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_stark::proof::Opening;
use xcr_stark::{
    Fp, PROOF_SUITE_BACKUP_M31_SHAKE256_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1, StarkProof,
};
use xcr_stark_circuits::pool::{
    BackupNoteTree384, EmergencyExitOpening, EmergencyExitStatement, EmergencyExitWitness,
    NoteTree, SpendingKey, SunsetTrigger, TurnstileSunsetCondition, anchor_key,
    backup_note_commitment, create_note, derive_emergency_m31_keys, digest_bytes, global_position,
    m31_digest_to_bytes, m31_exit_nullifier, m31_owner_commitment, nullifier_global,
    nullifier_key_commitment, prove_emergency_exit, spend_auth_key,
};
use xcr_stark_circuits::pool_air::{
    EraMigrationRevivalStatement, EraMigrationRevivalWitness, RetiredEraNullifierSet,
    compute_revival_nullifier, prove_era_migration_revival,
};
use xcr_stark_circuits::pool_tx::{PoolTx, Withdrawal};
use xcr_state::{LedgerState, SealClock, StoredToken, WalRecord, pq_nullifier_key};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::rpc_key_rotation::KeyRotationWire;
use xcr_wire_protocol::shred::Da2DMatrix;

use crate::pool_spends::PoolSpend;
use crate::{Ctx, Outcome};

fn dev_chain_and_ctx(now_unix: u64) -> (ChainDomain, Ctx) {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let mut rules = *schedule.rules_at(EpochId(1));
    rules.key_rotation.enabled = true;
    rules.shielded_pool_deposits = true;
    rules.pool_note_eras = true;
    (chain, Ctx::new(&rules, now_unix))
}

fn register_account(state: &mut LedgerState, kp: &Keypair, balance: Amount) {
    let addr = kp.address();
    state.circulating_supply = state
        .circulating_supply
        .checked_add(balance)
        .expect("supply overflow");
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(balance, balance),
        },
        true,
    );
}

fn apply_outcome(state: &mut LedgerState, outcome: Outcome) -> NodeRpcResponse {
    match outcome {
        Outcome::Write(change) => {
            for rec in change.records {
                state.apply_in_memory(rec, true);
            }
            change.reply.into_response(state.state_merkle_root())
        }
        Outcome::Answer(resp) => resp,
    }
}

fn is_accepted(resp: &NodeRpcResponse) -> bool {
    matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    )
}

fn receipt_message(resp: &NodeRpcResponse) -> &str {
    match resp {
        NodeRpcResponse::ContractReceipt { message, .. } => message.as_str(),
        _ => "",
    }
}

fn push_varu128(out: &mut Vec<u8>, mut v: u128) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn mk_builder_tip_addr(addr: Address, amount: Amount) -> BuilderTip {
    let mut raw = Vec::with_capacity(48);
    raw.push(0x01);
    raw.extend_from_slice(addr.as_bytes());
    push_varu128(&mut raw, amount.bits());
    let mut pos = 0;
    BuilderTip::decode_at(&raw, &mut pos).expect("valid canonical BuilderTip")
}

fn mk_builder_tip_index(index: u64, amount: Amount) -> BuilderTip {
    let mut raw = Vec::with_capacity(32);
    raw.push(0x00);
    push_varu128(&mut raw, u128::from(index));
    push_varu128(&mut raw, amount.bits());
    let mut pos = 0;
    BuilderTip::decode_at(&raw, &mut pos).expect("valid indexed BuilderTip")
}

fn dummy_stark_proof() -> StarkProof {
    StarkProof {
        trace_root: Hash32::ZERO,
        composition_root: Hash32::ZERO,
        ood_trace: Vec::new(),
        ood_trace_next: Vec::new(),
        ood_composition: Vec::new(),
        fri_roots: Vec::new(),
        fri_remainder: Vec::new(),
        pow_nonce: 0,
        trace: Opening::default(),
        composition: Opening::default(),
        fri: Vec::new(),
    }
}

fn issue_token(
    chain: &ChainDomain,
    state: &mut LedgerState,
    ctx: &Ctx,
    issuer_seed: &[u8; 32],
    ticker: &str,
    supply: u64,
    salt: [u8; 16],
) -> Hash32 {
    let fee = crate::test_fee(ctx);
    let m =
        TokenIssue::sign_new(chain, issuer_seed, ticker, u128::from(supply), 0, fee, salt).unwrap();
    let req = NodeRpcRequest::IssueToken {
        asset_id: m.asset_id,
        issuer: m.issuer,
        issuer_pubkey: m.issuer_pubkey,
        ticker: m.ticker,
        total_supply: m.total_supply as u64,
        decimals: m.decimals,
        fee: m.fee,
        salt: m.salt,
        signature_bytes: m.signature_bytes,
    };
    let out = crate::execute(chain, &req, state, ctx).unwrap();
    let resp = apply_outcome(state, out);
    assert!(is_accepted(&resp), "issue_token failed: {resp:?}");
    m.asset_id
}

// ============================================================================================== //
// 1. `[E-03]` AccountRef::Index retired in consensus                                             //
// ============================================================================================== //

#[test]
fn account_ref_index_retired_in_consensus_builder_tip() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let s_alice = [0x11; 32];
    let s_bob = [0x22; 32];
    let s_builder = [0x33; 32];
    let alice = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let builder = account_keypair(&s_builder);
    let bal = Amount::from_credits(100).unwrap();
    register_account(&mut state, &alice, bal);
    register_account(&mut state, &bob, bal);
    register_account(&mut state, &builder, bal);

    let tip_amt = Amount::from_bits(5_000);
    let tip_idx = mk_builder_tip_index(7, tip_amt);
    let tip_addr = mk_builder_tip_addr(builder.address(), tip_amt);
    assert_eq!(state.resolve_account_ref(tip_idx.recipient), None);
    assert_eq!(
        state.resolve_account_ref(tip_addr.recipient),
        Some(builder.address())
    );

    let fee = crate::test_fee(&ctx);
    let m = TokenIssue::sign_new(&chain, &s_alice, "E03", 1_000, 0, fee, [1; 16]).unwrap();
    let inner_req = NodeRpcRequest::IssueToken {
        asset_id: m.asset_id,
        issuer: m.issuer,
        issuer_pubkey: m.issuer_pubkey,
        ticker: m.ticker,
        total_supply: m.total_supply as u64,
        decimals: m.decimals,
        fee: m.fee,
        salt: m.salt,
        signature_bytes: m.signature_bytes,
    };
    let payload = inner_req.encode();

    let tx_indexed = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        chain_id_hash: consensus_chain_id_hash(&chain),
        shard_id: 0,
        opcode: opcodes::OP_TOKENS,
        expiry_epoch: EpochId(100),
        fee_cap: Amount::from_credits(1).unwrap(),
        access_list: None,
        builder_tip: Some(tip_idx),
        paymaster_voucher: None,
        payload,
        extensions: Vec::new(),
    };
    let rejected =
        crate::consensus_dispatch::execute_consensus_tx(&chain, &tx_indexed, &state, &ctx);
    assert!(matches!(
        rejected,
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // Canonical 32-byte `AccountRef::Address` succeeds and pays exact tip to builder.
    let builder_before = state.accounts[&builder.address()].state.balance;
    let tx_addr = ConsensusTx {
        builder_tip: Some(tip_addr),
        ..tx_indexed
    };
    let out = crate::consensus_dispatch::execute_consensus_tx(&chain, &tx_addr, &state, &ctx);
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "canonical BuilderTip must succeed: {resp:?}"
    );
    assert_eq!(
        state.accounts[&builder.address()].state.balance,
        builder_before.checked_add(tip_amt).unwrap()
    );
}

// ============================================================================================== //
// 2. `[E-04]` SLH-DSA-256s (`0x07`, 29,857 B) account rotation + live contract execution         //
// ============================================================================================== //

#[test]
fn slh_dsa_256s_account_rotation_and_signing_end_to_end() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let s_alice = [0x41; 32];
    let s_bob = [0x42; 32];
    let mut alice_old = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let bal = Amount::from_credits(100).unwrap();
    register_account(&mut state, &alice_old, bal);
    register_account(&mut state, &bob, bal);

    // Rotate Alice's account to NIST Level-5 `SLH-DSA-256s` (`0x07`).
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
    let pop_sig = alice_slh.sign(rot_digest.as_bytes()).to_bytes();
    assert_eq!(pop_sig.len(), 29_857, "SLH-DSA-256s sig must be 29,857 B");

    let rot_req = NodeRpcRequest::RotateAccountKey(KeyRotationWire {
        account: alice_old.address(),
        generation: 1,
        previous_pubkey: alice_old.public_key(),
        new_pubkey: alice_slh.public_key(),
        effective_epoch: epoch,
        outgoing_sig: Some(prev_sig),
        escape: None,
        new_key_pop_sig: pop_sig,
    });
    let rot_out =
        crate::key_rotation::execute_at_epoch(&chain, &rot_req, &state, &ctx, epoch).unwrap();
    let resp = apply_outcome(&mut state, rot_out);
    assert!(is_accepted(&resp), "SLH-DSA-256s rotation failed: {resp:?}");
    assert_eq!(
        state.key_records[&alice_old.address()].active_pubkey.scheme,
        SignatureScheme::SlhDsa256s
    );

    // Execute a `NodeRpcRequest::ExecuteBundle` signed with Alice's 29,857 B `SLH-DSA-256s` key!
    let transfer_amt = Amount::from_credits(3).unwrap();
    let ops_bytes = encode_bundle_ops_v2(&[BundleOpV2::TransferXcr {
        to: bob.address(),
        amount: transfer_amt,
    }]);
    let fee = Amount::from_bits(ctx.min_fee.bits() * 100);
    let salt = [0xA7; 16];
    let max_debit = transfer_amt.checked_add(fee).unwrap();
    let batch_id = bundle_digest(
        &chain,
        &alice_old.address(),
        &ops_bytes,
        max_debit,
        fee,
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
        fee,
        salt,
        signature_bytes: slh_sig,
    };
    let bob_before = state.accounts[&bob.address()].state.balance;
    let out = crate::execute(&chain, &bundle_req, &state, &ctx).unwrap();
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "SLH-DSA-256s signed ExecuteBundle must succeed: {resp:?}"
    );
    assert_eq!(
        state.accounts[&bob.address()].state.balance,
        bob_before.checked_add(transfer_amt).unwrap()
    );
}

// ============================================================================================== //
// 3. `[S2-CRIT-3]` CredScript Stage-2 Covenants (`CovenantEvalCtx` + `CredScriptTxContext`)      //
// ============================================================================================== //

#[test]
fn credscript_covenants_evaluate_all_stage2_opcodes_and_reject_violations() {
    let now_unix = 1_900_000_000u64;
    let (chain, ctx) = dev_chain_and_ctx(now_unix);
    let mut state = LedgerState::new();
    state.seal_clock = Some(SealClock::at(EpochId(50), now_unix));
    state.latest_epoch = EpochId(50);

    let s_alice = [0x51; 32];
    let s_bob = [0x52; 32];
    let s_charlie = [0x53; 32];
    let alice = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let charlie = account_keypair(&s_charlie);
    let rich = Amount::from_credits(1_000).unwrap();
    register_account(&mut state, &alice, rich);
    register_account(&mut state, &bob, rich);
    register_account(&mut state, &charlie, rich);

    let fee = crate::test_fee(&ctx);
    let vault_amt = Amount::from_credits(10).unwrap();
    let spend_fee = ctx.min_fee;
    let full_payout = vault_amt.checked_sub(spend_fee).unwrap();

    let lock_vault = |state: &mut LedgerState, script: &CredScript, salt: [u8; 16]| -> Hash32 {
        let sh = script.script_hash();
        let (dep, dep_pk, vid, sig) =
            sign_script_vault_lock(&chain, &s_alice, &sh, vault_amt, fee, salt);
        let req = NodeRpcRequest::LockScriptVault {
            vault_id: vid,
            depositor: dep,
            depositor_pubkey: dep_pk,
            script_hash: sh,
            amount: vault_amt,
            fee,
            salt,
            signature_bytes: sig,
        };
        let out = crate::execute(&chain, &req, state, &ctx).unwrap();
        let resp = apply_outcome(state, out);
        assert!(is_accepted(&resp), "LockScriptVault failed: {resp:?}");
        vid
    };

    let try_spend = |state: &LedgerState,
                     vid: Hash32,
                     script: &CredScript,
                     witness: &[CredWitnessItem],
                     payouts: Vec<(Address, Amount)>|
     -> Outcome {
        let req = NodeRpcRequest::SpendScriptVault {
            vault_id: vid,
            script_bytes: script.to_bytes(),
            witness_bytes: encode_witness_stack(witness),
            payouts,
        };
        crate::execute(&chain, &req, state, &ctx).unwrap()
    };

    // (a) `CheckRecipient` + `MaxOutCount(1)`: valid payout passes, wrong recipient and 2-output siphon fail.
    let s_recip = CredScript {
        ops: vec![
            CredOp::CheckRecipient(bob.address()),
            CredOp::MaxOutCount(1),
            CredOp::And,
        ],
    };
    let vid_recip = lock_vault(&mut state, &s_recip, [1; 16]);
    assert!(matches!(
        try_spend(
            &state,
            vid_recip,
            &s_recip,
            &[],
            vec![(charlie.address(), full_payout)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));
    let half = Amount::from_bits(full_payout.bits() / 2);
    let rem = full_payout.checked_sub(half).unwrap();
    assert!(matches!(
        try_spend(
            &state,
            vid_recip,
            &s_recip,
            &[],
            vec![(bob.address(), half), (charlie.address(), rem)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));
    let out = try_spend(
        &state,
        vid_recip,
        &s_recip,
        &[],
        vec![(bob.address(), full_payout)],
    );
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "CheckRecipient valid spend must pass: {resp:?}"
    );

    // (b) `CheckMinAmount`: rejects payout < min_bits, accepts payout >= min_bits.
    let min_bits = full_payout.bits() - 100;
    let s_min = CredScript {
        ops: vec![CredOp::CheckMinAmount(min_bits)],
    };
    let vid_min = lock_vault(&mut state, &s_min, [2; 16]);
    let low_payout = Amount::from_bits(min_bits - 1);
    assert!(matches!(
        try_spend(
            &state,
            vid_min,
            &s_min,
            &[],
            vec![(bob.address(), low_payout)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));
    let out = try_spend(
        &state,
        vid_min,
        &s_min,
        &[],
        vec![(bob.address(), full_payout)],
    );
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "CheckMinAmount valid spend must pass: {resp:?}"
    );

    // (c) `CheckLockEpochs`: rejects at epoch 50 when unlock_epoch = 60, passes once epoch == 60.
    let s_lock = CredScript {
        ops: vec![
            CredOp::CheckLockEpochs(60),
            CredOp::TxEpoch(60),
            CredOp::And,
        ],
    };
    let vid_lock = lock_vault(&mut state, &s_lock, [3; 16]);
    assert!(matches!(
        try_spend(
            &state,
            vid_lock,
            &s_lock,
            &[],
            vec![(bob.address(), full_payout)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));
    state.seal_clock = Some(SealClock::at(EpochId(60), now_unix + 600));
    state.latest_epoch = EpochId(60);
    let out = try_spend(
        &state,
        vid_lock,
        &s_lock,
        &[],
        vec![(bob.address(), full_payout)],
    );
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "CheckLockEpochs at epoch 60 must pass: {resp:?}"
    );

    // (d) `CheckOraclePrice`: fails closed without 7-reporter quorum, passes inside range once
    //     7 funded reporters submit `"XCR/USD"`, and rejects out-of-range covenants!
    let s_oracle_ok = CredScript {
        ops: vec![
            CredOp::CheckOraclePrice {
                min_price_bits: 2_000_000,
                max_price_bits: 3_000_000,
            },
            CredOp::CheckRecipient(bob.address()),
            CredOp::And,
        ],
    };
    let vid_oracle_ok = lock_vault(&mut state, &s_oracle_ok, [4; 16]);
    assert!(matches!(
        try_spend(
            &state,
            vid_oracle_ok,
            &s_oracle_ok,
            &[],
            vec![(bob.address(), full_payout)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    let oracle_bond = Amount::from_bits(ORACLE_REPORTER_BOND_BITS.saturating_mul(2));
    for i in 0u8..7 {
        let seed = [0xC0 + i; 32];
        let rep_kp = account_keypair(&seed);
        register_account(&mut state, &rep_kp, oracle_bond);
        let price = 2_499_997 + u64::from(i);
        let (rep_addr, rep_pk, tx_id, sig) =
            sign_price_report(&chain, &seed, "XCR/USD", price, now_unix).unwrap();
        let req = NodeRpcRequest::SubmitPriceReport {
            tx_id,
            reporter: rep_addr,
            reporter_pubkey: rep_pk,
            feed_id: "XCR/USD".to_owned(),
            price_micros: price,
            timestamp_unix: now_unix,
            signature_bytes: sig,
        };
        let out = crate::execute(&chain, &req, &state, &ctx).unwrap();
        let r = apply_outcome(&mut state, out);
        assert!(is_accepted(&r), "oracle report {i} failed: {r:?}");
    }
    assert_eq!(
        crate::script_vaults::covenant_oracle_price_bits(&state, &ctx),
        Some(2_500_000)
    );

    let s_oracle_bad = CredScript {
        ops: vec![CredOp::CheckOraclePrice {
            min_price_bits: 3_000_001,
            max_price_bits: 4_000_000,
        }],
    };
    let vid_oracle_bad = lock_vault(&mut state, &s_oracle_bad, [5; 16]);
    assert!(matches!(
        try_spend(
            &state,
            vid_oracle_bad,
            &s_oracle_bad,
            &[],
            vec![(bob.address(), full_payout)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    let out = try_spend(
        &state,
        vid_oracle_ok,
        &s_oracle_ok,
        &[],
        vec![(bob.address(), full_payout)],
    );
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "CheckOraclePrice in-range spend must pass: {resp:?}"
    );
}

// ============================================================================================== //
// 4. `[H-02]` & `[E-05]` PQ-MASP Turnstile, Shard ID, u64 Era Positions & Compacted Eras         //
// ============================================================================================== //

#[test]
fn pq_pool_rejects_nonzero_asset_id_and_shard_mismatch_and_uses_u64_era_meta() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let bob = account_keypair(&[0x61; 32]);
    register_account(&mut state, &bob, Amount::from_credits(10).unwrap());
    state.pq_pool_balance = Amount::from_bits(1_000_000);

    let nf_raw = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
    let base_tx = PoolTx {
        era: 0,
        root: [Fp::ZERO; 4],
        nullifiers: vec![nf_raw],
        outputs: Vec::new(),
        deposit: None,
        withdrawal: Some(Withdrawal {
            to: bob.address(),
            amount: 50_000,
        }),
        legacy_sweep: None,
        fee: ctx.min_fee.bits() as u64,
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        proof: dummy_stark_proof(),
        proof_384: None,
        asset_id: Hash32::ZERO,
        pool_shard_id: 0,
    };
    let anchor = anchor_key(0, &base_tx.root);
    let wrap_spend = |tx: &PoolTx| PoolSpend {
        id: tx.tx_id(&chain),
        nullifiers: vec![pq_nullifier_key(&digest_bytes(&nf_raw))],
        bytes: Vec::new(),
        tx: tx.clone(),
    };

    // 1. Non-zero `asset_id` MUST be rejected before touching native XCR turnstile.
    let mut non_native = base_tx.clone();
    non_native.asset_id = Hash32([0xAA; 32]);
    let res = crate::pq_pool::transact_decoded(
        &chain,
        &non_native,
        &state,
        &ctx,
        crate::pq_pool::RootCheck::AnyKnown,
        true,
    )
    .unwrap();
    assert!(
        matches!(res.outcome, Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("asset_id")),
        "non-zero asset_id must be rejected: {:?}",
        res.outcome
    );
    assert!(
        crate::pool_spends::check_spend(
            &chain,
            &wrap_spend(&non_native),
            &state,
            ctx.min_fee.bits(),
            &[anchor],
            false,
        )
        .is_err(),
        "pool_spends::check_spend must also reject non-zero asset_id"
    );

    // 2. Mismatched `pool_shard_id` MUST be rejected cleanly.
    let mut wrong_shard = base_tx.clone();
    wrong_shard.pool_shard_id = 3;
    let res_shard = crate::pq_pool::transact_decoded_on_shard(
        &chain,
        0,
        &wrong_shard,
        &state,
        &ctx,
        crate::pq_pool::RootCheck::AnyKnown,
        true,
    )
    .unwrap();
    assert!(
        matches!(res_shard.outcome, Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("pool_shard_id")),
        "mismatched pool_shard_id must be rejected: {:?}",
        res_shard.outcome
    );
    assert!(
        crate::pool_spends::check_spend_on_shard(
            &chain,
            0,
            &wrap_spend(&wrong_shard),
            &state,
            ctx.min_fee.bits(),
            &[anchor],
            false,
        )
        .is_err()
    );

    // 3. Authoritative `u64` `pq_pool_total_notes` & `u32` `pq_pool_active_era` decoupled from hot cache.
    let era1_base = 1u64 << 32;
    state.pq_pool_total_notes = era1_base + 5;
    state.pq_pool_active_era = 1;
    state.pq_pool_notes_window_start = era1_base;
    state.pq_pool_notes.push(vec![0x55; 64]);
    state.pq_pool_notes.push(vec![0x66; 64]);
    let overlay = crate::pq_pool::PqPoolOverlay::new(&state);
    assert_eq!(overlay.pq_pool_total_notes(), era1_base + 5);
    assert_eq!(overlay.pq_pool_active_era(), 1);
    let Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes, notes, ..
    })) = crate::pq_pool::notes(era1_base, &state)
    else {
        panic!("expected PqPoolNotes");
    };
    assert_eq!(total_notes, era1_base + 5);
    assert_eq!(notes.len(), 2);

    // 4. Compacted era rejects direct spends via both `pq_pool` and `pool_spends`.
    crate::pq_pool::record_tx_era_nullifiers(&mut state, &base_tx, true);
    state.mark_era_retired(0, 1);
    let (evicted, gap_root) = state
        .compact_retired_era_nullifiers_auto(0, 10, 1, Hash32([0x77; 32]))
        .expect("era 0 compaction must succeed");
    assert_eq!(evicted, 1);
    assert_ne!(gap_root, [0u8; 32]);
    assert!(state.is_era_compacted(0));
    let res_compacted = crate::pq_pool::transact_decoded(
        &chain,
        &base_tx,
        &state,
        &ctx,
        crate::pq_pool::RootCheck::AnyKnown,
        true,
    )
    .unwrap();
    assert!(
        matches!(res_compacted.outcome, Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("compacted")),
        "compacted era direct spend must be rejected: {:?}",
        res_compacted.outcome
    );
    assert!(
        crate::pool_spends::check_spend(
            &chain,
            &wrap_spend(&base_tx),
            &state,
            ctx.min_fee.bits(),
            &[anchor],
            false,
        )
        .is_err(),
        "pool_spends must reject compacted era direct spend"
    );
}

// ============================================================================================== //
// 5. `[E-05]` SubmitEraMigrationRevival with Real Consensus STARK Proof                          //
// ============================================================================================== //

#[test]
fn pq_pool_era_migration_revival_verifies_real_stark_and_rejects_replay() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let alice = SpendingKey::from_seed(&[0x11; 32]);
    let bob = SpendingKey::from_seed(&[0x22; 32]);

    let retired_era: u32 = 1;
    let active_era: u32 = 5;
    let mut retired_tree = NoteTree::new();
    let (spent_note, _) = create_note(&alice.address(), 777, b"spent", &[0x01; 32]).unwrap();
    let (unspent_note, _) =
        create_note(&alice.address(), 123_456, b"cold-storage", &[0x02; 32]).unwrap();
    let spent_local = retired_tree.append(spent_note.commitment()).unwrap() as u32;
    let unspent_local = retired_tree.append(unspent_note.commitment()).unwrap() as u32;
    let spent_global = global_position(retired_era, spent_local);
    let unspent_global = global_position(retired_era, unspent_local);
    assert!(unspent_global > u64::from(u32::MAX));

    let spent_nf = nullifier_global(&spent_note.commitment(), &alice.nk, spent_global).unwrap();
    let unspent_nf =
        nullifier_global(&unspent_note.commitment(), &alice.nk, unspent_global).unwrap();
    let retired_nf_set = RetiredEraNullifierSet::with_depth(16, [&spent_nf]);
    let gap_witness = retired_nf_set.prove_non_membership(&unspent_nf).unwrap();

    let (revived_note, _) = create_note(&bob.address(), 123_456, b"revived", &[0x03; 32]).unwrap();
    let revival_nf = compute_revival_nullifier(&unspent_nf, u64::from(retired_era));
    let revival_nf_hash = Hash32(digest_bytes(&revival_nf));
    let archive_root = Hash32(digest_bytes(&retired_nf_set.root()));
    let mut new_encrypted_note = digest_bytes(&revived_note.commitment()).to_vec();
    new_encrypted_note.extend_from_slice(b"encrypted-cold-revival-ciphertext");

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
    let proof = prove_era_migration_revival(&stmt, &witness, [0x77; 32]).unwrap();
    let proof_bytes = proof.to_bytes();

    let mut state = LedgerState::new();
    state.pq_pool_active_era = active_era;
    state.pq_pool_total_notes = u64::from(active_era) << 32;
    state.pq_pool_balance = Amount::from_bits(500_000);
    state
        .retired_era_note_roots
        .insert(retired_era, digest_bytes(&retired_tree.root()));
    state
        .retired_era_nullifier_roots
        .insert(retired_era, archive_root.0);
    let state_for_direct = state.clone();

    let mk_req =
        |id: Hash32, arch: Hash32, pb: Vec<u8>| NodeRpcRequest::SubmitEraMigrationRevival {
            tx_id: id,
            source_era: retired_era,
            note_position: unspent_global,
            nullifier: revival_nf_hash,
            archive_root: arch,
            revival_proof_bytes: pb,
            new_encrypted_note: new_encrypted_note.clone(),
            fee: Amount::ZERO,
        };
    let req = mk_req(tx_id, archive_root, proof_bytes.clone());

    // Negative: wrong archive_root rejected
    let bad_root_req = mk_req(tx_id, Hash32([0xFF; 32]), proof_bytes.clone());
    assert!(matches!(
        crate::execute(&chain, &bad_root_req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // Negative: tampered proof rejected
    let mut bad_proof = proof_bytes.clone();
    bad_proof[10] ^= 0x01;
    let bad_proof_req = mk_req(tx_id, archive_root, bad_proof);
    assert!(matches!(
        crate::execute(&chain, &bad_proof_req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // Positive: `crate::execute` verifies real STARK, appends note, preserves 1:1 pool balance!
    let notes_before = state.pq_pool_total_notes;
    let bal_before = state.pq_pool_balance;
    let out = crate::execute(&chain, &req, &state, &ctx).unwrap();
    let resp = apply_outcome(&mut state, out);
    assert!(is_accepted(&resp), "EraMigrationRevival failed: {resp:?}");
    assert_eq!(state.pq_pool_total_notes, notes_before + 1);
    assert_eq!(state.pq_pool_balance, bal_before);
    assert!(state.revival_nullifiers.contains(&revival_nf_hash.0));
    assert!(
        state
            .spent_nullifiers
            .contains(&pq_nullifier_key(&revival_nf_hash.0))
    );

    // Replay under a fresh tx_id with same revival nullifier MUST be rejected!
    let replay_req = mk_req(Hash32([0xE6; 32]), archive_root, proof_bytes);
    assert!(matches!(
        crate::execute(&chain, &replay_req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // Direct `apply_era_migration_revival_request` path through `LedgerState::apply_era_migration_revival`
    let mut direct_state = state_for_direct;
    let idx =
        crate::pq_pool::apply_era_migration_revival_request(&chain, &req, &mut direct_state, &ctx)
            .expect("direct apply_era_migration_revival_request must succeed");
    assert_eq!(idx, notes_before);
    assert_eq!(direct_state.pq_pool_total_notes, notes_before + 1);
    assert!(direct_state.revival_nullifiers.contains(&revival_nf_hash.0));
}

// ============================================================================================== //
// 6. `[E-06]` SubmitEmergencyPoolExit with Real Suite-`0x03` STARK Proof & Turnstile Cap         //
// ============================================================================================== //

#[test]
fn pq_pool_emergency_exit_verifies_real_suite03_stark_and_turnstile_cap() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let recip_kp = account_keypair(&[0xE6; 32]);
    let recipient = recip_kp.address();
    register_account(&mut state, &recip_kp, Amount::from_credits(1).unwrap());
    state.pq_pool_balance = Amount::from_bits(500_000);
    state.locked_contracts_total_bits = state.locked_contracts_total_bits.saturating_add(500_000);
    state.circulating_supply = state
        .circulating_supply
        .checked_add(Amount::from_bits(500_000))
        .unwrap();

    let wallet_seed = [0x3C; 32];
    let (ask_m31, nk_m31) = derive_emergency_m31_keys(&wallet_seed);
    let owner_m31 = m31_owner_commitment(&ask_m31, &nk_m31);
    let witness = EmergencyExitWitness { ask_m31, nk_m31 };

    // --- Mode A: Suite-0x03 Backup Root (`pq_pool_backup_root_384`) ---
    let mut btree = BackupNoteTree384::with_depth(16);
    let exit_value = 250_000u64;
    let salt = [0x91; 32];
    let cm = backup_note_commitment(&owner_m31, exit_value, &salt, &Hash32::ZERO);
    let pos = btree.append(cm).unwrap();
    let path = btree.path(pos).unwrap();
    let nf_m31 = m31_exit_nullifier(&nk_m31, pos, exit_value, &Hash32::ZERO);
    let nf_hash = Hash32(m31_digest_to_bytes(&nf_m31));
    let backup_root = btree.root();
    state.pq_pool_backup_root_384 = backup_root;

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
        exit_proof_bytes: exit_proof_bytes.clone(),
    };

    // Negative 1: Exceeding turnstile balance is rejected!
    let mut low_pool = state.clone();
    low_pool.pq_pool_balance = Amount::from_bits(u128::from(exit_value) - 1);
    assert!(matches!(
        crate::execute(&chain, &req, &low_pool, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("turnstile")
    ));

    // Negative 2: Wrong on-chain `pq_pool_backup_root_384` is rejected!
    let mut wrong_root = state.clone();
    wrong_root.pq_pool_backup_root_384[0] ^= 0xFF;
    assert!(matches!(
        crate::execute(&chain, &req, &wrong_root, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("backup_root_384")
    ));

    // Direct `apply_emergency_pool_exit_request` path on a clone
    let mut direct_state = state.clone();
    let rem_direct =
        crate::pq_pool::apply_emergency_pool_exit_request(&chain, &req, None, &mut direct_state)
            .expect("direct apply_emergency_pool_exit_request must succeed");
    assert_eq!(rem_direct, Amount::from_bits(250_000));

    // Positive: `crate::execute` settles Mode A exit and records nullifier!
    let recip_before = state.accounts[&recipient].state.balance;
    let out = crate::execute(&chain, &req, &state, &ctx).unwrap();
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "EmergencyPoolExit Mode A failed: {resp:?}"
    );
    assert_eq!(state.pq_pool_balance, Amount::from_bits(250_000));
    assert_eq!(
        state.accounts[&recipient].state.balance,
        recip_before
            .checked_add(Amount::from_bits(u128::from(exit_value)))
            .unwrap()
    );
    assert!(state.revival_nullifiers.contains(&nf_hash.0));

    // Negative 3: Replay with new `tx_id` MUST be rejected!
    let replay_req = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: Hash32([0xB2; 32]),
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 0,
        note_position: pos,
        nullifier: nf_hash,
        recipient,
        amount: Amount::from_bits(u128::from(exit_value)),
        fee: Amount::ZERO,
        exit_proof_bytes,
    };
    assert!(matches!(
        crate::execute(&chain, &replay_req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // --- Mode B: Transparent RPO Sunset Opening at `era1_global > u32::MAX` ---
    let sk = SpendingKey::from_seed(&wallet_seed);
    let (rpo_note, _) = create_note(&sk.address(), 88_888, b"legacy-rpo", &[0x55; 32]).unwrap();
    let mut rpo_tree = NoteTree::new();
    let local_idx = rpo_tree.append(rpo_note.commitment()).unwrap() as u32;
    let era1_global = global_position(1, local_idx);
    let rpo_nf = nullifier_global(&rpo_note.commitment(), &sk.nk, era1_global).unwrap();
    let nf_m31_b = m31_exit_nullifier(&nk_m31, era1_global, rpo_note.value, &Hash32::ZERO);
    let nf_b_hash = Hash32(m31_digest_to_bytes(&nf_m31_b));
    state.pq_pool_roots.insert(anchor_key(1, &rpo_tree.root()));

    let tx_id_b = Hash32([0xB3; 32]);
    let binding_b = crate::pq_pool::emergency_exit_binding(
        &chain,
        &tx_id_b,
        1,
        era1_global,
        &nf_b_hash,
        &recipient,
        Amount::from_bits(u128::from(rpo_note.value)),
        Amount::ZERO,
    );
    let stmt_b = EmergencyExitStatement {
        sunset: TurnstileSunsetCondition {
            trigger: SunsetTrigger::EmergencyTurnstileFreeze,
            sunset_epoch: 105_120_001,
            frozen_pool_balance: 250_000,
            frozen_total_notes: era1_global + 1,
            frozen_rpo_root: rpo_tree.root(),
            frozen_backup_root: [0u8; 48],
        },
        global_position: era1_global,
        value: rpo_note.value,
        asset_id: Hash32::ZERO,
        recipient,
        owner_m31,
        exit_nullifier_m31: nf_m31_b,
        opening: EmergencyExitOpening::TransparentRpoSunsetOpening {
            ak_rpo: spend_auth_key(&sk.ask),
            nkc_rpo: nullifier_key_commitment(&sk.nk),
            r_rpo: rpo_note.r,
            note_merkle_path: rpo_tree.path(u64::from(local_idx)).unwrap(),
            spend_nullifier_rpo: rpo_nf,
        },
        binding: binding_b,
    };
    let proof_b = prove_emergency_exit(&stmt_b, &witness, [0x43; 32]).unwrap();
    let exit_b_bytes = crate::pq_pool::encode_emergency_exit_payload(&stmt_b, &proof_b).unwrap();
    let req_b = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: tx_id_b,
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 1,
        note_position: era1_global,
        nullifier: nf_b_hash,
        recipient,
        amount: Amount::from_bits(u128::from(rpo_note.value)),
        fee: Amount::ZERO,
        exit_proof_bytes: exit_b_bytes,
    };
    let out_b = crate::execute(&chain, &req_b, &state, &ctx).unwrap();
    let resp_b = apply_outcome(&mut state, out_b);
    assert!(
        is_accepted(&resp_b),
        "EmergencyPoolExit Mode B failed: {resp_b:?}"
    );
    assert!(
        state
            .spent_nullifiers
            .contains(&pq_nullifier_key(&digest_bytes(&rpo_nf))),
        "Mode B must also spend the underlying RPO nullifier"
    );
}

// ============================================================================================== //
// 7. `[C-05]` MultisigEscapePolicy FORS Nullifier Persistence & Replay Rejection                 //
// ============================================================================================== //

#[test]
fn multisig_escape_policy_persists_fors_nullifiers_and_rejects_replay() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let epoch = EpochId(10);

    let mut m0 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xE1; 32]);
    let mut m1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xE2; 32]);
    let msig_policy = MultisigPolicy::new(2, vec![m0.public_key(), m1.public_key()]).unwrap();
    let msig_pk = msig_policy.account_public_key();
    let msig_addr = msig_pk.to_address();
    let bal = Amount::from_credits(50).unwrap();
    state.circulating_supply = bal;
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: msig_addr,
            public_key: msig_pk,
            state: AccountState::new(bal, bal),
        },
        true,
    );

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

    // 1. Register multisig escape policy.
    let fee = crate::test_fee(&ctx);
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
    let reg_out = crate::key_rotation::register_multisig_escape_policy(
        &chain,
        &msig_addr,
        &msig_pk,
        &escape_policy,
        fee,
        &reg_sig,
        &state,
        &ctx,
        epoch,
    );
    let reg_resp = apply_outcome(&mut state, reg_out);
    assert!(
        is_accepted(&reg_resp),
        "register_multisig_escape_policy failed: {reg_resp:?}"
    );

    // 2. Rotate using FORS-SHAKE256 + SLH-DSA-256s escape shares.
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
    let expected_nfs = escape_policy.escape_nullifiers(&digest1, &shares1).unwrap();
    assert_eq!(expected_nfs.len(), 1 + xcr_crypto::FORS_TREES);

    let rot_out = crate::key_rotation::rotate_multisig_with_escape(
        &chain,
        &msig_addr,
        &msig_pk,
        &target_key.public_key(),
        1,
        epoch,
        &escape_policy,
        &shares1,
        &pop1,
        &state,
        &ctx,
        epoch,
    );
    let rot_resp = apply_outcome(&mut state, rot_out);
    assert!(
        is_accepted(&rot_resp),
        "rotate_multisig_with_escape failed: {rot_resp:?}"
    );
    for nf in &expected_nfs {
        assert!(
            state.spent_nullifiers.contains(nf),
            "every FORS escape nullifier must be persisted on-chain"
        );
    }

    // 3. Replaying the exact FORS share (even on a fresh generation) MUST be rejected!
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
    let replay_out = crate::key_rotation::rotate_multisig_with_escape(
        &chain,
        &msig_addr,
        &target_key.public_key(),
        &target_key2.public_key(),
        2,
        epoch,
        &escape_policy,
        &shares1,
        &pop2,
        &state,
        &ctx,
        epoch,
    );
    assert!(
        matches!(replay_out, Outcome::Answer(ref r) if !is_accepted(r)),
        "replaying FORS escape share must be rejected: {replay_out:?}"
    );
}

// ============================================================================================== //
// 8. `[C-01]` Exact Locked State-Bond Accounting (Zero Floating-Bond Minting)                    //
// ============================================================================================== //

#[test]
fn exact_state_bond_refund_prevents_floating_bond_arbitrage() {
    let now_unix = 1_900_000_000u64;
    let (chain, ctx) = dev_chain_and_ctx(now_unix);
    let mut state = LedgerState::new();
    let s_alice = [0x81; 32];
    let s_bob = [0x82; 32];
    let alice = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let initial_bal = Amount::from_credits(100).unwrap();
    register_account(&mut state, &alice, initial_bal);
    register_account(&mut state, &bob, initial_bal);

    let mut market = MultidimensionalFeeMarket {
        state_bond_bits_per_entry: 1_000_000,
        ..Default::default()
    };

    let (preimage, hashlock) = generate_htlc_secret(&[0x77; 32]);
    let htlc_amt = Amount::from_credits(5).unwrap();
    let fee = crate::test_fee(&ctx);
    let expiry = now_unix + 3_600;
    let (sender, sender_pk, escrow_id, sig) = sign_htlc_lock(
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
        sender,
        sender_pubkey: sender_pk,
        recipient: bob.address(),
        amount: htlc_amt,
        hashlock,
        expiry_unix: expiry,
        fee,
        salt: [0x12; 16],
        signature_bytes: sig,
    };

    let alice_before = state.accounts[&alice.address()].state.balance;
    let lock_out = crate::fee_market::execute_with_fee_market(
        &chain,
        &lock_req,
        &alice.address(),
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    let lock_resp = apply_outcome(&mut state, lock_out);
    assert!(
        is_accepted(&lock_resp),
        "LockHtlc with bond failed: {lock_resp:?}"
    );
    assert_eq!(state.locked_state_bond(&escrow_id), 1_000_000);
    assert_eq!(
        state.accounts[&alice.address()].state.balance,
        alice_before
            .checked_sub(htlc_amt)
            .unwrap()
            .checked_sub(fee)
            .unwrap()
            .checked_sub(Amount::from_bits(1_000_000))
            .unwrap()
    );

    // Spike market state-bond price 1,000x BEFORE closing the HTLC!
    market.state_bond_bits_per_entry = 1_000_000_000;
    let claim_req = NodeRpcRequest::ClaimHtlc {
        escrow_id,
        preimage,
    };
    let alice_after_lock = state.accounts[&alice.address()].state.balance;
    let quote = crate::fee_market::quote_request_with_fee_market(
        &market,
        &state,
        &claim_req,
        VerifyComputeClass::HybridMlDsa65,
        0,
    );
    assert_eq!(
        quote.bond_delta_bits, -1_000_000,
        "refund must strictly equal the originally locked 1,000,000 bits, never 1,000,000,000"
    );

    let claim_out = crate::fee_market::execute_with_fee_market(
        &chain,
        &claim_req,
        &alice.address(),
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    let claim_resp = apply_outcome(&mut state, claim_out);
    assert!(
        is_accepted(&claim_resp),
        "ClaimHtlc with bond release failed: {claim_resp:?}"
    );
    assert_eq!(state.locked_state_bond(&escrow_id), 0);
    assert_eq!(
        state.accounts[&alice.address()].state.balance,
        alice_after_lock
            .checked_add(Amount::from_bits(1_000_000))
            .unwrap()
    );

    // Direct lock/release helpers also enforce exact refunds and 0 on unbonded objects.
    let direct_id = Hash32([0xD1; 32]);
    assert_eq!(
        crate::fee_market::release_state_bond_direct(&mut state, &direct_id, true),
        0
    );
    // `lock_state_bond_mem` returns the previous locked bond (0 on first insert).
    assert_eq!(
        crate::fee_market::lock_state_bond_direct(&mut state, direct_id, 42_000, true),
        0
    );
    assert_eq!(state.locked_state_bond(&direct_id), 42_000);
    assert_eq!(
        crate::fee_market::release_state_bond_direct(&mut state, &direct_id, true),
        42_000
    );
    assert_eq!(
        crate::fee_market::release_state_bond_direct(&mut state, &direct_id, true),
        0
    );
}

// ============================================================================================== //
// 9. `[E-07]` PoolCurve::StableSwap Creation, Direct Swap & Smart Order Router                   //
// ============================================================================================== //

#[test]
fn stableswap_pool_create_and_swap_beats_constant_product_and_conserves_d() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let s_lp = [0x91; 32];
    let s_trader = [0x92; 32];
    let lp = account_keypair(&s_lp);
    let mut trader = account_keypair(&s_trader);
    let rich = Amount::from_credits(1_000).unwrap();
    register_account(&mut state, &lp, rich);
    register_account(&mut state, &trader, rich);

    let stbl = issue_token(
        &chain,
        &mut state,
        &ctx,
        &s_lp,
        "STBL",
        1_000_000_000,
        [1; 16],
    );
    let cptk = issue_token(
        &chain,
        &mut state,
        &ctx,
        &s_lp,
        "CPTK",
        1_000_000_000,
        [2; 16],
    );

    let fee = crate::test_fee(&ctx);
    let init_reserves: u64 = 10_000_000;
    let init_xcr = Amount::from_bits(u128::from(init_reserves));

    // Create StableSwap (A=100) pool for STBL -> emits `WalRecord::UpsertLiquidityPoolV2`!
    let (prov, prov_pk, tx_stbl, sig_stbl) = sign_pool_liquidity(
        &chain,
        &s_lp,
        false,
        &stbl,
        init_xcr,
        init_reserves,
        fee,
        [3; 16],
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
        salt: [3; 16],
        signature_bytes: sig_stbl,
    };
    let out_stbl = crate::amm_pools::pool_liquidity_with_curve(
        &chain,
        &stbl_req,
        PoolCurve::StableSwap { amp: 100 },
        &state,
        &ctx,
    );
    match &out_stbl {
        Outcome::Write(ch) => {
            assert!(
                ch.records
                    .iter()
                    .any(|r| matches!(r, WalRecord::UpsertLiquidityPoolV2 { .. })),
                "StableSwap creation must emit UpsertLiquidityPoolV2"
            );
        }
        other => panic!("expected StableSwap pool write, got {other:?}"),
    }
    let resp = apply_outcome(&mut state, out_stbl);
    assert!(is_accepted(&resp));
    assert_eq!(
        state.liquidity_pools[&stbl].curve,
        PoolCurve::StableSwap { amp: 100 }
    );

    // Create matching ConstantProduct pool for CPTK.
    let (prov2, prov_pk2, tx_cp, sig_cp) = sign_pool_liquidity(
        &chain,
        &s_lp,
        false,
        &cptk,
        init_xcr,
        init_reserves,
        fee,
        [4; 16],
    )
    .unwrap();
    let cp_req = NodeRpcRequest::PoolLiquidity {
        tx_id: tx_cp,
        provider: prov2,
        provider_pubkey: prov_pk2,
        asset_id: cptk,
        is_remove: false,
        xcr_amount: init_xcr,
        asset_units_or_lp_shares: init_reserves,
        fee,
        salt: [4; 16],
        signature_bytes: sig_cp,
    };
    let out_cp = crate::execute(&chain, &cp_req, &state, &ctx).unwrap();
    let resp_cp = apply_outcome(&mut state, out_cp);
    assert!(is_accepted(&resp_cp));

    // Swap 2,000,000 bits (20% of reserve) into STBL via `swap_stableswap`.
    let swap_in = 2_000_000u128;
    let d_before = stableswap_invariant_d(
        state.liquidity_pools[&stbl].reserve_xcr.bits(),
        u128::from(state.liquidity_pools[&stbl].reserve_asset),
        100,
    )
    .unwrap();
    let salt_sw = [5; 16];
    let sw_id = crate::amm_pools::stableswap_swap_digest(
        &chain,
        &trader.address(),
        &stbl,
        true,
        swap_in,
        1,
        fee,
        &salt_sw,
    );
    let sw_sig = sign_self_contained(&mut trader, sw_id.as_bytes());
    let sw_out = crate::amm_pools::swap_stableswap(
        &chain,
        sw_id,
        &trader.address(),
        &trader.public_key(),
        &stbl,
        true,
        swap_in,
        1,
        fee,
        &salt_sw,
        &sw_sig,
        &state,
        &ctx,
    );
    let sw_resp = apply_outcome(&mut state, sw_out);
    assert!(is_accepted(&sw_resp), "swap_stableswap failed: {sw_resp:?}");
    let stbl_out = state.asset_balances[&(trader.address(), stbl)];
    let d_after = stableswap_invariant_d(
        state.liquidity_pools[&stbl].reserve_xcr.bits(),
        u128::from(state.liquidity_pools[&stbl].reserve_asset),
        100,
    )
    .unwrap();
    assert!(
        d_after >= d_before,
        "StableSwap invariant D must never decrease"
    );

    // Compare against identical ConstantProduct swap via `BestPriceSwap`.
    let (tr, tr_pk, bp_cp_id, bp_cp_sig) =
        sign_best_price_swap(&chain, &s_trader, &cptk, true, swap_in, 1, fee, [6; 16]).unwrap();
    let bp_cp_req = NodeRpcRequest::BestPriceSwap {
        tx_id: bp_cp_id,
        trader: tr,
        trader_pubkey: tr_pk,
        asset_id: cptk,
        is_buy_asset: true,
        amount_in_bits_or_units: swap_in,
        min_out_units_or_bits: 1,
        fee,
        salt: [6; 16],
        signature_bytes: bp_cp_sig,
    };
    let out_bp_cp = crate::execute(&chain, &bp_cp_req, &state, &ctx).unwrap();
    let resp_bp_cp = apply_outcome(&mut state, out_bp_cp);
    assert!(is_accepted(&resp_bp_cp));
    let cptk_out = state.asset_balances[&(trader.address(), cptk)];
    assert!(
        stbl_out > cptk_out,
        "StableSwap ({stbl_out}) must beat ConstantProduct ({cptk_out}) on 20% trade"
    );

    // Reverse swap STBL -> XCR routed through `BestPriceSwap` (`smart_order_router.rs`)!
    let sell_units = 500_000u128;
    let (tr2, tr_pk2, bp_stbl_id, bp_stbl_sig) =
        sign_best_price_swap(&chain, &s_trader, &stbl, false, sell_units, 1, fee, [7; 16]).unwrap();
    let bp_stbl_req = NodeRpcRequest::BestPriceSwap {
        tx_id: bp_stbl_id,
        trader: tr2,
        trader_pubkey: tr_pk2,
        asset_id: stbl,
        is_buy_asset: false,
        amount_in_bits_or_units: sell_units,
        min_out_units_or_bits: 1,
        fee,
        salt: [7; 16],
        signature_bytes: bp_stbl_sig,
    };
    let router_out = crate::execute(&chain, &bp_stbl_req, &state, &ctx).unwrap();
    match &router_out {
        Outcome::Write(ch) => assert!(
            ch.records
                .iter()
                .any(|r| matches!(r, WalRecord::UpsertLiquidityPoolV2 { .. })),
            "BestPriceSwap on StableSwap must emit UpsertLiquidityPoolV2"
        ),
        other => panic!("expected BestPriceSwap StableSwap write, got {other:?}"),
    }
    let resp_router = apply_outcome(&mut state, router_out);
    assert!(is_accepted(&resp_router));
    assert_eq!(
        state.liquidity_pools[&stbl].curve,
        PoolCurve::StableSwap { amp: 100 }
    );
}

// ============================================================================================== //
// 10. `[M-03]` & `[E-07]` BundleOpV2 (`u128` prices) & AtomicOpBundle (`OP_ATOMIC_BUNDLE`)       //
// ============================================================================================== //

#[test]
fn bundle_v2_u128_price_and_atomic_op_bundle_all_or_nothing() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let s_seller = [0xA1; 32];
    let s_buyer = [0xA2; 32];
    let seller = account_keypair(&s_seller);
    let mut buyer = account_keypair(&s_buyer);
    let whale_bal = Amount::from_bits(u128::from(u64::MAX).saturating_mul(10));
    register_account(&mut state, &seller, whale_bal);
    register_account(&mut state, &buyer, whale_bal);

    let asset = issue_token(&chain, &mut state, &ctx, &s_seller, "WHL", 100, [1; 16]);
    let fee = crate::test_fee(&ctx);
    let wide_price: u128 = u128::from(u64::MAX) + 10_000;

    // 1. Place resting ask above `u64::MAX` price and buy via `BundleOpV2::BuyToken` (`[M-03]`)!
    let ask = LimitOrder::sign_new(
        &chain, &s_seller, asset, true, 2, wide_price, false, fee, [2; 16],
    )
    .unwrap();
    let place_req = NodeRpcRequest::PlaceOrder {
        order_id: ask.order_id,
        maker: ask.maker,
        maker_pubkey: ask.maker_pubkey,
        asset_id: ask.asset_id,
        is_sell_asset: true,
        asset_units: 2,
        price_bits_per_unit: wide_price,
        immediate_or_cancel: false,
        fee,
        salt: [2; 16],
        signature_bytes: ask.signature_bytes,
    };
    let out_place = crate::execute(&chain, &place_req, &state, &ctx).unwrap();
    let r = apply_outcome(&mut state, out_place);
    assert!(is_accepted(&r));

    let ops_v2 = encode_bundle_ops_v2(&[BundleOpV2::BuyToken {
        asset_id: asset,
        units: 1,
        max_price_bits: wide_price,
    }]);
    let salt_b = [3; 16];
    let max_debit = Amount::from_bits(wide_price + fee.bits());
    let batch_id = bundle_digest(&chain, &buyer.address(), &ops_v2, max_debit, fee, &salt_b);
    let sig_b = sign_self_contained(&mut buyer, batch_id.as_bytes());
    let bundle_req = NodeRpcRequest::ExecuteBundle {
        batch_id,
        sender: buyer.address(),
        sender_pubkey: buyer.public_key(),
        ops_bytes: ops_v2,
        max_xcr_debit: max_debit,
        fee,
        salt: salt_b,
        signature_bytes: sig_b,
    };
    let out_bundle = crate::execute(&chain, &bundle_req, &state, &ctx).unwrap();
    let resp = apply_outcome(&mut state, out_bundle);
    assert!(is_accepted(&resp), "BundleOpV2 u128 buy failed: {resp:?}");
    assert_eq!(state.asset_balances[&(buyer.address(), asset)], 1);

    // 2. `AtomicOpBundle` (`OP_ATOMIC_BUNDLE = 0x0103`) signed with `SLH-DSA-256s` via `ConsensusTx`!
    let mut slh_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xA9; 32]);
    let slh_addr = slh_kp.address();
    register_account(&mut state, &slh_kp, Amount::from_credits(100).unwrap());

    let m1 = TokenIssue::sign_new(&chain, &s_buyer, "AT1", 500, 0, fee, [10; 16]).unwrap();
    let m2 = TokenIssue::sign_new(&chain, &s_buyer, "AT2", 700, 0, fee, [11; 16]).unwrap();
    let req1 = NodeRpcRequest::IssueToken {
        asset_id: m1.asset_id,
        issuer: m1.issuer,
        issuer_pubkey: m1.issuer_pubkey,
        ticker: m1.ticker,
        total_supply: 500,
        decimals: 0,
        fee,
        salt: [10; 16],
        signature_bytes: m1.signature_bytes,
    };
    let req2 = NodeRpcRequest::IssueToken {
        asset_id: m2.asset_id,
        issuer: m2.issuer,
        issuer_pubkey: m2.issuer_pubkey,
        ticker: m2.ticker,
        total_supply: 700,
        decimals: 0,
        fee,
        salt: [11; 16],
        signature_bytes: m2.signature_bytes,
    };

    // Case A (all-or-nothing revert): op 2 has corrupted signature -> op 1 MUST NOT persist!
    let mut bad_req2 = req2.clone();
    if let NodeRpcRequest::IssueToken {
        ref mut signature_bytes,
        ..
    } = bad_req2
    {
        signature_bytes[0] ^= 0xFF;
    }
    let bad_bundle = AtomicOpBundle {
        sender: slh_addr,
        nonce: 1,
        expiry_epoch: 100,
        max_fee_bits: fee.bits() * 10,
        ops: vec![
            AtomicBundleOp {
                opcode: opcodes::OP_TOKENS,
                payload: req1.encode(),
            },
            AtomicBundleOp {
                opcode: opcodes::OP_TOKENS,
                payload: bad_req2.encode(),
            },
        ],
    };
    let bad_sig = bad_bundle.sign(&chain, &mut slh_kp).unwrap();
    let bad_payload =
        crate::bundles::encode_atomic_bundle_payload(&bad_bundle, &slh_kp.public_key(), &bad_sig)
            .unwrap();
    let bad_ctx_tx = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        chain_id_hash: consensus_chain_id_hash(&chain),
        shard_id: 0,
        opcode: OP_ATOMIC_BUNDLE,
        expiry_epoch: EpochId(100),
        fee_cap: Amount::from_credits(1).unwrap(),
        access_list: None,
        builder_tip: None,
        paymaster_voucher: None,
        payload: bad_payload,
        extensions: Vec::new(),
    };
    let bad_out =
        crate::consensus_dispatch::execute_consensus_tx(&chain, &bad_ctx_tx, &state, &ctx);
    assert!(matches!(bad_out, Outcome::Answer(ref r) if !is_accepted(r)));
    assert!(
        !state.tokens.contains_key(&m1.asset_id),
        "op 1 must roll back"
    );

    // Case B (both valid): settles BOTH tokens atomically via `ConsensusTx`, then rejects replay!
    let good_bundle = AtomicOpBundle {
        sender: slh_addr,
        nonce: 2,
        expiry_epoch: 100,
        max_fee_bits: fee.bits() * 10,
        ops: vec![
            AtomicBundleOp {
                opcode: opcodes::OP_TOKENS,
                payload: req1.encode(),
            },
            AtomicBundleOp {
                opcode: opcodes::OP_TOKENS,
                payload: req2.encode(),
            },
        ],
    };
    let good_sig = good_bundle.sign(&chain, &mut slh_kp).unwrap();
    let good_payload =
        crate::bundles::encode_atomic_bundle_payload(&good_bundle, &slh_kp.public_key(), &good_sig)
            .unwrap();
    let good_ctx_tx = ConsensusTx {
        payload: good_payload,
        ..bad_ctx_tx
    };
    let good_out =
        crate::consensus_dispatch::execute_consensus_tx(&chain, &good_ctx_tx, &state, &ctx);
    let good_resp = apply_outcome(&mut state, good_out);
    assert!(
        is_accepted(&good_resp),
        "AtomicOpBundle failed: {good_resp:?}"
    );
    assert!(state.tokens.contains_key(&m1.asset_id));
    assert!(state.tokens.contains_key(&m2.asset_id));

    let replay = crate::bundles::execute_atomic_op_bundle(
        &chain,
        &good_bundle,
        &slh_kp.public_key(),
        &good_sig,
        &state,
        &ctx,
    );
    assert!(matches!(replay, Outcome::Answer(_)));
}

// ============================================================================================== //
// 11. `[H-07]` & `[E-07]` Uniform-Price Batch Auction & Commit-Reveal Order Pool                 //
// ============================================================================================== //

#[test]
fn batch_auction_and_commit_reveal_settle_uniform_price_and_reject_overflow() {
    let (_chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let s_buyer = [0xB1; 32];
    let s_seller = [0xB2; 32];
    let buyer = account_keypair(&s_buyer);
    let seller = account_keypair(&s_seller);
    let bal = Amount::from_credits(100).unwrap();
    register_account(&mut state, &buyer, bal);
    register_account(&mut state, &seller, bal);

    let asset = Hash32([0xBA; 32]);
    state.apply_in_memory(
        WalRecord::UpsertToken {
            tx_id: Hash32([0xBB; 32]),
            asset: Some(StoredToken {
                asset_id: asset,
                issuer: seller.address(),
                ticker: "AUC".to_owned(),
                total_supply: 1_000,
                decimals: 0,
            }),
            balance_updates: vec![(seller.address(), asset, 1_000)],
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    let bid = BatchAuctionOrder {
        order_id: Hash32([0x01; 32]),
        owner: buyer.address(),
        is_bid: true,
        limit_price_bits: 1_200,
        units: 50,
        fee_bits: 100,
    };
    let ask = BatchAuctionOrder {
        order_id: Hash32([0x02; 32]),
        owner: seller.address(),
        is_bid: false,
        limit_price_bits: 1_000,
        units: 50,
        fee_bits: 100,
    };

    // Overflow order (`units * limit_price_bits > u128::MAX`) rejected cleanly (`[H-07]`).
    let overflow_bid = BatchAuctionOrder {
        order_id: Hash32([0x09; 32]),
        owner: buyer.address(),
        is_bid: true,
        limit_price_bits: u128::MAX,
        units: 2,
        fee_bits: 0,
    };
    let ov_out = crate::orders::execute_batch_auction_clear(
        &asset,
        Hash32([0xF0; 32]),
        &[overflow_bid, ask],
        &state,
        &ctx,
    );
    assert!(matches!(ov_out, Outcome::Answer(ref r) if !is_accepted(r)));

    // Commit-reveal pool: commit both orders at wave 10, reject early reveal (wave 10), then clear
    // uniformly at wave 11 (midpoint = 1_100 bits/unit)!
    let mut pool = CommitRevealOrderPool::new();
    let salt1 = [0x31; 32];
    let salt2 = [0x32; 32];
    let cid1 = Hash32([0xC1; 32]);
    let cid2 = Hash32([0xC2; 32]);
    let enc1 = crate::orders::encode_batch_auction_order(&bid);
    let enc2 = crate::orders::encode_batch_auction_order(&ask);
    pool.submit_commit(EncryptedOrderCommit {
        commit_id: cid1,
        sender: buyer.address(),
        ciphertext_hash: compute_commit_ciphertext_hash(&salt1, &enc1),
        commit_wave: 10,
        bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
    })
    .unwrap();
    pool.submit_commit(EncryptedOrderCommit {
        commit_id: cid2,
        sender: seller.address(),
        ciphertext_hash: compute_commit_ciphertext_hash(&salt2, &enc2),
        commit_wave: 10,
        bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
    })
    .unwrap();

    let early = crate::orders::execute_commit_reveal_batch_auction(
        &mut pool,
        10,
        &asset,
        Hash32([0xAA; 32]),
        &[(cid1, bid, salt1), (cid2, ask, salt2)],
        &state,
        &ctx,
    );
    assert!(matches!(early, Outcome::Answer(ref r) if !is_accepted(r)));
    assert_eq!(pool.pending_count(), 2);

    let buyer_before = state.accounts[&buyer.address()].state.balance;
    let seller_before = state.accounts[&seller.address()].state.balance;
    let out = crate::orders::execute_commit_reveal_batch_auction(
        &mut pool,
        11,
        &asset,
        Hash32([0xAA; 32]),
        &[(cid1, bid, salt1), (cid2, ask, salt2)],
        &state,
        &ctx,
    );
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "commit-reveal batch auction failed: {resp:?}"
    );
    assert!(pool.is_empty());
    assert_eq!(state.asset_balances[&(buyer.address(), asset)], 50);
    assert_eq!(state.asset_balances[&(seller.address(), asset)], 950);
    assert_eq!(
        state.accounts[&buyer.address()].state.balance,
        buyer_before.checked_sub(Amount::from_bits(55_100)).unwrap()
    );
    assert_eq!(
        state.accounts[&seller.address()].state.balance,
        seller_before
            .checked_add(Amount::from_bits(55_000))
            .unwrap()
            .checked_sub(Amount::from_bits(100))
            .unwrap()
    );
}

// ============================================================================================== //
// 12. `[H-05]` Bitcoin SPV PoW Header-Chain HTLC Claim Verification                              //
// ============================================================================================== //

fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

fn mine_btc_header(
    prev_block_le: [u8; 32],
    merkle_root_le: [u8; 32],
    ntime: u32,
    nbits: u32,
) -> [u8; BTC_HEADER_BYTES] {
    let target_be = expand_btc_compact_target(nbits).expect("valid test nBits");
    let mut hdr = [0u8; BTC_HEADER_BYTES];
    hdr[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    hdr[4..36].copy_from_slice(&prev_block_le);
    hdr[36..68].copy_from_slice(&merkle_root_le);
    hdr[68..72].copy_from_slice(&ntime.to_le_bytes());
    hdr[72..76].copy_from_slice(&nbits.to_le_bytes());
    for nonce in 0u32.. {
        hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
        let mut h_be = sha256d(&hdr);
        h_be.reverse();
        if h_be <= target_be {
            return hdr;
        }
    }
    unreachable!("test nBits must be mineable")
}

#[test]
fn htlc_btc_spv_claim_verifies_real_pow_chain_and_rejects_forgery_and_64b_tx() {
    const TEST_NBITS_8Z: u32 = 0x2000_ffff;
    let now_unix = 1_800_005_000u64;
    let (chain, ctx) = dev_chain_and_ctx(now_unix);
    let mut state = LedgerState::new();
    let s_alice = [0xC1; 32];
    let s_bob = [0xC2; 32];
    let alice = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    register_account(&mut state, &alice, Amount::from_credits(50).unwrap());
    register_account(&mut state, &bob, Amount::from_credits(10).unwrap());

    let (preimage, hashlock) = generate_htlc_secret(&[0xC3; 32]);
    let amt = Amount::from_credits(4).unwrap();
    let fee = crate::test_fee(&ctx);
    let expiry = now_unix + 3_600;
    let (sender, sender_pk, escrow_id, sig) = sign_htlc_lock(
        &chain,
        &s_alice,
        &bob.address(),
        amt,
        fee,
        &hashlock,
        expiry,
        [0x55; 16],
    );
    let lock_req = NodeRpcRequest::LockHtlc {
        escrow_id,
        sender,
        sender_pubkey: sender_pk,
        recipient: bob.address(),
        amount: amt,
        hashlock,
        expiry_unix: expiry,
        fee,
        salt: [0x55; 16],
        signature_bytes: sig,
    };
    let out_lock = crate::execute(&chain, &lock_req, &state, &ctx).unwrap();
    let r = apply_outcome(&mut state, out_lock);
    assert!(is_accepted(&r));

    // Build a 3-tx Bitcoin block containing a valid 96-byte raw tx at index 1.
    let raw_tx = [0x42u8; 96];
    let tx0 = sha256d(b"btc-coinbase");
    let tx1 = sha256d(&raw_tx);
    let tx2 = sha256d(b"btc-tx2");
    let hash_pair = |l: &[u8; 32], r: &[u8; 32]| {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(l);
        buf[32..].copy_from_slice(r);
        sha256d(&buf)
    };
    let n01 = hash_pair(&tx0, &tx1);
    let n22 = hash_pair(&tx2, &tx2);
    let merkle_root = hash_pair(&n01, &n22);

    // Mine 6 real PoW headers at `TEST_NBITS_8Z`.
    let anchor = [0xAA; 32];
    let start_ntime = 1_800_000_000u32;
    let mut headers = Vec::with_capacity(6);
    let mut prev = anchor;
    for i in 0..6 {
        let mr = if i == 0 {
            merkle_root
        } else {
            sha256d(&(i as u64).to_le_bytes())
        };
        let hdr = mine_btc_header(prev, mr, start_ntime + (i as u32) * 600, TEST_NBITS_8Z);
        prev = btc_header_hash_le(&hdr);
        headers.push(hdr);
    }

    let witness = BtcSpvClaimWitness {
        expected_btc_txid_le: tx1,
        expected_min_confirmations: 6,
        tx_index: 1,
        merkle_branch: vec![tx0, n22],
        header_chain: headers,
    };

    // 1. Low-work headers fail mainnet 68-zero-bit check!
    let mainnet_rej = crate::htlc::claim_with_btc_spv_mainnet(
        &escrow_id,
        &preimage,
        &witness,
        Some(&anchor),
        Some(&raw_tx),
        &state,
        &ctx,
    );
    assert!(matches!(mainnet_rej, Outcome::Answer(ref r) if !is_accepted(r)));

    // 2. Ambiguous 64-byte raw BTC tx rejected!
    let bad_64b = [0x11u8; 64];
    let rej_64b = crate::htlc::claim_with_btc_spv_rules(
        &escrow_id,
        &preimage,
        &witness,
        8,
        None,
        Some(&anchor),
        Some(&bad_64b),
        &state,
        &ctx,
    );
    assert!(matches!(rej_64b, Outcome::Answer(ref r) if !is_accepted(r)));

    // 3. Block timestamp exceeding HTLC expiry rejected!
    let mut late_headers = Vec::with_capacity(6);
    let mut prev_late = anchor;
    for i in 0..6 {
        let mr = if i == 0 {
            merkle_root
        } else {
            sha256d(&(100 + i as u64).to_le_bytes())
        };
        let hdr = mine_btc_header(
            prev_late,
            mr,
            (expiry as u32) + 60 + (i as u32) * 600,
            TEST_NBITS_8Z,
        );
        prev_late = btc_header_hash_le(&hdr);
        late_headers.push(hdr);
    }
    let late_witness = BtcSpvClaimWitness {
        header_chain: late_headers,
        ..witness.clone()
    };
    let rej_late = crate::htlc::claim_with_btc_spv_rules(
        &escrow_id,
        &preimage,
        &late_witness,
        8,
        None,
        Some(&anchor),
        Some(&raw_tx),
        &state,
        &ctx,
    );
    assert!(matches!(rej_late, Outcome::Answer(ref r) if !is_accepted(r)));

    // 4. Valid mined PoW chain + 96-byte raw tx + preimage claims HTLC!
    let bob_before = state.accounts[&bob.address()].state.balance;
    let ok_out = crate::htlc::claim_with_btc_spv_rules(
        &escrow_id,
        &preimage,
        &witness,
        8,
        None,
        Some(&anchor),
        Some(&raw_tx),
        &state,
        &ctx,
    );
    let ok_resp = apply_outcome(&mut state, ok_out);
    assert!(
        is_accepted(&ok_resp),
        "valid BTC SPV claim failed: {ok_resp:?}"
    );
    assert!(
        state.htlcs.get(&escrow_id).is_none_or(|h| h.status == 1),
        "claimed HTLC must be pruned or marked status=1"
    );
    assert_eq!(
        state.accounts[&bob.address()].state.balance,
        bob_before.checked_add(amt).unwrap()
    );
}

// ============================================================================================== //
// 13. `[H-06]` & `[E-07]` DtnOfflineVoucher Signed Claim & Replay Rejection                      //
// ============================================================================================== //

#[test]
fn dtn_offline_voucher_signed_claim_and_replay_rejection() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let mut issuer = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xD1; 32]);
    let recipient = account_keypair(&[0xD2; 32]);
    register_account(&mut state, &issuer, Amount::from_credits(50).unwrap());
    register_account(&mut state, &recipient, Amount::from_credits(5).unwrap());

    let amt = Amount::from_credits(2).unwrap();
    let voucher = DtnOfflineVoucher::sign_for_own_address(
        &chain,
        &mut issuer,
        recipient.address(),
        amt,
        10,
        25,
        3,
        Hash32([0xD3; 32]),
    )
    .unwrap();

    assert!(matches!(
        crate::cheques::execute_dtn_offline_voucher(&chain, &voucher, 26, 1, &state, &ctx),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
    assert!(matches!(
        crate::cheques::execute_dtn_offline_voucher(&chain, &voucher, 15, 4, &state, &ctx),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
    let mut tampered = voucher.clone();
    tampered.amount = Amount::from_credits(3).unwrap();
    assert!(matches!(
        crate::cheques::execute_dtn_offline_voucher(&chain, &tampered, 15, 1, &state, &ctx),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    let recip_before = state.accounts[&recipient.address()].state.balance;
    let ok_out = crate::cheques::execute_dtn_offline_voucher(&chain, &voucher, 15, 2, &state, &ctx);
    let ok_resp = apply_outcome(&mut state, ok_out);
    assert!(
        is_accepted(&ok_resp),
        "DTN voucher claim failed: {ok_resp:?}"
    );
    assert_eq!(
        state.accounts[&recipient.address()].state.balance,
        recip_before.checked_add(amt).unwrap()
    );
    assert!(state.spent_nullifiers.contains(&voucher.replay_id()));

    assert!(matches!(
        crate::cheques::execute_dtn_offline_voucher(&chain, &voucher, 15, 2, &state, &ctx),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
}

// ============================================================================================== //
// 14. `[E-07]` CrossShardReceipt + AgentQuotaPolicy + Da2DMatrix / ExtensionDaCommitment         //
// ============================================================================================== //

#[test]
fn cross_shard_receipt_agent_quota_and_extension_da_2d_matrix() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let owner = account_keypair(&[0xF1; 32]);
    let vendor = account_keypair(&[0xF2; 32]);
    let attacker = account_keypair(&[0xF3; 32]);
    let mut agent = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xF4; 32]);
    let mut ext_owner = account_keypair(&[0xF5; 32]);

    let bal = Amount::from_credits(200).unwrap();
    register_account(&mut state, &owner, bal);
    register_account(&mut state, &vendor, bal);
    register_account(&mut state, &attacker, bal);
    register_account(&mut state, &ext_owner, bal);

    // --- (A) CrossShardReceipt Merkle Proof Settlement ---
    let receipts = vec![
        CrossShardReceipt {
            source_shard: 0,
            dest_shard: 2,
            source_epoch: 12,
            sequence: 0,
            sender: owner.address(),
            recipient: vendor.address(),
            asset_id: Hash32::ZERO,
            amount: Amount::from_credits(3).unwrap(),
            payload_hash: Hash32([0x01; 32]),
        },
        CrossShardReceipt {
            source_shard: 0,
            dest_shard: 2,
            source_epoch: 12,
            sequence: 1,
            sender: owner.address(),
            recipient: vendor.address(),
            asset_id: Hash32::ZERO,
            amount: Amount::from_credits(7).unwrap(),
            payload_hash: Hash32([0x02; 32]),
        },
        CrossShardReceipt {
            source_shard: 0,
            dest_shard: 3,
            source_epoch: 12,
            sequence: 2,
            sender: owner.address(),
            recipient: attacker.address(),
            asset_id: Hash32::ZERO,
            amount: Amount::from_credits(1).unwrap(),
            payload_hash: Hash32([0x03; 32]),
        },
    ];
    let root = compute_outbound_receipts_root(&receipts).unwrap();
    let proof1 = build_cross_shard_receipt_proof(&receipts, 1).unwrap();

    assert!(matches!(
        crate::consensus_dispatch::execute_cross_shard_receipt_claim(
            1, &receipts[1], &proof1, &root, &state
        ),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
    assert!(matches!(
        crate::consensus_dispatch::execute_cross_shard_receipt_claim(
            2, &receipts[1], &proof1, &Hash32([0xEE; 32]), &state
        ),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
    let v_before = state.accounts[&vendor.address()].state.balance;
    let out_claim = crate::consensus_dispatch::execute_cross_shard_receipt_claim(
        2,
        &receipts[1],
        &proof1,
        &root,
        &state,
    );
    let r_claim = apply_outcome(&mut state, out_claim);
    assert!(
        is_accepted(&r_claim),
        "CrossShardReceipt claim failed: {r_claim:?}"
    );
    assert_eq!(
        state.accounts[&vendor.address()].state.balance,
        v_before
            .checked_add(Amount::from_credits(7).unwrap())
            .unwrap()
    );
    assert!(
        state
            .spent_nullifiers
            .contains(&receipts[1].receipt_nullifier())
    );
    assert!(matches!(
        crate::consensus_dispatch::execute_cross_shard_receipt_claim(
            2,
            &receipts[1],
            &proof1,
            &root,
            &state
        ),
        Outcome::Answer(_)
    ));

    // --- (B) AgentQuotaPolicy with SLH-DSA-256s Agent Key ---
    let mut policy = AgentQuotaPolicy {
        agent_key: agent.public_key(),
        max_bits_per_epoch: 700_000,
        max_bits_per_tx: 400_000,
        allowed_recipients: vec![vendor.address()],
        revoked_by_owner: false,
    };
    let fee = crate::test_fee(&ctx);
    let sign_agent = |agent_kp: &mut Keypair, to: Address, amt: Amount, ep: u64, salt: [u8; 16]| {
        let d = crate::restricted_keys::agent_quota_spend_digest(
            &chain,
            &owner.address(),
            &to,
            amt,
            fee,
            ep,
            &salt,
        );
        sign_agile_envelope(agent_kp, d.as_bytes()).unwrap()
    };

    let sig1 = sign_agent(
        &mut agent,
        vendor.address(),
        Amount::from_bits(400_000),
        1,
        [1; 16],
    );
    let (out1, next_spent1) = crate::restricted_keys::execute_agent_quota_spend_tracked(
        &chain,
        &owner.address(),
        &policy,
        0,
        &vendor.address(),
        Amount::from_bits(400_000),
        fee,
        1,
        &[1; 16],
        &sig1,
        &state,
        &ctx,
    );
    assert_eq!(next_spent1, Some(400_000));
    assert!(is_accepted(&apply_outcome(&mut state, out1)));

    let sig_over = sign_agent(
        &mut agent,
        vendor.address(),
        Amount::from_bits(400_000),
        1,
        [2; 16],
    );
    let (out_over, spent_over) = crate::restricted_keys::execute_agent_quota_spend_tracked(
        &chain,
        &owner.address(),
        &policy,
        400_000,
        &vendor.address(),
        Amount::from_bits(400_000),
        fee,
        1,
        &[2; 16],
        &sig_over,
        &state,
        &ctx,
    );
    assert!(spent_over.is_none());
    assert!(matches!(out_over, Outcome::Answer(ref r) if !is_accepted(r)));

    let sig_bad_to = sign_agent(
        &mut agent,
        attacker.address(),
        Amount::from_bits(100_000),
        1,
        [3; 16],
    );
    let out_bad_to = crate::restricted_keys::execute_agent_quota_spend(
        &chain,
        &owner.address(),
        &policy,
        400_000,
        &attacker.address(),
        Amount::from_bits(100_000),
        fee,
        1,
        &[3; 16],
        &sig_bad_to,
        &state,
        &ctx,
    );
    assert!(matches!(out_bad_to, Outcome::Answer(ref r) if !is_accepted(r)));

    policy.revoke();
    let sig_rev = sign_agent(
        &mut agent,
        vendor.address(),
        Amount::from_bits(100_000),
        2,
        [4; 16],
    );
    let out_rev = crate::restricted_keys::execute_agent_quota_spend(
        &chain,
        &owner.address(),
        &policy,
        0,
        &vendor.address(),
        Amount::from_bits(100_000),
        fee,
        2,
        &[4; 16],
        &sig_rev,
        &state,
        &ctx,
    );
    assert!(matches!(out_rev, Outcome::Answer(ref r) if !is_accepted(r)));

    // --- (C) Da2DMatrix + ExtensionDaCommitment + OP_VERIFY_EXTENSION_BATCH ---
    let ext_id = Hash32([0xDA; 32]);
    let entry = ExtensionRegistryEntry {
        extension_id: ext_id,
        verifier_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        state_root: Hash32([0x01; 32]),
        batch_nonce: 0,
        owner: ext_owner.address(),
        bond: Amount::from_credits(10).unwrap(),
        paused: false,
    };
    let reg_d = crate::extension_rollup::register_extension_digest(&chain, &entry, fee);
    let reg_sig = sign_self_contained(&mut ext_owner, reg_d.as_bytes());
    let out_ext = crate::extension_rollup::register_extension(
        &chain,
        entry,
        &ext_owner.public_key(),
        &reg_sig,
        fee,
        &state,
        &ctx,
    );
    let r_ext = apply_outcome(&mut state, out_ext);
    assert!(is_accepted(&r_ext), "register_extension failed: {r_ext:?}");
    state.set_extension_locked_mem(
        ext_id,
        Hash32::ZERO,
        Amount::from_credits(20).unwrap(),
        true,
    );
    state.circulating_supply = state
        .circulating_supply
        .checked_add(Amount::from_credits(20).unwrap())
        .unwrap();

    let blob = b"credits-extension-rollup-batch-0001-da-payload-for-2d-cauchy-rs-sampling";
    let matrix = Da2DMatrix::encode(blob, 2, 32).expect("2D Cauchy RS encode");
    let da = ExtensionDaCommitment {
        blob_commitment: Hash32(matrix.commitment),
        shred_count: 16, // 4 * k * k = 16
    };
    let s0 = matrix.sample(0, 0).unwrap();
    let s1 = matrix.sample(3, 3).unwrap();

    let submission = ExtensionBatchSubmission {
        extension_id: ext_id,
        batch_nonce: 1,
        prev_state_root: Hash32([0x01; 32]),
        new_state_root: Hash32([0x02; 32]),
        withdrawals: vec![(
            vendor.address(),
            Hash32::ZERO,
            Amount::from_credits(5).unwrap(),
        )],
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        proof: vec![0xAA; 64],
    };

    // Tampered 2D DA cell sample rejected!
    let mut bad_sample = s1.clone();
    bad_sample.cell[0] ^= 0xFF;
    let out_bad_da = crate::extension_rollup::submit_extension_batch_with_da_and_verifier(
        &chain,
        &submission,
        &da,
        Some(2),
        &[s0.clone(), bad_sample],
        &state,
        &ctx,
        |_, _, _| true,
    );
    assert!(matches!(out_bad_da, Outcome::Answer(ref r) if !is_accepted(r)));

    // Wrong shred_count rejected!
    let bad_da = ExtensionDaCommitment {
        shred_count: 15,
        ..da
    };
    assert!(!crate::extension_rollup::verify_extension_da_samples(
        &bad_da,
        2,
        &[s0.clone(), s1.clone()]
    ));

    // ConsensusTx `OP_VERIFY_EXTENSION_BATCH` round-trip encoding & live dispatch check
    let encoded_ext =
        crate::extension_rollup::encode_extension_batch_payload(&submission, Some(&da)).unwrap();
    let (dec_sub, dec_da) =
        crate::extension_rollup::decode_extension_batch_payload(&encoded_ext).unwrap();
    assert_eq!(dec_sub, submission);
    assert_eq!(dec_da, Some(da));
    let ext_ctx_tx = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        chain_id_hash: consensus_chain_id_hash(&chain),
        shard_id: 0,
        opcode: opcodes::OP_VERIFY_EXTENSION_BATCH,
        expiry_epoch: EpochId(100),
        fee_cap: Amount::from_credits(1).unwrap(),
        access_list: None,
        builder_tip: None,
        paymaster_voucher: None,
        payload: encoded_ext,
        extensions: Vec::new(),
    };
    assert!(matches!(
        crate::consensus_dispatch::execute_consensus_tx(&chain, &ext_ctx_tx, &state, &ctx),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // Valid DA samples + verified batch settles withdrawal and decrements turnstile lock!
    let v_before_ext = state.accounts[&vendor.address()].state.balance;
    let out_ok_ext = crate::extension_rollup::submit_extension_batch_with_da_and_verifier(
        &chain,
        &submission,
        &da,
        Some(2),
        &[s0, s1],
        &state,
        &ctx,
        |suite, _, _| suite == PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
    );
    let ok_ext = apply_outcome(&mut state, out_ok_ext);
    assert!(
        is_accepted(&ok_ext),
        "submit_extension_batch_with_da failed: {ok_ext:?}"
    );
    assert_eq!(state.extensions[&ext_id].batch_nonce, 1);
    assert_eq!(state.extensions[&ext_id].state_root, Hash32([0x02; 32]));
    assert_eq!(
        state.extension_locked[&(ext_id, Hash32::ZERO)],
        Amount::from_credits(15).unwrap()
    );
    assert_eq!(
        state.accounts[&vendor.address()].state.balance,
        v_before_ext
            .checked_add(Amount::from_credits(5).unwrap())
            .unwrap()
    );
}
