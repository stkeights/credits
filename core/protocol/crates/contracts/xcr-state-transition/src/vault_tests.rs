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

//! The Safety Vault operations as pure functions: a deposit splits its fee by the supply rule
//! and marks a planning owner alive, a cancel puts a queued withdrawal back, and two vaults
//! paying one destination at the same seal credit it both amounts.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::account_keypair;
use xcr_contracts::vault::{
    sign_vault_owner, vault_deposit_digest, vault_emergency_cancel_digest,
    vault_queue_withdrawal_digest,
};
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::rpc_vault::{VaultCancelWire, VaultDepositWire, VaultQueueWire};

use crate::inheritance::execute_at_epoch;
use crate::vault::settle_matured;
use crate::{Ctx, Outcome, charge_split};

const NOW: u64 = 1_900_000_000;
const TIMELOCK_MS: u64 = 600_000;
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];
const CAROL: [u8; 32] = [0xC4; 32];

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_accounts(seeds: &[[u8; 32]], balance: Amount) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = account_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(balance, balance),
            },
            true,
        );
    }
    state
}

fn ctx(legacy_supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn run(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Outcome {
    let outcome = execute_at_epoch(chain, req, state, ctx, EpochId(10)).expect("a vault request");
    if let Outcome::Write(change) = &outcome {
        for record in change.records.clone() {
            state.apply_in_memory(record, true);
        }
    }
    outcome
}

fn deposit(chain: &ChainDomain, seed: &[u8; 32], amount: Amount, fee: Amount) -> NodeRpcRequest {
    let mut kp = account_keypair(seed);
    let owner = kp.address();
    let salt = [1; 16];
    let tx_id = vault_deposit_digest(chain, &owner, amount, TIMELOCK_MS, fee, &salt);
    NodeRpcRequest::VaultDeposit(VaultDepositWire {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        amount,
        timelock_ms: TIMELOCK_MS,
        fee,
        salt,
        sig: sign_vault_owner(&mut kp, &tx_id),
    })
}

fn queue(chain: &ChainDomain, seed: &[u8; 32], amount: Amount, fee: Amount) -> NodeRpcRequest {
    let mut kp = account_keypair(seed);
    let owner = kp.address();
    let destination = account_keypair(&CAROL).address();
    let salt = [2; 16];
    let tx_id = vault_queue_withdrawal_digest(chain, &owner, &destination, amount, fee, &salt);
    NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        destination,
        amount,
        fee,
        salt,
        sig: sign_vault_owner(&mut kp, &tx_id),
    })
}

#[test]
fn a_cancel_puts_a_queued_withdrawal_back_into_the_vault() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let ctx = ctx(5_000);
    let fee = ctx.min_fee;
    let mut state = with_accounts(&[ALICE, CAROL], xcr(10));
    let Outcome::Write(change) = run(
        &chain,
        &deposit(&chain, &ALICE, xcr(5), fee),
        &mut state,
        &ctx,
    ) else {
        panic!("a deposit writes");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    assert!(matches!(
        run(
            &chain,
            &queue(&chain, &ALICE, xcr(2), fee),
            &mut state,
            &ctx
        ),
        Outcome::Write(_)
    ));
    let alice = account_keypair(&ALICE).address();
    let id = state.vaults[&alice].pending[0].id;

    let mut kp = account_keypair(&ALICE);
    let salt = [3; 16];
    let tx_id = vault_emergency_cancel_digest(&chain, &alice, id, false, &salt);
    let cancel = NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
        tx_id,
        owner: alice,
        actor_pubkey: kp.public_key(),
        withdrawal_id: id,
        is_guardian_wots: false,
        salt,
        sig: sign_vault_owner(&mut kp, &tx_id),
    });
    let Outcome::Write(change) = run(&chain, &cancel, &mut state, &ctx) else {
        panic!("the owner's cancel writes");
    };
    assert!(change.fees.is_empty());
    assert!(state.vaults[&alice].pending.is_empty());
    assert_eq!(state.vaults[&alice].balance, xcr(5));
    let Some(Outcome::Answer(NodeRpcResponse::VaultInfo(info))) = execute_at_epoch(
        &chain,
        &NodeRpcRequest::GetVaultState { owner: alice },
        &state,
        &ctx,
        EpochId(10),
    ) else {
        panic!("the vault's state");
    };
    assert_eq!(info.balance, xcr(5));
}

#[test]
fn two_vaults_paying_one_destination_at_one_seal_credit_it_both() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let ctx = ctx(0);
    let fee = ctx.min_fee;
    let mut state = with_accounts(&[ALICE, BOB, CAROL], xcr(10));
    for (seed, amount) in [(ALICE, xcr(2)), (BOB, xcr(3))] {
        assert!(matches!(
            run(
                &chain,
                &deposit(&chain, &seed, xcr(5), fee),
                &mut state,
                &ctx
            ),
            Outcome::Write(_)
        ));
        assert!(matches!(
            run(&chain, &queue(&chain, &seed, amount, fee), &mut state, &ctx),
            Outcome::Write(_)
        ));
    }
    let now_ms = NOW * 1_000;
    assert_eq!(settle_matured(&state, now_ms + TIMELOCK_MS - 1).1, 0);
    let (records, released) = settle_matured(&state, now_ms + TIMELOCK_MS);
    assert_eq!((records.len(), released), (2, 2));
    for record in records {
        state.apply_in_memory(record, true);
    }
    let carol = account_keypair(&CAROL).address();
    assert_eq!(state.accounts[&carol].state.balance, xcr(15));
    assert!(settle_matured(&state, now_ms + TIMELOCK_MS).0.is_empty());
}

#[test]
fn short_timelock_without_guardian_enforces_daily_limit_and_fee_cap_state_05_and_wots_nullifier_state_13()
 {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let ctx = ctx(0);
    let fee = ctx.min_fee;
    let kp = account_keypair(&ALICE);
    let alice = kp.address();
    let mut state = LedgerState::new();
    // Account with 10 XCR balance but only 1 XCR daily_limit.
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: alice,
            public_key: kp.public_key(),
            state: AccountState::new(xcr(10), xcr(1)),
        },
        true,
    );
    let carol_kp = account_keypair(&CAROL);
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: carol_kp.address(),
            public_key: carol_kp.public_key(),
            state: AccountState::new(xcr(1), xcr(1)),
        },
        true,
    );

    // 1. Over-cap fee (> MAX_VAULT_OP_FEE_BITS) is rejected.
    let bad_fee = Amount::from_bits(crate::vault::MAX_VAULT_OP_FEE_BITS + 1);
    let over_fee_dep = deposit(&chain, &ALICE, Amount::from_bits(1_000), bad_fee);
    let Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) =
        run(&chain, &over_fee_dep, &mut state, &ctx)
    else {
        panic!("expected rejected receipt");
    };
    assert!(!accepted);

    // 2. Deposit of 5 XCR into short-timelock (10m) guardian-less vault exceeds 1 XCR daily_limit -> rejected!
    let short_dep = deposit(&chain, &ALICE, xcr(5), fee);
    let Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) =
        run(&chain, &short_dep, &mut state, &ctx)
    else {
        panic!("expected rejected receipt");
    };
    assert!(!accepted);

    // 3. Deposit of 5 XCR into >=24h timelock own vault IS exempt from daily_limit -> accepted!
    let mut kp_mut = account_keypair(&ALICE);
    let salt = [9; 16];
    let tl_24h = 86_400_000;
    let tx_id = vault_deposit_digest(&chain, &alice, xcr(5), tl_24h, fee, &salt);
    let long_dep = NodeRpcRequest::VaultDeposit(VaultDepositWire {
        tx_id,
        owner: alice,
        owner_pubkey: kp_mut.public_key(),
        amount: xcr(5),
        timelock_ms: tl_24h,
        fee,
        salt,
        sig: sign_vault_owner(&mut kp_mut, &tx_id),
    });
    assert!(matches!(
        run(&chain, &long_dep, &mut state, &ctx),
        Outcome::Write(_)
    ));

    // 4. STATE-13: WOTS+ guardian leaf index reuse is rejected via spent_nullifiers.
    let mut g_kp =
        xcr_crypto::Keypair::from_seed(xcr_crypto::SignatureScheme::WotsPlusMerkle, [0x77; 32]);
    let g_root = g_kp.public_key().merkle_root;
    state.apply_in_memory(
        WalRecord::UpsertGuardianKey {
            tx_id: xcr_primitives::Hash32([0x81; 32]),
            key: xcr_state::StoredGuardianKey {
                owner: alice,
                generation: 1,
                root: g_root,
                active_from_unix: 0,
                previous_root: xcr_primitives::Hash32::ZERO,
            },
        },
        true,
    );
    assert!(matches!(
        run(
            &chain,
            &queue(&chain, &ALICE, xcr(1), fee),
            &mut state,
            &ctx
        ),
        Outcome::Write(_)
    ));
    let wid1 = state.vaults[&alice].pending[0].id;
    let cancel_id_1 = vault_emergency_cancel_digest(&chain, &alice, wid1, true, &[11; 16]);
    let mut store_1 = xcr_crypto::EphemeralLeafStore::default();
    let sig_leaf_0 = g_kp
        .sign_one_time(cancel_id_1.as_bytes(), &mut store_1)
        .unwrap()
        .to_bytes();
    let cancel_1 = NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
        tx_id: cancel_id_1,
        owner: alice,
        actor_pubkey: g_kp.public_key(),
        withdrawal_id: wid1,
        is_guardian_wots: true,
        salt: [11; 16],
        sig: sig_leaf_0,
    });
    assert!(matches!(
        run(&chain, &cancel_1, &mut state, &ctx),
        Outcome::Write(_)
    ));
    let expected_null = crate::vault::wots_guardian_leaf_nullifier(&g_root, 0);
    assert!(state.spent_nullifiers.contains(&expected_null));

    // Re-instantiating the WOTS+ keypair from seed resets its local counter to leaf_index = 0;
    // on-chain spent_nullifiers MUST reject reusing leaf 0 on a second cancel!
    let mut g_kp_reused =
        xcr_crypto::Keypair::from_seed(xcr_crypto::SignatureScheme::WotsPlusMerkle, [0x77; 32]);
    let mut q2_kp = account_keypair(&ALICE);
    let q2_id =
        vault_queue_withdrawal_digest(&chain, &alice, &carol_kp.address(), xcr(1), fee, &[22; 16]);
    let q2 = NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
        tx_id: q2_id,
        owner: alice,
        owner_pubkey: q2_kp.public_key(),
        destination: carol_kp.address(),
        amount: xcr(1),
        fee,
        salt: [22; 16],
        sig: sign_vault_owner(&mut q2_kp, &q2_id),
    });
    assert!(matches!(
        run(&chain, &q2, &mut state, &ctx),
        Outcome::Write(_)
    ));
    let wid2 = state.vaults[&alice].pending[0].id;
    let cancel_id_2 = vault_emergency_cancel_digest(&chain, &alice, wid2, true, &[33; 16]);
    let mut store_2_fresh = xcr_crypto::EphemeralLeafStore::default();
    let reused_sig = g_kp_reused
        .sign_one_time(cancel_id_2.as_bytes(), &mut store_2_fresh)
        .unwrap()
        .to_bytes();
    let cancel_2 = NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
        tx_id: cancel_id_2,
        owner: alice,
        actor_pubkey: g_kp_reused.public_key(),
        withdrawal_id: wid2,
        is_guardian_wots: true,
        salt: [33; 16],
        sig: reused_sig,
    });
    let Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) =
        run(&chain, &cancel_2, &mut state, &ctx)
    else {
        panic!("reused WOTS+ leaf index must be rejected");
    };
    assert!(!accepted);
}

#[test]
fn first_time_guardian_with_short_timelock_cannot_bypass_daily_limit_c1() {
    use xcr_contracts::guardian_keys::sign_guardian_registration;
    use xcr_primitives::Hash32;
    use xcr_wire_protocol::rpc_guardian::GuardianRegistrationWire;

    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let ctx = ctx(0);
    let fee = ctx.min_fee;
    let kp = account_keypair(&ALICE);
    let alice = kp.address();
    let mut state = LedgerState::new();
    // Alice has 10 XCR balance but a strict 1 XCR daily_limit.
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: alice,
            public_key: kp.public_key(),
            state: AccountState::new(xcr(10), xcr(1)),
        },
        true,
    );

    // Register a first-time guardian key (active immediately at NOW).
    let reg = sign_guardian_registration(&chain, &ALICE, 1, Hash32([0x55; 32]), NOW);
    let reg_req = NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
        tx_id: reg.tx_id,
        owner: reg.owner,
        owner_pubkey: reg.owner_pubkey,
        generation: reg.generation,
        new_root: reg.new_root,
        active_from_unix: reg.active_from_unix,
        sig: reg.sig,
    });
    let Some(Outcome::Write(reg_change)) = crate::execute(&chain, &reg_req, &state, &ctx) else {
        panic!("first-time guardian registration must succeed");
    };
    for rec in reg_change.records {
        state.apply_in_memory(rec, true);
    }

    // Even with an active guardian registered, a 10-minute vault deposit of 5 XCR (> 1 XCR
    // daily_limit) MUST be rejected by both vault::deposit AND LedgerState::refuse_over_daily_limit!
    let short_dep = deposit(&chain, &ALICE, xcr(5), fee);
    let Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted, message, ..
    }) = run(&chain, &short_dep, &mut state, &ctx)
    else {
        panic!("expected rejected receipt");
    };
    assert!(
        !accepted,
        "short-timelock vault with guardian must not bypass daily_limit: {message}"
    );
    assert!(state.vaults.is_empty());

    // Direct WAL-level daily_limit guard also refuses an UpsertVaultState with <24h timelock
    // even when guardian_threshold == 1 and pq_guardian_root != 0.
    let crafted_rec = WalRecord::UpsertVaultState {
        tx_id: Some(Hash32([0x99; 32])),
        owner: alice,
        vault: xcr_primitives::VaultState::new(xcr(5), TIMELOCK_MS, 1, Hash32([0x55; 32])),
        account_updates: vec![(alice, xcr(5))],
        fee_burned: Amount::ZERO,
    };
    assert!(
        state.refuse_over_daily_limit(&crafted_rec).is_err(),
        "ledger daily_limit guard must not exempt <24h vaults with guardians"
    );
}

#[test]
fn settle_matured_keeps_withdrawal_pending_on_destination_overflow_c5() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let ctx = ctx(0);
    let fee = ctx.min_fee;
    let mut state = with_accounts(&[ALICE], xcr(10));
    let carol_kp = account_keypair(&CAROL);
    let carol = carol_kp.address();
    let near_max = Amount::from_bits(u128::MAX - 10);
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: carol,
            public_key: carol_kp.public_key(),
            state: AccountState::new(near_max, Amount::from_bits(u128::MAX)),
        },
        true,
    );
    assert!(matches!(
        run(
            &chain,
            &deposit(&chain, &ALICE, xcr(5), fee),
            &mut state,
            &ctx
        ),
        Outcome::Write(_)
    ));
    assert!(matches!(
        run(
            &chain,
            &queue(&chain, &ALICE, xcr(2), fee),
            &mut state,
            &ctx
        ),
        Outcome::Write(_)
    ));
    let now_ms = NOW * 1_000;
    let (records, released) = settle_matured(&state, now_ms + TIMELOCK_MS);
    assert!(records.is_empty());
    assert_eq!(released, 0);
    assert_eq!(state.accounts[&carol].state.balance, near_max);
    assert_eq!(
        state.vaults[&account_keypair(&ALICE).address()]
            .pending
            .len(),
        1
    );
}
