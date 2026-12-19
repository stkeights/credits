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

//! The shielded pool as pure functions: a deposit proven and signed for this network writes
//! one pool record and splits its fee by the supply rule, the same transaction again is
//! already recorded, one made for another run of the network is refused, and the reads
//! serve the new note and the tree's root.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId, Hash32};
use xcr_stark_circuits::pool::{NoteTree, SpendingKey, create_note, digest_bytes};
use xcr_stark_circuits::pool_tx::{Deposit, PoolTx, build_pool_tx};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcResponse;

use crate::pq_pool::{notes, nullifier_status, transact};
use crate::{Ctx, Outcome, charge_split};

fn deposit_tx(chain: &ChainDomain, account: &mut Keypair, amount: u64, fee: u64) -> PoolTx {
    let alice = SpendingKey::from_seed(&[0x92; 32]);
    let out = create_note(&alice.address(), amount - fee, b"", &[7; 32]).unwrap();
    let deposit = Deposit {
        from: account.address(),
        amount,
        public_key: account.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        chain,
        NoteTree::new().root(),
        &[],
        &[out],
        fee,
        Some(deposit),
        None,
        [7; 32],
    )
    .unwrap();
    let sig = account
        .sign_publishing_key_bundle(tx.tx_id(chain).as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    tx
}

#[test]
fn a_deposit_writes_one_pool_record_once_and_only_on_its_own_network() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let ctx = Ctx {
        legacy_supply_floor_bps: 5_000,
        ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
    };
    let fee = ctx.min_fee.bits() as u64;
    let mut account = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: account.address(),
            public_key: account.public_key(),
            state: AccountState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        },
        true,
    );
    let amount = 1_000 * fee;

    // Made for another run of the network: refused, nothing written.
    let other_run = ChainDomain::new(chain.chain_id, Hash32([0xee; 32]));
    let foreign = deposit_tx(&other_run, &mut account, amount, fee);
    let refused = transact(&chain, &foreign.to_bytes(), &state, &ctx).unwrap();
    assert!(matches!(
        refused.outcome,
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    let tx = deposit_tx(&chain, &mut account, amount, fee);
    let done = transact(&chain, &tx.to_bytes(), &state, &ctx).unwrap();
    assert!(done.estate.is_none());
    let Outcome::Write(change) = done.outcome else {
        panic!("a valid deposit writes");
    };
    assert_eq!(
        change.fees,
        vec![charge_split(5_000, Amount::from_bits(u128::from(fee)))]
    );
    assert!(matches!(
        &change.records[..],
        [WalRecord::UpsertPqPool { .. }]
    ));
    for record in change.records {
        state.apply_in_memory(record, true);
    }
    assert_eq!(
        state.pq_pool_balance,
        Amount::from_bits(u128::from(amount - fee))
    );

    // Again: already recorded, accepted, nothing written.
    let again = transact(&chain, &tx.to_bytes(), &state, &ctx).unwrap();
    assert!(matches!(
        again.outcome,
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted: true, .. })
    ));

    let mut tree = NoteTree::new();
    tree.append(tx.outputs[0].cm).unwrap();
    let Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes,
        root,
        notes,
        ..
    })) = notes(0, &state)
    else {
        panic!("a page of notes");
    };
    assert_eq!((total_notes, notes.len()), (1, 1));
    assert_eq!(root, digest_bytes(&tree.root()));
    assert!(matches!(
        nullifier_status(&[[3; 32]], &state),
        Outcome::Answer(NodeRpcResponse::PqNullifierStatus { spent }) if spent == vec![false]
    ));
}

#[test]
fn expand_legacy_sweep_with_estate_cascade_avoids_double_crediting_heirs() {
    use crate::pq_pool::{EstatePayout, expand_legacy_sweep_with_estate_cascade};
    use xcr_primitives::{Address, LegacyAllocation, LegacySplitPolicy};

    let heir = Address::from_bytes([0xaa; 32]);
    let deceased = Address::from_bytes([0xbb; 32]);
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: heir,
            public_key: Keypair::from_seed(SignatureScheme::Ed25519, [0xaa; 32]).public_key(),
            state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(100_000)),
        },
        true,
    );
    state.pq_pool_balance = Amount::from_bits(5_000);
    state.locked_contracts_total_bits = 5_000;

    let policy = LegacySplitPolicy {
        version: 1,
        owner: deceased,
        inactivity_epochs: 10,
        grace_epochs: 5,
        allocations: vec![LegacyAllocation {
            destination: heir,
            share_bps: 10_000,
            kem_alg: 1,
            ephemeral_pub: [0u8; 32],
            view_tag: 0,
            kem_ciphertext: Vec::new(),
            sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
        }],
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let estate = EstatePayout {
        tx_id: Hash32([0x77; 32]),
        deceased,
        policy,
        amount: Amount::from_bits(5_000),
    };
    let inline_records = vec![
        WalRecord::UpsertPqPool {
            tx_id: estate.tx_id,
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: vec![(heir, Amount::from_bits(6_000))],
            fee_burned: Amount::ZERO,
        },
        WalRecord::KeepStealthRemainder {
            one_time_address: Address::from_bytes([0xcc; 32]),
            amount: Amount::from_bits(5_000),
        },
    ];

    let expanded = expand_legacy_sweep_with_estate_cascade(inline_records, &estate, &state);
    for rec in expanded.records {
        state.apply_in_memory(rec, true);
    }
    // Heir is credited exactly once (1_000 + 5_000 = 6_000), never twice (11_000),
    // and inline KeepStealthRemainder was stripped.
    assert_eq!(
        state.accounts[&heir].state.balance,
        Amount::from_bits(6_000)
    );
    assert!(
        !state
            .stealth_utxos
            .contains_key(&Address::from_bytes([0xcc; 32]))
    );
}

#[test]
fn pq_pool_notes_supports_u64_start_index_beyond_u32_max() {
    let mut state = LedgerState::new();
    let beyond_u32: u64 = u64::from(u32::MAX) + 42;
    let Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes,
        start_index,
        notes: page,
        ..
    })) = notes(beyond_u32, &state)
    else {
        panic!("expected PqPoolNotes response");
    };
    assert_eq!(total_notes, 0u64);
    assert_eq!(start_index, 0u64);
    assert!(page.is_empty());

    // A start_index of 2^32 (which would wrap to 0 if truncated to u32) must clamp to total_notes
    // and return an empty page rather than wrapping around to index 0.
    state.pq_pool_notes.push(vec![0xAA; 64]);
    let wrap_u32: u64 = 1u64 << 32;
    let Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes,
        start_index,
        notes: page,
        ..
    })) = notes(wrap_u32, &state)
    else {
        panic!("expected PqPoolNotes response");
    };
    assert_eq!(total_notes, 1u64);
    assert_eq!(start_index, 1u64);
    assert!(page.is_empty());
}

#[test]
fn zero_clone_expand_legacy_sweep_matches_full_clone_with_active_claim_window() {
    use crate::estate_cascade::pay_estate_records;
    use crate::pq_pool::{
        EstatePayout, expand_legacy_sweep_with_estate_cascade, strip_inline_estate_credits,
    };
    use xcr_crypto::STEALTH_KEM_CT_BYTES;
    use xcr_primitives::{Address, LegacyAllocation, LegacySplitPolicy};
    use xcr_state::CascadingEstateEscrow;

    let deceased = Address::from_bytes([0xbb; 32]);
    let heir_direct = Address::from_bytes([0xaa; 32]);
    let heir_stealth = Address::from_bytes([0xcc; 32]);

    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: heir_direct,
            public_key: Keypair::from_seed(SignatureScheme::Ed25519, [0xaa; 32]).public_key(),
            state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(100_000)),
        },
        true,
    );
    state.pq_pool_balance = Amount::from_bits(10_000);
    state.locked_contracts_total_bits = 10_000;
    state.apply_in_memory(
        WalRecord::UpsertEstateEscrow {
            owner: deceased,
            escrow: CascadingEstateEscrow::new(5, 20, vec![6_000, 4_000]).unwrap(),
        },
        true,
    );

    let policy = LegacySplitPolicy {
        version: 1,
        owner: deceased,
        inactivity_epochs: 10,
        grace_epochs: 5,
        allocations: vec![
            LegacyAllocation {
                destination: heir_direct,
                share_bps: 6_000,
                kem_alg: 1,
                ephemeral_pub: [0u8; 32],
                view_tag: 0,
                kem_ciphertext: Vec::new(),
                sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
            },
            LegacyAllocation {
                destination: heir_stealth,
                share_bps: 4_000,
                kem_alg: 1,
                ephemeral_pub: [0x99; 32],
                view_tag: 9,
                kem_ciphertext: vec![0x88; STEALTH_KEM_CT_BYTES],
                sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
            },
        ],
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let estate = EstatePayout {
        tx_id: Hash32([0x77; 32]),
        deceased,
        policy: policy.clone(),
        amount: Amount::from_bits(10_000),
    };
    let inline_records = vec![
        WalRecord::UpsertPqPool {
            tx_id: estate.tx_id,
            nullifiers: vec![Hash32([0x55; 32])],
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: vec![(heir_direct, Amount::from_bits(7_000))],
            fee_burned: Amount::ZERO,
        },
        WalRecord::KeepStealthRemainder {
            one_time_address: heir_stealth,
            amount: Amount::from_bits(4_000),
        },
    ];

    let zero_clone =
        expand_legacy_sweep_with_estate_cascade(inline_records.clone(), &estate, &state);

    // Reference full-clone evaluation.
    let pool_records = strip_inline_estate_credits(inline_records);
    let mut ref_staged = state.clone();
    for rec in &pool_records {
        ref_staged.apply_in_memory(rec.clone(), false);
    }
    let mut ref_paid = pay_estate_records(
        estate.tx_id,
        estate.deceased,
        &policy,
        estate.amount,
        &ref_staged,
    );
    let mut ref_combined = Vec::with_capacity(pool_records.len() + ref_paid.records.len());
    ref_combined.extend(pool_records);
    ref_combined.append(&mut ref_paid.records);
    ref_paid.records = ref_combined;

    assert_eq!(zero_clone, ref_paid);

    let mut apply_zero = state.clone();
    for rec in zero_clone.records {
        apply_zero.apply_in_memory(rec, true);
    }
    let mut apply_ref = state;
    for rec in ref_paid.records {
        apply_ref.apply_in_memory(rec, true);
    }
    assert_eq!(
        apply_zero.state_merkle_root(),
        apply_ref.state_merkle_root()
    );
    assert_eq!(
        apply_zero.stealth_utxos.get(&heir_stealth),
        Some(&Amount::from_bits(4_000))
    );
}

#[test]
fn pq_pool_overlay_tracks_rolling_and_frozen_roots_identically_to_ledger() {
    use crate::pq_pool::PqPoolOverlay;
    use xcr_state::MAX_RECENT_PQ_POOL_ROOTS;

    let mut base = LedgerState::new();
    let hash = |v: u64| {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&v.to_le_bytes());
        Hash32(b)
    };
    // Fill rolling window almost to capacity in base.
    for i in 0..(MAX_RECENT_PQ_POOL_ROOTS as u64 - 2) {
        base.record_pq_pool_root(hash(i), false);
    }

    let mut ref_ledger = base.clone();
    let mut overlay = PqPoolOverlay::new(&base);

    // Promote root 0 to frozen and roll past MAX_RECENT_PQ_POOL_ROOTS via UpsertPqPool records.
    let recs = vec![
        WalRecord::UpsertPqPool {
            tx_id: hash(100_000),
            nullifiers: vec![hash(200_000)],
            notes: vec![vec![1, 2, 3]],
            roots: vec![hash(0), hash(50_000)],
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertPqPool {
            tx_id: hash(100_001),
            nullifiers: vec![hash(200_001)],
            notes: vec![vec![4, 5]],
            roots: vec![hash(50_001)],
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertPqPool {
            tx_id: hash(100_002),
            nullifiers: vec![hash(200_002)],
            notes: vec![vec![6]],
            roots: vec![hash(50_002)],
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertPqPool {
            tx_id: hash(100_003),
            nullifiers: vec![hash(200_003)],
            notes: vec![vec![7]],
            roots: vec![hash(50_003)],
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
    ];
    for rec in &recs {
        ref_ledger.apply_in_memory(rec.clone(), false);
        overlay.apply_record(rec);
    }

    assert_eq!(overlay.pq_pool_notes_len(), ref_ledger.pq_pool_notes.len());
    // Frozen root 0 survives; oldest non-frozen rolling roots evicted identically.
    for probe in [
        hash(0),
        hash(1),
        hash(2),
        hash(3),
        hash(50_000),
        hash(50_001),
        hash(50_002),
        hash(50_003),
    ] {
        assert_eq!(
            overlay.has_pq_pool_root(&probe),
            ref_ledger.pq_pool_roots.contains(&probe),
            "root mismatch for {probe:?}"
        );
    }
    assert!(overlay.has_pq_pool_root(&hash(0)));
    assert!(!overlay.has_pq_pool_root(&hash(1)));
    assert!(overlay.has_nullifier(&hash(200_003)));
}
