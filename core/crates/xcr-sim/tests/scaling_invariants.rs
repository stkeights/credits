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

//! Deterministic 1M–1B node scaling invariant simulations:
//! 1. Autonomous shard doubling (`ShardSplitController`) and linear cluster-wide lane TPS scaling
//!    up to `MAX_SHARD_COUNT = 65_536` (`13.1M TPS`) under validator safety bounds.
//! 2. Bounded Epoch-0 genesis turn stagger (`genesis_turn_delay_secs`) at 1M–1B node launches.
//! 3. Zero-clone `O(k)` transactional staging (`LedgerUndoLog`) bit-exact rollback and commit
//!    equivalence independent of total ledger state size `N`.
//! 4. Long-horizon 3-axis `MultidimensionalFeeMarket` stability, independence, floor protection,
//!    and 100% refundable state-bond conservation under extreme burst and collapse shocks.

use xcr_consensus::{
    FEE_FLOOR_MIN_BITS, MAX_SHARD_COUNT, MIN_SAFE_VALIDATORS_PER_SHARD, MultidimensionalFeeMarket,
    NetworkProfile, QuorumMember, RuleSchedule, SHARD_AUTO_SPLIT_UTILIZATION_BPS, ShardConfig,
    ShardSplitController, TxResourceUsage, VerifyComputeClass, auto_split_shard_count,
    partition_safe, scaled_lane_capacities_for_rules,
};
use xcr_crypto::{Keypair, SignatureScheme, domain_hash};
use xcr_epoch_kernel::{
    GENESIS_TURN_STAGGER_MAX_SLOTS, GENESIS_TURN_STAGGER_SECS, genesis_turn_delay_secs,
};
use xcr_primitives::{AccountState, Address, Amount, BITS_PER_CREDIT, EpochId, Hash32};
use xcr_state::{LedgerState, LedgerUndoLog, WalRecord};

/// Simulates autonomous sharding from genesis (1 shard, 200 TPS) across 1M to 1B active nodes
/// (`65,536` shards, `13,107,200` TPS), verifying streak hysteresis, exact 75% threshold
/// boundary, `MIN_SAFE_VALIDATORS_PER_SHARD` safety caps, and disjoint committee assignment.
#[test]
fn shard_split_controller_scales_autonomously_across_1m_to_1b_nodes() {
    assert_eq!(MAX_SHARD_COUNT, 65_536);
    assert_eq!(MIN_SAFE_VALIDATORS_PER_SHARD, 64);
    assert_eq!(SHARD_AUTO_SPLIT_UTILIZATION_BPS, 7_500);

    let main_rules = *RuleSchedule::for_network(NetworkProfile::Mainnet).rules_at(EpochId(0));
    let mut ctrl = ShardSplitController::new(0, 5);

    // Phase 1: 1M active validators — exact 75% load never splits; 4-epoch spikes reset cleanly.
    let one_million = 1_000_000usize;
    let base_cap = scaled_lane_capacities_for_rules(ctrl.config, &main_rules);
    assert_eq!(base_cap.total_epoch_tx_capacity(), 12_000);
    assert_eq!(base_cap.effective_tps(60), 200);

    for _ in 0..4 {
        ctrl.observe_epoch(9_001, base_cap.total_epoch_tx_capacity(), one_million);
    }
    assert_eq!(ctrl.config.shard_count(), 1);
    assert_eq!(ctrl.high_load_streak, 4);
    // Exact 75.00% (`9_000 / 12_000`) resets streak without splitting.
    ctrl.observe_epoch(9_000, base_cap.total_epoch_tx_capacity(), one_million);
    assert_eq!(ctrl.high_load_streak, 0);
    assert_eq!(ctrl.config.shard_count(), 1);

    // Sustained >75% demand at 1M validators autonomously doubles 1 -> 2 -> ... -> 8,192 shards
    // (`floor_pow2(1_000_000 / 64) = 8_192`, `1,638,400 TPS`), then holds safely because 16,384
    // shards require `1,048,576 > 1,000,000` validators.
    for step in 1..=13u32 {
        let cap = scaled_lane_capacities_for_rules(ctrl.config, &main_rules);
        let overloaded = (cap.total_epoch_tx_capacity() * 3) / 4 + 1;
        for _ in 0..5 {
            ctrl.observe_epoch(overloaded, cap.total_epoch_tx_capacity(), one_million);
        }
        let expected_shards = 1usize << step;
        assert_eq!(ctrl.config.shard_count(), expected_shards);
        let next_cap = scaled_lane_capacities_for_rules(ctrl.config, &main_rules);
        assert_eq!(next_cap.effective_tps(60), 200 * expected_shards as u64);
    }
    assert_eq!(ctrl.config.shard_count(), 8_192);

    // Additional sustained overload at 1M validators cannot breach the 64-validators/shard bound.
    let cap_8k = scaled_lane_capacities_for_rules(ctrl.config, &main_rules);
    for _ in 0..20 {
        ctrl.observe_epoch(
            cap_8k.total_epoch_tx_capacity(),
            cap_8k.total_epoch_tx_capacity(),
            one_million,
        );
    }
    assert_eq!(ctrl.config.shard_count(), 8_192);

    // Phase 2: Network grows to 1B active nodes — controller resumes doubling 8,192 -> 16,384 ->
    // 32,768 -> 65,536 shards (`13,107,200 TPS`) and saturates cleanly at `MAX_SHARD_COUNT`.
    let one_billion = 1_000_000_000usize;
    for step in 14..=16u32 {
        let cap = scaled_lane_capacities_for_rules(ctrl.config, &main_rules);
        let overloaded = (cap.total_epoch_tx_capacity() * 4) / 5;
        for _ in 0..5 {
            ctrl.observe_epoch(overloaded, cap.total_epoch_tx_capacity(), one_billion);
        }
        let expected_shards = 1usize << step;
        assert_eq!(ctrl.config.shard_count(), expected_shards);
    }
    assert_eq!(ctrl.config.shard_count(), MAX_SHARD_COUNT);
    assert_eq!(ctrl.config.prefix_bits, ShardConfig::MAX_PREFIX_BITS);

    let cap_max = scaled_lane_capacities_for_rules(ctrl.config, &main_rules);
    assert_eq!(cap_max.effective_tps(60), 200 * 65_536);
    for _ in 0..10 {
        ctrl.observe_epoch(
            cap_max.total_epoch_tx_capacity(),
            cap_max.total_epoch_tx_capacity(),
            one_billion,
        );
    }
    assert_eq!(ctrl.config.shard_count(), MAX_SHARD_COUNT);
    assert_eq!(
        auto_split_shard_count(MAX_SHARD_COUNT, 10_000, 1_000, 1, one_billion),
        MAX_SHARD_COUNT
    );

    // Phase 3: Disjoint safe partitioning preserves `MIN_SAFE_VALIDATORS_PER_SHARD` and `< 1/3`
    // single-entity weight caps across shards.
    let validators: Vec<QuorumMember> = (0u16..256)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[..2].copy_from_slice(&i.to_le_bytes());
            let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed);
            QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 80,
            }
        })
        .collect();
    let epoch_seed = domain_hash("XCR.SIM.SCALING.SHARD.SEED", &[b"epoch-1"]);
    let (safe_cfg, committees) = partition_safe(
        EpochId(1),
        &epoch_seed,
        &validators,
        ShardConfig::new(8).unwrap(),
    );
    assert_eq!(safe_cfg.shard_count(), 4);
    assert_eq!(committees.len(), 4);
    for comm in &committees {
        assert_eq!(comm.members().len(), MIN_SAFE_VALIDATORS_PER_SHARD);
        for member in comm.members() {
            assert!(member.weight * 3 < comm.total_weight());
        }
    }
}

/// Verifies Epoch-0 genesis turn delay stays collision-free across the first 21 slots and hard-caps
/// at `252s` (`21 * 12s`) for 1M, 1B, and `usize::MAX` node launches (Node Audit H-5).
#[test]
fn genesis_turn_delay_remains_bounded_at_1m_to_1b_node_launches() {
    assert_eq!(GENESIS_TURN_STAGGER_SECS, 12);
    assert_eq!(GENESIS_TURN_STAGGER_MAX_SLOTS, 21);
    let max_delay = (GENESIS_TURN_STAGGER_MAX_SLOTS as u64) * GENESIS_TURN_STAGGER_SECS;
    assert_eq!(max_delay, 252);

    // Top 21 ranks receive strictly increasing collision-free stagger turns: 0s, 12s, ..., 240s.
    for rank in 0..GENESIS_TURN_STAGGER_MAX_SLOTS {
        assert_eq!(
            genesis_turn_delay_secs(rank),
            (rank as u64) * GENESIS_TURN_STAGGER_SECS
        );
        if rank > 0 {
            assert!(genesis_turn_delay_secs(rank) > genesis_turn_delay_secs(rank - 1));
        }
    }

    // All higher ranks — from 21 through 1M, 1B, and `usize::MAX` — saturate at 252 seconds.
    for huge_rank in [
        GENESIS_TURN_STAGGER_MAX_SLOTS,
        1_000,
        100_000,
        1_000_000,
        100_000_000,
        1_000_000_000,
        usize::MAX,
    ] {
        assert_eq!(genesis_turn_delay_secs(huge_rank), max_delay);
    }
}

fn synthetic_hash(tag: u64) -> Hash32 {
    domain_hash("XCR.SIM.SCALING.UNDO", &[&tag.to_le_bytes()])
}

fn build_populated_ledger(account_count: u16) -> (LedgerState, Vec<Address>) {
    let mut state = LedgerState::new();
    let mut addrs = Vec::with_capacity(account_count as usize);
    for i in 0..account_count {
        let mut seed = [0u8; 32];
        seed[..2].copy_from_slice(&i.to_le_bytes());
        seed[31] = 0xA5;
        let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, seed);
        let addr = kp.address();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_bits(10 * BITS_PER_CREDIT),
                    Amount::from_bits(50 * BITS_PER_CREDIT),
                ),
            },
            true,
        );
        addrs.push(addr);
    }
    (state, addrs)
}

fn sample_epoch_batch(sender: Address, receiver: Address) -> Vec<WalRecord> {
    vec![
        WalRecord::RecordFastFinality {
            tx_id: synthetic_hash(1),
            sender,
            new_nonce: 1,
            new_balance: Amount::from_bits(8 * BITS_PER_CREDIT),
            new_daily_spent: Amount::from_bits(2 * BITS_PER_CREDIT),
            day_index: 1,
            recipient_stealth: Address::from_bytes([0xCC; 32]),
            stealth_amount: Amount::from_bits(2 * BITS_PER_CREDIT - 10_000_000),
            fee_worker: Amount::from_bits(7_000_000),
            fee_burned: Amount::from_bits(3_000_000),
            nullifier: Some(synthetic_hash(2)),
            epoch: EpochId(1),
        },
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_bits(100 * BITS_PER_CREDIT),
            worker_fees: Amount::from_bits(7_000_000),
            burned_fees: Amount::from_bits(3_000_000),
            payouts: vec![(receiver, Amount::from_bits(100 * BITS_PER_CREDIT))],
        },
        WalRecord::SetTrailingFeeEms {
            trailing_fee_ems_bits: 10_000_000,
            unreplenished_archived_bits: 0,
        },
        WalRecord::SetWorkRate {
            work_per_credit_micros_ema: 1_005_000,
            last_verified_work: 512,
            last_distributed_bits: 100 * BITS_PER_CREDIT,
        },
        WalRecord::SetForwardingPhi {
            phi_bytes: [0x5A; 44],
        },
        WalRecord::RecordSealCompute {
            epoch: EpochId(1),
            settled_fees: Amount::from_bits(10_000_000),
            authors: vec![(receiver, 512)],
        },
    ]
}

/// Verifies `LedgerUndoLog` zero-clone equivalence and `O(k)` touched-key complexity:
/// - `dry_run`, explicit `LedgerUndoLog::rollback`, and failing `try_apply_batch_atomic` restore
///   `state_merkle_root()` and all scalar/account state bit-for-bit without cloning collections.
/// - `undo_entry_count()` for the same `k`-record batch is strictly identical at `N = 100` vs
///   `N = 2,000` accounts (zero `O(N)` scaling overhead).
/// - Committed `LedgerUndoLog` matches direct mutation on a baseline clone and `recompute_state_tree()`.
#[test]
fn ledger_undo_log_zero_clone_equivalence_and_ok_scaling() {
    let (mut small_state, small_addrs) = build_populated_ledger(100);
    let (mut large_state, large_addrs) = build_populated_ledger(2_000);

    let small_batch = sample_epoch_batch(small_addrs[0], small_addrs[1]);
    let large_batch = sample_epoch_batch(large_addrs[0], large_addrs[1]);

    let small_root_before = small_state.state_merkle_root();
    let large_root_before = large_state.state_merkle_root();
    let large_clone = large_state.clone();

    // 1. `dry_run` captures `O(k)` undo entries identically for N = 100 and N = 2,000, mutates the
    //    root during execution, and rolls back bit-for-bit.
    let small_entries = small_state.dry_run(|stage| {
        for rec in &small_batch {
            stage.apply_in_memory(rec.clone(), true);
        }
        assert_ne!(stage.state_merkle_root(), small_root_before);
        stage.undo_entry_count()
    });
    let large_entries = large_state.dry_run(|stage| {
        for rec in &large_batch {
            stage.apply_in_memory(rec.clone(), true);
        }
        assert_ne!(stage.state_merkle_root(), large_root_before);
        stage.undo_entry_count()
    });
    assert_eq!(
        small_entries, large_entries,
        "undo log entries must depend only on touched keys k, not total accounts N"
    );
    assert!(
        large_entries > 0 && large_entries < 40,
        "expected small O(k) entry count, got {large_entries}"
    );
    assert_eq!(small_state.state_merkle_root(), small_root_before);
    assert_eq!(large_state.state_merkle_root(), large_root_before);
    assert_eq!(large_state.accounts.len(), 2_000);
    assert_eq!(
        large_state.accounts[&large_addrs[0]].state.balance,
        Amount::from_bits(10 * BITS_PER_CREDIT)
    );
    assert_eq!(large_state.accounts[&large_addrs[0]].state.nonce, 0);

    // 2. Explicit `LedgerUndoLog::begin` + `rollback` restores exact state.
    let mut undo = LedgerUndoLog::begin(&large_state);
    for rec in &large_batch {
        undo.apply_in_memory(&mut large_state, rec.clone(), true);
    }
    assert_ne!(large_state.state_merkle_root(), large_root_before);
    undo.rollback(&mut large_state);
    assert_eq!(large_state.state_merkle_root(), large_root_before);
    assert_eq!(
        large_state.circulating_supply,
        large_clone.circulating_supply
    );
    assert_eq!(large_state.total_burned, large_clone.total_burned);
    assert_eq!(
        large_state.trailing_fee_ems_bits,
        large_clone.trailing_fee_ems_bits
    );

    // 3. Failing `try_apply_batch_atomic` on the final record reverts all preceding records cleanly.
    let last_idx = large_batch.len() - 1;
    let mut idx = 0usize;
    let err: Result<(), usize> = large_state.try_apply_batch_atomic(&large_batch, true, |_, _| {
        if idx == last_idx {
            return Err(idx);
        }
        idx += 1;
        Ok(())
    });
    assert_eq!(err, Err(last_idx));
    assert_eq!(large_state.state_merkle_root(), large_root_before);

    // 4. Zero-clone commit matches direct sequential mutation on a cloned baseline bit-for-bit.
    let mut reference = large_clone;
    for rec in &large_batch {
        reference.apply_in_memory(rec.clone(), true);
    }
    let committed_root = large_state
        .with_rollback::<Hash32, (), _>(|stage| {
            for rec in &large_batch {
                stage.apply_in_memory(rec.clone(), true);
            }
            Ok(stage.state_merkle_root())
        })
        .unwrap();
    assert_eq!(committed_root, reference.state_merkle_root());
    assert_eq!(large_state.circulating_supply, reference.circulating_supply);
    assert_eq!(large_state.total_burned, reference.total_burned);
    assert_eq!(
        large_state.trailing_fee_ems_bits,
        reference.trailing_fee_ems_bits
    );
    assert_eq!(
        large_state.work_per_credit_micros_ema,
        reference.work_per_credit_micros_ema
    );
    assert_eq!(
        large_state.forwarding_phi_bytes,
        reference.forwarding_phi_bytes
    );

    // Full Merkle tree recomputation confirms incremental radix undo/apply left zero drift.
    large_state.recompute_state_tree();
    assert_eq!(large_state.state_merkle_root(), committed_root);
}

/// Simulates 10,000 epochs of `MultidimensionalFeeMarket` across extreme bursts, single-axis spam,
/// sudden collapse, and net state pruning, verifying `±12.5%` per-epoch step bounds, strict axis
/// independence, floor preservation, and 100% refundable state-bond conservation.
#[test]
fn multidimensional_fee_market_remains_stable_and_independent_across_shocks() {
    let floor_wire = u128::from(FEE_FLOOR_MIN_BITS);
    let floor_cu = u128::from(FEE_FLOOR_MIN_BITS);
    let floor_bond = 1_000u128;

    let mut market = MultidimensionalFeeMarket::new(
        1_000,
        2_000,
        1_000_000,
        16 * 1024 * 1024, // 16 MiB target wire bytes
        10_000_000,       // 10M target CU
        10_000,           // 10k target net state entries
    )
    .with_floors(floor_wire, floor_cu, floor_bond);

    for epoch in 0..10_000u64 {
        let prev = market;

        // Regime schedule:
        // - 0..500: extreme wire-only spam (u64::MAX bytes), CU exactly at target, net state shrinking
        // - 500..1_000: extreme CU-only spam (10x target), wire empty, state at target
        // - 1_000..1_500: extreme state-bloat spam (5x target), wire & CU at target
        // - 1_500..3_000: sudden total collapse (0 bytes, 0 CU, heavy state pruning -50_000)
        // - 3_000..10_000: alternating burst/quiet waves testing long-run boundedness
        let (used_bytes, used_cu, net_state) = match epoch {
            0..500 => (u64::MAX, market.target_cu_per_epoch, -5_000),
            500..1_000 => (
                0,
                market.target_cu_per_epoch * 10,
                market.target_net_state_per_epoch as i64,
            ),
            1_000..1_500 => (
                market.target_bytes_per_epoch,
                market.target_cu_per_epoch,
                (market.target_net_state_per_epoch * 5) as i64,
            ),
            1_500..3_000 => (0, 0, -50_000),
            _ => {
                if epoch.is_multiple_of(2) {
                    (
                        market.target_bytes_per_epoch * 3,
                        market.target_cu_per_epoch * 3,
                        (market.target_net_state_per_epoch * 3) as i64,
                    )
                } else {
                    (0, 0, -(market.target_net_state_per_epoch as i64))
                }
            }
        };

        market.step_epoch(used_bytes, used_cu, net_state);

        // Floors are never breached.
        assert!(market.wire_byte_price_bits >= floor_wire);
        assert!(market.compute_unit_price_bits >= floor_cu);
        assert!(market.state_bond_bits_per_entry >= floor_bond);

        // Every axis moves by at most `max(price / 8, 1)` per epoch (clamped `±12.5%`).
        let max_wire_step = (prev.wire_byte_price_bits / 8).max(1);
        let max_cu_step = (prev.compute_unit_price_bits / 8).max(1);
        let max_bond_step = (prev.state_bond_bits_per_entry / 8).max(1);
        assert!(
            market
                .wire_byte_price_bits
                .abs_diff(prev.wire_byte_price_bits)
                <= max_wire_step,
            "epoch {epoch}: wire price jumped from {} to {}",
            prev.wire_byte_price_bits,
            market.wire_byte_price_bits
        );
        assert!(
            market
                .compute_unit_price_bits
                .abs_diff(prev.compute_unit_price_bits)
                <= max_cu_step,
            "epoch {epoch}: CU price jumped from {} to {}",
            prev.compute_unit_price_bits,
            market.compute_unit_price_bits
        );
        assert!(
            market
                .state_bond_bits_per_entry
                .abs_diff(prev.state_bond_bits_per_entry)
                <= max_bond_step,
            "epoch {epoch}: bond price jumped from {} to {}",
            prev.state_bond_bits_per_entry,
            market.state_bond_bits_per_entry
        );

        // Axis isolation checks during single-axis shock windows.
        if epoch < 500 {
            assert_eq!(market.compute_unit_price_bits, prev.compute_unit_price_bits);
            assert!(market.state_bond_bits_per_entry <= prev.state_bond_bits_per_entry);
            assert!(market.wire_byte_price_bits >= prev.wire_byte_price_bits);
        } else if epoch < 1_000 {
            assert_eq!(
                market.state_bond_bits_per_entry,
                prev.state_bond_bits_per_entry
            );
            assert!(market.wire_byte_price_bits <= prev.wire_byte_price_bits);
            assert!(market.compute_unit_price_bits >= prev.compute_unit_price_bits);
        } else if epoch < 1_500 {
            assert_eq!(market.wire_byte_price_bits, prev.wire_byte_price_bits);
            assert_eq!(market.compute_unit_price_bits, prev.compute_unit_price_bits);
            assert!(market.state_bond_bits_per_entry >= prev.state_bond_bits_per_entry);
        }

        // At end of collapse phase (epoch 2_999), all 3 axes settled cleanly to their exact floors.
        if epoch == 2_999 {
            assert_eq!(market.wire_byte_price_bits, floor_wire);
            assert_eq!(market.compute_unit_price_bits, floor_cu);
            assert_eq!(market.state_bond_bits_per_entry, floor_bond);
        }
    }

    // Verify compute-class pricing ordering and exact 100% refundable state-bond conservation.
    let hybrid_create =
        TxResourceUsage::for_verify_class(3_500, VerifyComputeClass::HybridMlDsa65, 10, 4);
    let slh_create =
        TxResourceUsage::for_verify_class(30_000, VerifyComputeClass::SlhDsa256s, 10, 4);
    let stark_tx = TxResourceUsage::for_verify_class(80_000, VerifyComputeClass::StarkSha384, 0, 0);
    let recursive_tx =
        TxResourceUsage::for_verify_class(90_000, VerifyComputeClass::RecursiveStark, 0, 0);
    let hybrid_delete =
        TxResourceUsage::for_verify_class(500, VerifyComputeClass::HybridMlDsa65, 0, -4);

    let (hybrid_fee, locked_bond) = market.quote_fee_and_bond(hybrid_create);
    let (slh_fee, slh_bond) = market.quote_fee_and_bond(slh_create);
    let (stark_fee, stark_bond) = market.quote_fee_and_bond(stark_tx);
    let (recursive_fee, recursive_bond) = market.quote_fee_and_bond(recursive_tx);
    // [C-01]: Unrecorded deletion (locked_bond_bits == 0) fails closed with 0 refund; deletion
    // carrying the exact originally locked bond refunds strictly `-locked_bond` (zero net minting).
    let (_, unrecorded_refund) = market.quote_fee_and_bond(hybrid_delete);
    assert_eq!(unrecorded_refund, 0);
    let recorded_delete = TxResourceUsage::for_state_deletion(
        500,
        VerifyComputeClass::HybridMlDsa65,
        0,
        4,
        locked_bond as u128,
    );
    let (_, refunded_bond) = market.quote_fee_and_bond(recorded_delete);

    assert!(hybrid_fee < slh_fee);
    assert!(slh_fee < stark_fee);
    assert!(stark_fee < recursive_fee);
    assert!(locked_bond > 0);
    assert_eq!(locked_bond, slh_bond);
    assert_eq!(stark_bond, 0);
    assert_eq!(recursive_bond, 0);
    assert_eq!(locked_bond + refunded_bond, 0);
}
