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

//! Stateful reference-model differential ledger verification (`xcr-sim`).
//!
//! Runs 600 deterministic randomized operations against a real disk-backed [`PersistentLedger`]
//! driven through the §3.4 Sans-I/O drivers (`apply_certified_fast_pay_into_wal` and
//! `execute_contract_op_into_wal`) and compares every step against an independent, naive
//! in-memory reference model (`BTreeMap<Address, (u128, u64)>` + stealth UTXOs + held-payment
//! escrows + nullifiers/finalized sets + non-equivocation locks).
//!
//! Exercises:
//! - Certified `FastTransfer` payments (valid + invalid nonce / insufficient balance / replay),
//! - `FreeDailyTransfer` direct account-to-account contract ops (respecting 3/day cap + replays),
//! - `CreateHeldPayment` & `ClaimOrReclaimHeldPayment` escrows (claim, post-expiry reclaim,
//!   premature reclaim refusal, duplicate/invalid signature refusal),
//! - Speculative [`xcr_state::LedgerUndoLog`] rollbacks asserting bit-identical state-root
//!   restoration,
//! - Periodic WAL flush, `compact_checkpoint()`, and drop/reopen crash-recovery parity, and
//! - Periodic epoch seals (`RecordEpochSettlement` + `OpenSeal`) settling fees and advancing time.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use xcr_consensus::{NetworkProfile, RuleSchedule, tx_signing_digest};
use xcr_contracts::free_transfers::{FREE_TRANSFERS_PER_DAY, sign_free_transfer};
use xcr_contracts::held_payments::{sign_held_payment_claim, sign_held_payment_create};
use xcr_contracts::keys::account_keypair;
use xcr_crypto::{Keypair, PublicKey};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{
    AccountState, Address, Amount, BITS_PER_CREDIT, ChainDomain, EpochId, FeeSplit, Hash32,
    MIN_BASE_FEE_BITS, Transaction, TransactionKind,
};
use xcr_state::WalRecord;
use xcr_state_transition::Ctx;
use xcr_state_transition::tx_driver::{
    FastPayApplyError, apply_certified_fast_pay_into_wal, execute_contract_op_into_wal,
};
use xcr_wal_store::PersistentLedger;

/// Deterministic xorshift64* PRNG for reproducible stateful differential execution.
struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn bytes_16(&mut self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.next_u64().to_le_bytes());
        out[8..].copy_from_slice(&self.next_u64().to_le_bytes());
        out
    }

    fn bytes_32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        out
    }
}

struct Actor {
    seed: [u8; 32],
    kp: Keypair,
    address: Address,
    public_key: PublicKey,
}

#[derive(Clone, Debug)]
struct RefHeldEscrow {
    sender: Address,
    recipient: Address,
    amount_bits: u128,
    expiry_unix: u64,
    closed: bool,
}

/// Independent, minimal in-memory reference ledger model (`BTreeMap<Address, (u128, u64)>` +
/// stealth UTXOs + held escrows + nullifiers/finalized tx sets + non-equivocation locks).
struct ReferenceLedgerModel {
    /// `(balance_bits, nonce)` per account.
    accounts: BTreeMap<Address, (u128, u64)>,
    /// Epoch settlement miner/validator reward balances (`ledger.miner_balances`).
    miner_balances: BTreeMap<Address, u128>,
    /// Daily spending tracker `(day, spent_bits, daily_limit_bits)` per account.
    daily_spend: BTreeMap<Address, (u64, u128, u128)>,
    /// Used free-transfer slots per `(sender, utc_day)`.
    free_slots: BTreeMap<(Address, u64), u8>,
    /// Stealth UTXOs created by fast-path transfers.
    stealth_utxos: BTreeMap<Address, u128>,
    /// Held-payment escrows keyed by `claim_id`.
    held_escrows: BTreeMap<Hash32, RefHeldEscrow>,
    /// Finalized fast-pay tx IDs / consumed nullifiers.
    finalized_fast_txs: BTreeSet<Hash32>,
    /// Non-equivocation `(sender, nonce) -> tx_id` locks.
    fast_locks: BTreeMap<(Address, u64), Hash32>,
    /// Monetary supply accounting.
    total_minted_bits: u128,
    total_burned_bits: u128,
    unsettled_fee_bits: u128,
    epoch: u64,
    now_unix: u64,
}

impl ReferenceLedgerModel {
    fn new(now_unix: u64) -> Self {
        Self {
            accounts: BTreeMap::new(),
            miner_balances: BTreeMap::new(),
            daily_spend: BTreeMap::new(),
            free_slots: BTreeMap::new(),
            stealth_utxos: BTreeMap::new(),
            held_escrows: BTreeMap::new(),
            finalized_fast_txs: BTreeSet::new(),
            fast_locks: BTreeMap::new(),
            total_minted_bits: 0,
            total_burned_bits: 0,
            unsettled_fee_bits: 0,
            epoch: 0,
            now_unix,
        }
    }

    fn current_day(&self) -> u64 {
        self.now_unix / 86_400
    }

    fn circulating_supply_bits(&self) -> u128 {
        self.total_minted_bits - self.total_burned_bits
    }

    fn seed_account(&mut self, addr: Address, balance_bits: u128, daily_limit_bits: u128) {
        self.accounts.insert(addr, (balance_bits, 0));
        self.daily_spend.insert(addr, (0, 0, daily_limit_bits));
        self.total_minted_bits += balance_bits;
    }

    fn apply_fast_pay(
        &mut self,
        tx_id: Hash32,
        from: Address,
        to_stealth: Address,
        amount_bits: u128,
        fee_bits: u128,
        nonce: u64,
    ) -> bool {
        if amount_bits == 0 || self.finalized_fast_txs.contains(&tx_id) {
            return false;
        }
        let Some(&(bal, cur_nonce)) = self.accounts.get(&from) else {
            return false;
        };
        if nonce != cur_nonce {
            return false;
        }
        let Some(debit) = amount_bits.checked_add(fee_bits) else {
            return false;
        };
        if bal < debit {
            return false;
        }
        let day = self.current_day();
        let (tracked_day, spent_today, limit) = self.daily_spend[&from];
        let effective_spent = if tracked_day == day { spent_today } else { 0 };
        if effective_spent.saturating_add(debit) > limit {
            return false;
        }

        let split = FeeSplit::compute(Amount::from_bits(fee_bits));
        self.accounts.insert(from, (bal - debit, cur_nonce + 1));
        self.daily_spend
            .insert(from, (day, effective_spent + debit, limit));
        *self.stealth_utxos.entry(to_stealth).or_insert(0) += amount_bits;
        self.total_burned_bits += split.burned.bits();
        self.unsettled_fee_bits += split.worker_reward.bits() + split.endurance_deposit.bits();
        self.finalized_fast_txs.insert(tx_id);
        self.fast_locks.insert((from, nonce), tx_id);
        true
    }

    fn apply_free_transfer(
        &mut self,
        sender: Address,
        recipient: Address,
        amount_bits: u128,
        slot_index: u8,
    ) -> bool {
        let day = self.current_day();
        let used = *self.free_slots.get(&(sender, day)).unwrap_or(&0);
        if sender == recipient
            || amount_bits == 0
            || slot_index != used
            || slot_index >= FREE_TRANSFERS_PER_DAY
        {
            return false;
        }
        let Some(&(s_bal, s_nonce)) = self.accounts.get(&sender) else {
            return false;
        };
        let Some(&(r_bal, r_nonce)) = self.accounts.get(&recipient) else {
            return false;
        };
        if s_bal < amount_bits {
            return false;
        }
        self.accounts.insert(sender, (s_bal - amount_bits, s_nonce));
        self.accounts
            .insert(recipient, (r_bal + amount_bits, r_nonce));
        self.free_slots.insert((sender, day), used + 1);
        true
    }

    fn apply_create_held_escrow(
        &mut self,
        claim_id: Hash32,
        sender: Address,
        recipient: Address,
        amount_bits: u128,
        fee_bits: u128,
        expiry_unix: u64,
    ) -> bool {
        if amount_bits == 0 || self.held_escrows.contains_key(&claim_id) {
            return false;
        }
        let Some(&(s_bal, s_nonce)) = self.accounts.get(&sender) else {
            return false;
        };
        let Some(debit) = amount_bits.checked_add(fee_bits) else {
            return false;
        };
        if s_bal < debit {
            return false;
        }
        let split = FeeSplit::compute(Amount::from_bits(fee_bits));
        self.accounts.insert(sender, (s_bal - debit, s_nonce));
        self.held_escrows.insert(
            claim_id,
            RefHeldEscrow {
                sender,
                recipient,
                amount_bits,
                expiry_unix,
                closed: false,
            },
        );
        self.total_burned_bits += split.burned.bits();
        self.unsettled_fee_bits += split.worker_reward.bits() + split.endurance_deposit.bits();
        true
    }

    fn apply_claim_or_reclaim_escrow(&mut self, claim_id: Hash32, actor: Address) -> bool {
        let Some(escrow) = self.held_escrows.get_mut(&claim_id) else {
            return false;
        };
        if escrow.closed {
            return false;
        }
        let can_claim = actor == escrow.recipient;
        let can_reclaim = actor == escrow.sender && self.now_unix >= escrow.expiry_unix;
        if !can_claim && !can_reclaim {
            return false;
        }
        let payout = escrow.amount_bits;
        escrow.closed = true;
        let (bal, nonce) = self.accounts.get(&actor).copied().unwrap_or((0, 0));
        self.accounts.insert(actor, (bal + payout, nonce));
        true
    }

    fn apply_epoch_seal(&mut self, miner: Address, minted_emission_bits: u128, next_unix: u64) {
        self.epoch += 1;
        self.now_unix = next_unix;
        let payout = minted_emission_bits + self.unsettled_fee_bits;
        self.total_minted_bits += minted_emission_bits;
        self.unsettled_fee_bits = 0;
        *self.miner_balances.entry(miner).or_insert(0) += payout;
    }

    fn assert_parity_with(
        &self,
        ledger: &PersistentLedger,
        locks: &BTreeMap<(Address, u64), Hash32>,
        step: usize,
        op_label: &str,
    ) {
        // 1. Account balance & nonce parity for every modeled account.
        assert_eq!(
            ledger.accounts.len(),
            self.accounts.len(),
            "step {step} ({op_label}): account count mismatch"
        );
        let mut sum_accounts = 0u128;
        for (addr, &(ref_bal, ref_nonce)) in &self.accounts {
            let stored = ledger.accounts.get(addr).unwrap_or_else(|| {
                panic!("step {step} ({op_label}): missing account {addr} in PersistentLedger")
            });
            assert_eq!(
                stored.state.balance.bits(),
                ref_bal,
                "step {step} ({op_label}): balance mismatch for {addr}"
            );
            assert_eq!(
                stored.state.nonce, ref_nonce,
                "step {step} ({op_label}): nonce mismatch for {addr}"
            );
            sum_accounts += ref_bal;
        }

        // 1b. Epoch settlement miner reward balance parity.
        assert_eq!(
            ledger.miner_balances.len(),
            self.miner_balances.len(),
            "step {step} ({op_label}): miner_balances count mismatch"
        );
        let mut sum_miner_balances = 0u128;
        for (miner, &ref_bal) in &self.miner_balances {
            let got = ledger.miner_balances.get(miner).map_or(0, |a| a.bits());
            assert_eq!(
                got, ref_bal,
                "step {step} ({op_label}): miner_balance mismatch for {miner}"
            );
            sum_miner_balances += ref_bal;
        }

        // 2. Stealth UTXO parity.
        assert_eq!(
            ledger.stealth_utxos.len(),
            self.stealth_utxos.len(),
            "step {step} ({op_label}): stealth UTXO count mismatch"
        );
        let mut sum_stealth = 0u128;
        for (ota, &ref_amt) in &self.stealth_utxos {
            let got = ledger.stealth_utxos.get(ota).map_or(0, |u| u.bits());
            assert_eq!(
                got, ref_amt,
                "step {step} ({op_label}): stealth UTXO amount mismatch for {ota}"
            );
            sum_stealth += ref_amt;
        }

        // 3. Held-payment escrow parity (closed escrows are pruned from hot RAM by protocol).
        let mut sum_held_open = 0u128;
        let mut open_count = 0usize;
        for (cid, ref_esc) in &self.held_escrows {
            if ref_esc.closed {
                assert!(
                    !ledger.held_payments.contains_key(cid),
                    "step {step} ({op_label}): closed held escrow {cid} must be pruned from PersistentLedger"
                );
            } else {
                let got = ledger.held_payments.get(cid).unwrap_or_else(|| {
                    panic!("step {step} ({op_label}): missing open held escrow {cid} in PersistentLedger")
                });
                assert!(
                    !got.closed,
                    "step {step} ({op_label}): open escrow {cid} unexpectedly marked closed"
                );
                assert_eq!(
                    got.amount.bits(),
                    ref_esc.amount_bits,
                    "step {step} ({op_label}): escrow amount mismatch for {cid}"
                );
                sum_held_open += ref_esc.amount_bits;
                open_count += 1;
            }
        }
        assert_eq!(
            ledger.held_payments.len(),
            open_count,
            "step {step} ({op_label}): open held_payments count mismatch"
        );

        // 4. Finalized tx / non-equivocation lock parity.
        for tx_id in &self.finalized_fast_txs {
            assert!(
                ledger.is_tx_finalized(tx_id),
                "step {step} ({op_label}): missing finalized fast tx {tx_id}"
            );
        }
        assert_eq!(
            locks, &self.fast_locks,
            "step {step} ({op_label}): fast-pay lock table diverged"
        );

        // 5. Exact bit-for-bit supply conservation parity.
        assert_eq!(
            ledger.circulating_supply.bits(),
            self.circulating_supply_bits(),
            "step {step} ({op_label}): circulating_supply mismatch"
        );
        assert_eq!(
            ledger.total_burned.bits(),
            self.total_burned_bits,
            "step {step} ({op_label}): total_burned mismatch"
        );
        let accounted_circulating = sum_accounts
            + sum_miner_balances
            + sum_stealth
            + sum_held_open
            + self.unsettled_fee_bits;
        assert_eq!(
            accounted_circulating,
            self.circulating_supply_bits(),
            "step {step} ({op_label}): supply conservation violated (sum={accounted_circulating}, circ={})",
            self.circulating_supply_bits()
        );
        assert_eq!(
            ledger.circulating_supply.bits() + ledger.total_burned.bits(),
            self.total_minted_bits,
            "step {step} ({op_label}): minted == circulating + burned violated"
        );

        // 6. Incremental Merkle root matches full scratch recomputation.
        let live_root = ledger.state_merkle_root();
        let mut cloned_state = (**ledger).clone();
        cloned_state.recompute_state_tree();
        assert_eq!(
            live_root,
            cloned_state.state_merkle_root(),
            "step {step} ({op_label}): incremental state_merkle_root diverged from full recomputation"
        );
    }
}

fn make_fast_transfer(
    chain: &ChainDomain,
    sender: &mut Actor,
    to_stealth: Address,
    amount_bits: u128,
    fee_bits: u128,
    nonce: u64,
) -> Transaction {
    let kind = TransactionKind::FastTransfer {
        from: sender.address,
        to_stealth,
        stealth_view_tag: to_stealth.as_bytes()[0],
        amount: Amount::from_bits(amount_bits),
        fee: Amount::from_bits(fee_bits),
        nonce,
        commitment: Hash32::from_bytes(xcr_crypto::sha3_256(&nonce.to_le_bytes())),
        innocence_nullifier: None,
    };
    let tx_id = tx_signing_digest(chain, &kind);
    let sig = sender
        .kp
        .sign_publishing_key_bundle(tx_id.as_bytes())
        .expect("hybrid account signs")
        .to_bytes();
    Transaction::new(tx_id, kind, sig)
}

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr_sim_ref_model_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn stateful_reference_model_matches_persistent_ledger_across_600_randomized_steps() {
    const STEPS: usize = 600;
    const ACTOR_COUNT: usize = 6;
    const INITIAL_BAL_XCR: u128 = 10_000;
    const DAILY_LIMIT_XCR: u128 = 500_000;
    // Generous contract fee cleanly above hybrid-signature weight fee on LocalDevnet.
    const CONTRACT_FEE_BITS: u128 = MIN_BASE_FEE_BITS * 64;

    let dir = scratch_dir("600steps");
    let wal_path = dir.join("credit.wal");
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let rules = *schedule.rules_at(EpochId(0));

    let mut rng = DetRng::new(0x5843_525F_5245_464D);
    let mut actors: Vec<Actor> = (0..ACTOR_COUNT)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0] = (i as u8) + 0x11;
            seed[31] = 0xA5;
            let kp = account_keypair(&seed);
            let address = kp.address();
            let public_key = kp.public_key();
            Actor {
                seed,
                kp,
                address,
                public_key,
            }
        })
        .collect();

    let start_unix = 1_800_000_000u64;
    let mut model = ReferenceLedgerModel::new(start_unix);
    let mut ledger = PersistentLedger::open(&wal_path).expect("open WAL");
    let mut fast_locks: BTreeMap<(Address, u64), Hash32> = BTreeMap::new();

    // Seed genesis supply and accounts into both `PersistentLedger` and `ReferenceLedgerModel`.
    let initial_bal = Amount::from_credits(INITIAL_BAL_XCR).unwrap();
    let daily_limit = Amount::from_credits(DAILY_LIMIT_XCR).unwrap();
    let total_initial = Amount::from_bits(initial_bal.bits() * ACTOR_COUNT as u128);
    let mut init_records = Vec::with_capacity(ACTOR_COUNT + 2);
    init_records.push(WalRecord::RecordEpochSettlement {
        epoch: EpochId(0),
        minted_emission: total_initial,
        worker_fees: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: Vec::new(),
    });
    for a in &actors {
        init_records.push(WalRecord::UpsertAccount {
            address: a.address,
            public_key: a.public_key,
            state: AccountState::new(initial_bal, daily_limit),
        });
        model.seed_account(a.address, initial_bal.bits(), daily_limit.bits());
    }
    init_records.push(WalRecord::OpenSeal {
        epoch: EpochId(0),
        time_unix: start_unix,
    });
    ledger
        .append_batch(init_records)
        .expect("seed genesis batch");
    model.assert_parity_with(&ledger, &fast_locks, 0, "genesis");

    let mut last_fast_tx: Option<Transaction> = None;
    let mut open_escrows: Vec<(Hash32, usize, usize, u64)> = Vec::new();
    let mut closed_escrows: Vec<(Hash32, usize)> = Vec::new();

    let mut counts_fast_ok = 0usize;
    let mut counts_fast_rejected = 0usize;
    let mut counts_free_ok = 0usize;
    let mut counts_escrow_create = 0usize;
    let mut counts_escrow_settle = 0usize;
    let mut counts_invalid_contract = 0usize;
    let mut counts_undo_rollbacks = 0usize;
    let mut counts_wal_reopens = 0usize;
    let mut counts_epoch_seals = 0usize;

    for step in 1..=STEPS {
        let roll = rng.range(100);
        let op_label: &str;

        if roll < 30 {
            // 1. Valid FastPay transfer via `apply_certified_fast_pay_into_wal` (buffered sink).
            op_label = "fast_pay_valid";
            let idx = rng.range(ACTOR_COUNT);
            let sender_addr = actors[idx].address;
            let (bal, nonce) = model.accounts[&sender_addr];
            let fee_bits = MIN_BASE_FEE_BITS + (rng.next_u64() as u128 % MIN_BASE_FEE_BITS);
            let amount_bits = 1_000 + (rng.next_u64() as u128 % (5 * BITS_PER_CREDIT));
            if bal >= amount_bits + fee_bits {
                let ota = Address::from_bytes(rng.bytes_32());
                let tx =
                    make_fast_transfer(&chain, &mut actors[idx], ota, amount_bits, fee_bits, nonce);
                let day = model.current_day();
                let epoch = EpochId(model.epoch);
                let applied = ledger
                    .with_engine_and_buffered_sink(|engine, sink| {
                        apply_certified_fast_pay_into_wal(
                            engine,
                            sink,
                            &tx,
                            epoch,
                            day,
                            0,
                            &mut fast_locks,
                        )
                    })
                    .expect("valid fast pay must succeed");
                assert!(model.apply_fast_pay(
                    tx.id,
                    sender_addr,
                    ota,
                    amount_bits,
                    fee_bits,
                    nonce
                ));
                assert_eq!(applied.new_state_root, ledger.state_merkle_root());
                last_fast_tx = Some(tx);
                counts_fast_ok += 1;
            }
        } else if roll < 42 {
            // 2. Invalid / replay FastPay (duplicate tx_id, wrong nonce, or over-balance).
            op_label = "fast_pay_invalid_or_replay";
            let root_before = ledger.state_merkle_root();
            let bad_tx = if rng.range(2) == 0 && last_fast_tx.is_some() {
                last_fast_tx.clone().unwrap()
            } else {
                let idx = rng.range(ACTOR_COUNT);
                let sender_addr = actors[idx].address;
                let (bal, nonce) = model.accounts[&sender_addr];
                let ota = Address::from_bytes(rng.bytes_32());
                if rng.range(2) == 0 {
                    // Wrong nonce (+5).
                    make_fast_transfer(
                        &chain,
                        &mut actors[idx],
                        ota,
                        10_000,
                        MIN_BASE_FEE_BITS,
                        nonce + 5,
                    )
                } else {
                    // Insufficient balance (bal + 1 XCR).
                    make_fast_transfer(
                        &chain,
                        &mut actors[idx],
                        ota,
                        bal + BITS_PER_CREDIT,
                        MIN_BASE_FEE_BITS,
                        nonce,
                    )
                }
            };
            let day = model.current_day();
            let epoch = EpochId(model.epoch);
            let res = ledger.with_engine_and_buffered_sink(|engine, sink| {
                apply_certified_fast_pay_into_wal(
                    engine,
                    sink,
                    &bad_tx,
                    epoch,
                    day,
                    0,
                    &mut fast_locks,
                )
            });
            assert!(
                matches!(res, Err(FastPayApplyError::NotApplicable)),
                "step {step}: invalid/replay fast pay must be rejected"
            );
            assert_eq!(ledger.state_merkle_root(), root_before);
            counts_fast_rejected += 1;
        } else if roll < 54 {
            // 3. ContractOp `FreeDailyTransfer` (direct account-to-account transfer).
            op_label = "contract_free_transfer";
            let s_idx = rng.range(ACTOR_COUNT);
            let r_idx = (s_idx + 1 + rng.range(ACTOR_COUNT - 1)) % ACTOR_COUNT;
            let day = model.current_day();
            let slot_index = *model
                .free_slots
                .get(&(actors[s_idx].address, day))
                .unwrap_or(&0);
            let amount_bits = 5_000 + (rng.next_u64() as u128 % BITS_PER_CREDIT);
            if slot_index < FREE_TRANSFERS_PER_DAY
                && model.accounts[&actors[s_idx].address].0 >= amount_bits
            {
                let (sender, sender_pubkey, tx_id, signature_bytes) = sign_free_transfer(
                    &chain,
                    &actors[s_idx].seed,
                    &actors[r_idx].address,
                    day,
                    slot_index,
                    Amount::from_bits(amount_bits),
                )
                .expect("sign free transfer");
                let req = NodeRpcRequest::FreeDailyTransfer {
                    tx_id,
                    sender,
                    sender_pubkey,
                    recipient: actors[r_idx].address,
                    utc_day: day,
                    slot_index,
                    amount: Amount::from_bits(amount_bits),
                    signature_bytes,
                };
                let ctx = Ctx::new(&rules, model.now_unix);
                let exec = ledger
                    .with_engine_and_sink(|engine, sink| {
                        execute_contract_op_into_wal(engine, sink, &chain, &req, &ctx, true)
                    })
                    .expect("execute free transfer");
                assert!(
                    exec.mutated,
                    "step {step}: free transfer refused: {:?}",
                    exec.response
                );
                assert!(matches!(
                    exec.response,
                    NodeRpcResponse::ContractReceipt { accepted: true, .. }
                ));
                assert!(model.apply_free_transfer(
                    actors[s_idx].address,
                    actors[r_idx].address,
                    amount_bits,
                    slot_index
                ));
                counts_free_ok += 1;
            }
        } else if roll < 68 {
            // 4. ContractOp `CreateHeldPayment` escrow.
            op_label = "contract_escrow_create";
            let s_idx = rng.range(ACTOR_COUNT);
            let r_idx = (s_idx + 1 + rng.range(ACTOR_COUNT - 1)) % ACTOR_COUNT;
            let amount_bits = 100_000 + (rng.next_u64() as u128 % (2 * BITS_PER_CREDIT));
            let expiry_unix = model.now_unix + 120 + (rng.next_u64() % 240);
            let salt = rng.bytes_16();
            if model.accounts[&actors[s_idx].address].0 >= amount_bits + CONTRACT_FEE_BITS {
                let (sender, sender_pubkey, claim_id, signature_bytes) = sign_held_payment_create(
                    &chain,
                    &actors[s_idx].seed,
                    &actors[r_idx].address,
                    Amount::from_bits(amount_bits),
                    expiry_unix,
                    Amount::from_bits(CONTRACT_FEE_BITS),
                    salt,
                )
                .expect("sign held create");
                let req = NodeRpcRequest::CreateHeldPayment {
                    claim_id,
                    sender,
                    sender_pubkey,
                    recipient: actors[r_idx].address,
                    amount: Amount::from_bits(amount_bits),
                    expiry_unix,
                    fee: Amount::from_bits(CONTRACT_FEE_BITS),
                    salt,
                    signature_bytes,
                };
                let ctx = Ctx::new(&rules, model.now_unix);
                let exec = ledger
                    .with_engine_and_sink(|engine, sink| {
                        execute_contract_op_into_wal(engine, sink, &chain, &req, &ctx, true)
                    })
                    .expect("execute held create");
                assert!(
                    exec.mutated,
                    "step {step}: held payment refused: {:?}",
                    exec.response
                );
                assert!(matches!(
                    exec.response,
                    NodeRpcResponse::ContractReceipt { accepted: true, .. }
                ));
                assert!(model.apply_create_held_escrow(
                    claim_id,
                    sender,
                    actors[r_idx].address,
                    amount_bits,
                    CONTRACT_FEE_BITS,
                    expiry_unix
                ));
                open_escrows.push((claim_id, s_idx, r_idx, expiry_unix));
                counts_escrow_create += 1;
            }
        } else if roll < 80 && !open_escrows.is_empty() {
            // 5. ContractOp `ClaimOrReclaimHeldPayment` (recipient claim or post-expiry sender reclaim).
            op_label = "contract_escrow_settle";
            let pick_i = rng.range(open_escrows.len());
            let (claim_id, s_idx, r_idx, expiry_unix) = open_escrows[pick_i];
            let try_reclaim = rng.range(3) == 0;
            let actor_idx = if try_reclaim { s_idx } else { r_idx };
            let (actor, actor_pubkey, _digest, signature_bytes) =
                sign_held_payment_claim(&chain, &actors[actor_idx].seed, &claim_id);
            let req = NodeRpcRequest::ClaimOrReclaimHeldPayment {
                claim_id,
                actor,
                actor_pubkey,
                signature_bytes,
            };
            let root_before = ledger.state_merkle_root();
            let ctx = Ctx::new(&rules, model.now_unix);
            let exec = ledger
                .with_engine_and_sink(|engine, sink| {
                    execute_contract_op_into_wal(engine, sink, &chain, &req, &ctx, true)
                })
                .expect("execute held claim/reclaim");
            let should_succeed = !try_reclaim || model.now_unix >= expiry_unix;
            assert_eq!(
                exec.mutated, should_succeed,
                "step {step}: escrow settle outcome mismatch (reclaim={try_reclaim}, now={}, exp={expiry_unix})",
                model.now_unix
            );
            assert_eq!(
                model.apply_claim_or_reclaim_escrow(claim_id, actor),
                should_succeed
            );
            if should_succeed {
                open_escrows.swap_remove(pick_i);
                closed_escrows.push((claim_id, actor_idx));
                counts_escrow_settle += 1;
            } else {
                assert_eq!(ledger.state_merkle_root(), root_before);
                counts_invalid_contract += 1;
            }
        } else if roll < 86 {
            // 6. Invalid/replay ContractOp (corrupted signature or replay of closed escrow).
            op_label = "contract_invalid_or_replay";
            let root_before = ledger.state_merkle_root();
            let req = if !closed_escrows.is_empty() && rng.range(2) == 0 {
                let (cid, actor_idx) = closed_escrows[rng.range(closed_escrows.len())];
                let (actor, actor_pubkey, _, signature_bytes) =
                    sign_held_payment_claim(&chain, &actors[actor_idx].seed, &cid);
                NodeRpcRequest::ClaimOrReclaimHeldPayment {
                    claim_id: cid,
                    actor,
                    actor_pubkey,
                    signature_bytes,
                }
            } else {
                let s_idx = rng.range(ACTOR_COUNT);
                let r_idx = (s_idx + 1) % ACTOR_COUNT;
                let (sender, sender_pubkey, claim_id, mut signature_bytes) =
                    sign_held_payment_create(
                        &chain,
                        &actors[s_idx].seed,
                        &actors[r_idx].address,
                        Amount::from_credits(1).unwrap(),
                        model.now_unix + 300,
                        Amount::from_bits(CONTRACT_FEE_BITS),
                        rng.bytes_16(),
                    )
                    .expect("sign");
                // Corrupt signature byte so verification MUST reject.
                if let Some(b) = signature_bytes.last_mut() {
                    *b ^= 0xFF;
                }
                NodeRpcRequest::CreateHeldPayment {
                    claim_id,
                    sender,
                    sender_pubkey,
                    recipient: actors[r_idx].address,
                    amount: Amount::from_credits(1).unwrap(),
                    expiry_unix: model.now_unix + 300,
                    fee: Amount::from_bits(CONTRACT_FEE_BITS),
                    salt: [0u8; 16],
                    signature_bytes,
                }
            };
            let ctx = Ctx::new(&rules, model.now_unix);
            let exec = ledger
                .with_engine_and_sink(|engine, sink| {
                    execute_contract_op_into_wal(engine, sink, &chain, &req, &ctx, true)
                })
                .expect("invalid contract op must not fail IO");
            assert!(
                !exec.mutated,
                "step {step}: invalid contract op mutated WAL"
            );
            assert_eq!(ledger.state_merkle_root(), root_before);
            counts_invalid_contract += 1;
        } else if roll < 92 {
            // 7. `LedgerUndoLog` speculative mutations + exact rollback verification (both live
            //    `PersistentLedger` stage abort and direct `LedgerState::begin_undo_log` rollback).
            op_label = "undo_log_rollback";
            ledger.flush_wal().expect("flush before undo probe");
            let root_before = ledger.state_merkle_root();
            let seq_before = ledger.record_count();
            let idx = rng.range(ACTOR_COUNT);
            let addr = actors[idx].address;
            let pk = actors[idx].public_key;
            let mut mutated_acct = ledger.accounts[&addr].state.clone();
            mutated_acct.balance = mutated_acct.balance.saturating_add(Amount::from_bits(777));
            mutated_acct.nonce = mutated_acct.nonce.saturating_add(9);
            let fake_ota = Address::from_bytes(rng.bytes_32());
            let spec_upsert = WalRecord::UpsertAccount {
                address: addr,
                public_key: pk,
                state: mutated_acct,
            };
            let spec_fast = WalRecord::RecordFastFinality {
                tx_id: Hash32::from_bytes(rng.bytes_32()),
                sender: Address::from_bytes([0u8; 32]),
                new_nonce: 0,
                new_balance: Amount::ZERO,
                new_daily_spent: Amount::ZERO,
                day_index: 0,
                recipient_stealth: fake_ota,
                stealth_amount: Amount::from_bits(12_345),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: Some(Hash32::from_bytes(rng.bytes_32())),
                epoch: EpochId(model.epoch),
            };

            // (a) Direct `LedgerUndoLog` rollback on `LedgerState`:
            let mut probe_state = (*ledger).clone();
            let mut undo = probe_state.begin_undo_log();
            undo.apply_in_memory(&mut probe_state, spec_upsert.clone(), true);
            undo.apply_in_memory(&mut probe_state, spec_fast.clone(), true);
            assert_ne!(
                probe_state.state_merkle_root(),
                root_before,
                "speculative LedgerUndoLog mutation should change state root"
            );
            undo.rollback(&mut probe_state);
            assert_eq!(
                probe_state.state_merkle_root(),
                root_before,
                "step {step}: LedgerUndoLog rollback failed to restore bit-identical state root"
            );

            // (b) Live `PersistentLedger` staged undo rollback (`WalEngine` `LedgerUndoLog`):
            ledger.begin_stage().expect("begin stage");
            ledger
                .append_nosync(spec_upsert)
                .expect("staged speculative upsert");
            ledger
                .append_nosync(spec_fast)
                .expect("staged speculative fast record");
            assert_ne!(
                ledger.state_merkle_root(),
                root_before,
                "staged mutation should change live state root"
            );
            ledger.abort_stage().expect("abort stage");
            assert_eq!(
                ledger.state_merkle_root(),
                root_before,
                "step {step}: PersistentLedger stage abort failed to restore state root"
            );
            assert_eq!(ledger.record_count(), seq_before);
            counts_undo_rollbacks += 1;
        } else if roll < 96 {
            // 8. Epoch seal: settle unsettled fees + emission + OpenSeal advancing clock by 60s.
            op_label = "epoch_seal";
            ledger.flush_wal().expect("flush before epoch seal");
            let miner_idx = rng.range(ACTOR_COUNT);
            let miner = actors[miner_idx].address;
            let minted_emission_bits = 5 * BITS_PER_CREDIT;
            let payout_bits = minted_emission_bits + model.unsettled_fee_bits;
            let next_epoch = EpochId(model.epoch + 1);
            let next_unix = model.now_unix + 60;
            ledger
                .append_batch(vec![
                    WalRecord::RecordEpochSettlement {
                        epoch: next_epoch,
                        minted_emission: Amount::from_bits(minted_emission_bits),
                        worker_fees: Amount::from_bits(model.unsettled_fee_bits),
                        burned_fees: Amount::ZERO,
                        payouts: vec![(miner, Amount::from_bits(payout_bits))],
                    },
                    WalRecord::OpenSeal {
                        epoch: next_epoch,
                        time_unix: next_unix,
                    },
                ])
                .expect("commit epoch seal");
            model.apply_epoch_seal(miner, minted_emission_bits, next_unix);
            counts_epoch_seals += 1;
        } else {
            // 9. WAL flush + optional compaction + full drop/reopen crash-recovery parity.
            op_label = "wal_flush_compact_reopen";
            ledger.flush_wal().expect("flush WAL");
            let root_before = ledger.state_merkle_root();
            if rng.range(2) == 0 {
                ledger.compact_checkpoint().expect("compact WAL checkpoint");
                assert_eq!(
                    ledger.state_merkle_root(),
                    root_before,
                    "step {step}: compact_checkpoint altered state_merkle_root"
                );
            }
            drop(ledger);
            ledger = PersistentLedger::open(&wal_path).expect("reopen WAL after drop");
            assert_eq!(
                ledger.state_merkle_root(),
                root_before,
                "step {step}: reopened WAL state_merkle_root diverged"
            );
            counts_wal_reopens += 1;
        }

        // Verify 100% reference-model parity at EVERY SINGLE STEP.
        model.assert_parity_with(&ledger, &fast_locks, step, op_label);
    }

    // Final flush, compaction, and cold reopen check.
    ledger.flush_wal().expect("final flush");
    let final_root = ledger.state_merkle_root();
    ledger.compact_checkpoint().expect("final compaction");
    assert_eq!(ledger.state_merkle_root(), final_root);
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).expect("final reopen");
    assert_eq!(reopened.state_merkle_root(), final_root);
    model.assert_parity_with(&reopened, &fast_locks, STEPS + 1, "final_reopen");

    // Ensure every operation class actually executed cleanly across the 600 steps.
    assert!(counts_fast_ok >= 100, "fast_ok={counts_fast_ok}");
    assert!(
        counts_fast_rejected >= 30,
        "fast_rejected={counts_fast_rejected}"
    );
    assert!(counts_free_ok >= 10, "free_ok={counts_free_ok}");
    assert!(
        counts_escrow_create >= 30,
        "escrow_create={counts_escrow_create}"
    );
    assert!(
        counts_escrow_settle >= 20,
        "escrow_settle={counts_escrow_settle}"
    );
    assert!(
        counts_invalid_contract >= 15,
        "invalid_contract={counts_invalid_contract}"
    );
    assert!(
        counts_undo_rollbacks >= 15,
        "undo_rollbacks={counts_undo_rollbacks}"
    );
    assert!(counts_wal_reopens >= 10, "wal_reopens={counts_wal_reopens}");
    assert!(counts_epoch_seals >= 10, "epoch_seals={counts_epoch_seals}");

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}
