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

//! OpenSeal, RecordSealCompute, RestoreReleaseHandover, RecordFastFinality, RecordEpochSettlement, and SetSignalTally.

use alloc::vec::Vec;
use xcr_primitives::{Address, Amount, EpochId, Hash32};

use crate::ledger_state::LedgerState;
use crate::release_handover::HandoverSummary;
use crate::state_leaves::{account_leaf_hash, miner_balance_leaf_hash};

impl LedgerState {
    pub(super) fn apply_open_seal(&mut self, epoch: EpochId, time_unix: u64) {
        // `[C-06]`: deterministically consume and clear `epoch_mutated_keys` whenever a seal
        // advances to a new epoch so per-epoch mutation tracking never leaks across epochs.
        if let Some(prev) = self.seal_clock
            && epoch > prev.epoch
            && !self.epoch_mutated_keys.is_empty()
        {
            let _ = self.take_epoch_state_diff_root();
        }
        self.seal_clock = Some(crate::account_spending::SealClock::at(epoch, time_unix));
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(super) fn apply_record_seal_compute(
        &mut self,
        epoch: EpochId,
        settled_fees: Amount,
        authors: Vec<(Address, u64)>,
        update_acc: bool,
    ) {
        self.apply_seal_compute_mem(epoch.0, settled_fees.bits(), &authors, update_acc);
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(super) fn apply_restore_release_handover(
        &mut self,
        summary: HandoverSummary,
        day_compute: Vec<(Address, u64)>,
        update_acc: bool,
    ) {
        self.apply_restore_release_handover_mem(summary, &day_compute, update_acc);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_record_fast_finality(
        &mut self,
        tx_id: Hash32,
        sender: Address,
        new_nonce: u64,
        new_balance: Amount,
        new_daily_spent: Amount,
        day_index: u64,
        recipient_stealth: Address,
        stealth_amount: Amount,
        fee_burned: Amount,
        nullifier: Option<Hash32>,
        epoch: EpochId,
        update_acc: bool,
    ) -> bool {
        if !fee_burned.is_zero() && !self.can_burn(epoch, fee_burned) {
            return false;
        }
        if let Some(sp) = self.accounts.get_mut(&sender) {
            let old_bal = sp.state.balance;
            let old_touched = sp.state.last_touched_epoch;
            let old_h = account_leaf_hash(&sender, &sp.public_key, &sp.state);
            sp.state.nonce = new_nonce;
            sp.state.balance = new_balance;
            sp.state.daily_spent = new_daily_spent;
            sp.state.current_day = day_index;
            sp.state.touch(epoch);
            let new_touched = sp.state.last_touched_epoch;
            self.accounts_total_bits =
                self.accounts_total_bits - old_bal.bits() + new_balance.bits();
            if update_acc {
                let new_h = account_leaf_hash(&sender, &sp.public_key, &sp.state);
                self.state_tree.replace(Some(&old_h), Some(new_h));
            }
            self.update_dormancy_index(
                sender,
                Some((old_bal, old_touched)),
                Some((new_balance, new_touched)),
            );
        }
        if !stealth_amount.is_zero() {
            self.add_stealth_utxo_mem(recipient_stealth, stealth_amount, update_acc);
        }
        if !fee_burned.is_zero() && !self.apply_burn(epoch, fee_burned) {
            unreachable!("burn preconditions were verified before mutation");
        }
        if let Some(n) = nullifier {
            self.insert_nullifier_mem(n, update_acc);
        }
        if sender != Address::from_bytes([0u8; 32]) {
            // The epoch the payment was certified in, never the epoch this node has
            // reached: nodes apply a payment at different moments.
            self.touch_legacy_activity_mem(&sender, epoch.0, update_acc);
        }
        self.record_finalized_tx_at(tx_id, epoch);
        true
    }

    /// Returns `true` iff [`Self::apply_burn`] would succeed without modifying state.
    pub(crate) fn can_burn(&self, epoch: EpochId, fee_burned: Amount) -> bool {
        if fee_burned.is_zero() {
            return true;
        }
        if self.supply_floor_in_force(epoch)
            && self
                .guard_epoch_settlement(epoch, Amount::ZERO, fee_burned)
                .is_err()
        {
            return false;
        }
        self.circulating_supply.checked_sub(fee_burned).is_some()
            && self.total_burned.checked_add(fee_burned).is_some()
    }

    /// Applies `fee_burned` against `circulating_supply` and `total_burned` while enforcing the
    /// active `legacy_supply_floor_bps` and checked subtraction. Never clamps `circulating_supply`
    /// to zero while still incrementing `total_burned`. Returns `false` (leaving both counters
    /// untouched) if the burn would breach the supply floor or overflow/underflow.
    pub(crate) fn apply_burn(&mut self, epoch: EpochId, fee_burned: Amount) -> bool {
        if fee_burned.is_zero() {
            return true;
        }
        if self.supply_floor_in_force(epoch)
            && self
                .guard_epoch_settlement(epoch, Amount::ZERO, fee_burned)
                .is_err()
        {
            return false;
        }
        let (Some(next_circ), Some(next_burned)) = (
            self.circulating_supply.checked_sub(fee_burned),
            self.total_burned.checked_add(fee_burned),
        ) else {
            return false;
        };
        self.circulating_supply = next_circ;
        self.total_burned = next_burned;
        true
    }

    pub(super) fn apply_record_epoch_settlement(
        &mut self,
        epoch: EpochId,
        minted_emission: Amount,
        burned_fees: Amount,
        payouts: Vec<(Address, Amount)>,
        update_acc: bool,
    ) -> bool {
        let is_payout_continuation = self.settled_any
            && epoch == self.latest_epoch
            && minted_emission.is_zero()
            && burned_fees.is_zero()
            && !payouts.is_empty();
        if (self.settled_any || self.latest_epoch.0 > 0)
            && epoch <= self.latest_epoch
            && !is_payout_continuation
        {
            return false;
        }
        let Some(next_miner_balances) = self.checked_miner_payouts(&payouts) else {
            return false;
        };
        let (next_circulating, next_burned) = if self.supply_floor_in_force(epoch) {
            // A settlement that would burn through the floor, or that cannot conserve
            // minted and burned supply, is not applied. Callers that append refuse it first.
            if self
                .guard_epoch_settlement(epoch, minted_emission, burned_fees)
                .is_err()
            {
                return false;
            }
            let next_circulating = self
                .circulating_supply
                .checked_add(minted_emission)
                .and_then(|supply| supply.checked_sub(burned_fees))
                .expect("settlement supply was checked");
            let next_burned = self
                .total_burned
                .checked_add(burned_fees)
                .expect("settlement burn was checked");
            (next_circulating, next_burned)
        } else {
            let Some(gross) = self.circulating_supply.checked_add(minted_emission) else {
                return false;
            };
            let Some(next_circulating) = gross.checked_sub(burned_fees) else {
                return false;
            };
            let Some(next_burned) = self.total_burned.checked_add(burned_fees) else {
                return false;
            };
            (next_circulating, next_burned)
        };
        self.latest_epoch = epoch;
        self.settled_any = true;
        self.circulating_supply = next_circulating;
        self.total_burned = next_burned;
        for (addr, new_amt) in next_miner_balances {
            let old_amt = if new_amt.is_zero() {
                self.miner_balances.remove(&addr).unwrap_or(Amount::ZERO)
            } else {
                self.miner_balances
                    .insert(addr, new_amt)
                    .unwrap_or(Amount::ZERO)
            };
            self.miner_balances_total_bits =
                self.miner_balances_total_bits - old_amt.bits() + new_amt.bits();
            if update_acc && new_amt != old_amt {
                let old_h = (!old_amt.is_zero()).then(|| miner_balance_leaf_hash(&addr, old_amt));
                let new_h = (!new_amt.is_zero()).then(|| miner_balance_leaf_hash(&addr, new_amt));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        true
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn apply_set_signal_tally(
        &mut self,
        last_epoch: Option<EpochId>,
        rows: Vec<(u16, u128, u128, Option<u64>, Option<u64>)>,
        update_acc: bool,
    ) {
        let next = crate::SignalTallyState { last_epoch, rows };
        if update_acc && self.signal_tally != next {
            let old_h = (!self.signal_tally.is_empty()).then(|| self.signal_tally.leaf_hash());
            let new_h = (!next.is_empty()).then(|| next.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.signal_tally = next;
    }

    pub(super) fn apply_set_holder_tally(
        &mut self,
        rows: Vec<(u16, u128, u128, u128)>,
        nullifiers: Vec<(u16, Hash32)>,
        update_acc: bool,
    ) {
        let next = crate::HolderTallyState { rows, nullifiers };
        if update_acc && self.holder_tally != next {
            let old_h = (!self.holder_tally.is_empty()).then(|| self.holder_tally.leaf_hash());
            let new_h = (!next.is_empty()).then(|| next.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.holder_tally = next;
    }

    pub(super) fn apply_set_fee_year(
        &mut self,
        trailing_fee_ems_bits: u128,
        unreplenished_archived_bits: u128,
        update_acc: bool,
    ) {
        if update_acc
            && (self.trailing_fee_ems_bits != trailing_fee_ems_bits
                || self.unreplenished_archived_bits != unreplenished_archived_bits)
        {
            let old_h = self.fee_year_leaf();
            let new_h = Self::fee_year_leaf_of(trailing_fee_ems_bits, unreplenished_archived_bits);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.trailing_fee_ems_bits = trailing_fee_ems_bits;
        self.unreplenished_archived_bits = unreplenished_archived_bits;
    }

    pub(super) fn apply_set_work_rate(
        &mut self,
        work_per_credit_micros_ema: u64,
        last_verified_work: u64,
        last_distributed_bits: u128,
        update_acc: bool,
    ) {
        if update_acc
            && (self.work_per_credit_micros_ema != work_per_credit_micros_ema
                || self.last_epoch_verified_work != last_verified_work
                || self.last_epoch_distributed_bits != last_distributed_bits)
        {
            let old_h = self.work_rate_leaf();
            let new_h = Self::work_rate_leaf_of(
                work_per_credit_micros_ema,
                last_verified_work,
                last_distributed_bits,
            );
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.work_per_credit_micros_ema = work_per_credit_micros_ema;
        self.last_epoch_verified_work = last_verified_work;
        self.last_epoch_distributed_bits = last_distributed_bits;
        self.mark_state_dirty();
    }

    pub(super) fn apply_set_forwarding_phi(&mut self, phi_bytes: [u8; 44], update_acc: bool) {
        let next = Some(phi_bytes);
        if update_acc && self.forwarding_phi_bytes != next {
            let old_h = self.forwarding_phi_leaf();
            let new_h = Self::forwarding_phi_leaf_of(next.as_ref());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.forwarding_phi_bytes = next;
        self.mark_state_dirty();
    }
}

/// A settlement the supply floor refused: it would not conserve minted and burned supply, or it
/// would burn circulating supply through the floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochSettlementRefused(&'static str);

impl core::fmt::Display for EpochSettlementRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for EpochSettlementRefused {}

impl LedgerState {
    fn supply_floor_in_force(&self, epoch: EpochId) -> bool {
        self.legacy_supply_floor_bps != 0 && epoch.0 >= self.legacy_supply_floor_from_epoch
    }

    fn checked_miner_payouts(
        &self,
        payouts: &[(Address, Amount)],
    ) -> Option<alloc::collections::BTreeMap<Address, Amount>> {
        let mut next = alloc::collections::BTreeMap::new();
        for &(addr, amt) in payouts {
            let cur = next
                .get(&addr)
                .copied()
                .or_else(|| self.miner_balances.get(&addr).copied())
                .unwrap_or(Amount::ZERO);
            next.insert(addr, cur.checked_add(amt)?);
        }
        Some(next)
    }

    /// Refuses `record` when it is a settlement the supply floor will not apply, or when any
    /// miner payout or supply counter would overflow. Other records pass.
    pub fn refuse_epoch_settlement(
        &self,
        record: &crate::WalRecord,
    ) -> Result<(), EpochSettlementRefused> {
        let crate::WalRecord::RecordEpochSettlement {
            epoch,
            minted_emission,
            burned_fees,
            payouts,
            ..
        } = record
        else {
            return Ok(());
        };
        let is_payout_continuation = self.settled_any
            && *epoch == self.latest_epoch
            && minted_emission.is_zero()
            && burned_fees.is_zero()
            && !payouts.is_empty();
        if (self.settled_any || self.latest_epoch.0 > 0)
            && *epoch <= self.latest_epoch
            && !is_payout_continuation
        {
            return Err(EpochSettlementRefused(
                "epoch settlement epoch must strictly advance",
            ));
        }
        let gross = self.circulating_supply.checked_add(*minted_emission);
        if self.checked_miner_payouts(payouts).is_none()
            || gross.is_none()
            || gross.and_then(|g| g.checked_sub(*burned_fees)).is_none()
            || self.total_burned.checked_add(*burned_fees).is_none()
        {
            return Err(EpochSettlementRefused(
                "epoch settlement balance or supply overflow",
            ));
        }
        self.guard_epoch_settlement(*epoch, *minted_emission, *burned_fees)
    }

    fn guard_epoch_settlement(
        &self,
        epoch: EpochId,
        minted_emission: Amount,
        burned_fees: Amount,
    ) -> Result<(), EpochSettlementRefused> {
        if !self.supply_floor_in_force(epoch) {
            return Ok(());
        }
        let circulating = self.circulating_supply.bits();
        let burned_before = self.total_burned.bits();
        let minted = minted_emission.bits();
        let burn = burned_fees.bits();
        let Some(gross) = circulating.checked_add(minted) else {
            return Err(EpochSettlementRefused(
                "epoch settlement does not conserve supply",
            ));
        };
        if burn > gross
            || self
                .circulating_supply
                .checked_add(minted_emission)
                .is_none()
            || self.total_burned.checked_add(burned_fees).is_none()
        {
            return Err(EpochSettlementRefused(
                "epoch settlement does not conserve supply",
            ));
        }
        let circulating_after = gross - burn;
        let issued_after = circulating + burned_before + minted;
        let floor = issued_after * u128::from(self.legacy_supply_floor_bps) / 10_000;
        if burn > 0 && circulating_after < floor {
            return Err(EpochSettlementRefused(
                "epoch settlement would push circulating supply through the floor",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod supply_floor_tests {
    use xcr_primitives::{Amount, EpochId};

    use crate::LedgerState;
    use crate::WalRecord;

    fn settlement(minted: u128, burned: u128) -> WalRecord {
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_bits(minted),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::from_bits(burned),
            payouts: Vec::new(),
        }
    }

    #[test]
    fn over_burn_and_backward_epoch_are_rejected_without_clamping() {
        let mut ledger = LedgerState::new();
        ledger.circulating_supply = Amount::from_bits(10);
        assert!(ledger.refuse_epoch_settlement(&settlement(5, 100)).is_err());
        assert!(!ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::from_bits(5),
            Amount::from_bits(100),
            Vec::new(),
            false,
        ));
        assert_eq!(ledger.circulating_supply, Amount::from_bits(10));
        assert!(ledger.total_burned.is_zero());
        assert_eq!(ledger.latest_epoch, EpochId(0));

        assert!(ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::from_bits(5),
            Amount::from_bits(5),
            Vec::new(),
            false,
        ));
        assert_eq!(ledger.latest_epoch, EpochId(1));
        assert!(!ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::from_bits(1),
            Amount::ZERO,
            Vec::new(),
            false,
        ));
        assert!(!ledger.apply_record_epoch_settlement(
            EpochId(0),
            Amount::from_bits(1),
            Amount::ZERO,
            Vec::new(),
            false,
        ));
    }

    #[test]
    fn floor_rejects_a_burn_through_half_without_zeroing_supply() {
        let mut ledger = LedgerState::new();
        ledger.legacy_supply_floor_bps = 5_000;
        ledger.circulating_supply = Amount::from_bits(100);
        ledger.total_burned = Amount::from_bits(100);
        let refused = ledger.refuse_epoch_settlement(&settlement(10, 80));
        assert_eq!(
            refused,
            Err(super::EpochSettlementRefused(
                "epoch settlement would push circulating supply through the floor",
            ))
        );
        ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::from_bits(10),
            Amount::from_bits(80),
            Vec::new(),
            false,
        );
        assert_eq!(ledger.circulating_supply, Amount::from_bits(100));
        assert_eq!(ledger.total_burned, Amount::from_bits(100));
        assert_eq!(ledger.latest_epoch, EpochId(0));
    }

    #[test]
    fn floor_rejects_a_burn_that_does_not_conserve_supply() {
        let mut ledger = LedgerState::new();
        ledger.legacy_supply_floor_bps = 5_000;
        ledger.circulating_supply = Amount::from_bits(40);
        assert!(
            ledger
                .refuse_epoch_settlement(&settlement(10, 1_000))
                .is_err()
        );
        ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::from_bits(10),
            Amount::from_bits(1_000),
            Vec::new(),
            false,
        );
        assert_eq!(ledger.circulating_supply, Amount::from_bits(40));
        assert!(ledger.total_burned.is_zero());
    }

    #[test]
    fn floor_allows_a_burn_that_stays_at_or_above_half() {
        let mut ledger = LedgerState::new();
        ledger.legacy_supply_floor_bps = 5_000;
        ledger.circulating_supply = Amount::from_bits(100);
        assert!(ledger.refuse_epoch_settlement(&settlement(0, 40)).is_ok());
        ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::ZERO,
            Amount::from_bits(40),
            Vec::new(),
            false,
        );
        assert_eq!(ledger.circulating_supply, Amount::from_bits(60));
        assert_eq!(ledger.total_burned, Amount::from_bits(40));
    }
}
