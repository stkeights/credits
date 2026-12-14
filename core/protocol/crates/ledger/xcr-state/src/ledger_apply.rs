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

//! Applying a log record to the in-memory state.

mod accounts;
mod amm_pools;
mod cancellable_sends;
mod cheques;
mod cosigner_cancel;
mod deeds;
mod deposit_filters;
mod drops;
mod endorsements;
mod free_transfers;
mod group_pledges;
mod handles;
mod held_payments;
mod htlc;
mod inheritance;
mod keys;
mod lanes;
mod milestone_pledges;
mod offline_allowance;
mod orders;
mod paychan;
mod polls;
mod pq_pool;
mod prices;
pub use prices::{
    MAX_ACTIVE_PRICE_FEEDS, MAX_ORACLE_AGE_SECS, MAX_REPORTERS_PER_FEED,
    ORACLE_MIN_REPORTER_BALANCE_BITS,
};
mod recurring_mandates;
mod script_vaults;
mod seal;
pub use seal::EpochSettlementRefused;
mod session_keys;
mod tokens;
mod vault;

use xcr_primitives::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::StoredOrder;
use crate::state_leaves::{
    account_leaf_hash, asset_bal_leaf_hash, max_order_seq_leaf_hash, null_leaf_hash,
    order_leaf_hash,
};
use crate::wal_record::WalRecord;

impl LedgerState {
    pub fn insert_nullifier_mem(&mut self, n: Hash32, update_acc: bool) {
        if self.spent_nullifiers.insert(n) && update_acc {
            self.state_tree.insert(null_leaf_hash(&n));
        }
    }

    pub fn apply_in_memory(&mut self, record: WalRecord, update_acc: bool) {
        self.mark_state_dirty();
        let debits = crate::account_spending::contract_debits(&self.accounts, &record);
        let applied = self.apply_record_in_memory(record, update_acc);
        if applied && !debits.is_empty() {
            self.charge_contract_debits(debits, update_acc);
        }
    }

    fn apply_record_in_memory(&mut self, record: WalRecord, update_acc: bool) -> bool {
        match record {
            WalRecord::OpenSeal { epoch, time_unix } => {
                self.apply_open_seal(epoch, time_unix);
                true
            }
            WalRecord::RecordSealCompute {
                epoch,
                settled_fees,
                authors,
            } => {
                self.apply_record_seal_compute(epoch, settled_fees, authors, update_acc);
                true
            }
            WalRecord::RestoreReleaseHandover {
                summary,
                day_compute,
            } => {
                self.apply_restore_release_handover(summary, day_compute, update_acc);
                true
            }
            WalRecord::UpsertAccount {
                address,
                public_key,
                state,
            } => {
                self.apply_upsert_account(address, public_key, state, update_acc);
                true
            }
            WalRecord::PublishKeyBundle { address, bundle } => {
                self.apply_publish_key_bundle(address, bundle);
                true
            }
            WalRecord::RecordFastFinality {
                tx_id,
                sender,
                new_nonce,
                new_balance,
                new_daily_spent,
                day_index,
                recipient_stealth,
                stealth_amount,
                fee_worker: _,
                fee_burned,
                nullifier,
                epoch,
            } => {
                self.apply_record_fast_finality(
                    tx_id,
                    sender,
                    new_nonce,
                    new_balance,
                    new_daily_spent,
                    day_index,
                    recipient_stealth,
                    stealth_amount,
                    fee_burned,
                    nullifier,
                    epoch,
                    update_acc,
                );
                true
            }
            WalRecord::RecordEpochSettlement {
                epoch,
                minted_emission,
                worker_fees: _,
                burned_fees,
                payouts,
            } => self.apply_record_epoch_settlement(
                epoch,
                minted_emission,
                burned_fees,
                payouts,
                update_acc,
            ),
            WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits,
                unreplenished_archived_bits,
            } => {
                self.apply_set_fee_year(
                    trailing_fee_ems_bits,
                    unreplenished_archived_bits,
                    update_acc,
                );
                true
            }
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema,
                last_verified_work,
                last_distributed_bits,
            } => {
                self.apply_set_work_rate(
                    work_per_credit_micros_ema,
                    last_verified_work,
                    last_distributed_bits,
                    update_acc,
                );
                true
            }
            WalRecord::SetForwardingPhi { phi_bytes } => {
                self.apply_set_forwarding_phi(phi_bytes, update_acc);
                true
            }
            WalRecord::UpsertVault {
                owner,
                timelock_ms,
                balance,
                guardian_threshold,
                pq_guardian_root,
            } => {
                self.apply_upsert_vault(
                    owner,
                    timelock_ms,
                    balance,
                    guardian_threshold,
                    pq_guardian_root,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertVaultState {
                tx_id,
                owner,
                vault,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_vault_state(
                    tx_id,
                    owner,
                    vault,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::KeepStealthRemainder {
                one_time_address,
                amount,
            } => {
                self.apply_keep_stealth_remainder(one_time_address, amount, update_acc);
                true
            }
            WalRecord::ClaimStealthUtxo {
                tx_id,
                one_time_address,
                claimant_account,
                new_account_balance,
                fee_burned,
                claim_nullifier,
            } => {
                self.apply_claim_stealth_utxo(
                    tx_id,
                    one_time_address,
                    claimant_account,
                    new_account_balance,
                    fee_burned,
                    claim_nullifier,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertHtlc {
                htlc,
                account_updates,
                fee_burned,
            } => self.apply_upsert_htlc(htlc, account_updates, fee_burned, update_acc),
            WalRecord::UpsertPayChan {
                channel,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_pay_chan(channel, account_updates, fee_burned, update_acc);
                true
            }
            WalRecord::SettleCheck {
                check_id,
                account_updates,
                fee_burned,
                auto_onboard_account,
            } => {
                self.apply_settle_check(
                    check_id,
                    account_updates,
                    fee_burned,
                    auto_onboard_account,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertScriptVault {
                vault,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_script_vault(vault, account_updates, fee_burned, update_acc);
                true
            }
            WalRecord::UpsertSessionState {
                tx_id,
                state,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_session_state(
                    tx_id,
                    state,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertToken {
                tx_id,
                asset,
                balance_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_token(
                    tx_id,
                    asset,
                    balance_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertGroupPledge {
                tx_id,
                group_pledge,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_group_pledge(
                    tx_id,
                    group_pledge,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertOrderBook {
                tx_id,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_order_book(
                    tx_id,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertHandle {
                tx_id,
                handle,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_handle(tx_id, handle, account_updates, fee_burned, update_acc);
                true
            }
            WalRecord::ReleaseHandle {
                tx_id,
                name,
                account_updates,
                fee_burned,
            } => {
                self.apply_release_handle(tx_id, name, account_updates, fee_burned, update_acc);
                true
            }
            WalRecord::UpsertLaneOrBundle {
                tx_id,
                lane_update,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_lane_or_bundle(
                    tx_id,
                    lane_update,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertDeedOrEndorsement {
                tx_id,
                deed,
                endorsement,
                account_updates,
                fee_burned,
            } => {
                self.apply_deed(deed, update_acc);
                self.apply_endorsement(endorsement, update_acc);
                self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
                true
            }
            WalRecord::UpsertGovOrShield {
                tx_id,
                poll,
                delegate_update,
                shield,
                account_updates,
                fee_burned,
            } => {
                self.apply_poll_and_delegate(poll, delegate_update, update_acc);
                self.apply_shield(shield, update_acc);
                self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
                true
            }
            WalRecord::UpsertOfflineAllowance {
                tx_id,
                allowance,
                auto_onboard_account,
                account_updates,
                fee_burned,
            } => self.apply_upsert_offline_allowance(
                tx_id,
                allowance,
                auto_onboard_account,
                account_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertCancellableSend {
                tx_id,
                send,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_cancellable_send(
                    tx_id,
                    send,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertCopilot {
                tx_id,
                copilot,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_copilot(tx_id, copilot, account_updates, fee_burned, update_acc);
                true
            }
            WalRecord::UpsertMilestonePledge {
                tx_id,
                pledge,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_milestone_pledge(
                    tx_id,
                    pledge,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertRecurringMandate {
                tx_id,
                mandate,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_recurring_mandate(
                    tx_id,
                    mandate,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertLegacyState { owner, state } => {
                self.apply_upsert_legacy_state(owner, state, update_acc);
                true
            }
            WalRecord::UpsertEstateEscrow { owner, escrow } => {
                self.apply_upsert_estate_escrow(owner, escrow, update_acc);
                true
            }
            WalRecord::SetKeyRecord {
                tx_id,
                address,
                record,
                fee_burned,
                account_updates,
            } => {
                self.apply_set_key_record(
                    tx_id,
                    address,
                    record,
                    fee_burned,
                    account_updates,
                    update_acc,
                );
                true
            }
            WalRecord::Archive(rec) => {
                self.apply_archive_mem(rec, update_acc);
                true
            }
            WalRecord::SetPqPoolFastState { anchors, frozen } => {
                self.apply_set_pq_pool_fast_state(anchors, frozen, update_acc);
                true
            }
            WalRecord::SetSignalTally { last_epoch, rows } => {
                self.apply_set_signal_tally(last_epoch, rows, update_acc);
                true
            }
            WalRecord::SetHolderTally { rows, nullifiers } => {
                self.apply_set_holder_tally(rows, nullifiers, update_acc);
                true
            }
            WalRecord::RecordSpentNullifiers { nullifiers } => {
                self.apply_record_spent_nullifiers(nullifiers, update_acc);
                true
            }
            rec @ WalRecord::UpsertGuardianKey { .. } => {
                self.apply_upsert_guardian_key(rec, update_acc);
                true
            }
            rec
            @ (WalRecord::UpsertLimitedKeyLimits { .. } | WalRecord::LimitedKeySpendNote(_)) => {
                self.apply_limited_key_records(rec, update_acc);
                true
            }
            WalRecord::UpsertPqPool {
                tx_id,
                nullifiers,
                notes,
                roots,
                frontier,
                new_pool_balance,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_pq_pool(
                    tx_id,
                    nullifiers,
                    notes,
                    roots,
                    frontier,
                    new_pool_balance,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertLiquidityPool {
                tx_id,
                pool,
                lp_updates,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_liquidity_pool(
                    tx_id,
                    pool,
                    lp_updates,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id,
                oracle_report,
                free_slot,
                account_updates,
                fee_burned,
            } => {
                self.apply_oracle_report(oracle_report, update_acc);
                self.apply_free_slot(free_slot, update_acc);
                self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
                true
            }
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id,
                held_payment,
                drop_entry,
                auto_onboard_account,
                asset_supply_update,
                asset_updates,
                account_updates,
                total_burned_delta,
            } => {
                self.apply_auto_onboard_account(auto_onboard_account, update_acc);
                self.apply_held_payment(held_payment, update_acc);
                self.apply_drop(drop_entry, update_acc);
                self.apply_asset_supply_update(asset_supply_update, update_acc);
                self.apply_dex_and_asset_updates(Vec::new(), asset_updates, update_acc);
                self.apply_account_and_burn_updates(
                    account_updates,
                    total_burned_delta,
                    update_acc,
                );
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
                true
            }
            WalRecord::UpsertTradeKey {
                tx_id,
                key,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_trade_key(
                    tx_id,
                    key,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertRestrictedKey {
                tx_id,
                proxy_bind,
                poll,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_restricted_key(
                    tx_id,
                    proxy_bind,
                    poll,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
        }
    }

    pub fn apply_dex_and_asset_updates(
        &mut self,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        update_acc: bool,
    ) {
        let prev_max_seq = self.max_order_seq;
        for ord in order_updates {
            let oid = ord.order_id;
            let ord_seq = ord.seq_priority;
            // Closed zero-id sentinel carries `max_order_seq` across snapshots without polluting `book_orders`.
            if oid == Hash32::ZERO
                && ord.closed
                && ord.remaining_units == 0
                && ord.escrowed_xcr.is_zero()
            {
                if ord_seq > self.max_order_seq {
                    self.max_order_seq = ord_seq;
                }
                continue;
            }
            let new_active = !ord.closed && ord.remaining_units > 0;
            let new_locked = if !ord.closed {
                ord.escrowed_xcr.bits() as u128
            } else {
                0
            };
            let new_h = (update_acc && new_active).then(|| order_leaf_hash(&ord));
            let old = self.book_orders.insert(oid, ord);
            let old_locked = old
                .as_ref()
                .filter(|o| !o.closed)
                .map_or(0, |o| o.escrowed_xcr.bits() as u128);
            self.locked_contracts_total_bits =
                self.locked_contracts_total_bits - old_locked + new_locked;
            if ord_seq > self.max_order_seq {
                self.max_order_seq = ord_seq;
            }
            if update_acc {
                let old_h = old
                    .as_ref()
                    .filter(|o| !o.closed && o.remaining_units > 0)
                    .map(order_leaf_hash);
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        if update_acc && self.max_order_seq != prev_max_seq {
            let old_seq_h = (prev_max_seq > 0).then(|| max_order_seq_leaf_hash(prev_max_seq));
            let new_seq_h =
                (self.max_order_seq > 0).then(|| max_order_seq_leaf_hash(self.max_order_seq));
            self.state_tree.replace(old_seq_h.as_ref(), new_seq_h);
        }
        for (owner, aid, new_units) in asset_updates {
            let old_units = self.asset_balances.insert((owner, aid), new_units);
            if update_acc {
                let old_h = old_units
                    .filter(|&u| u > 0)
                    .map(|u| asset_bal_leaf_hash(&owner, &aid, u));
                let new_h = (new_units > 0).then(|| asset_bal_leaf_hash(&owner, &aid, new_units));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
    }

    /// Snapshot record preserving `max_order_seq` when no open order carries the high-water mark (`STATE-04`).
    pub fn order_seq_snapshot_record(&self, anchor_tx: Hash32) -> Option<WalRecord> {
        if self.max_order_seq == 0 {
            return None;
        }
        let open_max = self
            .book_orders
            .values()
            .filter(|o| !o.closed && o.remaining_units > 0)
            .map(|o| o.seq_priority)
            .max()
            .unwrap_or(0);
        if open_max >= self.max_order_seq {
            return None;
        }
        Some(WalRecord::UpsertOrderBook {
            tx_id: anchor_tx,
            order_updates: vec![StoredOrder {
                order_id: Hash32::ZERO,
                seq_priority: self.max_order_seq,
                maker: Address::from_bytes([0u8; 32]),
                asset_id: Hash32::ZERO,
                is_sell_asset: true,
                remaining_units: 0,
                price_bits_per_unit: 0,
                escrowed_xcr: Amount::ZERO,
                closed: true,
            }],
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
    }

    pub fn apply_account_and_burn_updates(
        &mut self,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        for (addr, new_bal) in account_updates {
            if let Some(sp) = self.accounts.get_mut(&addr) {
                let old_bal = sp.state.balance;
                let old_p = account_leaf_hash(&addr, &sp.state);
                sp.state.balance = new_bal;
                self.accounts_total_bits =
                    self.accounts_total_bits - (old_bal.bits() as u128) + (new_bal.bits() as u128);
                if update_acc {
                    let new_p = account_leaf_hash(&addr, &sp.state);
                    self.state_tree.replace(Some(&old_p), Some(new_p));
                }
            }
        }
        if !fee_burned.is_zero() {
            self.circulating_supply = self
                .circulating_supply
                .checked_sub(fee_burned)
                .unwrap_or(Amount::ZERO);
            self.total_burned = self.total_burned.saturating_add(fee_burned);
        }
    }
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
impl LedgerState {
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `apply_account_and_burn_updates` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn apply_pocket_and_burn_updates(
        &mut self,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        Self::apply_account_and_burn_updates(self, account_updates, fee_burned, update_acc)
    }
}
// xcr-rename: keep-end
