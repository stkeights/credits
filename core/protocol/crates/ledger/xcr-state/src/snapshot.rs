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

//! Consensus-critical snapshot serialization, closed-contract pruning, and account-debit analysis.
//!
//! Keeping these rules inside `xcr-state` ensures that WAL compaction, catch-up sync, attested
//! snapshot commitments, and spend-guard enforcement all share one canonical implementation.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
use xcr_primitives::{Address, Amount, Hash32};

use crate::archival::ArchiveRecord;
use crate::ledger_state::LedgerState;
use crate::records::{StoredAccount, StoredOrder};
use crate::wal_record::WalRecord;

/// Retention window (`30 days`) for closed channels, pledges, and offline allowances before
/// pruning from hot RAM.
pub const CLOSED_CONTRACT_RETENTION_SECS: u64 = 30 * 86_400;

/// Grace window (`1 hour`) after HTLC expiry during which settled HTLC records remain in hot RAM
/// so counterparties can inspect revealed preimages before pruning.
pub const HTLC_PREIMAGE_GRACE_SECS: u64 = 3_600;

impl LedgerState {
    /// Returns the deterministic default anchor transaction ID used to bind anchored contract
    /// snapshot records during WAL compaction and catch-up sync (preferring an ID present in both
    /// `finalized_txs` and `spent_nullifiers`, falling back to the lowest `spent_nullifiers` entry).
    #[inline]
    pub fn default_snapshot_anchor(&self) -> Option<Hash32> {
        self.finalized_txs
            .iter()
            .find(|tx| self.spent_nullifiers.contains(tx))
            .copied()
            .or_else(|| self.spent_nullifiers.iter().next().copied())
    }

    /// Evicts settled/expired contract records (`closed orders`, `closed PayChans`, `spent
    /// ScriptVaults`, `finalized GroupPledges`, `0-unit AssetBalances`, and `settled HTLCs` past
    /// `htlc_preimage_grace_secs`) from hot RAM while preserving the exact 256-bit
    /// `state_merkle_root()` and keeping [`Self::open_order_index`] strictly synchronized with
    /// [`Self::book_orders`] (`WAL Audit M-5`).
    pub fn prune_closed_contracts(
        &mut self,
        now_unix: u64,
        htlc_preimage_grace_secs: u64,
    ) -> usize {
        let mut evicted = 0usize;

        let before = self.htlcs.len();
        self.htlcs.retain(|_, h| {
            h.status == 0 || now_unix < h.expiry_unix.saturating_add(htlc_preimage_grace_secs)
        });
        evicted += before - self.htlcs.len();

        let before = self.pay_channels.len();
        self.pay_channels.retain(|_, ch| {
            !ch.closed
                || now_unix
                    < ch.expiry_unix
                        .saturating_add(CLOSED_CONTRACT_RETENTION_SECS)
        });
        evicted += before - self.pay_channels.len();

        let before = self.script_vaults.len();
        self.script_vaults.retain(|_, sv| !sv.spent);
        evicted += before - self.script_vaults.len();

        let before = self.asset_balances.len();
        self.asset_balances.retain(|_, &mut u| u > 0);
        evicted += before - self.asset_balances.len();

        let before = self.group_pledges.len();
        self.group_pledges.retain(|_, c| {
            c.status == 0
                || now_unix
                    < c.deadline_unix
                        .saturating_add(CLOSED_CONTRACT_RETENTION_SECS)
        });
        evicted += before - self.group_pledges.len();
        evicted += self.prune_milestone_pledges(now_unix, CLOSED_CONTRACT_RETENTION_SECS);

        let before = self.book_orders.len();
        let mut pruned_dex_escrow = 0u128;
        let open_order_index = &mut self.open_order_index;
        self.book_orders.retain(|_, o| {
            let keep = !o.closed && o.remaining_units > 0;
            if !keep {
                // WAL Audit M-5: remove pruned orders from the `O(log N)` price-time index so
                // `open_order_index` can never retain stale keys for evicted `book_orders`.
                open_order_index.remove(&Self::order_index_key(o));
                if !o.closed {
                    pruned_dex_escrow = pruned_dex_escrow.saturating_add(o.escrowed_xcr.bits());
                }
            }
            keep
        });
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(pruned_dex_escrow);
        let dex_evicted = before - self.book_orders.len();
        if dex_evicted > 0 {
            let highest_live = self
                .book_orders
                .values()
                .map(|o| o.seq_priority)
                .max()
                .unwrap_or(0);
            // Never reset `max_order_seq` downward when closed orders are evicted (`STATE-04`).
            self.max_order_seq = self.max_order_seq.max(highest_live);
        }
        // Every remaining entry in `book_orders` is active (`!closed && remaining_units > 0`),
        // so any count mismatch indicates prior index drift and triggers an exact rebuild.
        if self.open_order_index.len() != self.book_orders.len() {
            self.rebuild_open_order_index();
        }
        evicted += dex_evicted;

        let before = self.amm_lp_shares.len();
        self.amm_lp_shares.retain(|_, &mut s| s > 0);
        evicted += before - self.amm_lp_shares.len();

        let cur_day = now_unix / 86_400;
        // Prune expired free-transfer slots through `LedgerState` so `state_tree` stays synchronized (`STATE-01`).
        evicted += self.prune_free_transfers_before_day(cur_day);

        let before = self.held_payments.len();
        self.held_payments.retain(|_, c| !c.closed);
        evicted += before - self.held_payments.len();

        let before = self.drops.len();
        self.drops.retain(|_, rp| rp.remaining_claims > 0);
        evicted += before - self.drops.len();

        // Closed allowances stay a month for wallets checking on their payments.
        evicted += self.prune_offline_allowances(now_unix, CLOSED_CONTRACT_RETENTION_SECS);

        let before = self.cancellable_sends.len();
        self.cancellable_sends.retain(|_, s| s.is_pending());
        evicted += before - self.cancellable_sends.len();

        let before = self.recurring_mandates.len();
        self.recurring_mandates.retain(|_, m| !m.closed);
        evicted += before - self.recurring_mandates.len();

        evicted
    }

    /// Appends canonical [`WalRecord::RecordExtensionEntry`] snapshot records for every registered
    /// extension rollup in ascending `extension_id` order.
    pub fn push_extensions_snapshot(&self, out: &mut Vec<WalRecord>) {
        for &entry in self.extensions.values() {
            out.push(WalRecord::RecordExtensionEntry { entry });
        }
    }

    /// Appends canonical [`WalRecord::SetExtensionLocked`] snapshot records for every non-zero
    /// turnstile locked balance in ascending `(extension_id, asset_id)` order.
    pub fn push_extension_locked_snapshot(&self, out: &mut Vec<WalRecord>) {
        for (&(extension_id, asset_id), &amount) in &self.extension_locked {
            if !amount.is_zero() {
                out.push(WalRecord::SetExtensionLocked {
                    extension_id,
                    asset_id,
                    amount,
                });
            }
        }
    }

    /// Serializes every contract and state-extension subsystem into canonical [`WalRecord`]s.
    ///
    /// Applying these records (via [`Self::apply_snapshot_record`]) to a ledger that already has
    /// the accounts, stealth UTXOs, miner balances, and spent nullifiers rebuilds the full
    /// contract, archival, shielded-pool, and extension state with an identical
    /// `state_merkle_root()`. Canonical ordering is strictly preserved for
    /// `attested_snapshot_commitment`.
    pub fn contract_snapshot_records(&self, anchor: Option<Hash32>) -> Vec<WalRecord> {
        let mut out = Vec::new();
        for (&owner, vault) in &self.vaults {
            if vault.pending.is_empty() && vault.next_withdrawal_id == 1 {
                out.push(WalRecord::UpsertVault {
                    owner,
                    timelock_ms: vault.timelock_ms,
                    balance: vault.balance,
                    guardian_threshold: vault.guardian_threshold,
                    pq_guardian_root: vault.pq_guardian_root,
                });
            } else {
                out.push(WalRecord::UpsertVaultState {
                    tx_id: None,
                    owner,
                    vault: vault.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
        }
        for htlc in self.htlcs.values() {
            out.push(WalRecord::UpsertHtlc {
                htlc: htlc.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            });
        }
        for ch in self.pay_channels.values().filter(|c| !c.closed) {
            out.push(WalRecord::UpsertPayChan {
                channel: ch.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            });
        }
        for sv in self.script_vaults.values().filter(|v| !v.spent) {
            out.push(WalRecord::UpsertScriptVault {
                vault: sv.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            });
        }
        if !self.pq_pool_fast.is_empty() {
            out.push(self.pq_pool_fast.to_record());
        }
        if !self.signal_tally.is_empty() {
            out.push(self.signal_tally.to_record());
        }
        if !self.holder_tally.is_empty() {
            out.push(self.holder_tally.to_record());
        }
        if let Some(anchor_tx) = anchor {
            for st in self.session_states.values() {
                out.push(WalRecord::UpsertSessionState {
                    tx_id: anchor_tx,
                    state: st.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            for a in self.tokens.values() {
                out.push(WalRecord::UpsertToken {
                    tx_id: anchor_tx,
                    asset: Some(a.clone()),
                    balance_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            let live_asset_bals: Vec<(Address, Hash32, u64)> = self
                .asset_balances
                .iter()
                .filter(|&(_, &u)| u > 0)
                .map(|(&(o, aid), &u)| (o, aid, u))
                .collect();
            for chunk in live_asset_bals.chunks(32) {
                out.push(WalRecord::UpsertToken {
                    tx_id: anchor_tx,
                    asset: None,
                    balance_updates: chunk.to_vec(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            for c in self.group_pledges.values().filter(|c| c.status == 0) {
                out.push(WalRecord::UpsertGroupPledge {
                    tx_id: anchor_tx,
                    group_pledge: c.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            let live_orders: Vec<StoredOrder> = self
                .book_orders
                .values()
                .filter(|o| !o.closed && o.remaining_units > 0)
                .cloned()
                .collect();
            for chunk in live_orders.chunks(32) {
                out.push(WalRecord::UpsertOrderBook {
                    tx_id: anchor_tx,
                    order_updates: chunk.to_vec(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            if let Some(rec) = self.order_seq_snapshot_record(anchor_tx) {
                out.push(rec);
            }
            for h in self.handles.values() {
                out.push(WalRecord::UpsertHandle {
                    tx_id: anchor_tx,
                    handle: h.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            for (&(owner, lid), &lseq) in &self.lane_nonces {
                out.push(WalRecord::UpsertLaneOrBundle {
                    tx_id: anchor_tx,
                    lane_update: Some((owner, lid, lseq)),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            for art in self.deeds.values() {
                out.push(WalRecord::UpsertDeedOrEndorsement {
                    tx_id: anchor_tx,
                    deed: Some(art.clone()),
                    endorsement: None,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            for att in self.endorsements.values() {
                out.push(WalRecord::UpsertDeedOrEndorsement {
                    tx_id: anchor_tx,
                    deed: None,
                    endorsement: Some(att.clone()),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            for prop in self.polls.values() {
                out.push(WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: Some(prop.clone()),
                    delegate_update: None,
                    shield: None,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            for (&del, &delegate) in &self.poll_delegations {
                out.push(WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: None,
                    delegate_update: Some((del, delegate)),
                    shield: None,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            for sh in self.deposit_filters.values() {
                out.push(WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: None,
                    delegate_update: None,
                    shield: Some(sh.clone()),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
        }
        // `SnapshotPqPool` requires no anchor transaction ID; emit it in its exact canonical slot
        // (right after `deposit_filters`, right before `liquidity_pools`). Only non-frozen rolling
        // anchors are emitted here because frozen era roots are carried losslessly by
        // `push_archive_snapshot` (`ArchiveRecord::StateSnapshot`), preventing rolling FIFO
        // eviction when `MAX_RECENT_PQ_POOL_ROOTS` rolling anchors coexist with frozen era roots.
        let rolling_roots: Vec<Hash32> = self
            .pq_pool_roots
            .iter()
            .filter(|r| !self.pq_pool_frozen_era_roots.contains(*r))
            .copied()
            .collect();
        if !self.pq_pool_notes.is_empty()
            || !self.pq_pool_balance.is_zero()
            || !self.pq_pool_frontier.is_empty()
            || !rolling_roots.is_empty()
        {
            let note_chunks: Vec<&[Vec<u8>]> = self.pq_pool_notes.chunks(16).collect();
            let root_chunks: Vec<&[Hash32]> = rolling_roots.chunks(1024).collect();
            let records = note_chunks.len().max(root_chunks.len()).max(1);
            for i in 0..records {
                out.push(WalRecord::SnapshotPqPool {
                    nullifiers: Vec::new(),
                    notes: note_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                    roots: root_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                    frontier: self.pq_pool_frontier.clone(),
                    pool_balance: self.pq_pool_balance,
                });
            }
        }
        // Emit decoupled shielded-pool metadata (`total_notes`, `active_era`, `note_acc`,
        // `backup_root_384`, retired era roots, revival nullifiers) AFTER `SnapshotPqPool` so
        // replay sets exact `pq_pool_total_notes` even when old notes were pruned from hot RAM.
        self.push_pq_pool_meta_snapshot(&mut out);
        if let Some(anchor_tx) = anchor {
            for pool in self.liquidity_pools.values() {
                if pool.total_lp_shares > 0 || !pool.reserve_xcr.is_zero() || pool.reserve_asset > 0
                {
                    match pool.curve {
                        xcr_contracts::amm_pools::PoolCurve::ConstantProduct => {
                            out.push(WalRecord::UpsertLiquidityPool {
                                tx_id: anchor_tx,
                                pool: Some(pool.clone()),
                                lp_updates: Vec::new(),
                                order_updates: Vec::new(),
                                asset_updates: Vec::new(),
                                account_updates: Vec::new(),
                                fee_burned: Amount::ZERO,
                            });
                        }
                        xcr_contracts::amm_pools::PoolCurve::StableSwap { .. } => {
                            out.push(WalRecord::UpsertLiquidityPoolV2 {
                                tx_id: anchor_tx,
                                pool: Some(pool.clone()),
                                lp_updates: Vec::new(),
                                order_updates: Vec::new(),
                                asset_updates: Vec::new(),
                                account_updates: Vec::new(),
                                fee_burned: Amount::ZERO,
                            });
                        }
                    }
                }
            }
            let live_lp: Vec<(Address, Hash32, u64)> = self
                .amm_lp_shares
                .iter()
                .filter(|&(_, &s)| s > 0)
                .map(|(&(o, aid), &s)| (o, aid, s))
                .collect();
            for chunk in live_lp.chunks(32) {
                out.push(WalRecord::UpsertLiquidityPool {
                    tx_id: anchor_tx,
                    pool: None,
                    lp_updates: chunk.to_vec(),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            for (feed, reps) in &self.price_feeds {
                for (&rep, &(price, ts)) in reps {
                    out.push(WalRecord::UpsertPriceOrFreeTransfer {
                        tx_id: anchor_tx,
                        oracle_report: Some((feed.clone(), rep, price, ts)),
                        free_slot: None,
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    });
                }
            }
            for (&(snd, day), &used) in &self.free_transfers_used_today {
                out.push(WalRecord::UpsertPriceOrFreeTransfer {
                    tx_id: anchor_tx,
                    oracle_report: None,
                    free_slot: Some((snd, day, used)),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
            for cl in self.held_payments.values().filter(|c| !c.closed) {
                out.push(WalRecord::UpsertHeldFundsOrBurn {
                    tx_id: anchor_tx,
                    held_payment: Some(cl.clone()),
                    drop_entry: None,
                    auto_onboard_account: None,
                    asset_supply_update: None,
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    total_burned_delta: Amount::ZERO,
                });
            }
            self.offline_allowance_snapshot(anchor_tx, &mut out);
            for rp in self.drops.values().filter(|r| r.remaining_claims > 0) {
                out.push(WalRecord::UpsertHeldFundsOrBurn {
                    tx_id: anchor_tx,
                    held_payment: None,
                    drop_entry: Some(rp.clone()),
                    auto_onboard_account: None,
                    asset_supply_update: None,
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    total_burned_delta: Amount::ZERO,
                });
            }
            for (&(owner, _), &(pk, role, bind_id)) in &self.role_proxies {
                if role > 0 {
                    out.push(WalRecord::UpsertRestrictedKey {
                        tx_id: anchor_tx,
                        proxy_bind: Some((owner, pk, role, bind_id)),
                        poll: None,
                        order_updates: Vec::new(),
                        asset_updates: Vec::new(),
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    });
                }
            }
            out.extend(self.trade_key_snapshot(anchor_tx));
            out.extend(self.cancellable_send_snapshot(anchor_tx));
            self.push_copilot_snapshot(anchor_tx, &mut out);
            self.push_milestone_pledge_snapshot(anchor_tx, &mut out);
            self.push_recurring_mandate_snapshot(anchor_tx, &mut out);
        }
        self.push_guardian_snapshot(anchor, &mut out);
        self.push_family_snapshot(anchor, &mut out);
        self.push_legacy_snapshot(&mut out);
        self.push_estate_escrow_snapshot(&mut out);
        self.push_key_record_snapshot(&mut out);
        self.push_archive_snapshot(&mut out);
        self.push_release_handover_snapshot(&mut out);
        self.push_fee_year_snapshot(&mut out);
        self.push_work_rate_snapshot(&mut out);
        self.push_forwarding_phi_snapshot(&mut out);
        self.push_extensions_snapshot(&mut out);
        self.push_extension_locked_snapshot(&mut out);
        self.push_swap_offers_snapshot(&mut out);
        self.push_state_bond_locks_snapshot(&mut out);
        self.push_compacted_legacies_snapshot(&mut out);

        out
    }

    /// Convenience wrapper around [`debited_accounts_of_record`].
    #[inline]
    pub fn debited_accounts_of(&self, record: &WalRecord) -> Vec<Address> {
        debited_accounts_of_record(self, record)
    }

    /// Convenience wrapper around [`debited_accounts_of_records`].
    #[inline]
    pub fn debited_accounts_of_batch(&self, records: &[WalRecord]) -> Vec<Address> {
        debited_accounts_of_records(self, records)
    }
}

/// Read-only view of the small subset of [`LedgerState`] fields needed by debit detection.
trait DebitStateLookup {
    fn account(&self, addr: &Address) -> Option<&StoredAccount>;
    fn has_account(&self, addr: &Address) -> bool {
        self.account(addr).is_some()
    }
    fn asset_balance(&self, owner: &Address, asset_id: &Hash32) -> u64;
    fn lp_shares(&self, owner: &Address, asset_id: &Hash32) -> u64;
    fn order_is_open(&self, order_id: &Hash32) -> bool;
    fn swap_offer(&self, offer_id: &Hash32) -> Option<&AtomicSwapOffer>;
    fn extension(&self, extension_id: &Hash32) -> Option<&ExtensionRegistryEntry>;
    fn extension_locked(&self, extension_id: &Hash32, asset_id: &Hash32) -> Amount;
}

impl DebitStateLookup for LedgerState {
    #[inline]
    fn account(&self, addr: &Address) -> Option<&StoredAccount> {
        self.accounts.get(addr)
    }

    #[inline]
    fn asset_balance(&self, owner: &Address, asset_id: &Hash32) -> u64 {
        self.asset_balances
            .get(&(*owner, *asset_id))
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    fn lp_shares(&self, owner: &Address, asset_id: &Hash32) -> u64 {
        self.amm_lp_shares
            .get(&(*owner, *asset_id))
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    fn order_is_open(&self, order_id: &Hash32) -> bool {
        self.book_orders
            .get(order_id)
            .is_some_and(|prev| !prev.closed)
    }

    #[inline]
    fn swap_offer(&self, offer_id: &Hash32) -> Option<&AtomicSwapOffer> {
        self.swap_offers.get(offer_id)
    }

    #[inline]
    fn extension(&self, extension_id: &Hash32) -> Option<&ExtensionRegistryEntry> {
        self.extensions.get(extension_id)
    }

    #[inline]
    fn extension_locked(&self, extension_id: &Hash32, asset_id: &Hash32) -> Amount {
        self.extension_locked
            .get(&(*extension_id, *asset_id))
            .copied()
            .unwrap_or(Amount::ZERO)
    }
}

/// Zero-full-clone read-through overlay used by [`debited_accounts_of_records`] so multi-record
/// batches see intermediate balance/asset/order/offer/extension mutations in `O(touched keys)`.
struct DebitOverlay<'a> {
    base: &'a LedgerState,
    accounts: BTreeMap<Address, Option<StoredAccount>>,
    asset_balances: BTreeMap<(Address, Hash32), u64>,
    amm_lp_shares: BTreeMap<(Address, Hash32), u64>,
    book_orders: BTreeMap<Hash32, bool>,
    swap_offers: BTreeMap<Hash32, Option<AtomicSwapOffer>>,
    extensions: BTreeMap<Hash32, ExtensionRegistryEntry>,
    extension_locked: BTreeMap<(Hash32, Hash32), Amount>,
}

impl<'a> DebitOverlay<'a> {
    fn new(base: &'a LedgerState) -> Self {
        Self {
            base,
            accounts: BTreeMap::new(),
            asset_balances: BTreeMap::new(),
            amm_lp_shares: BTreeMap::new(),
            book_orders: BTreeMap::new(),
            swap_offers: BTreeMap::new(),
            extensions: BTreeMap::new(),
            extension_locked: BTreeMap::new(),
        }
    }

    fn apply_account_balance(&mut self, addr: Address, new_balance: Amount) {
        let current = match self.accounts.get(&addr) {
            Some(opt) => opt.clone(),
            None => self.base.accounts.get(&addr).cloned(),
        };
        if let Some(mut stored) = current {
            stored.state.balance = new_balance;
            self.accounts.insert(addr, Some(stored));
        }
    }

    fn apply_asset_updates(&mut self, updates: &[(Address, Hash32, u64)]) {
        for &(owner, asset_id, new_units) in updates {
            self.asset_balances.insert((owner, asset_id), new_units);
        }
    }

    fn apply_order_updates(&mut self, orders: &[StoredOrder]) {
        for ord in orders {
            if ord.order_id == Hash32::ZERO
                && ord.closed
                && ord.remaining_units == 0
                && ord.escrowed_xcr.is_zero()
            {
                continue;
            }
            let open = !ord.closed && ord.remaining_units > 0;
            self.book_orders.insert(ord.order_id, open);
        }
    }

    fn advance(&mut self, rec: &WalRecord) {
        match rec {
            WalRecord::UpsertAccount {
                address,
                public_key,
                state,
            } => {
                self.accounts.insert(
                    *address,
                    Some(StoredAccount {
                        public_key: *public_key,
                        state: state.clone(),
                    }),
                );
            }
            WalRecord::RecordFastFinality {
                sender,
                new_nonce,
                new_balance,
                new_daily_spent,
                day_index,
                ..
            } => {
                let current = match self.accounts.get(sender) {
                    Some(opt) => opt.clone(),
                    None => self.base.accounts.get(sender).cloned(),
                };
                if let Some(mut stored) = current {
                    stored.state.nonce = *new_nonce;
                    stored.state.balance = *new_balance;
                    stored.state.daily_spent = *new_daily_spent;
                    stored.state.current_day = *day_index;
                    self.accounts.insert(*sender, Some(stored));
                }
            }
            WalRecord::ClaimStealthUtxo {
                claimant_account,
                new_account_balance,
                ..
            } => {
                self.apply_account_balance(*claimant_account, *new_account_balance);
            }
            WalRecord::SettleCheck {
                auto_onboard_account,
                account_updates,
                ..
            }
            | WalRecord::UpsertOfflineAllowance {
                auto_onboard_account,
                account_updates,
                ..
            } => {
                if let Some((addr, pk, st)) = auto_onboard_account {
                    self.accounts.insert(
                        *addr,
                        Some(StoredAccount {
                            public_key: *pk,
                            state: st.clone(),
                        }),
                    );
                }
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::UpsertHeldFundsOrBurn {
                auto_onboard_account,
                asset_updates,
                account_updates,
                ..
            } => {
                if let Some((addr, pk, st)) = auto_onboard_account {
                    self.accounts.insert(
                        *addr,
                        Some(StoredAccount {
                            public_key: *pk,
                            state: st.clone(),
                        }),
                    );
                }
                self.apply_asset_updates(asset_updates);
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::UpsertToken {
                balance_updates,
                account_updates,
                ..
            } => {
                self.apply_asset_updates(balance_updates);
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::UpsertOrderBook {
                order_updates,
                asset_updates,
                account_updates,
                ..
            }
            | WalRecord::UpsertLaneOrBundle {
                order_updates,
                asset_updates,
                account_updates,
                ..
            }
            | WalRecord::UpsertRestrictedKey {
                order_updates,
                asset_updates,
                account_updates,
                ..
            }
            | WalRecord::UpsertTradeKey {
                order_updates,
                asset_updates,
                account_updates,
                ..
            } => {
                self.apply_order_updates(order_updates);
                self.apply_asset_updates(asset_updates);
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::UpsertLiquidityPool {
                lp_updates,
                order_updates,
                asset_updates,
                account_updates,
                ..
            }
            | WalRecord::UpsertLiquidityPoolV2 {
                lp_updates,
                order_updates,
                asset_updates,
                account_updates,
                ..
            } => {
                for &(owner, asset_id, shares) in lp_updates {
                    self.amm_lp_shares.insert((owner, asset_id), shares);
                }
                self.apply_order_updates(order_updates);
                self.apply_asset_updates(asset_updates);
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::SetKeyRecord {
                address,
                record,
                account_updates,
                ..
            } => {
                let current = match self.accounts.get(address) {
                    Some(opt) => opt.clone(),
                    None => self.base.accounts.get(address).cloned(),
                };
                if let Some(mut stored) = current {
                    stored.public_key = record.active_pubkey;
                    stored.state.aux_commitment =
                        xcr_contracts::key_rotation::key_record_commitment(address, Some(record));
                    self.accounts.insert(*address, Some(stored));
                }
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::Archive(ArchiveRecord::Archive { addresses, .. }) => {
                for &addr in addresses {
                    self.accounts.insert(addr, None);
                }
            }
            WalRecord::Archive(ArchiveRecord::Revive { leaf, .. }) => {
                let current = match self.accounts.get(&leaf.address) {
                    Some(opt) => opt.clone(),
                    None => self.base.accounts.get(&leaf.address).cloned(),
                };
                let next = match current {
                    Some(mut stored) => {
                        stored.state.balance = stored.state.balance.saturating_add(leaf.balance);
                        stored.state.nonce = stored.state.nonce.max(leaf.nonce);
                        stored
                    }
                    None => StoredAccount {
                        public_key: leaf.public_key,
                        state: xcr_primitives::AccountState {
                            balance: leaf.balance,
                            nonce: leaf.nonce,
                            daily_spent: Amount::ZERO,
                            daily_limit: leaf.daily_limit,
                            current_day: 0,
                            last_touched_epoch: leaf.archived_at_epoch,
                            aux_commitment: leaf.aux_commitment,
                        },
                    },
                };
                self.accounts.insert(leaf.address, Some(next));
            }
            WalRecord::RecordExtensionEntry { entry } => {
                self.extensions.insert(entry.extension_id, *entry);
            }
            WalRecord::SetExtensionLocked {
                extension_id,
                asset_id,
                amount,
            } => {
                self.extension_locked
                    .insert((*extension_id, *asset_id), *amount);
            }
            WalRecord::UpsertSwapOffer { offer } => {
                self.swap_offers.insert(offer.offer_id, Some(offer.clone()));
            }
            WalRecord::RemoveSwapOffer { offer_id } => {
                self.swap_offers.insert(*offer_id, None);
            }
            WalRecord::UpsertHtlc {
                account_updates, ..
            }
            | WalRecord::UpsertPayChan {
                account_updates, ..
            }
            | WalRecord::UpsertScriptVault {
                account_updates, ..
            }
            | WalRecord::UpsertSessionState {
                account_updates, ..
            }
            | WalRecord::UpsertGroupPledge {
                account_updates, ..
            }
            | WalRecord::UpsertHandle {
                account_updates, ..
            }
            | WalRecord::ReleaseHandle {
                account_updates, ..
            }
            | WalRecord::UpsertDeedOrEndorsement {
                account_updates, ..
            }
            | WalRecord::UpsertGovOrShield {
                account_updates, ..
            }
            | WalRecord::UpsertPriceOrFreeTransfer {
                account_updates, ..
            }
            | WalRecord::UpsertPqPool {
                account_updates, ..
            }
            | WalRecord::UpsertCancellableSend {
                account_updates, ..
            }
            | WalRecord::UpsertCopilot {
                account_updates, ..
            }
            | WalRecord::UpsertMilestonePledge {
                account_updates, ..
            }
            | WalRecord::UpsertRecurringMandate {
                account_updates, ..
            }
            | WalRecord::UpsertVaultState {
                account_updates, ..
            } => {
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::PublishKeyBundle { .. }
            | WalRecord::OpenSeal { .. }
            | WalRecord::RecordSealCompute { .. }
            | WalRecord::RestoreReleaseHandover { .. }
            | WalRecord::SetPqPoolFastState { .. }
            | WalRecord::SetSignalTally { .. }
            | WalRecord::SetHolderTally { .. }
            | WalRecord::SetTrailingFeeEms { .. }
            | WalRecord::RecordEpochSettlement { .. }
            | WalRecord::UpsertVault { .. }
            | WalRecord::KeepStealthRemainder { .. }
            | WalRecord::RecordSpentNullifiers { .. }
            | WalRecord::UpsertGuardianKey { .. }
            | WalRecord::UpsertLimitedKeyLimits { .. }
            | WalRecord::LimitedKeySpendNote(_)
            | WalRecord::UpsertLegacyState { .. }
            | WalRecord::UpsertEstateEscrow { .. }
            | WalRecord::Archive(ArchiveRecord::Snapshot { .. })
            | WalRecord::Archive(ArchiveRecord::StateSnapshot { .. })
            | WalRecord::SetWorkRate { .. }
            | WalRecord::SetForwardingPhi { .. }
            | WalRecord::SnapshotPqPool { .. }
            | WalRecord::RecordPayoutRoot { .. }
            | WalRecord::RecordArchivedBatchRoot { .. }
            | WalRecord::RecordHolderTallyRoot { .. }
            | WalRecord::SetPqPoolMeta { .. }
            | WalRecord::SetStateBondLock { .. }
            | WalRecord::SetCompactedLegacies { .. } => {}
        }
    }
}

impl DebitStateLookup for DebitOverlay<'_> {
    fn account(&self, addr: &Address) -> Option<&StoredAccount> {
        match self.accounts.get(addr) {
            Some(opt) => opt.as_ref(),
            None => self.base.accounts.get(addr),
        }
    }

    fn asset_balance(&self, owner: &Address, asset_id: &Hash32) -> u64 {
        self.asset_balances
            .get(&(*owner, *asset_id))
            .copied()
            .unwrap_or_else(|| self.base.asset_balance(owner, asset_id))
    }

    fn lp_shares(&self, owner: &Address, asset_id: &Hash32) -> u64 {
        self.amm_lp_shares
            .get(&(*owner, *asset_id))
            .copied()
            .unwrap_or_else(|| self.base.lp_shares(owner, asset_id))
    }

    fn order_is_open(&self, order_id: &Hash32) -> bool {
        self.book_orders
            .get(order_id)
            .copied()
            .unwrap_or_else(|| self.base.order_is_open(order_id))
    }

    fn swap_offer(&self, offer_id: &Hash32) -> Option<&AtomicSwapOffer> {
        match self.swap_offers.get(offer_id) {
            Some(opt) => opt.as_ref(),
            None => self.base.swap_offers.get(offer_id),
        }
    }

    fn extension(&self, extension_id: &Hash32) -> Option<&ExtensionRegistryEntry> {
        self.extensions
            .get(extension_id)
            .or_else(|| self.base.extensions.get(extension_id))
    }

    fn extension_locked(&self, extension_id: &Hash32, asset_id: &Hash32) -> Amount {
        self.extension_locked
            .get(&(*extension_id, *asset_id))
            .copied()
            .unwrap_or_else(|| self.base.extension_locked(extension_id, asset_id))
    }
}

fn push_unique_addr(out: &mut Vec<Address>, addr: Address) {
    if !out.contains(&addr) {
        out.push(addr);
    }
}

fn collect_asset_and_order_debits<S: DebitStateLookup>(
    state: &S,
    asset_updates: &[(Address, Hash32, u64)],
    order_updates: &[StoredOrder],
    out: &mut Vec<Address>,
) {
    for (owner, asset_id, new_units) in asset_updates {
        if *new_units < state.asset_balance(owner, asset_id) && state.has_account(owner) {
            push_unique_addr(out, *owner);
        }
    }
    for ord in order_updates {
        if ord.closed && state.order_is_open(&ord.order_id) && state.has_account(&ord.maker) {
            push_unique_addr(out, ord.maker);
        }
    }
}

fn collect_debited_accounts<S: DebitStateLookup>(
    state: &S,
    record: &WalRecord,
    out: &mut Vec<Address>,
) {
    for (address, new_balance) in record.account_updates() {
        if state
            .account(address)
            .is_some_and(|held| *new_balance < held.state.balance)
        {
            push_unique_addr(out, *address);
        }
    }

    // Exhaustive match over EVERY `WalRecord` variant (no `_ => {}` wildcard) so adding any new
    // WAL variant requires explicitly deciding its spend-guard debit semantics.
    match record {
        WalRecord::UpsertAccount {
            address,
            public_key,
            state: new_pstate,
        } => {
            if let Some(held) = state.account(address) {
                let only_credited = *public_key == held.public_key
                    && new_pstate.balance >= held.state.balance
                    && new_pstate.nonce == held.state.nonce
                    && new_pstate.daily_spent == held.state.daily_spent
                    && new_pstate.daily_limit == held.state.daily_limit
                    && new_pstate.current_day == held.state.current_day
                    && new_pstate.aux_commitment == held.state.aux_commitment;
                if !only_credited {
                    push_unique_addr(out, *address);
                }
            }
        }
        WalRecord::RecordFastFinality {
            sender,
            new_nonce,
            new_balance,
            new_daily_spent,
            ..
        } => {
            if let Some(held) = state.account(sender)
                && (*new_balance < held.state.balance
                    || *new_daily_spent > held.state.daily_spent
                    || *new_nonce != held.state.nonce)
            {
                push_unique_addr(out, *sender);
            }
        }
        WalRecord::ClaimStealthUtxo {
            claimant_account,
            new_account_balance,
            ..
        } => {
            if state
                .account(claimant_account)
                .is_some_and(|held| *new_account_balance < held.state.balance)
            {
                push_unique_addr(out, *claimant_account);
            }
        }
        WalRecord::SetKeyRecord { tx_id, address, .. } => {
            // A live key change alters who may spend from the account and must be reserved by the
            // seal (`docs/CONSENSUS_PONC.md` §4.2.2, `docs/KEY_ROTATION_PLAN.md` §4).
            if tx_id.is_some() && state.has_account(address) {
                push_unique_addr(out, *address);
            }
        }
        WalRecord::UpsertLaneOrBundle {
            lane_update,
            order_updates,
            asset_updates,
            account_updates,
            fee_burned,
            ..
        } => {
            if let Some((owner, _, _)) = lane_update
                && state.has_account(owner)
            {
                push_unique_addr(out, *owner);
            }
            collect_asset_and_order_debits(state, asset_updates, order_updates, out);
            if !fee_burned.is_zero()
                && account_updates.len() == 1
                && state.has_account(&account_updates[0].0)
            {
                push_unique_addr(out, account_updates[0].0);
            }
        }
        WalRecord::UpsertLiquidityPool {
            lp_updates,
            order_updates,
            asset_updates,
            ..
        }
        | WalRecord::UpsertLiquidityPoolV2 {
            lp_updates,
            order_updates,
            asset_updates,
            ..
        } => {
            for (owner, asset_id, new_lp) in lp_updates {
                if *new_lp < state.lp_shares(owner, asset_id) && state.has_account(owner) {
                    push_unique_addr(out, *owner);
                }
            }
            collect_asset_and_order_debits(state, asset_updates, order_updates, out);
        }
        WalRecord::UpsertOrderBook {
            order_updates,
            asset_updates,
            ..
        } => {
            collect_asset_and_order_debits(state, asset_updates, order_updates, out);
        }
        WalRecord::UpsertToken {
            balance_updates, ..
        } => {
            collect_asset_and_order_debits(state, balance_updates, &[], out);
        }
        WalRecord::UpsertHeldFundsOrBurn { asset_updates, .. } => {
            collect_asset_and_order_debits(state, asset_updates, &[], out);
        }
        WalRecord::UpsertTradeKey {
            key,
            order_updates,
            asset_updates,
            ..
        } => {
            if state.has_account(&key.owner) {
                push_unique_addr(out, key.owner);
            }
            collect_asset_and_order_debits(state, asset_updates, order_updates, out);
        }
        WalRecord::UpsertRestrictedKey {
            proxy_bind,
            order_updates,
            asset_updates,
            ..
        } => {
            if let Some((owner, _, _, _)) = proxy_bind
                && state.has_account(owner)
            {
                push_unique_addr(out, *owner);
            }
            collect_asset_and_order_debits(state, asset_updates, order_updates, out);
        }
        WalRecord::UpsertPriceOrFreeTransfer {
            oracle_report,
            free_slot,
            ..
        } => {
            if let Some((_, reporter, _, _)) = oracle_report
                && state.has_account(reporter)
            {
                push_unique_addr(out, *reporter);
            }
            if let Some((sender, _, _)) = free_slot
                && state.has_account(sender)
            {
                push_unique_addr(out, *sender);
            }
        }
        WalRecord::UpsertSwapOffer { offer } => {
            let prev_amt = state
                .swap_offer(&offer.offer_id)
                .map_or(Amount::ZERO, |o| o.xcr_amount);
            if offer.xcr_amount > prev_amt && state.has_account(&offer.maker_address) {
                push_unique_addr(out, offer.maker_address);
            }
        }
        WalRecord::RemoveSwapOffer { offer_id } => {
            if let Some(prev) = state.swap_offer(offer_id)
                && state.has_account(&prev.maker_address)
            {
                push_unique_addr(out, prev.maker_address);
            }
        }
        WalRecord::RecordExtensionEntry { entry } => {
            let prev_bond = state
                .extension(&entry.extension_id)
                .map_or(Amount::ZERO, |e| e.bond);
            if entry.bond > prev_bond && state.has_account(&entry.owner) {
                push_unique_addr(out, entry.owner);
            }
        }
        WalRecord::SetExtensionLocked {
            extension_id,
            asset_id,
            amount,
        } => {
            // Reducing a turnstile's locked asset balance draws from the extension's vault
            // controlled by `entry.owner`. Increasing it is backed by a separate depositor debit.
            let prev_locked = state.extension_locked(extension_id, asset_id);
            if *amount < prev_locked
                && let Some(entry) = state.extension(extension_id)
                && state.has_account(&entry.owner)
            {
                push_unique_addr(out, entry.owner);
            }
        }
        WalRecord::Archive(ArchiveRecord::Archive { addresses, .. }) => {
            for addr in addresses {
                if state.has_account(addr) {
                    push_unique_addr(out, *addr);
                }
            }
        }
        WalRecord::Archive(
            ArchiveRecord::Revive { .. }
            | ArchiveRecord::Snapshot { .. }
            | ArchiveRecord::StateSnapshot { .. },
        ) => {}
        // Variants whose only possible account debits are carried in `account_updates()` (already
        // checked above):
        WalRecord::UpsertHtlc { .. }
        | WalRecord::UpsertPayChan { .. }
        | WalRecord::SettleCheck { .. }
        | WalRecord::UpsertScriptVault { .. }
        | WalRecord::UpsertSessionState { .. }
        | WalRecord::UpsertGroupPledge { .. }
        | WalRecord::UpsertHandle { .. }
        | WalRecord::ReleaseHandle { .. }
        | WalRecord::UpsertDeedOrEndorsement { .. }
        | WalRecord::UpsertGovOrShield { .. }
        | WalRecord::UpsertPqPool { .. }
        | WalRecord::UpsertOfflineAllowance { .. }
        | WalRecord::UpsertCancellableSend { .. }
        | WalRecord::UpsertCopilot { .. }
        | WalRecord::UpsertMilestonePledge { .. }
        | WalRecord::UpsertRecurringMandate { .. }
        | WalRecord::UpsertVaultState { .. } => {}
        // Variants that never debit a hot account:
        WalRecord::PublishKeyBundle { .. }
        | WalRecord::OpenSeal { .. }
        | WalRecord::RecordSealCompute { .. }
        | WalRecord::RestoreReleaseHandover { .. }
        | WalRecord::SetPqPoolFastState { .. }
        | WalRecord::SetSignalTally { .. }
        | WalRecord::SetHolderTally { .. }
        | WalRecord::SetTrailingFeeEms { .. }
        | WalRecord::RecordEpochSettlement { .. }
        | WalRecord::UpsertVault { .. }
        | WalRecord::KeepStealthRemainder { .. }
        | WalRecord::RecordSpentNullifiers { .. }
        | WalRecord::UpsertGuardianKey { .. }
        | WalRecord::UpsertLimitedKeyLimits { .. }
        | WalRecord::LimitedKeySpendNote(_)
        | WalRecord::UpsertLegacyState { .. }
        | WalRecord::UpsertEstateEscrow { .. }
        | WalRecord::SetWorkRate { .. }
        | WalRecord::SetForwardingPhi { .. }
        | WalRecord::SnapshotPqPool { .. }
        | WalRecord::RecordPayoutRoot { .. }
        | WalRecord::RecordArchivedBatchRoot { .. }
        | WalRecord::RecordHolderTallyRoot { .. }
        | WalRecord::SetPqPoolMeta { .. }
        | WalRecord::SetStateBondLock { .. }
        | WalRecord::SetCompactedLegacies { .. } => {}
    }
}

/// Returns every account debited or spending-authority-modified by `rec` relative to `state`
/// (`NODE-01`), deduplicated in deterministic first-seen order.
pub fn debited_accounts_of_record(state: &LedgerState, rec: &WalRecord) -> Vec<Address> {
    let mut out = Vec::new();
    collect_debited_accounts(state, rec, &mut out);
    out
}

/// Returns every account debited or spending-authority-modified across an ordered slice of
/// `records` relative to `state`, tracking intermediate balances, assets, LP shares, orders,
/// swap offers, and extension state in an `O(touched keys)` read-through overlay without cloning
/// `state`.
pub fn debited_accounts_of_records(state: &LedgerState, records: &[WalRecord]) -> Vec<Address> {
    let mut out = Vec::new();
    if records.is_empty() {
        return out;
    }
    if records.len() == 1 {
        collect_debited_accounts(state, &records[0], &mut out);
        return out;
    }
    let mut overlay = DebitOverlay::new(state);
    for rec in records {
        collect_debited_accounts(&overlay, rec, &mut out);
        overlay.advance(rec);
    }
    out
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
    use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
    use xcr_contracts::key_rotation::KeyRecord;
    use xcr_contracts::keys::account_keypair;
    use xcr_contracts::restricted_keys::{KEY_ROLE_TRADE_ONLY, TradeKeyBand, TradeKeyUsage};
    use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32, VaultState};

    use super::*;
    use crate::archival::ArchiveRecord;
    use crate::cancellable_sends::{
        CANCELLABLE_CANCELLED, CANCELLABLE_PENDING, StoredCancellableSend,
    };
    use crate::cosigner_cancel::StoredCopilot;
    use crate::family::{StoredLimitedKeyLimits, StoredLimitedKeySpend};
    use crate::guardian::StoredGuardianKey;
    use crate::inheritance::StoredLegacyState;
    use crate::ledger_apply::MAX_RECENT_PQ_POOL_ROOTS;
    use crate::records::{
        StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement, StoredGroupPledge,
        StoredHeldPayment, StoredHtlc, StoredLiquidityPool, StoredOnchainHandle, StoredOrder,
        StoredPayChannel, StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
    };
    use crate::recurring_mandates::StoredRecurringMandate;
    use crate::trade_keys::StoredTradeKey;

    fn hash_u64(v: u64) -> Hash32 {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&v.to_le_bytes());
        Hash32(b)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_order(
        tag: u8,
        seq: u64,
        maker: Address,
        asset_id: Hash32,
        is_sell_asset: bool,
        price: u128,
        remaining_units: u64,
        escrowed_xcr: Amount,
        closed: bool,
    ) -> StoredOrder {
        StoredOrder {
            order_id: Hash32([tag; 32]),
            seq_priority: seq,
            maker,
            asset_id,
            is_sell_asset,
            remaining_units,
            price_bits_per_unit: price,
            escrowed_xcr,
            closed,
        }
    }

    fn make_swap_offer(tag: u8, maker_kp: &xcr_crypto::Keypair, xcr: u128) -> AtomicSwapOffer {
        AtomicSwapOffer {
            offer_id: Hash32([tag; 32]),
            maker_address: maker_kp.address(),
            maker_pubkey: maker_kp.public_key(),
            xcr_amount: Amount::from_bits(xcr),
            counter_asset: String::from("BTC"),
            counter_amount: String::from("0.1"),
            hashlock: Hash32([tag.wrapping_add(1); 32]),
            timelock_secs: 3_600,
            expiry_unix: 2_000_000_000,
            signature_bytes: vec![0xAB; 64],
        }
    }

    #[test]
    fn prune_closed_contracts_keeps_open_order_index_and_state_root_in_sync() {
        let mut state = LedgerState::new();
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let asset = Hash32([0xAA; 32]);

        let open_bid = make_order(
            0x01,
            10,
            alice.address(),
            asset,
            false,
            500,
            5,
            Amount::from_bits(2_500),
            false,
        );
        let closed_bid = make_order(
            0x02,
            25,
            alice.address(),
            asset,
            false,
            600,
            0,
            Amount::ZERO,
            true,
        );
        let zero_rem_bid = make_order(
            0x03,
            30,
            alice.address(),
            asset,
            false,
            700,
            0,
            Amount::ZERO,
            false,
        );
        let open_ask = make_order(
            0x04,
            15,
            bob.address(),
            asset,
            true,
            520,
            8,
            Amount::ZERO,
            false,
        );

        // Insert open orders via WAL so `state_tree` and `open_order_index` stay canonical.
        state.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: hash_u64(1),
                order_updates: vec![open_bid.clone(), open_ask.clone()],
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        // Simulate legacy/desynced closed & zero-remaining orders still sitting in both
        // `book_orders` and `open_order_index`, plus a ghost key in `open_order_index`.
        state
            .book_orders
            .insert(closed_bid.order_id, closed_bid.clone());
        state
            .open_order_index
            .insert(LedgerState::order_index_key(&closed_bid), ());
        state
            .book_orders
            .insert(zero_rem_bid.order_id, zero_rem_bid.clone());
        state.max_order_seq = 30;
        // Sync `state_tree` with the manually raised `max_order_seq` high-water mark before pruning,
        // then re-introduce stale keys in `open_order_index` to verify M-5 removal + self-healing.
        state.recompute_state_tree();
        state
            .open_order_index
            .insert(LedgerState::order_index_key(&closed_bid), ());
        state
            .open_order_index
            .insert(LedgerState::order_index_key(&zero_rem_bid), ());
        let ghost_key = (asset, true, 0u128, 99u64, Hash32([0xFF; 32]));
        state.open_order_index.insert(ghost_key, ());

        // Add closed/expired contracts of other kinds as well.
        state.htlcs.insert(
            hash_u64(10),
            StoredHtlc {
                escrow_id: hash_u64(10),
                sender: alice.address(),
                recipient: bob.address(),
                amount: Amount::from_bits(100),
                hashlock: hash_u64(11),
                expiry_unix: 1_000,
                status: 1,
                revealed_preimage: Some([0x77; 32]),
            },
        );
        state.htlcs.insert(
            hash_u64(12),
            StoredHtlc {
                escrow_id: hash_u64(12),
                sender: alice.address(),
                recipient: bob.address(),
                amount: Amount::from_bits(100),
                hashlock: hash_u64(13),
                expiry_unix: 5_000,
                status: 1,
                revealed_preimage: Some([0x88; 32]),
            },
        );
        state.asset_balances.insert((alice.address(), asset), 0);
        state.amm_lp_shares.insert((alice.address(), asset), 0);
        state.script_vaults.insert(
            hash_u64(14),
            StoredScriptVault {
                vault_id: hash_u64(14),
                depositor: alice.address(),
                amount: Amount::from_bits(50),
                script_hash: hash_u64(15),
                spent: true,
            },
        );
        state.cancellable_sends.insert(
            hash_u64(16),
            StoredCancellableSend {
                send_id: hash_u64(16),
                sender: alice.address(),
                recipient: bob.address(),
                amount: Amount::from_bits(20),
                cancel_until_unix: 100,
                status: CANCELLABLE_CANCELLED,
                copilot_at_creation: None,
            },
        );

        let root_before = state.state_merkle_root();
        let evicted = state
            .prune_closed_contracts(1_000 + HTLC_PREIMAGE_GRACE_SECS, HTLC_PREIMAGE_GRACE_SECS);
        // 2 book orders + 1 expired HTLC + 1 zero asset + 1 zero LP + 1 spent script vault + 1 cancelled send = 7
        assert_eq!(evicted, 7);
        assert_eq!(state.book_orders.len(), 2);
        assert_eq!(state.open_order_index.len(), 2);
        assert!(!state.open_order_index.contains_key(&ghost_key));
        assert!(
            !state
                .open_order_index
                .contains_key(&LedgerState::order_index_key(&closed_bid))
        );
        assert!(
            !state
                .open_order_index
                .contains_key(&LedgerState::order_index_key(&zero_rem_bid))
        );
        assert_eq!(state.best_open_bids(&asset, 10).len(), 1);
        assert_eq!(
            state.best_open_bids(&asset, 10)[0].order_id,
            open_bid.order_id
        );
        assert_eq!(state.best_open_asks(&asset, 10).len(), 1);
        assert_eq!(
            state.best_open_asks(&asset, 10)[0].order_id,
            open_ask.order_id
        );
        // `max_order_seq` high-water mark preserved (`STATE-04`).
        assert_eq!(state.max_order_seq, 30);
        // Settled HTLC still inside grace period retained; expired one evicted.
        assert!(!state.htlcs.contains_key(&hash_u64(10)));
        assert!(state.htlcs.contains_key(&hash_u64(12)));
        assert_eq!(state.locked_contracts_total_bits, 2_500);
        assert_eq!(state.state_merkle_root(), root_before);

        let root_after = state.state_merkle_root();
        state.recompute_state_tree();
        assert_eq!(state.state_merkle_root(), root_after);
    }

    #[test]
    fn contract_snapshot_records_roundtrips_all_state_maps_and_archival_fields_losslessly() {
        let mut src = LedgerState::new();
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let carol = account_keypair(&[0x33; 32]);
        let dave = account_keypair(&[0x44; 32]);
        let asset = Hash32([0xA5; 32]);
        let ext_id = Hash32([0xE7; 32]);

        for kp in [&alice, &bob, &carol, &dave] {
            src.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(
                        Amount::from_bits(1_000_000),
                        Amount::from_bits(500_000),
                    ),
                },
                true,
            );
        }
        let anchor = hash_u64(0xCAFE);
        src.insert_nullifier_mem(anchor, true);
        src.finalized_txs.insert(anchor);

        // Populate core contracts + newer maps (`extensions`, `extension_locked`, `swap_offers`).
        src.apply_in_memory(
            WalRecord::UpsertVault {
                owner: alice.address(),
                timelock_ms: 86_400_000,
                balance: Amount::from_bits(40_000),
                guardian_threshold: 1,
                pq_guardian_root: Hash32([0x05; 32]),
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertHtlc {
                htlc: StoredHtlc {
                    escrow_id: hash_u64(100),
                    sender: alice.address(),
                    recipient: bob.address(),
                    amount: Amount::from_bits(1_500),
                    hashlock: hash_u64(101),
                    expiry_unix: 2_000_000_000,
                    status: 0,
                    revealed_preimage: None,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertPayChan {
                channel: StoredPayChannel {
                    channel_id: hash_u64(102),
                    payer: alice.address(),
                    payer_pubkey: alice.public_key(),
                    payee: bob.address(),
                    deposit: Amount::from_bits(2_000),
                    expiry_unix: 2_000_000_000,
                    closed: false,
                    settled_amount: Amount::ZERO,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertScriptVault {
                vault: StoredScriptVault {
                    vault_id: hash_u64(103),
                    depositor: alice.address(),
                    amount: Amount::from_bits(3_000),
                    script_hash: hash_u64(104),
                    spent: false,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertSessionState {
                tx_id: hash_u64(105),
                state: StoredSessionState {
                    session_id: hash_u64(106),
                    cumulative_spent: Amount::from_bits(77),
                    revoked: false,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: hash_u64(107),
                asset: Some(StoredToken {
                    asset_id: asset,
                    issuer: alice.address(),
                    ticker: String::from("TKN"),
                    total_supply: 10_000,
                    decimals: 6,
                }),
                balance_updates: vec![
                    (alice.address(), asset, 6_000),
                    (bob.address(), asset, 4_000),
                ],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertGroupPledge {
                tx_id: hash_u64(108),
                group_pledge: StoredGroupPledge {
                    group_pledge_id: hash_u64(109),
                    creator: alice.address(),
                    beneficiary: bob.address(),
                    title: String::from("Pledge"),
                    goal_amount: Amount::from_bits(10_000),
                    deadline_unix: 2_000_000_000,
                    status: 0,
                    pledges: vec![(alice.address(), Amount::from_bits(2_500))],
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: hash_u64(110),
                order_updates: vec![make_order(
                    0x21,
                    7,
                    alice.address(),
                    asset,
                    false,
                    100,
                    10,
                    Amount::from_bits(1_000),
                    false,
                )],
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertHandle {
                tx_id: hash_u64(111),
                handle: StoredOnchainHandle {
                    name: String::from("alice"),
                    owner: alice.address(),
                    owner_pubkey: alice.public_key(),
                    stealth_uri: String::from("xcr:stealth:alice"),
                    owner_since_epoch: 10,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertLaneOrBundle {
                tx_id: hash_u64(112),
                lane_update: Some((alice.address(), 1, 9)),
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertDeedOrEndorsement {
                tx_id: hash_u64(113),
                deed: Some(StoredDeed {
                    deed_id: hash_u64(114),
                    issuer: alice.address(),
                    owner: alice.address(),
                    collection: String::from("col"),
                    title: String::from("deed"),
                    content_hash: hash_u64(115),
                }),
                endorsement: Some(StoredEndorsement {
                    endorsement_id: hash_u64(116),
                    endorser: bob.address(),
                    subject: alice.address(),
                    schema: String::from("kyc"),
                    claim_commitment: hash_u64(117),
                    expiry_unix: 2_000_000_000,
                    revoked: false,
                }),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertGovOrShield {
                tx_id: hash_u64(118),
                poll: Some(StoredPoll {
                    poll_id: hash_u64(119),
                    proposer: alice.address(),
                    title: String::from("Upgrade"),
                    param_key: String::from("fee_bps"),
                    param_value: 25,
                    deadline_unix: 2_000_000_000,
                    votes: vec![(alice.address(), 1)],
                }),
                delegate_update: Some((bob.address(), alice.address())),
                shield: Some(StoredDepositFilter {
                    owner: bob.address(),
                    min_deposit: Amount::from_bits(500),
                    allowlist: vec![alice.address()],
                    strict_allowlist_only: false,
                }),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertLiquidityPool {
                tx_id: hash_u64(121),
                pool: Some(StoredLiquidityPool {
                    asset_id: asset,
                    reserve_xcr: Amount::from_bits(50_000),
                    reserve_asset: 500,
                    total_lp_shares: 1_000,
                    curve: xcr_contracts::amm_pools::PoolCurve::ConstantProduct,
                }),
                lp_updates: vec![(alice.address(), asset, 1_000)],
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id: hash_u64(122),
                oracle_report: Some((
                    String::from("XCR/USD"),
                    alice.address(),
                    1_000_000,
                    1_700_000_000,
                )),
                free_slot: Some((alice.address(), 19_000, 2)),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id: hash_u64(123),
                held_payment: Some(StoredHeldPayment {
                    claim_id: hash_u64(124),
                    sender: alice.address(),
                    recipient: bob.address(),
                    amount: Amount::from_bits(750),
                    expiry_unix: 2_000_000_000,
                    closed: false,
                }),
                drop_entry: Some(StoredDrop {
                    drop_id: hash_u64(125),
                    creator: alice.address(),
                    each_amount: Amount::from_bits(100),
                    remaining_claims: 3,
                    claim_key_root: hash_u64(126),
                    expiry_unix: 2_000_000_000,
                    claimants: Vec::new(),
                }),
                auto_onboard_account: None,
                asset_supply_update: None,
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                total_burned_delta: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertTradeKey {
                tx_id: hash_u64(127),
                key: StoredTradeKey {
                    owner: alice.address(),
                    proxy_pubkey: bob.public_key(),
                    band: TradeKeyBand {
                        asset_id: asset,
                        min_sell_price_bits: 90,
                        max_buy_price_bits: 110,
                        max_units_per_order: Some(100),
                        max_units_per_day: 500,
                        max_fee_bits_per_order: 1_000,
                        max_fee_bits_per_day: 5_000,
                    },
                    usage: TradeKeyUsage {
                        day: 19_000,
                        units: 10,
                        fee_bits: 50,
                    },
                    bind_id: hash_u64(128),
                },
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertCancellableSend {
                tx_id: hash_u64(129),
                send: StoredCancellableSend {
                    send_id: hash_u64(130),
                    sender: alice.address(),
                    recipient: bob.address(),
                    amount: Amount::from_bits(300),
                    cancel_until_unix: 2_000_000_000,
                    status: CANCELLABLE_PENDING,
                    copilot_at_creation: None,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertCopilot {
                tx_id: hash_u64(131),
                copilot: StoredCopilot {
                    owner: alice.address(),
                    current: Some(bob.public_key()),
                    pending: None,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertRecurringMandate {
                tx_id: hash_u64(132),
                mandate: StoredRecurringMandate {
                    mandate_id: hash_u64(133),
                    payer: alice.address(),
                    payer_pubkey: alice.public_key(),
                    payee: bob.address(),
                    max_amount_per_period: Amount::from_bits(500),
                    period_secs: 86_400,
                    created_unix: 1_700_000_000,
                    expires_unix: 2_000_000_000,
                    undo_window_secs: 3_600,
                    deposit_bond: Amount::from_bits(200),
                    last_pulled_period: None,
                    escrowed_pull: None,
                    closed: false,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertGuardianKey {
                tx_id: hash_u64(134),
                key: StoredGuardianKey {
                    owner: alice.address(),
                    generation: 1,
                    root: hash_u64(135),
                    active_from_unix: 1_700_000_000,
                    previous_root: Hash32::ZERO,
                },
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertLimitedKeyLimits {
                tx_id: hash_u64(136),
                limits: StoredLimitedKeyLimits {
                    session_id: hash_u64(106),
                    max_spend: Amount::from_bits(5_000),
                    expiry_unix: 2_000_000_000,
                    version: 1,
                },
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::LimitedKeySpendNote(StoredLimitedKeySpend {
                session_id: hash_u64(106),
                spend_id: hash_u64(137),
                recipient: bob.address(),
                amount: Amount::from_bits(77),
                fee: Amount::from_bits(3),
                unix: 1_700_000_010,
            }),
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner: alice.address(),
                state: StoredLegacyState::new(None, 42),
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetKeyRecord {
                tx_id: Some(hash_u64(138)),
                address: bob.address(),
                record: KeyRecord {
                    generation: 1,
                    active_pubkey: bob.public_key(),
                    escape_root: Some(hash_u64(139)),
                    escape_signed_only: false,
                },
                fee_burned: Amount::ZERO,
                account_updates: Vec::new(),
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits: 99_999,
                unreplenished_archived_bits: 12_345,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema: 2_500_000,
                last_verified_work: 88,
                last_distributed_bits: 44_000,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetForwardingPhi {
                phi_bytes: [0x3C; 44],
            },
            true,
        );

        // Newer state maps: `extensions`, `extension_locked`, `swap_offers`!
        let ext_entry = ExtensionRegistryEntry::new(
            ext_id,
            0x02,
            hash_u64(140),
            alice.address(),
            Amount::from_bits(25_000),
        );
        src.apply_in_memory(WalRecord::RecordExtensionEntry { entry: ext_entry }, true);
        src.apply_in_memory(
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: Hash32::ZERO,
                amount: Amount::from_bits(15_000),
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: asset,
                amount: Amount::from_bits(8_000),
            },
            true,
        );
        let offer1 = make_swap_offer(0x91, &alice, 12_000);
        let offer2 = make_swap_offer(0x92, &bob, 7_500);
        src.apply_in_memory(WalRecord::UpsertSwapOffer { offer: offer1 }, true);
        src.apply_in_memory(WalRecord::UpsertSwapOffer { offer: offer2 }, true);

        // Archival & era fields: stub archive, root-only archive + dust sweep, retired era + frozen roots!
        let (stub_arc, _) = src
            .archive_plan(&[carol.address()], EpochId(100), false)
            .unwrap()
            .unwrap();
        src.apply_in_memory(stub_arc, true);

        // Reduce Dave's balance to dust and archive him root-only alongside a non-dust account.
        let eve = account_keypair(&[0x55; 32]);
        let mut eve_st = AccountState::new(Amount::from_bits(50_000), Amount::from_bits(100_000));
        eve_st.nonce = 19;
        src.upsert_account_mem(
            eve.address(),
            StoredAccount {
                public_key: eve.public_key(),
                state: eve_st,
            },
            true,
        );
        src.accounts.get_mut(&dave.address()).unwrap().state.balance = Amount::from_bits(42);
        src.recompute_state_tree();
        src.archive_accounts_root_only(
            &[dave.address(), eve.address()],
            EpochId(220),
            Amount::from_bits(1_000),
            false,
            true,
        )
        .unwrap();

        // Shielded pool notes, frontier, rolling roots, frozen era roots, retired era archive.
        let frozen_era0 = hash_u64(0xF000);
        let frozen_era1 = hash_u64(0xF001);
        src.apply_snapshot_record(
            WalRecord::SnapshotPqPool {
                nullifiers: Vec::new(),
                notes: vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]],
                roots: vec![hash_u64(0xB001), hash_u64(0xB002)],
                frontier: vec![0xEE; 32],
                pool_balance: Amount::from_bits(9_500),
            },
            true,
        );
        src.record_pq_pool_frozen_era_root(frozen_era0, true);
        src.record_pq_pool_frozen_era_root(frozen_era1, true);
        src.record_era_nullifier(0, hash_u64(0xD001));
        src.mark_era_retired(0, 150);
        src.compact_retired_era_nullifiers(0, 300, 100, frozen_era0, hash_u64(0xD999))
            .unwrap();
        src.mark_era_retired(1, 280);

        // Emit snapshot records and wire-roundtrip EVERY record into a fresh `LedgerState`!
        let snap_anchor = src.default_snapshot_anchor();
        assert!(snap_anchor.is_some());
        let records = src.contract_snapshot_records(snap_anchor);

        let mut dst = LedgerState::new();
        for (addr, sp) in &src.accounts {
            dst.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: *addr,
                    public_key: sp.public_key,
                    state: sp.state.clone(),
                },
                true,
            );
        }
        // Apply contract snapshot records before remaining spent nullifiers (open HTLC snapshot
        // records re-insert their `htlc_opened_marker` nullifiers, matching `compact_checkpoint`).
        for rec in records {
            let wire = rec.to_tagged_bytes();
            let decoded = WalRecord::from_tagged_bytes(&wire).expect("valid snapshot record wire");
            assert_eq!(decoded, rec);
            dst.apply_snapshot_record(decoded, true);
        }
        let nfs: Vec<Hash32> = src.spent_nullifiers.iter().copied().collect();
        dst.apply_in_memory(WalRecord::RecordSpentNullifiers { nullifiers: nfs }, true);

        // Verify ALL consensus maps and archival fields roundtripped losslessly!
        assert_eq!(dst.vaults, src.vaults);
        assert_eq!(dst.htlcs, src.htlcs);
        assert_eq!(dst.pay_channels, src.pay_channels);
        assert_eq!(dst.script_vaults, src.script_vaults);
        assert_eq!(dst.session_states, src.session_states);
        assert_eq!(dst.tokens, src.tokens);
        assert_eq!(dst.asset_balances, src.asset_balances);
        assert_eq!(dst.group_pledges, src.group_pledges);
        assert_eq!(dst.book_orders, src.book_orders);
        assert_eq!(dst.open_order_index, src.open_order_index);
        assert_eq!(dst.max_order_seq, src.max_order_seq);
        assert_eq!(dst.handles, src.handles);
        assert_eq!(dst.lane_nonces, src.lane_nonces);
        assert_eq!(dst.deeds, src.deeds);
        assert_eq!(dst.endorsements, src.endorsements);
        assert_eq!(dst.polls, src.polls);
        assert_eq!(dst.poll_delegations, src.poll_delegations);
        assert_eq!(dst.deposit_filters, src.deposit_filters);
        assert_eq!(dst.liquidity_pools, src.liquidity_pools);
        assert_eq!(dst.amm_lp_shares, src.amm_lp_shares);
        assert_eq!(dst.price_feeds, src.price_feeds);
        assert_eq!(dst.free_transfers_used_today, src.free_transfers_used_today);
        assert_eq!(dst.held_payments, src.held_payments);
        assert_eq!(dst.drops, src.drops);
        assert_eq!(dst.role_proxies, src.role_proxies);
        assert_eq!(dst.trade_keys, src.trade_keys);
        assert_eq!(dst.cancellable_sends, src.cancellable_sends);
        assert_eq!(dst.cancel_copilots, src.cancel_copilots);
        assert_eq!(dst.recurring_mandates, src.recurring_mandates);
        assert_eq!(dst.guardian_keys, src.guardian_keys);
        assert_eq!(dst.limited_key_limits, src.limited_key_limits);
        assert_eq!(dst.limited_key_spends, src.limited_key_spends);
        assert_eq!(dst.legacy_states, src.legacy_states);
        assert_eq!(dst.key_records, src.key_records);
        assert_eq!(dst.extensions, src.extensions);
        assert_eq!(dst.extension_locked, src.extension_locked);
        assert_eq!(dst.swap_offers, src.swap_offers);
        assert_eq!(dst.archive_roots, src.archive_roots);
        assert_eq!(dst.archived_stubs, src.archived_stubs);
        assert_eq!(dst.archived_batch_roots, src.archived_batch_roots);
        assert_eq!(
            dst.root_only_min_post_archive_nonce,
            src.root_only_min_post_archive_nonce
        );
        assert_eq!(
            dst.root_only_archive_epoch_waterline,
            src.root_only_archive_epoch_waterline
        );
        assert_eq!(dst.dust_swept_bits, src.dust_swept_bits);
        assert_eq!(dst.next_archive_seq, src.next_archive_seq);
        assert_eq!(dst.retired_era_archives, src.retired_era_archives);
        assert_eq!(dst.pq_pool_frozen_era_roots, src.pq_pool_frozen_era_roots);
        assert_eq!(dst.pq_pool_era_retired_at, src.pq_pool_era_retired_at);
        assert_eq!(dst.pq_pool_roots, src.pq_pool_roots);
        assert_eq!(dst.pq_pool_notes, src.pq_pool_notes);
        assert_eq!(dst.pq_pool_frontier, src.pq_pool_frontier);
        assert_eq!(dst.pq_pool_balance, src.pq_pool_balance);
        assert_eq!(dst.trailing_fee_ems_bits, src.trailing_fee_ems_bits);
        assert_eq!(
            dst.unreplenished_archived_bits,
            src.unreplenished_archived_bits
        );
        assert_eq!(
            dst.work_per_credit_micros_ema,
            src.work_per_credit_micros_ema
        );
        assert_eq!(dst.forwarding_phi_bytes, src.forwarding_phi_bytes);
        assert_eq!(
            dst.locked_contracts_total_bits,
            src.locked_contracts_total_bits
        );
        assert_eq!(dst.archived_total_bits, src.archived_total_bits);
        assert_eq!(dst.state_merkle_root(), src.state_merkle_root());

        let expected_root = dst.state_merkle_root();
        dst.recompute_state_tree();
        assert_eq!(dst.state_merkle_root(), expected_root);
    }

    #[test]
    fn contract_snapshot_preserves_full_rolling_pq_roots_alongside_frozen_era_roots_without_anchor()
    {
        let mut src = LedgerState::new();
        for i in 0..MAX_RECENT_PQ_POOL_ROOTS as u64 {
            src.record_pq_pool_root(hash_u64(1_000 + i), true);
        }
        let f0 = hash_u64(0xFFFF_0001);
        let f1 = hash_u64(0xFFFF_0002);
        src.record_pq_pool_frozen_era_root(f0, true);
        src.record_pq_pool_frozen_era_root(f1, true);
        assert_eq!(src.pq_pool_roots.len(), MAX_RECENT_PQ_POOL_ROOTS + 2);

        // Even with `anchor = None`, SnapshotPqPool and Archive::StateSnapshot both emit!
        let recs = src.contract_snapshot_records(None);
        let mut dst = LedgerState::new();
        for rec in recs {
            dst.apply_snapshot_record(rec, true);
        }
        assert_eq!(dst.pq_pool_roots, src.pq_pool_roots);
        assert_eq!(dst.pq_pool_frozen_era_roots, src.pq_pool_frozen_era_roots);
        assert_eq!(dst.state_merkle_root(), src.state_merkle_root());
    }

    #[test]
    fn debited_accounts_covers_single_and_multi_record_variants_exhaustively() {
        let mut state = LedgerState::new();
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let carol = account_keypair(&[0x33; 32]);
        let asset = Hash32([0xA1; 32]);
        let ext_id = Hash32([0xE1; 32]);

        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(5_000)),
                },
                true,
            );
        }

        // 1. UpsertAccount credit-only vs debit / aux change.
        let mut credit_st = state.accounts[&alice.address()].state.clone();
        credit_st.balance = Amount::from_bits(1_500);
        assert!(
            debited_accounts_of_record(
                &state,
                &WalRecord::UpsertAccount {
                    address: alice.address(),
                    public_key: alice.public_key(),
                    state: credit_st.clone(),
                }
            )
            .is_empty()
        );
        credit_st.aux_commitment = Hash32([0x5A; 32]);
        assert_eq!(
            debited_accounts_of_record(
                &state,
                &WalRecord::UpsertAccount {
                    address: alice.address(),
                    public_key: alice.public_key(),
                    state: credit_st,
                }
            ),
            vec![alice.address()]
        );

        // 2. UpsertSwapOffer & RemoveSwapOffer.
        let offer = make_swap_offer(0x31, &alice, 400);
        let upsert_offer = WalRecord::UpsertSwapOffer {
            offer: offer.clone(),
        };
        assert_eq!(
            debited_accounts_of_record(&state, &upsert_offer),
            vec![alice.address()]
        );
        state.apply_in_memory(upsert_offer, true);
        // Same amount re-upsert is not a new debit.
        assert!(
            debited_accounts_of_record(
                &state,
                &WalRecord::UpsertSwapOffer {
                    offer: offer.clone()
                }
            )
            .is_empty()
        );
        // Removing an active swap offer flags maker.
        assert_eq!(
            debited_accounts_of_record(
                &state,
                &WalRecord::RemoveSwapOffer {
                    offer_id: offer.offer_id,
                }
            ),
            vec![alice.address()]
        );

        // 3. RecordExtensionEntry & SetExtensionLocked (deposit vs withdrawal).
        let ext = ExtensionRegistryEntry::new(
            ext_id,
            0x02,
            hash_u64(5),
            bob.address(),
            Amount::from_bits(200),
        );
        let reg_ext = WalRecord::RecordExtensionEntry { entry: ext };
        assert_eq!(
            debited_accounts_of_record(&state, &reg_ext),
            vec![bob.address()]
        );
        state.apply_in_memory(reg_ext, true);

        // Increasing turnstile locked balance (deposit by arbitrary user) must NOT falsely flag owner.
        let lock_up = WalRecord::SetExtensionLocked {
            extension_id: ext_id,
            asset_id: Hash32::ZERO,
            amount: Amount::from_bits(500),
        };
        assert!(debited_accounts_of_record(&state, &lock_up).is_empty());
        state.apply_in_memory(lock_up, true);

        // Decreasing turnstile locked balance (withdrawal) flags extension owner.
        let lock_down = WalRecord::SetExtensionLocked {
            extension_id: ext_id,
            asset_id: Hash32::ZERO,
            amount: Amount::from_bits(300),
        };
        assert_eq!(
            debited_accounts_of_record(&state, &lock_down),
            vec![bob.address()]
        );

        // 4. SetKeyRecord live vs snapshot.
        let key_rec = KeyRecord {
            generation: 1,
            active_pubkey: alice.public_key(),
            escape_root: None,
            escape_signed_only: false,
        };
        assert_eq!(
            debited_accounts_of_record(
                &state,
                &WalRecord::SetKeyRecord {
                    tx_id: Some(hash_u64(50)),
                    address: alice.address(),
                    record: key_rec,
                    fee_burned: Amount::ZERO,
                    account_updates: Vec::new(),
                }
            ),
            vec![alice.address()]
        );
        assert!(
            debited_accounts_of_record(
                &state,
                &WalRecord::SetKeyRecord {
                    tx_id: None,
                    address: alice.address(),
                    record: key_rec,
                    fee_burned: Amount::ZERO,
                    account_updates: Vec::new(),
                }
            )
            .is_empty()
        );

        // 5. Multi-record batch:
        //    Rec 1 debits Alice (1000 -> 400);
        //    Rec 2 credits Alice back (400 -> 1200) and onboards Carol with 500;
        //    Rec 3 debits Carol (500 -> 300) and lowers Bob's extension locked balance (500 -> 200).
        //    `debited_accounts_of_records` must catch [Alice, Carol, Bob] without cloning `state`!
        let batch = vec![
            WalRecord::UpsertVaultState {
                tx_id: Some(hash_u64(60)),
                owner: alice.address(),
                vault: VaultState::new(Amount::from_bits(600), 1_000, 0, Hash32::ZERO),
                account_updates: vec![(alice.address(), Amount::from_bits(400))],
                fee_burned: Amount::ZERO,
            },
            WalRecord::SettleCheck {
                check_id: hash_u64(61),
                account_updates: vec![(alice.address(), Amount::from_bits(1_200))],
                fee_burned: Amount::ZERO,
                auto_onboard_account: Some((
                    carol.address(),
                    carol.public_key(),
                    AccountState::new(Amount::from_bits(500), Amount::from_bits(5_000)),
                )),
            },
            WalRecord::UpsertToken {
                tx_id: hash_u64(62),
                asset: None,
                balance_updates: vec![(alice.address(), asset, 10)],
                account_updates: vec![(carol.address(), Amount::from_bits(300))],
                fee_burned: Amount::ZERO,
            },
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: Hash32::ZERO,
                amount: Amount::from_bits(200),
            },
        ];
        assert_eq!(
            debited_accounts_of_records(&state, &batch),
            vec![alice.address(), carol.address(), bob.address()]
        );

        // 6. Archive::Archive flags archived hot accounts; Archive::Snapshot does not.
        assert_eq!(
            debited_accounts_of_record(
                &state,
                &WalRecord::Archive(ArchiveRecord::Archive {
                    archive_root: hash_u64(70),
                    evict_key_bundles: false,
                    addresses: vec![alice.address()],
                })
            ),
            vec![alice.address()]
        );
        assert!(
            debited_accounts_of_record(
                &state,
                &WalRecord::Archive(ArchiveRecord::Snapshot {
                    roots: Vec::new(),
                    stubs: Vec::new(),
                })
            )
            .is_empty()
        );

        // 7. UpsertRestrictedKey bind flags owner.
        assert_eq!(
            debited_accounts_of_record(
                &state,
                &WalRecord::UpsertRestrictedKey {
                    tx_id: hash_u64(71),
                    proxy_bind: Some((
                        alice.address(),
                        bob.public_key(),
                        KEY_ROLE_TRADE_ONLY,
                        hash_u64(72)
                    )),
                    poll: None,
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                }
            ),
            vec![alice.address()]
        );
    }
}
