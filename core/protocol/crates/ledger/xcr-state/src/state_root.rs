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

//! The state commitment: when it is recomputed and how the tree is rebuilt.

use xcr_crypto::domain_hash;
use xcr_primitives::Hash32;

use crate::cancellable_sends;
use crate::ledger_state::LedgerState;
use crate::radix_merkle::RadixMerkleSet;
use crate::state_leaves::{
    account_leaf_hash, amm_lp_leaf_hash, amm_pool_leaf_hash, asset_bal_leaf_hash, deed_leaf_hash,
    delegate_leaf_hash, drop_leaf_hash, endorsement_leaf_hash, free_transfer_slot_leaf_hash,
    group_pledge_leaf_hash, handle_leaf_hash, held_payment_leaf_hash, htlc_leaf_hash,
    key_record_leaf_hash, lane_leaf_hash, max_order_seq_leaf_hash, miner_balance_leaf_hash,
    null_leaf_hash, order_leaf_hash, paychan_leaf_hash, poll_leaf_hash, pq_bal_leaf_hash,
    pq_frontier_leaf_hash, pq_note_leaf_hash, pq_root_leaf_hash, price_feed_leaf_hash,
    restricted_key_leaf_hash, script_vault_leaf_hash, session_state_leaf_hash, shield_leaf_hash,
    token_leaf_hash, utxo_leaf_hash, vault_leaf_hash, vault_locked_bits,
};

/// What the cached state root was computed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateRootCacheKey {
    pub latest_epoch: u64,
    pub circulating_supply_bits: u64,
    pub total_burned_bits: u64,
    pub tree_root: Hash32,
}

impl LedgerState {
    #[inline]
    pub fn mark_state_dirty(&mut self) {
        self.cached_state_root.take();
    }

    /// Computes a deterministic O(1) 256-bit state commitment across all materialized accounts,
    /// vaults, stealth UTXOs, spent nullifiers, contracts, legacy policies, and supply counters
    /// backed by a canonical 256-bit [`RadixMerkleSet`].
    #[inline]
    pub fn state_merkle_root(&self) -> Hash32 {
        let key = StateRootCacheKey {
            latest_epoch: self.latest_epoch.0,
            circulating_supply_bits: self.circulating_supply.bits(),
            total_burned_bits: self.total_burned.bits(),
            tree_root: self.state_tree.root(),
        };
        let &(cached_key, cached_root) = self
            .cached_state_root
            .get_or_init(|| (key, self.compute_state_merkle_root()));
        if cached_key == key {
            cached_root
        } else {
            self.compute_state_merkle_root()
        }
    }

    #[inline]
    pub fn compute_state_merkle_root(&self) -> Hash32 {
        domain_hash(
            "XCR.STORAGE.STATE_ROOT.V3",
            &[
                &self.latest_epoch.0.to_le_bytes(),
                &self.circulating_supply.bits().to_le_bytes(),
                &self.total_burned.bits().to_le_bytes(),
                self.state_tree.root().as_bytes(),
            ],
        )
    }

    /// Generates an `O(log N)` [`crate::RadixAccountProof`] binding `address`'s account state
    /// directly to [`Self::state_merkle_root`] (`XCR.STORAGE.STATE_ROOT.V3`).
    pub fn prove_account(
        &self,
        address: &xcr_primitives::Address,
    ) -> Option<(crate::StateLeaf, crate::RadixAccountProof)> {
        let sp = self.accounts.get(address)?;
        let leaf = crate::StateLeaf::of_account(*address, &sp.state);
        let key = account_leaf_hash(address, &sp.state);
        let radix_proof = self.state_tree.prove(&key)?;
        let steps = radix_proof
            .steps
            .into_iter()
            .map(|s| (s.bit_idx, s.sibling_hash))
            .collect();
        Some((
            leaf,
            crate::RadixAccountProof {
                latest_epoch: self.latest_epoch.0,
                circulating_supply_bits: self.circulating_supply.bits(),
                total_burned_bits: self.total_burned.bits(),
                steps,
            },
        ))
    }

    pub fn recompute_state_tree(&mut self) {
        self.mark_state_dirty();
        let approx_leaves = self.accounts.len()
            + self.stealth_utxos.len()
            + self.spent_nullifiers.len()
            + self.vaults.len()
            + self.tokens.len()
            + self.asset_balances.len()
            + self.book_orders.len()
            + self.htlcs.len()
            + self.session_states.len()
            + self.offline_allowances.len()
            + self.cancellable_sends.len()
            + self.cancel_copilots.len()
            + self.milestone_pledges.len()
            + self.recurring_mandates.len()
            + self.legacy_states.len()
            + self.estate_escrows.len();
        let mut tree = RadixMerkleSet::with_capacity(approx_leaves);
        let mut accounts_bits = 0u128;
        let mut stealth_bits = 0u128;
        let mut locked_bits = self.pq_pool_balance.bits() as u128;
        let mut open_sv_count = 0u32;
        let mut max_order_seq = self.max_order_seq;

        for (addr, sp) in &self.accounts {
            accounts_bits += sp.state.balance.bits() as u128;
            tree.insert(account_leaf_hash(addr, &sp.state));
        }
        for (addr, rec) in &self.key_records {
            tree.insert(key_record_leaf_hash(addr, rec));
        }
        for (addr, &amt) in &self.miner_balances {
            if !amt.is_zero() {
                tree.insert(miner_balance_leaf_hash(addr, amt));
            }
        }
        for (&(snd, day), &used) in &self.free_transfers_used_today {
            if used > 0 {
                tree.insert(free_transfer_slot_leaf_hash(&snd, day, used));
            }
        }
        for (addr, &amt) in &self.stealth_utxos {
            stealth_bits += amt.bits() as u128;
            if !amt.is_zero() {
                tree.insert(utxo_leaf_hash(addr, amt));
            }
        }
        for nullifier in &self.spent_nullifiers {
            tree.insert(null_leaf_hash(nullifier));
        }
        for (owner, vault) in &self.vaults {
            locked_bits += vault_locked_bits(vault);
            tree.insert(vault_leaf_hash(owner, vault));
        }
        for htlc in self.htlcs.values() {
            if htlc.status == 0 {
                locked_bits += htlc.amount.bits() as u128;
                tree.insert(htlc_leaf_hash(htlc));
            }
        }
        for ch in self.pay_channels.values() {
            if !ch.closed {
                locked_bits += ch.deposit.bits() as u128;
                tree.insert(paychan_leaf_hash(ch));
            }
        }
        for sv in self.script_vaults.values() {
            if !sv.spent {
                open_sv_count += 1;
                locked_bits += sv.amount.bits() as u128;
                tree.insert(script_vault_leaf_hash(sv));
            }
        }
        for st in self.session_states.values() {
            tree.insert(session_state_leaf_hash(st));
        }
        for tok in self.tokens.values() {
            tree.insert(token_leaf_hash(tok));
        }
        for (&(owner, aid), &units) in &self.asset_balances {
            if units > 0 {
                tree.insert(asset_bal_leaf_hash(&owner, &aid, units));
            }
        }
        for c in self.group_pledges.values() {
            if c.status == 0 {
                let pledged_u128: u128 = c.pledges.iter().map(|(_, a)| a.bits() as u128).sum();
                locked_bits += pledged_u128;
                tree.insert(group_pledge_leaf_hash(c));
            }
        }
        for o in self.book_orders.values() {
            if o.seq_priority > max_order_seq {
                max_order_seq = o.seq_priority;
            }
            if !o.closed {
                locked_bits += o.escrowed_xcr.bits() as u128;
                if o.remaining_units > 0 {
                    tree.insert(order_leaf_hash(o));
                }
            }
        }
        if max_order_seq > 0 {
            tree.insert(max_order_seq_leaf_hash(max_order_seq));
        }
        for h in self.handles.values() {
            tree.insert(handle_leaf_hash(h));
        }
        for (&(owner, lane), &seq) in &self.lane_nonces {
            tree.insert(lane_leaf_hash(&owner, lane, seq));
        }
        for art in self.deeds.values() {
            tree.insert(deed_leaf_hash(art));
        }
        for att in self.endorsements.values() {
            tree.insert(endorsement_leaf_hash(att));
        }
        for prop in self.polls.values() {
            tree.insert(poll_leaf_hash(prop));
        }
        for (del, delegate) in &self.poll_delegations {
            tree.insert(delegate_leaf_hash(del, delegate));
        }
        for sh in self.deposit_filters.values() {
            tree.insert(shield_leaf_hash(sh));
        }
        for (idx, n) in self.pq_pool_notes.iter().enumerate() {
            tree.insert(pq_note_leaf_hash(idx as u64, n));
        }
        for root in &self.pq_pool_roots {
            tree.insert(pq_root_leaf_hash(root));
        }
        if !self.pq_pool_frontier.is_empty() {
            tree.insert(pq_frontier_leaf_hash(&self.pq_pool_frontier));
        }
        if !self.pq_pool_fast.is_empty() {
            tree.insert(self.pq_pool_fast.leaf_hash());
        }
        if !self.signal_tally.is_empty() {
            tree.insert(self.signal_tally.leaf_hash());
        }
        if !self.holder_tally.is_empty() {
            tree.insert(self.holder_tally.leaf_hash());
        }
        if let Some(h) = self.fee_year_leaf() {
            tree.insert(h);
        }
        if !self.pq_pool_balance.is_zero() {
            tree.insert(pq_bal_leaf_hash(self.pq_pool_balance));
        }
        for pool in self.liquidity_pools.values() {
            locked_bits += pool.reserve_xcr.bits() as u128;
            if pool.total_lp_shares > 0 || !pool.reserve_xcr.is_zero() || pool.reserve_asset > 0 {
                tree.insert(amm_pool_leaf_hash(pool));
            }
        }
        for (&(owner, aid), &shares) in &self.amm_lp_shares {
            if shares > 0 {
                tree.insert(amm_lp_leaf_hash(&owner, &aid, shares));
            }
        }
        for (feed, reps) in &self.price_feeds {
            for (&rep, &(price, ts)) in reps {
                tree.insert(price_feed_leaf_hash(feed, &rep, price, ts));
            }
        }
        for cl in self.held_payments.values() {
            if !cl.closed {
                locked_bits += cl.amount.bits() as u128;
                tree.insert(held_payment_leaf_hash(cl));
            }
        }
        for rp in self.drops.values() {
            if rp.remaining_claims > 0 {
                locked_bits += (rp.each_amount.bits() as u128) * (rp.remaining_claims as u128);
                tree.insert(drop_leaf_hash(rp));
            }
        }
        for (&(owner, del), &(pk, role, bind_id)) in &self.role_proxies {
            if role > 0 {
                tree.insert(restricted_key_leaf_hash(&owner, &del, &pk, role, &bind_id));
            }
        }
        self.add_trade_key_leaves(&mut tree);
        locked_bits += self.offline_allowances_into_tree(&mut tree);
        self.add_guardian_leaves(&mut tree);
        self.add_family_leaves(&mut tree);
        self.add_legacy_leaves(&mut tree);
        self.add_estate_escrow_leaves(&mut tree);
        locked_bits += cancellable_sends::accumulate(&self.cancellable_sends, &mut tree);
        self.add_copilot_leaves(&mut tree);
        locked_bits += self.milestone_pledges_into_tree(&mut tree);
        locked_bits += self.recurring_mandates_into_tree(&mut tree);
        self.archived_total_bits = self.add_archive_leaves(&mut tree);
        self.release_handover.add_leaves(&mut tree);
        self.state_tree = tree;
        self.accounts_total_bits = accounts_bits;
        self.stealth_utxos_total_bits = stealth_bits;
        self.locked_contracts_total_bits = locked_bits;
        self.open_script_vaults_count = open_sv_count;
        self.max_order_seq = max_order_seq;
    }
}

#[cfg(test)]
mod state_completeness_tests {
    use super::*;
    use crate::records::StoredOrder;
    use crate::wal_record::WalRecord;
    use xcr_contracts::key_rotation::KeyRecord;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{Address, Amount, EpochId};

    #[test]
    fn state_merkle_root_commits_key_records_miner_balances_free_slots_and_order_seq() {
        let mut st = LedgerState::new();
        let root0 = st.state_merkle_root();

        // STATE-03: standalone key_records leaf commits even without a live Account (e.g. archived account).
        let addr = Address::from_bytes([0x41; 32]);
        let kr = KeyRecord {
            generation: 1,
            active_pubkey: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([0x42; 32]),
            },
            escape_root: None,
            escape_signed_only: false,
        };
        st.apply_in_memory(
            WalRecord::SetKeyRecord {
                tx_id: None,
                address: addr,
                record: kr,
                fee_burned: Amount::ZERO,
                account_updates: Vec::new(),
            },
            true,
        );
        let root_kr = st.state_merkle_root();
        assert_ne!(root_kr, root0);

        // STATE-01: miner_balances payout distribution changes state_merkle_root.
        let miner_a = Address::from_bytes([0x51; 32]);
        let miner_b = Address::from_bytes([0x52; 32]);
        let mut st_alt = st.clone();
        st.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(100),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![
                    (miner_a, Amount::from_bits(70)),
                    (miner_b, Amount::from_bits(30)),
                ],
            },
            true,
        );
        st_alt.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(100),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![
                    (miner_a, Amount::from_bits(30)),
                    (miner_b, Amount::from_bits(70)),
                ],
            },
            true,
        );
        assert_ne!(st.state_merkle_root(), st_alt.state_merkle_root());

        // STATE-01: free_transfers_used_today commits to state_merkle_root.
        let before_free = st.state_merkle_root();
        st.apply_in_memory(
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id: Hash32([0x61; 32]),
                oracle_report: None,
                free_slot: Some((addr, 10, 1)),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        let after_free_1 = st.state_merkle_root();
        assert_ne!(after_free_1, before_free);
        st.apply_in_memory(
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id: Hash32([0x62; 32]),
                oracle_report: None,
                free_slot: Some((addr, 10, 2)),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_ne!(st.state_merkle_root(), after_free_1);

        // STATE-04: max_order_seq commits even when all orders are closed, and survives recompute + snapshot sentinel.
        let before_ord = st.state_merkle_root();
        st.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: Hash32([0x71; 32]),
                order_updates: vec![StoredOrder {
                    order_id: Hash32([0x72; 32]),
                    seq_priority: 42,
                    maker: addr,
                    asset_id: Hash32([0x73; 32]),
                    is_sell_asset: true,
                    remaining_units: 0,
                    price_bits_per_unit: 100,
                    escrowed_xcr: Amount::ZERO,
                    closed: true,
                }],
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_eq!(st.max_order_seq, 42);
        let incremental_root = st.state_merkle_root();
        assert_ne!(incremental_root, before_ord);
        st.book_orders.clear();
        st.recompute_state_tree();
        assert_eq!(st.max_order_seq, 42);
        assert_eq!(st.state_merkle_root(), incremental_root);

        let snap = st.order_seq_snapshot_record(Hash32([0x74; 32])).unwrap();
        let bytes = snap.to_tagged_bytes();
        let decoded = WalRecord::from_tagged_bytes(&bytes).unwrap();
        let mut fresh = LedgerState::new();
        fresh.apply_in_memory(decoded, true);
        assert_eq!(fresh.max_order_seq, 42);
        assert!(fresh.book_orders.is_empty());
    }
}
