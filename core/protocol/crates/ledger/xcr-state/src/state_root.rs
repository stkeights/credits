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

use alloc::vec;
use alloc::vec::Vec;

use xcr_crypto::{domain_hash, domain_hash_384, domain_hash_512};
use xcr_primitives::{DigestWidth, Hash32, StateCommitment};

use crate::cancellable_sends;
use crate::ledger_state::LedgerState;
use crate::radix_merkle::{RadixMerkleSet, RadixMerkleSet384};
use crate::state_leaves::{
    account_leaf_hash, amm_lp_leaf_hash, amm_pool_leaf_hash, asset_bal_leaf_hash, deed_leaf_hash,
    delegate_leaf_hash, drop_leaf_hash, endorsement_leaf_hash, extension_leaf_hash,
    extension_locked_leaf_hash, free_transfer_slot_leaf_hash, group_pledge_leaf_hash,
    handle_leaf_hash, held_payment_leaf_hash, htlc_leaf_hash, key_record_leaf_hash, lane_leaf_hash,
    max_order_seq_leaf_hash, miner_balance_leaf_hash, null_leaf_hash, order_leaf_hash,
    paychan_leaf_hash, poll_leaf_hash, pq_bal_leaf_hash, pq_frontier_leaf_hash, pq_note_leaf_hash,
    pq_root_leaf_hash, price_feed_leaf_hash, restricted_key_leaf_hash, script_vault_leaf_hash,
    session_state_leaf_hash, shield_leaf_hash, swap_offer_leaf_hash, token_leaf_hash,
    utxo_leaf_hash, vault_leaf_hash, vault_locked_bits,
};

/// Inputs that uniquely determine the `O(1)` incremental state root and wide commitments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateRootCacheKey {
    pub latest_epoch: u64,
    pub circulating_supply_bits: u128,
    pub total_burned_bits: u128,
    pub tree_root: Hash32,
}

/// Domain string for `O(1)` incremental wide (384-bit / 512-bit) state commitments.
///
/// **Security note:** `V5` hashes the 256-bit `RadixMerkleSet` root under SHA3-384/SHA3-512, so it
/// is a *domain-extended 256-bit* commitment (inner collision resistance remains bounded by the
/// 256-bit `state_tree`) until a native 384-bit [`RadixMerkleSet384`] is maintained. Callers that
/// require a genuine 384-bit inner tree root with zero 256-bit bottleneck should maintain a
/// [`RadixMerkleSet384`] and call [`compute_true_wide_state_commitment_384`].
const WIDE_STATE_ROOT_DOMAIN: &str = "XCR.STORAGE.STATE_ROOT.V5";

/// Domain string for genuine 384-bit state commitments backed by a native [`RadixMerkleSet384`].
const TRUE_WIDE_STATE_ROOT_384_DOMAIN: &str = "XCR.STORAGE.STATE_ROOT_384.V1";

/// Maximum Merkle proof depth accepted by [`verify_state_diff_inclusion`].
pub const MAX_STATE_DIFF_PROOF_DEPTH: usize = 60;

const STATE_DIFF_LEAF_DOMAIN: &str = "XCR.STATE.DIFF_LEAF.V1";
const STATE_DIFF_NODE_DOMAIN: &str = "XCR.STATE.DIFF_NODE.V1";
const STATE_DIFF_EMPTY_DOMAIN: &str = "XCR.STATE.DIFF_EMPTY.V1";

#[inline]
fn state_diff_leaf_hash(key: &Hash32) -> Hash32 {
    domain_hash(STATE_DIFF_LEAF_DOMAIN, &[key.as_bytes()])
}

#[inline]
fn state_diff_node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(STATE_DIFF_NODE_DOMAIN, &[left.as_bytes(), right.as_bytes()])
}

#[inline]
fn state_diff_empty_hash() -> Hash32 {
    domain_hash(STATE_DIFF_EMPTY_DOMAIN, &[])
}

fn build_state_diff_levels(sorted_keys: &[Hash32]) -> Vec<Vec<Hash32>> {
    debug_assert!(!sorted_keys.is_empty());
    let padded = sorted_keys.len().next_power_of_two();
    let mut lvl0 = Vec::with_capacity(padded);
    for key in sorted_keys {
        lvl0.push(state_diff_leaf_hash(key));
    }
    if lvl0.len() < padded {
        lvl0.resize(padded, state_diff_empty_hash());
    }
    let mut levels = vec![lvl0];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.as_chunks::<2>().0 {
            next.push(state_diff_node_hash(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    levels
}

/// Verifies an `O(log K)` inclusion proof produced by [`LedgerState::prove_state_diff_key`]
/// against an epoch state-diff Merkle root (`Upgrade #13b`).
///
/// Each proof step is `(sibling_hash, sibling_is_left)`.
pub fn verify_state_diff_inclusion(root: &Hash32, key: &Hash32, proof: &[(Hash32, bool)]) -> bool {
    if *root == Hash32::ZERO || proof.len() > MAX_STATE_DIFF_PROOF_DEPTH {
        return false;
    }
    let mut cur = state_diff_leaf_hash(key);
    for &(sibling, sibling_is_left) in proof {
        cur = if sibling_is_left {
            state_diff_node_hash(&sibling, &cur)
        } else {
            state_diff_node_hash(&cur, &sibling)
        };
    }
    &cur == root
}

/// Computes a genuine 384-bit (`SHA3-384`) state commitment over a native [`RadixMerkleSet384`]
/// root, eliminating the 256-bit inner-tree bottleneck of [`WIDE_STATE_ROOT_DOMAIN`] (`V5`).
#[inline]
pub fn compute_true_wide_state_commitment_384(
    state_tree_384: &RadixMerkleSet384,
    latest_epoch: u64,
    circulating_supply_bits: u128,
    total_burned_bits: u128,
) -> [u8; 48] {
    let root_384 = state_tree_384.root();
    domain_hash_384(
        TRUE_WIDE_STATE_ROOT_384_DOMAIN,
        &[
            &latest_epoch.to_le_bytes(),
            &circulating_supply_bits.to_le_bytes(),
            &total_burned_bits.to_le_bytes(),
            &root_384,
        ],
    )
}

impl LedgerState {
    /// Retained as a no-op for API compatibility: `state_merkle_root()` and `state_commitment()`
    /// now compute directly in `O(1)` from `state_tree.root()` without any `OnceLock` cache.
    #[inline]
    pub fn mark_state_dirty(&mut self) {}

    /// Computes a deterministic `O(1)` 256-bit state commitment across all materialized accounts,
    /// vaults, stealth UTXOs, spent nullifiers, contracts, legacy policies, extensions, and supply
    /// counters backed by a canonical 256-bit [`RadixMerkleSet`].
    #[inline]
    pub fn state_merkle_root(&self) -> Hash32 {
        self.compute_state_merkle_root()
    }

    /// Computes a deterministic `O(1)` state commitment at the requested [`DigestWidth`].
    ///
    /// Neither 384-bit nor 512-bit scans all ledger collections on seal: both hash the
    /// incrementally maintained 256-bit `state_tree.root()` together with `(latest_epoch,
    /// circulating_supply, total_burned)` under `"XCR.STORAGE.STATE_ROOT.V5"`. Because the inner
    /// tree is 256-bit, `V5` is a domain-extended 256-bit commitment; callers needing a genuine
    /// 384-bit inner tree root should use [`Self::compute_true_wide_state_commitment_384`].
    #[inline]
    pub fn state_commitment(&self, width: DigestWidth) -> StateCommitment {
        match width {
            DigestWidth::Bits256 => StateCommitment::V1_256(self.compute_state_merkle_root()),
            DigestWidth::Bits384 => {
                StateCommitment::V2_384(self.compute_wide_state_commitment_384())
            }
            DigestWidth::Bits512 => {
                StateCommitment::V3_512(self.compute_wide_state_commitment_512())
            }
        }
    }

    /// Computes a genuine 384-bit (`SHA3-384`) state commitment using an externally maintained
    /// native [`RadixMerkleSet384`] alongside this ledger's epoch and supply counters (zero
    /// 256-bit inner-tree bottleneck).
    #[inline]
    pub fn compute_true_wide_state_commitment_384(
        &self,
        state_tree_384: &RadixMerkleSet384,
    ) -> [u8; 48] {
        compute_true_wide_state_commitment_384(
            state_tree_384,
            self.latest_epoch.0,
            self.circulating_supply.bits(),
            self.total_burned.bits(),
        )
    }

    /// Materializes a native 384-bit [`RadixMerkleSet384`] over every live leaf currently
    /// committed in [`Self::state_tree`] (`Upgrade #14b`).
    pub fn build_state_tree_384(&self) -> RadixMerkleSet384 {
        let mut tree_384 = RadixMerkleSet384::with_capacity(self.state_tree.len());
        self.state_tree.for_each_leaf(|leaf| {
            tree_384.insert(leaf);
        });
        tree_384
    }

    /// Computes the genuine 384-bit (`SHA3-384`) Merkle state commitment over all live state
    /// leaves via [`RadixMerkleSet384`] (`Upgrade #14b`, distinct from the domain-extended
    /// 256-bit commitment returned by [`Self::compute_wide_state_commitment_384`]).
    pub fn state_commitment_true_384(&self) -> [u8; 48] {
        let tree_384 = self.build_state_tree_384();
        self.compute_true_wide_state_commitment_384(&tree_384)
    }

    /// Constant-time check that [`Self::state_commitment_true_384`] matches `expected`
    /// (`Upgrade #14b`).
    pub fn verify_true_384_commitment(&self, expected: &[u8; 48]) -> bool {
        let actual = self.state_commitment_true_384();
        let mut diff = 0u8;
        for (a, b) in actual.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Computes the deterministic sorted Merkle root over [`Self::epoch_mutated_keys`] without
    /// clearing the set (`Upgrade #13b`). Returns [`Hash32::ZERO`] when no keys were mutated.
    pub fn compute_epoch_state_diff_root(&self) -> Hash32 {
        if self.epoch_mutated_keys.is_empty() {
            return Hash32::ZERO;
        }
        let keys: Vec<Hash32> = self.epoch_mutated_keys.iter().copied().collect();
        let levels = build_state_diff_levels(&keys);
        levels.last().unwrap()[0]
    }

    /// Computes the deterministic sorted Merkle root over [`Self::epoch_mutated_keys`] and clears
    /// the set for the next epoch (`Upgrade #13b`).
    pub fn take_epoch_state_diff_root(&mut self) -> Hash32 {
        let root = self.compute_epoch_state_diff_root();
        self.epoch_mutated_keys.clear();
        root
    }

    /// Generates an `O(log K)` inclusion proof (`Vec<(sibling_hash, sibling_is_left)>`) proving
    /// `key` is in [`Self::epoch_mutated_keys`] under [`Self::compute_epoch_state_diff_root`]
    /// (`Upgrade #13b`), or `None` if `key` was not mutated in the current epoch.
    pub fn prove_state_diff_key(&self, key: &Hash32) -> Option<Vec<(Hash32, bool)>> {
        if self.epoch_mutated_keys.is_empty() {
            return None;
        }
        let keys: Vec<Hash32> = self.epoch_mutated_keys.iter().copied().collect();
        let pos = keys.binary_search(key).ok()?;
        let levels = build_state_diff_levels(&keys);
        let depth = levels.len() - 1;
        let mut proof = Vec::with_capacity(depth);
        let mut idx = pos;
        for lvl in levels.iter().take(depth) {
            proof.push((lvl[idx ^ 1], (idx & 1) == 1));
            idx >>= 1;
        }
        Some(proof)
    }

    /// Computes the `O(1)` 384-bit (`SHA3-384`) state commitment derived from the 256-bit
    /// `state_tree.root()` under `"XCR.STORAGE.STATE_ROOT.V5"` (domain-extended 256-bit until a
    /// native [`RadixMerkleSet384`] is enabled).
    #[inline]
    pub fn compute_wide_state_commitment_384(&self) -> [u8; 48] {
        domain_hash_384(
            WIDE_STATE_ROOT_DOMAIN,
            &[
                &self.latest_epoch.0.to_le_bytes(),
                &self.circulating_supply.bits().to_le_bytes(),
                &self.total_burned.bits().to_le_bytes(),
                self.state_tree.root().as_bytes(),
            ],
        )
    }

    /// Computes the `O(1)` 512-bit (`SHA3-512`) state commitment derived from `state_tree.root()`
    /// under `"XCR.STORAGE.STATE_ROOT.V5"`.
    #[inline]
    pub fn compute_wide_state_commitment_512(&self) -> [u8; 64] {
        domain_hash_512(
            WIDE_STATE_ROOT_DOMAIN,
            &[
                &self.latest_epoch.0.to_le_bytes(),
                &self.circulating_supply.bits().to_le_bytes(),
                &self.total_burned.bits().to_le_bytes(),
                self.state_tree.root().as_bytes(),
            ],
        )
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
        let leaf = crate::StateLeaf::of_account(*address, sp.public_key, &sp.state);
        let key = account_leaf_hash(address, &sp.public_key, &sp.state);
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
        // Release the previous arena before allocating the replacement to avoid 2x peak RAM.
        self.state_tree.clear();
        self.mark_state_dirty();
        let price_report_count: usize = self.price_feeds.values().map(|m| m.len()).sum();
        let approx_leaves = self.accounts.len()
            + self.key_records.len()
            + self.miner_balances.len()
            + self.free_transfers_used_today.len()
            + self.stealth_utxos.len()
            + self.spent_nullifiers.len()
            + self.vaults.len()
            + self.htlcs.len()
            + self.pay_channels.len()
            + self.script_vaults.len()
            + self.session_states.len()
            + self.tokens.len()
            + self.asset_balances.len()
            + self.group_pledges.len()
            + self.book_orders.len()
            + self.handles.len()
            + self.lane_nonces.len()
            + self.deeds.len()
            + self.endorsements.len()
            + self.polls.len()
            + self.poll_delegations.len()
            + self.deposit_filters.len()
            + self.pq_pool_notes.len()
            + self.pq_pool_roots.len()
            + self.liquidity_pools.len()
            + self.amm_lp_shares.len()
            + price_report_count
            + self.held_payments.len()
            + self.drops.len()
            + self.role_proxies.len()
            + self.trade_keys.len()
            + self.offline_allowances.len()
            + self.guardian_keys.len()
            + self.limited_key_limits.len()
            + self.legacy_states.len()
            + self.estate_escrows.len()
            + self.cancellable_sends.len()
            + self.cancel_copilots.len()
            + self.milestone_pledges.len()
            + self.recurring_mandates.len()
            + self.archive_roots.len()
            + self.archived_stubs.len()
            + self.archived_batch_roots.len()
            + self.retired_era_archives.len()
            + self.extensions.len()
            + self.swap_offers.len()
            + self.extension_locked.len()
            + self.release_handover.day_compute.len()
            + 16;
        let mut tree = RadixMerkleSet::with_capacity(approx_leaves);
        let mut accounts_bits = 0u128;
        let mut stealth_bits = 0u128;
        let mut miner_bits = 0u128;
        let mut locked_bits = self.pq_pool_balance.bits();
        let mut open_sv_count = 0u32;
        let mut max_order_seq = self.max_order_seq;

        for (addr, sp) in &self.accounts {
            accounts_bits = accounts_bits.saturating_add(sp.state.balance.bits());
            tree.insert(account_leaf_hash(addr, &sp.public_key, &sp.state));
        }
        for (addr, rec) in &self.key_records {
            tree.insert(key_record_leaf_hash(addr, rec));
        }
        for (addr, &amt) in &self.miner_balances {
            if !amt.is_zero() {
                miner_bits = miner_bits.saturating_add(amt.bits());
                tree.insert(miner_balance_leaf_hash(addr, amt));
            }
        }
        for (&(snd, day), &used) in &self.free_transfers_used_today {
            if used > 0 {
                tree.insert(free_transfer_slot_leaf_hash(&snd, day, used));
            }
        }
        for (addr, &amt) in &self.stealth_utxos {
            stealth_bits = stealth_bits.saturating_add(amt.bits());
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
                locked_bits += htlc.amount.bits();
                tree.insert(htlc_leaf_hash(htlc));
            }
        }
        for ch in self.pay_channels.values() {
            if !ch.closed {
                locked_bits += ch.deposit.bits();
                tree.insert(paychan_leaf_hash(ch));
            }
        }
        for sv in self.script_vaults.values() {
            if !sv.spent {
                open_sv_count += 1;
                locked_bits += sv.amount.bits();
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
                let pledged_u128: u128 = c.pledges.iter().map(|(_, a)| a.bits()).sum();
                locked_bits += pledged_u128;
                tree.insert(group_pledge_leaf_hash(c));
            }
        }
        for o in self.book_orders.values() {
            if o.seq_priority > max_order_seq {
                max_order_seq = o.seq_priority;
            }
            if !o.closed && o.remaining_units > 0 {
                locked_bits = locked_bits.saturating_add(o.escrowed_xcr.bits());
                tree.insert(order_leaf_hash(o));
            } else if !o.closed {
                debug_assert!(
                    o.escrowed_xcr.is_zero(),
                    "open order with remaining_units == 0 must have escrowed_xcr == 0"
                );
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
        if let Some(h) = self.work_rate_leaf() {
            tree.insert(h);
        }
        if let Some(h) = self.forwarding_phi_leaf() {
            tree.insert(h);
        }
        if !self.pq_pool_balance.is_zero() {
            tree.insert(pq_bal_leaf_hash(self.pq_pool_balance));
        }
        for pool in self.liquidity_pools.values() {
            locked_bits += pool.reserve_xcr.bits();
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
                locked_bits += cl.amount.bits();
                tree.insert(held_payment_leaf_hash(cl));
            }
        }
        for rp in self.drops.values() {
            if rp.remaining_claims > 0 {
                locked_bits += rp.each_amount.bits() * (rp.remaining_claims as u128);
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
        for entry in self.extensions.values() {
            tree.insert(extension_leaf_hash(entry));
        }
        for offer in self.swap_offers.values() {
            locked_bits = locked_bits.saturating_add(offer.xcr_amount.bits());
            tree.insert(swap_offer_leaf_hash(offer));
        }
        for (&(ext_id, asset_id), &amt) in &self.extension_locked {
            if !amt.is_zero() {
                if asset_id == Hash32::ZERO {
                    locked_bits = locked_bits.saturating_add(amt.bits());
                }
                tree.insert(extension_locked_leaf_hash(&ext_id, &asset_id, amt));
            }
        }
        self.archived_total_bits = self.add_archive_leaves(&mut tree);
        self.release_handover.add_leaves(&mut tree);
        self.state_tree = tree;
        self.accounts_total_bits = accounts_bits;
        self.stealth_utxos_total_bits = stealth_bits;
        self.miner_balances_total_bits = miner_bits;
        self.locked_contracts_total_bits = locked_bits;
        self.open_script_vaults_count = open_sv_count;
        self.max_order_seq = max_order_seq;
        self.rebuild_open_order_index();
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

#[cfg(test)]
mod wide_commitment_and_wal_tests {
    use super::*;
    use crate::records::{StoredHtlc, StoredToken};
    use crate::wal_header::is_known_wal_tag;
    use crate::wal_record::{TAG_SET_FORWARDING_PHI, TAG_SET_WORK_RATE, WalRecord};
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{AccountState, Address, Amount, DigestWidth, EpochId, StateCommitment};

    fn test_pubkey(seed: u8) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([seed; 32]),
        }
    }

    #[test]
    fn work_rate_and_forwarding_phi_wal_round_trip_snapshots_and_empty_defaults() {
        assert_eq!(TAG_SET_WORK_RATE, 65);
        assert_eq!(TAG_SET_FORWARDING_PHI, 66);
        assert!(is_known_wal_tag(TAG_SET_WORK_RATE));
        assert!(is_known_wal_tag(TAG_SET_FORWARDING_PHI));

        // Fresh empty ledger keeps genesis root untouched and pushes no snapshot records.
        let mut st = LedgerState::new();
        let genesis_v1 = st.state_merkle_root();
        let genesis_v2 = st.state_commitment(DigestWidth::Bits384);
        let genesis_v3 = st.state_commitment(DigestWidth::Bits512);
        assert!(st.work_rate_leaf().is_none());
        assert!(st.forwarding_phi_leaf().is_none());
        let mut snap = Vec::new();
        st.push_work_rate_snapshot(&mut snap);
        st.push_forwarding_phi_snapshot(&mut snap);
        assert!(snap.is_empty());

        // Zero SetWorkRate does not perturb genesis roots or snapshots.
        let zero_wr = WalRecord::SetWorkRate {
            work_per_credit_micros_ema: 0,
            last_verified_work: 0,
            last_distributed_bits: 0,
        };
        let zero_wr_bytes = zero_wr.to_tagged_bytes();
        assert_eq!(zero_wr_bytes[0], TAG_SET_WORK_RATE);
        assert_eq!(zero_wr_bytes.len(), 1 + 8 + 8 + 16);
        assert_eq!(
            WalRecord::from_tagged_bytes(&zero_wr_bytes),
            Some(zero_wr.clone())
        );
        st.apply_in_memory(zero_wr, true);
        assert_eq!(st.state_merkle_root(), genesis_v1);
        assert_eq!(st.state_commitment(DigestWidth::Bits384), genesis_v2);
        assert_eq!(st.state_commitment(DigestWidth::Bits512), genesis_v3);
        st.push_work_rate_snapshot(&mut snap);
        assert!(snap.is_empty());

        // Non-zero SetWorkRate round-trips, updates incremental state_tree, and matches recompute.
        let wr = WalRecord::SetWorkRate {
            work_per_credit_micros_ema: 1_234_567,
            last_verified_work: 99_000,
            last_distributed_bits: 50_000_000,
        };
        let wr_bytes = wr.to_tagged_bytes();
        assert_eq!(wr_bytes[0], TAG_SET_WORK_RATE);
        assert_eq!(WalRecord::from_tagged_bytes(&wr_bytes), Some(wr.clone()));
        st.apply_in_memory(wr.clone(), true);
        let after_wr_v1 = st.state_merkle_root();
        let after_wr_v2 = st.state_commitment(DigestWidth::Bits384);
        let after_wr_v3 = st.state_commitment(DigestWidth::Bits512);
        assert_ne!(after_wr_v1, genesis_v1);
        assert_ne!(after_wr_v2, genesis_v2);
        assert_ne!(after_wr_v3, genesis_v3);
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), after_wr_v1);
        assert_eq!(st.state_commitment(DigestWidth::Bits384), after_wr_v2);
        assert_eq!(st.state_commitment(DigestWidth::Bits512), after_wr_v3);

        // SetForwardingPhi round-trips (exact 44-byte payload), rejects wrong lengths, and updates roots.
        let mut phi_bytes = [0u8; 44];
        for (i, b) in phi_bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let phi_rec = WalRecord::SetForwardingPhi { phi_bytes };
        let phi_tagged = phi_rec.to_tagged_bytes();
        assert_eq!(phi_tagged[0], TAG_SET_FORWARDING_PHI);
        assert_eq!(phi_tagged.len(), 1 + 44);
        assert_eq!(
            WalRecord::from_tagged_bytes(&phi_tagged),
            Some(phi_rec.clone())
        );
        assert!(WalRecord::decode(TAG_SET_FORWARDING_PHI, &[0u8; 36]).is_none());
        assert!(WalRecord::decode(TAG_SET_FORWARDING_PHI, &[0u8; 43]).is_none());
        assert!(WalRecord::decode(TAG_SET_FORWARDING_PHI, &[0u8; 45]).is_none());

        st.apply_in_memory(phi_rec.clone(), true);
        let after_phi_v1 = st.state_merkle_root();
        let after_phi_v2 = st.state_commitment(DigestWidth::Bits384);
        let after_phi_v3 = st.state_commitment(DigestWidth::Bits512);
        assert_ne!(after_phi_v1, after_wr_v1);
        assert_ne!(after_phi_v2, after_wr_v2);
        assert_ne!(after_phi_v3, after_wr_v3);
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), after_phi_v1);
        assert_eq!(st.state_commitment(DigestWidth::Bits384), after_phi_v2);
        assert_eq!(st.state_commitment(DigestWidth::Bits512), after_phi_v3);

        // Snapshot records replay identically into a fresh LedgerState.
        st.push_work_rate_snapshot(&mut snap);
        st.push_forwarding_phi_snapshot(&mut snap);
        assert_eq!(snap, vec![wr, phi_rec]);

        let mut replayed = LedgerState::new();
        for rec in snap {
            replayed.apply_in_memory(rec, true);
        }
        assert_eq!(replayed.state_merkle_root(), after_phi_v1);
        assert_eq!(
            replayed.state_commitment(DigestWidth::Bits384),
            after_phi_v2
        );
        assert_eq!(
            replayed.state_commitment(DigestWidth::Bits512),
            after_phi_v3
        );

        // Resetting work rate back to all zeros removes its leaf cleanly.
        st.apply_in_memory(
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema: 0,
                last_verified_work: 0,
                last_distributed_bits: 0,
            },
            true,
        );
        assert!(st.work_rate_leaf().is_none());
        let reset_v1 = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), reset_v1);
    }

    #[test]
    fn wide_state_commitments_cover_mutations_invalidate_cache_and_match_on_replay() {
        let mut st = LedgerState::new();
        let mut log: Vec<WalRecord> = Vec::new();

        // Check widths and V1 equivalence on empty state.
        let c256_0 = st.state_commitment(DigestWidth::Bits256);
        let c384_0 = st.state_commitment(DigestWidth::Bits384);
        let c512_0 = st.state_commitment(DigestWidth::Bits512);
        assert_eq!(c256_0, StateCommitment::V1_256(st.state_merkle_root()));
        assert!(matches!(c384_0, StateCommitment::V2_384(_)));
        assert!(matches!(c512_0, StateCommitment::V3_512(_)));
        assert_eq!(c384_0.payload_bytes().len(), 48);
        assert_eq!(c512_0.payload_bytes().len(), 64);
        assert_eq!(
            StateCommitment::from_bytes(&c384_0.to_bytes()),
            Some(c384_0)
        );
        assert_eq!(
            StateCommitment::from_bytes(&c512_0.to_bytes()),
            Some(c512_0)
        );
        assert_ne!(&c384_0.payload_bytes()[..32], c256_0.payload_bytes());
        assert_ne!(&c512_0.payload_bytes()[..48], c384_0.payload_bytes());

        // Helper that asserts every applied record invalidates and changes V2_384 & V3_512.
        let apply_and_check = |st: &mut LedgerState, log: &mut Vec<WalRecord>, rec: WalRecord| {
            let prev_384 = st.state_commitment(DigestWidth::Bits384);
            let prev_512 = st.state_commitment(DigestWidth::Bits512);
            log.push(rec.clone());
            st.apply_in_memory(rec, true);
            let next_256 = st.state_commitment(DigestWidth::Bits256);
            let next_384 = st.state_commitment(DigestWidth::Bits384);
            let next_512 = st.state_commitment(DigestWidth::Bits512);
            assert_eq!(next_256, StateCommitment::V1_256(st.state_merkle_root()));
            assert_ne!(next_384, prev_384, "V2_384 did not change after mutation");
            assert_ne!(next_512, prev_512, "V3_512 did not change after mutation");
            // Cached result must match uncached direct computation.
            assert_eq!(
                next_384,
                StateCommitment::V2_384(st.compute_wide_state_commitment_384())
            );
            assert_eq!(
                next_512,
                StateCommitment::V3_512(st.compute_wide_state_commitment_512())
            );
        };

        let alice = Address::from_bytes([0x11; 32]);
        let bob = Address::from_bytes([0x22; 32]);

        // 1. Account creation
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::UpsertAccount {
                address: alice,
                public_key: test_pubkey(0x11),
                state: AccountState::new(
                    Amount::from_bits(5_000_000),
                    Amount::from_bits(1_000_000),
                ),
            },
        );

        // 2. Balance mutation on existing account
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::UpsertAccount {
                address: alice,
                public_key: test_pubkey(0x11),
                state: AccountState {
                    balance: Amount::from_bits(4_500_000),
                    nonce: 1,
                    daily_limit: Amount::from_bits(1_000_000),
                    daily_spent: Amount::from_bits(500_000),
                    current_day: 7,
                    last_touched_epoch: EpochId(0),
                    aux_commitment: Hash32::ZERO,
                },
            },
        );

        // 3. Contract (HTLC) creation
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::UpsertHtlc {
                htlc: StoredHtlc {
                    escrow_id: Hash32([0x33; 32]),
                    sender: alice,
                    recipient: bob,
                    amount: Amount::from_bits(250_000),
                    hashlock: Hash32([0x44; 32]),
                    expiry_unix: 1_900_000_000,
                    status: 0,
                    revealed_preimage: None,
                },
                account_updates: vec![(alice, Amount::from_bits(4_250_000))],
                fee_burned: Amount::from_bits(10),
            },
        );

        // 4. Token definition & asset balance
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::UpsertToken {
                tx_id: Hash32([0x55; 32]),
                asset: Some(StoredToken {
                    asset_id: Hash32([0x56; 32]),
                    issuer: alice,
                    ticker: "GOLD".to_owned(),
                    total_supply: 1_000_000,
                    decimals: 6,
                }),
                balance_updates: vec![(alice, Hash32([0x56; 32]), 1_000_000)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
        );

        // 5. Work-rate update
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema: 42_000,
                last_verified_work: 88_000,
                last_distributed_bits: 12_000_000,
            },
        );

        // 6. Forwarding-phi update
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::SetForwardingPhi {
                phi_bytes: [0xAB; 44],
            },
        );

        // 7. Epoch settlement (epoch, supply, burn, miner payout)
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(9),
                minted_emission: Amount::from_bits(1_000_000),
                worker_fees: Amount::from_bits(700),
                burned_fees: Amount::from_bits(150),
                payouts: vec![(bob, Amount::from_bits(1_000_700))],
            },
        );

        let final_256 = st.state_commitment(DigestWidth::Bits256);
        let final_384 = st.state_commitment(DigestWidth::Bits384);
        let final_512 = st.state_commitment(DigestWidth::Bits512);

        // Full replay into a fresh LedgerState produces bit-identical V1_256, V2_384, and V3_512.
        let mut fresh = LedgerState::new();
        for rec in log {
            fresh.apply_in_memory(rec, true);
        }
        assert_eq!(fresh.state_commitment(DigestWidth::Bits256), final_256);
        assert_eq!(fresh.state_commitment(DigestWidth::Bits384), final_384);
        assert_eq!(fresh.state_commitment(DigestWidth::Bits512), final_512);

        // Recomputing the state tree preserves all three commitments.
        fresh.recompute_state_tree();
        assert_eq!(fresh.state_commitment(DigestWidth::Bits256), final_256);
        assert_eq!(fresh.state_commitment(DigestWidth::Bits384), final_384);
        assert_eq!(fresh.state_commitment(DigestWidth::Bits512), final_512);

        // Deferred rebuild (`update_acc = false`) updates all wide commitments once `recompute_state_tree` runs.
        let before_no_acc_384 = fresh.state_commitment(DigestWidth::Bits384);
        let before_no_acc_512 = fresh.state_commitment(DigestWidth::Bits512);
        fresh.apply_in_memory(
            WalRecord::SetForwardingPhi {
                phi_bytes: [0xCD; 44],
            },
            false,
        );
        fresh.recompute_state_tree();
        assert_ne!(
            fresh.state_commitment(DigestWidth::Bits384),
            before_no_acc_384
        );
        assert_ne!(
            fresh.state_commitment(DigestWidth::Bits512),
            before_no_acc_512
        );
    }

    #[test]
    fn epoch_state_diff_root_tracks_incremental_mutations_and_verifies_log_k_proofs() {
        let mut st = LedgerState::new();
        assert!(st.epoch_mutated_keys.is_empty());
        assert_eq!(st.compute_epoch_state_diff_root(), Hash32::ZERO);
        assert!(st.prove_state_diff_key(&Hash32([0xAA; 32])).is_none());
        assert!(!verify_state_diff_inclusion(
            &Hash32::ZERO,
            &Hash32([0xAA; 32]),
            &[]
        ));

        // 1. Single mutation -> depth-0 proof (log2(1) == 0).
        let alice = Address::from_bytes([0x11; 32]);
        let alice_pk = test_pubkey(0x11);
        let alice_state = AccountState::new(Amount::from_bits(1_000), Amount::from_bits(500));
        let alice_leaf_1 = account_leaf_hash(&alice, &alice_pk, &alice_state);
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: alice_pk,
                state: alice_state.clone(),
            },
            true,
        );
        assert_eq!(st.epoch_mutated_keys.len(), 1);
        assert!(st.epoch_mutated_keys.contains(&alice_leaf_1));
        let root_1 = st.compute_epoch_state_diff_root();
        assert_ne!(root_1, Hash32::ZERO);
        let proof_1 = st.prove_state_diff_key(&alice_leaf_1).expect("proof");
        assert_eq!(proof_1.len(), 0);
        assert!(verify_state_diff_inclusion(
            &root_1,
            &alice_leaf_1,
            &proof_1
        ));
        assert!(!verify_state_diff_inclusion(
            &root_1,
            &Hash32([0xFF; 32]),
            &proof_1
        ));

        // 2. Apply multiple distinct mutations (accounts + nullifiers + work rate) -> O(log K) proofs.
        for i in 2u8..=10u8 {
            let addr = Address::from_bytes([i; 32]);
            st.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: test_pubkey(i),
                    state: AccountState::new(Amount::from_bits(u128::from(i) * 100), Amount::ZERO),
                },
                true,
            );
        }
        // Mutating alice updates her leaf (records both removed old leaf and inserted new leaf).
        let mut alice_state_2 = alice_state;
        alice_state_2.balance = Amount::from_bits(999);
        let alice_leaf_2 = account_leaf_hash(&alice, &alice_pk, &alice_state_2);
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: alice_pk,
                state: alice_state_2,
            },
            true,
        );
        let k = st.epoch_mutated_keys.len();
        assert_eq!(k, 11); // 10 initial accounts + alice's updated leaf
        let expected_depth = k.next_power_of_two().trailing_zeros() as usize; // ceil(log2(11)) == 4
        assert_eq!(expected_depth, 4);

        let diff_root = st.compute_epoch_state_diff_root();
        assert_ne!(diff_root, root_1);
        assert!(st.epoch_mutated_keys.contains(&alice_leaf_1));
        assert!(st.epoch_mutated_keys.contains(&alice_leaf_2));

        // Every mutated key must have a valid O(log K) inclusion proof; forged keys/proofs fail.
        for key in st.epoch_mutated_keys.iter().copied().collect::<Vec<_>>() {
            let proof = st.prove_state_diff_key(&key).expect("key proof");
            assert_eq!(proof.len(), expected_depth);
            assert!(verify_state_diff_inclusion(&diff_root, &key, &proof));
            let mut flipped = proof.clone();
            flipped[0].1 = !flipped[0].1;
            assert!(!verify_state_diff_inclusion(&diff_root, &key, &flipped));
            assert!(!verify_state_diff_inclusion(
                &diff_root,
                &Hash32([0xEE; 32]),
                &proof
            ));
        }
        assert!(st.prove_state_diff_key(&Hash32([0xEE; 32])).is_none());

        // 3. `take_epoch_state_diff_root` returns the exact root and resets tracking for next epoch.
        let root_before_take = st.state_merkle_root();
        let taken = st.take_epoch_state_diff_root();
        assert_eq!(taken, diff_root);
        assert!(st.epoch_mutated_keys.is_empty());
        assert_eq!(st.compute_epoch_state_diff_root(), Hash32::ZERO);
        // Clearing epoch_mutated_keys must NEVER alter consensus `state_merkle_root()`.
        assert_eq!(st.state_merkle_root(), root_before_take);
    }

    #[test]
    fn true_native_384_commitment_detects_single_bit_mutation_and_differs_from_domain_extended() {
        let mut st = LedgerState::new();
        let empty_true_384 = st.state_commitment_true_384();
        let empty_ext_384 = st.compute_wide_state_commitment_384();
        assert_ne!(empty_true_384, empty_ext_384);
        assert!(st.verify_true_384_commitment(&empty_true_384));
        assert!(!st.verify_true_384_commitment(&empty_ext_384));

        // Insert accounts and verify true 384-bit commitment matches an externally maintained tree.
        let alice = Address::from_bytes([0x31; 32]);
        let bob = Address::from_bytes([0x32; 32]);
        let alice_pk = test_pubkey(0x31);
        let bob_pk = test_pubkey(0x32);
        let alice_s1 = AccountState::new(Amount::from_bits(1_000_000), Amount::from_bits(100_000));
        let bob_s1 = AccountState::new(Amount::from_bits(2_000_000), Amount::from_bits(200_000));
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: alice_pk,
                state: alice_s1.clone(),
            },
            true,
        );
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: bob,
                public_key: bob_pk,
                state: bob_s1,
            },
            true,
        );

        let true_384_a = st.state_commitment_true_384();
        let ext_384_a = st.compute_wide_state_commitment_384();
        assert_ne!(true_384_a, empty_true_384);
        assert_ne!(true_384_a, ext_384_a);
        assert!(st.verify_true_384_commitment(&true_384_a));

        // Flip a single bit in Alice's balance (`1_000_000` -> `1_000_001`):
        let mut alice_s2 = alice_s1;
        alice_s2.balance = Amount::from_bits(1_000_001);
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: alice_pk,
                state: alice_s2,
            },
            true,
        );
        let true_384_b = st.state_commitment_true_384();
        let ext_384_b = st.compute_wide_state_commitment_384();
        assert_ne!(true_384_b, true_384_a);
        assert_ne!(true_384_b, ext_384_b);
        assert!(st.verify_true_384_commitment(&true_384_b));
        assert!(!st.verify_true_384_commitment(&true_384_a));

        // Flipping a single bit in the expected 48-byte commitment MUST fail verification.
        let mut tampered = true_384_b;
        tampered[47] ^= 0x01;
        assert!(!st.verify_true_384_commitment(&tampered));

        // Recomputing `state_tree` preserves the exact 48-byte true 384-bit commitment.
        st.recompute_state_tree();
        assert_eq!(st.state_commitment_true_384(), true_384_b);
    }
}
