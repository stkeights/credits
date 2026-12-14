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

use std::collections::BTreeMap;

use xcr_crypto::{PublicKey, Sha3_384, Sha3_512, domain_hash};
use xcr_primitives::{DigestWidth, Hash32, StateCommitment};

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

/// Streaming wide-digest sink shared by SHA3-384 and SHA3-512 state commitments (`CLAIM-SAFE-14`).
trait WideHasher {
    fn update(&mut self, bytes: &[u8]);

    #[inline]
    fn put_u8(&mut self, v: u8) {
        self.update(&[v]);
    }

    #[inline]
    fn put_u16(&mut self, v: u16) {
        self.update(&v.to_le_bytes());
    }

    #[inline]
    fn put_u32(&mut self, v: u32) {
        self.update(&v.to_le_bytes());
    }

    #[inline]
    fn put_u64(&mut self, v: u64) {
        self.update(&v.to_le_bytes());
    }

    #[inline]
    fn put_u128(&mut self, v: u128) {
        self.update(&v.to_le_bytes());
    }

    #[inline]
    fn put_bytes(&mut self, bytes: &[u8]) {
        self.put_u64(bytes.len() as u64);
        self.update(bytes);
    }

    #[inline]
    fn put_section(&mut self, label: &[u8], count: usize) {
        self.put_bytes(label);
        self.put_u64(count as u64);
    }

    #[inline]
    fn put_opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(n) => {
                self.put_u8(1);
                self.put_u64(n);
            }
            None => self.put_u8(0),
        }
    }

    #[inline]
    fn put_opt_hash(&mut self, h: Option<&Hash32>) {
        match h {
            Some(v) => {
                self.put_u8(1);
                self.update(v.as_bytes());
            }
            None => self.put_u8(0),
        }
    }

    #[inline]
    fn put_pubkey(&mut self, pk: &PublicKey) {
        self.put_u8(pk.scheme as u8);
        self.update(pk.merkle_root.as_bytes());
    }

    #[inline]
    fn put_opt_pubkey(&mut self, pk: Option<&PublicKey>) {
        match pk {
            Some(k) => {
                self.put_u8(1);
                self.put_pubkey(k);
            }
            None => self.put_u8(0),
        }
    }
}

impl WideHasher for Sha3_384 {
    #[inline]
    fn update(&mut self, bytes: &[u8]) {
        Sha3_384::update(self, bytes);
    }
}

impl WideHasher for Sha3_512 {
    #[inline]
    fn update(&mut self, bytes: &[u8]) {
        Sha3_512::update(self, bytes);
    }
}

/// Domain string for wide (384-bit / 512-bit) canonical state commitments (`CLAIM-SAFE-14`).
const WIDE_STATE_ROOT_DOMAIN: &str = "XCR.STORAGE.STATE_ROOT.V4";

impl LedgerState {
    #[inline]
    pub fn mark_state_dirty(&mut self) {
        self.cached_state_root.take();
        self.cached_state_commitment_384.take();
        self.cached_state_commitment_512.take();
    }

    #[inline]
    fn state_root_cache_key(&self) -> StateRootCacheKey {
        StateRootCacheKey {
            latest_epoch: self.latest_epoch.0,
            circulating_supply_bits: self.circulating_supply.bits(),
            total_burned_bits: self.total_burned.bits(),
            tree_root: self.state_tree.root(),
        }
    }

    /// Computes a deterministic O(1) 256-bit state commitment across all materialized accounts,
    /// vaults, stealth UTXOs, spent nullifiers, contracts, legacy policies, and supply counters
    /// backed by a canonical 256-bit [`RadixMerkleSet`].
    #[inline]
    pub fn state_merkle_root(&self) -> Hash32 {
        let key = self.state_root_cache_key();
        let &(cached_key, cached_root) = self
            .cached_state_root
            .get_or_init(|| (key, self.compute_state_merkle_root()));
        if cached_key == key {
            cached_root
        } else {
            self.compute_state_merkle_root()
        }
    }

    /// Computes a deterministic state commitment at the requested [`DigestWidth`].
    ///
    /// - [`DigestWidth::Bits256`]: returns `StateCommitment::V1_256(self.state_merkle_root())`,
    ///   bit-identical to genesis V1 with zero extra work.
    /// - [`DigestWidth::Bits384`]: streams every active consensus state collection in canonical
    ///   sorted order directly into [`Sha3_384`] under `"XCR.STORAGE.STATE_ROOT.V4"` with no
    ///   256-bit intermediate choke point.
    /// - [`DigestWidth::Bits512`]: streams the identical canonical state directly into [`Sha3_512`]
    ///   under `"XCR.STORAGE.STATE_ROOT.V4"`.
    pub fn state_commitment(&self, width: DigestWidth) -> StateCommitment {
        match width {
            DigestWidth::Bits256 => StateCommitment::V1_256(self.state_merkle_root()),
            DigestWidth::Bits384 => {
                let key = self.state_root_cache_key();
                let &(cached_key, cached_digest) = self
                    .cached_state_commitment_384
                    .get_or_init(|| (key, self.compute_wide_state_commitment_384()));
                let digest = if cached_key == key {
                    cached_digest
                } else {
                    self.compute_wide_state_commitment_384()
                };
                StateCommitment::V2_384(digest)
            }
            DigestWidth::Bits512 => {
                let key = self.state_root_cache_key();
                let &(cached_key, cached_digest) = self
                    .cached_state_commitment_512
                    .get_or_init(|| (key, self.compute_wide_state_commitment_512()));
                let digest = if cached_key == key {
                    cached_digest
                } else {
                    self.compute_wide_state_commitment_512()
                };
                StateCommitment::V3_512(digest)
            }
        }
    }

    /// Computes the uncached full-width 384-bit (`SHA3-384`) state commitment directly over
    /// canonical ledger state under `"XCR.STORAGE.STATE_ROOT.V4"`.
    pub fn compute_wide_state_commitment_384(&self) -> [u8; 48] {
        let mut hasher = Sha3_384::new();
        self.feed_canonical_state(&mut hasher, StateCommitment::TAG_V2_384);
        hasher.finalize()
    }

    /// Computes the uncached full-width 512-bit (`SHA3-512`) state commitment directly over
    /// canonical ledger state under `"XCR.STORAGE.STATE_ROOT.V4"`.
    pub fn compute_wide_state_commitment_512(&self) -> [u8; 64] {
        let mut hasher = Sha3_512::new();
        self.feed_canonical_state(&mut hasher, StateCommitment::TAG_V3_512);
        hasher.finalize()
    }

    /// Streams every active consensus collection covered by [`Self::recompute_state_tree`] in
    /// length-prefixed canonical sorted order directly into a full-width sponge, avoiding any
    /// 256-bit intermediate choke point.
    fn feed_canonical_state<H: WideHasher>(&self, hasher: &mut H, tag: u8) {
        // Preamble: domain separator, envelope tag, epoch, and supply counters.
        hasher.put_u32(WIDE_STATE_ROOT_DOMAIN.len() as u32);
        hasher.update(WIDE_STATE_ROOT_DOMAIN.as_bytes());
        hasher.put_u8(tag);
        hasher.put_u64(self.latest_epoch.0);
        hasher.put_u64(self.circulating_supply.bits());
        hasher.put_u64(self.total_burned.bits());

        // 1. Accounts
        hasher.put_section(b"accounts", self.accounts.len());
        for (addr, sp) in &self.accounts {
            hasher.update(addr.as_bytes());
            hasher.put_u64(sp.state.balance.bits());
            hasher.put_u64(sp.state.nonce);
            hasher.put_u64(sp.state.daily_limit.bits());
            hasher.put_u64(sp.state.daily_spent.bits());
            hasher.put_u64(sp.state.current_day);
            hasher.update(sp.state.aux_commitment.as_bytes());
        }

        // 2. Key records
        hasher.put_section(b"key_records", self.key_records.len());
        for (addr, rec) in &self.key_records {
            hasher.update(addr.as_bytes());
            hasher.put_u32(rec.generation);
            hasher.put_pubkey(&rec.active_pubkey);
            hasher.put_opt_hash(rec.escape_root.as_ref());
            hasher.put_u8(u8::from(rec.escape_signed_only));
        }

        // 3. Miner balances (active non-zero)
        let active_miners = self
            .miner_balances
            .values()
            .filter(|amt| !amt.is_zero())
            .count();
        hasher.put_section(b"miner_balances", active_miners);
        for (addr, &amt) in &self.miner_balances {
            if !amt.is_zero() {
                hasher.update(addr.as_bytes());
                hasher.put_u64(amt.bits());
            }
        }

        // 4. Free transfers used today (active > 0)
        let active_free_slots = self
            .free_transfers_used_today
            .values()
            .filter(|&&used| used > 0)
            .count();
        hasher.put_section(b"free_transfers_used_today", active_free_slots);
        for (&(snd, day), &used) in &self.free_transfers_used_today {
            if used > 0 {
                hasher.update(snd.as_bytes());
                hasher.put_u64(day);
                hasher.put_u8(used);
            }
        }

        // 5. Stealth UTXOs (active non-zero)
        let active_utxos = self
            .stealth_utxos
            .values()
            .filter(|amt| !amt.is_zero())
            .count();
        hasher.put_section(b"stealth_utxos", active_utxos);
        for (addr, &amt) in &self.stealth_utxos {
            if !amt.is_zero() {
                hasher.update(addr.as_bytes());
                hasher.put_u64(amt.bits());
            }
        }

        // 6. Spent nullifiers
        hasher.put_section(b"spent_nullifiers", self.spent_nullifiers.len());
        for nullifier in &self.spent_nullifiers {
            hasher.update(nullifier.as_bytes());
        }

        // 7. Savings vaults
        hasher.put_section(b"vaults", self.vaults.len());
        for (owner, vault) in &self.vaults {
            hasher.update(owner.as_bytes());
            hasher.put_u64(vault.balance.bits());
            hasher.put_u64(vault.timelock_ms);
            hasher.put_u8(vault.guardian_threshold);
            hasher.update(vault.pq_guardian_root.as_bytes());
            hasher.put_u64(vault.next_withdrawal_id);
            hasher.put_u64(vault.pending.len() as u64);
            for w in &vault.pending {
                hasher.put_u64(w.id);
                hasher.update(w.destination.as_bytes());
                hasher.put_u64(w.amount.bits());
                hasher.put_u64(w.unlock_at_ms);
            }
        }

        // 8. HTLCs (open: status == 0)
        let open_htlcs = self.htlcs.values().filter(|h| h.status == 0).count();
        hasher.put_section(b"htlcs", open_htlcs);
        for htlc in self.htlcs.values() {
            if htlc.status == 0 {
                hasher.update(htlc.escrow_id.as_bytes());
                hasher.update(htlc.sender.as_bytes());
                hasher.update(htlc.recipient.as_bytes());
                hasher.put_u64(htlc.amount.bits());
                hasher.update(htlc.hashlock.as_bytes());
                hasher.put_u64(htlc.expiry_unix);
            }
        }

        // 9. Payment channels (open: !closed)
        let open_paychans = self.pay_channels.values().filter(|c| !c.closed).count();
        hasher.put_section(b"pay_channels", open_paychans);
        for ch in self.pay_channels.values() {
            if !ch.closed {
                hasher.update(ch.channel_id.as_bytes());
                hasher.update(ch.payer.as_bytes());
                hasher.put_pubkey(&ch.payer_pubkey);
                hasher.update(ch.payee.as_bytes());
                hasher.put_u64(ch.deposit.bits());
                hasher.put_u64(ch.expiry_unix);
                hasher.put_u64(ch.settled_amount.bits());
            }
        }

        // 10. Script vaults (unspent: !spent)
        let open_script_vaults = self.script_vaults.values().filter(|sv| !sv.spent).count();
        hasher.put_section(b"script_vaults", open_script_vaults);
        for sv in self.script_vaults.values() {
            if !sv.spent {
                hasher.update(sv.vault_id.as_bytes());
                hasher.update(sv.depositor.as_bytes());
                hasher.put_u64(sv.amount.bits());
                hasher.update(sv.script_hash.as_bytes());
            }
        }

        // 11. Session states
        hasher.put_section(b"session_states", self.session_states.len());
        for st in self.session_states.values() {
            hasher.update(st.session_id.as_bytes());
            hasher.put_u64(st.cumulative_spent.bits());
            hasher.put_u8(u8::from(st.revoked));
        }

        // 12. Tokens
        hasher.put_section(b"tokens", self.tokens.len());
        for tok in self.tokens.values() {
            hasher.update(tok.asset_id.as_bytes());
            hasher.update(tok.issuer.as_bytes());
            hasher.put_bytes(tok.ticker.as_bytes());
            hasher.put_u64(tok.total_supply);
            hasher.put_u8(tok.decimals);
        }

        // 13. Asset balances (units > 0)
        let active_assets = self
            .asset_balances
            .values()
            .filter(|&&units| units > 0)
            .count();
        hasher.put_section(b"asset_balances", active_assets);
        for (&(owner, aid), &units) in &self.asset_balances {
            if units > 0 {
                hasher.update(owner.as_bytes());
                hasher.update(aid.as_bytes());
                hasher.put_u64(units);
            }
        }

        // 14. Group pledges (open: status == 0)
        let open_pledges = self
            .group_pledges
            .values()
            .filter(|c| c.status == 0)
            .count();
        hasher.put_section(b"group_pledges", open_pledges);
        for c in self.group_pledges.values() {
            if c.status == 0 {
                hasher.update(c.group_pledge_id.as_bytes());
                hasher.update(c.creator.as_bytes());
                hasher.update(c.beneficiary.as_bytes());
                hasher.put_bytes(c.title.as_bytes());
                hasher.put_u64(c.goal_amount.bits());
                hasher.put_u64(c.deadline_unix);
                hasher.put_u64(c.pledges.len() as u64);
                for (addr, amt) in &c.pledges {
                    hasher.update(addr.as_bytes());
                    hasher.put_u64(amt.bits());
                }
            }
        }

        // 15. Order book (open & remaining_units > 0) and max_order_seq
        let mut effective_max_order_seq = self.max_order_seq;
        let mut active_orders = 0usize;
        for o in self.book_orders.values() {
            if o.seq_priority > effective_max_order_seq {
                effective_max_order_seq = o.seq_priority;
            }
            if !o.closed && o.remaining_units > 0 {
                active_orders += 1;
            }
        }
        hasher.put_section(b"book_orders", active_orders);
        for o in self.book_orders.values() {
            if !o.closed && o.remaining_units > 0 {
                hasher.update(o.order_id.as_bytes());
                hasher.put_u64(o.seq_priority);
                hasher.update(o.maker.as_bytes());
                hasher.update(o.asset_id.as_bytes());
                hasher.put_u8(u8::from(o.is_sell_asset));
                hasher.put_u64(o.remaining_units);
                hasher.put_u64(o.price_bits_per_unit);
                hasher.put_u64(o.escrowed_xcr.bits());
            }
        }
        hasher.put_section(b"max_order_seq", usize::from(effective_max_order_seq > 0));
        if effective_max_order_seq > 0 {
            hasher.put_u64(effective_max_order_seq);
        }

        // 16. On-chain handles
        hasher.put_section(b"handles", self.handles.len());
        for h in self.handles.values() {
            hasher.put_bytes(h.name.as_bytes());
            hasher.update(h.owner.as_bytes());
            hasher.put_pubkey(&h.owner_pubkey);
            hasher.put_bytes(h.stealth_uri.as_bytes());
            hasher.put_u64(h.owner_since_epoch);
        }

        // 17. Lane nonces
        hasher.put_section(b"lane_nonces", self.lane_nonces.len());
        for (&(owner, lane), &seq) in &self.lane_nonces {
            hasher.update(owner.as_bytes());
            hasher.put_u32(lane);
            hasher.put_u64(seq);
        }

        // 18. Deeds
        hasher.put_section(b"deeds", self.deeds.len());
        for d in self.deeds.values() {
            hasher.update(d.deed_id.as_bytes());
            hasher.update(d.issuer.as_bytes());
            hasher.update(d.owner.as_bytes());
            hasher.put_bytes(d.collection.as_bytes());
            hasher.put_bytes(d.title.as_bytes());
            hasher.update(d.content_hash.as_bytes());
        }

        // 19. Endorsements
        hasher.put_section(b"endorsements", self.endorsements.len());
        for e in self.endorsements.values() {
            hasher.update(e.endorsement_id.as_bytes());
            hasher.update(e.endorser.as_bytes());
            hasher.update(e.subject.as_bytes());
            hasher.put_bytes(e.schema.as_bytes());
            hasher.update(e.claim_commitment.as_bytes());
            hasher.put_u64(e.expiry_unix);
            hasher.put_u8(u8::from(e.revoked));
        }

        // 20. Polls
        hasher.put_section(b"polls", self.polls.len());
        for p in self.polls.values() {
            hasher.update(p.poll_id.as_bytes());
            hasher.update(p.proposer.as_bytes());
            hasher.put_bytes(p.title.as_bytes());
            hasher.put_bytes(p.param_key.as_bytes());
            hasher.put_u64(p.param_value);
            hasher.put_u64(p.deadline_unix);
            hasher.put_u64(p.votes.len() as u64);
            for (voter, choice) in &p.votes {
                hasher.update(voter.as_bytes());
                hasher.put_u8(*choice);
            }
        }

        // 21. Poll delegations
        hasher.put_section(b"poll_delegations", self.poll_delegations.len());
        for (del, delegate) in &self.poll_delegations {
            hasher.update(del.as_bytes());
            hasher.update(delegate.as_bytes());
        }

        // 22. Deposit filters
        hasher.put_section(b"deposit_filters", self.deposit_filters.len());
        for sh in self.deposit_filters.values() {
            hasher.update(sh.owner.as_bytes());
            hasher.put_u64(sh.min_deposit.bits());
            hasher.put_u8(u8::from(sh.strict_allowlist_only));
            hasher.put_u64(sh.allowlist.len() as u64);
            for addr in &sh.allowlist {
                hasher.update(addr.as_bytes());
            }
        }

        // 23. PQ shielded pool (notes, roots, frontier, fast state, balance)
        hasher.put_section(b"pq_pool_notes", self.pq_pool_notes.len());
        for (idx, note) in self.pq_pool_notes.iter().enumerate() {
            hasher.put_u64(idx as u64);
            hasher.put_bytes(note);
        }
        hasher.put_section(b"pq_pool_roots", self.pq_pool_roots.len());
        for root in &self.pq_pool_roots {
            hasher.update(root.as_bytes());
        }
        hasher.put_section(
            b"pq_pool_frontier",
            usize::from(!self.pq_pool_frontier.is_empty()),
        );
        if !self.pq_pool_frontier.is_empty() {
            hasher.put_bytes(&self.pq_pool_frontier);
        }
        hasher.put_section(b"pq_pool_fast", usize::from(!self.pq_pool_fast.is_empty()));
        if !self.pq_pool_fast.is_empty() {
            hasher.put_u64(self.pq_pool_fast.anchors.len() as u64);
            for a in &self.pq_pool_fast.anchors {
                hasher.update(a.as_bytes());
            }
            hasher.put_u64(self.pq_pool_fast.frozen.len() as u64);
            for (nf, epoch, tx) in &self.pq_pool_fast.frozen {
                hasher.update(nf.as_bytes());
                hasher.put_u64(epoch.0);
                hasher.update(tx.as_bytes());
            }
        }
        hasher.put_section(
            b"pq_pool_balance",
            usize::from(!self.pq_pool_balance.is_zero()),
        );
        if !self.pq_pool_balance.is_zero() {
            hasher.put_u64(self.pq_pool_balance.bits());
        }

        // 24. Upgrade signal tally (canonical row order by version)
        hasher.put_section(b"signal_tally", usize::from(!self.signal_tally.is_empty()));
        if !self.signal_tally.is_empty() {
            hasher.put_opt_u64(self.signal_tally.last_epoch.map(|e| e.0));
            let mut rows = self.signal_tally.rows.clone();
            rows.sort_by_key(|row| row.0);
            hasher.put_u64(rows.len() as u64);
            for (version, yes, total, locked, failed) in &rows {
                hasher.put_u16(*version);
                hasher.put_u128(*yes);
                hasher.put_u128(*total);
                hasher.put_opt_u64(*locked);
                hasher.put_opt_u64(*failed);
            }
        }

        // 25. Holder-consent tally (canonical sorted rows & nullifiers)
        hasher.put_section(b"holder_tally", usize::from(!self.holder_tally.is_empty()));
        if !self.holder_tally.is_empty() {
            let mut rows = self.holder_tally.rows.clone();
            rows.sort_by_key(|row| row.0);
            let mut nullifiers = self.holder_tally.nullifiers.clone();
            nullifiers.sort_unstable();
            hasher.put_u64(rows.len() as u64);
            for (version, yes, no, pool) in &rows {
                hasher.put_u16(*version);
                hasher.put_u128(*yes);
                hasher.put_u128(*no);
                hasher.put_u128(*pool);
            }
            hasher.put_u64(nullifiers.len() as u64);
            for (version, nf) in &nullifiers {
                hasher.put_u16(*version);
                hasher.update(nf.as_bytes());
            }
        }

        // 26. Trailing fee EMS / unreplenished archived bits
        let has_fee_year = self.trailing_fee_ems_bits != 0 || self.unreplenished_archived_bits != 0;
        hasher.put_section(b"fee_year", usize::from(has_fee_year));
        if has_fee_year {
            hasher.put_u128(self.trailing_fee_ems_bits);
            hasher.put_u64(self.unreplenished_archived_bits);
        }

        // 27. Work-rate EMA (`CLAIM-SAFE-06`, `CLAIM-SAFE-24`)
        let has_work_rate = self.work_per_credit_micros_ema != 0
            || self.last_epoch_verified_work != 0
            || self.last_epoch_distributed_bits != 0;
        hasher.put_section(b"work_rate", usize::from(has_work_rate));
        if has_work_rate {
            hasher.put_u64(self.work_per_credit_micros_ema);
            hasher.put_u64(self.last_epoch_verified_work);
            hasher.put_u64(self.last_epoch_distributed_bits);
        }

        // 28. Forwarding-fee phi (`CLAIM-MINE-02`)
        hasher.put_section(
            b"forwarding_phi",
            usize::from(self.forwarding_phi_bytes.is_some()),
        );
        if let Some(phi_bytes) = &self.forwarding_phi_bytes {
            hasher.update(phi_bytes);
        }

        // 29. Liquidity pools (active)
        let active_pools = self
            .liquidity_pools
            .values()
            .filter(|p| p.total_lp_shares > 0 || !p.reserve_xcr.is_zero() || p.reserve_asset > 0)
            .count();
        hasher.put_section(b"liquidity_pools", active_pools);
        for pool in self.liquidity_pools.values() {
            if pool.total_lp_shares > 0 || !pool.reserve_xcr.is_zero() || pool.reserve_asset > 0 {
                hasher.update(pool.asset_id.as_bytes());
                hasher.put_u64(pool.reserve_xcr.bits());
                hasher.put_u64(pool.reserve_asset);
                hasher.put_u64(pool.total_lp_shares);
            }
        }

        // 30. AMM LP shares (shares > 0)
        let active_lp = self
            .amm_lp_shares
            .values()
            .filter(|&&shares| shares > 0)
            .count();
        hasher.put_section(b"amm_lp_shares", active_lp);
        for (&(owner, aid), &shares) in &self.amm_lp_shares {
            if shares > 0 {
                hasher.update(owner.as_bytes());
                hasher.update(aid.as_bytes());
                hasher.put_u64(shares);
            }
        }

        // 31. Price feeds
        let total_reports: usize = self.price_feeds.values().map(BTreeMap::len).sum();
        hasher.put_section(b"price_feeds", total_reports);
        for (feed, reps) in &self.price_feeds {
            for (&rep, &(price, ts)) in reps {
                hasher.put_bytes(feed.as_bytes());
                hasher.update(rep.as_bytes());
                hasher.put_u64(price);
                hasher.put_u64(ts);
            }
        }

        // 32. Held payments (open: !closed)
        let open_held = self.held_payments.values().filter(|c| !c.closed).count();
        hasher.put_section(b"held_payments", open_held);
        for cl in self.held_payments.values() {
            if !cl.closed {
                hasher.update(cl.claim_id.as_bytes());
                hasher.update(cl.sender.as_bytes());
                hasher.update(cl.recipient.as_bytes());
                hasher.put_u64(cl.amount.bits());
                hasher.put_u64(cl.expiry_unix);
            }
        }

        // 33. Drops (remaining_claims > 0)
        let active_drops = self
            .drops
            .values()
            .filter(|rp| rp.remaining_claims > 0)
            .count();
        hasher.put_section(b"drops", active_drops);
        for rp in self.drops.values() {
            if rp.remaining_claims > 0 {
                hasher.update(rp.drop_id.as_bytes());
                hasher.update(rp.creator.as_bytes());
                hasher.put_u64(rp.each_amount.bits());
                hasher.put_u16(rp.remaining_claims);
                hasher.update(rp.claim_key_root.as_bytes());
                hasher.put_u64(rp.expiry_unix);
                hasher.put_u64(rp.claimants.len() as u64);
                for addr in &rp.claimants {
                    hasher.update(addr.as_bytes());
                }
            }
        }

        // 34. Role proxies (role > 0)
        let active_proxies = self
            .role_proxies
            .values()
            .filter(|&&(_, role, _)| role > 0)
            .count();
        hasher.put_section(b"role_proxies", active_proxies);
        for (&(owner, del), &(pk, role, bind_id)) in &self.role_proxies {
            if role > 0 {
                hasher.update(owner.as_bytes());
                hasher.update(del.as_bytes());
                hasher.put_pubkey(&pk);
                hasher.put_u8(role);
                hasher.update(bind_id.as_bytes());
            }
        }

        // 35. Trade keys
        hasher.put_section(b"trade_keys", self.trade_keys.len());
        for key in self.trade_keys.values() {
            hasher.update(key.owner.as_bytes());
            hasher.put_pubkey(&key.proxy_pubkey);
            hasher.update(key.band.asset_id.as_bytes());
            hasher.put_u64(key.band.min_sell_price_bits);
            hasher.put_u64(key.band.max_buy_price_bits);
            hasher.put_opt_u64(key.band.max_units_per_order);
            hasher.put_u64(key.band.max_units_per_day);
            hasher.put_u64(key.band.max_fee_bits_per_order);
            hasher.put_u64(key.band.max_fee_bits_per_day);
            hasher.put_u64(key.usage.day);
            hasher.put_u64(key.usage.units);
            hasher.put_u64(key.usage.fee_bits);
            hasher.update(key.bind_id.as_bytes());
        }

        // 36. Offline allowances (open: !closed)
        let open_allowances = self
            .offline_allowances
            .values()
            .filter(|a| !a.closed)
            .count();
        hasher.put_section(b"offline_allowances", open_allowances);
        for a in self.offline_allowances.values() {
            if !a.closed {
                hasher.update(a.allowance_id.as_bytes());
                hasher.update(a.owner.as_bytes());
                hasher.put_u64(a.amount.bits());
                hasher.put_u64(a.paid_out.bits());
                hasher.put_u64(a.pay_until_unix);
                hasher.put_u64(a.claims_until_unix);
                hasher.put_u8(u8::from(a.double_spent));
                hasher.put_u64(a.claims.len() as u64);
                for c in &a.claims {
                    hasher.update(c.payment_id.as_bytes());
                    hasher.update(c.recipient.as_bytes());
                    hasher.put_u32(c.counter);
                    hasher.put_u64(c.slice_start.bits());
                    hasher.put_u64(c.amount.bits());
                    hasher.put_u8(c.status);
                    hasher.put_u64(c.paid.bits());
                }
            }
        }

        // 37. Guardian keys
        hasher.put_section(b"guardian_keys", self.guardian_keys.len());
        for g in self.guardian_keys.values() {
            hasher.update(g.owner.as_bytes());
            hasher.put_u32(g.generation);
            hasher.update(g.root.as_bytes());
            hasher.put_u64(g.active_from_unix);
            hasher.update(g.previous_root.as_bytes());
        }

        // 38. Limited key limits
        hasher.put_section(b"limited_key_limits", self.limited_key_limits.len());
        for l in self.limited_key_limits.values() {
            hasher.update(l.session_id.as_bytes());
            hasher.put_u64(l.max_spend.bits());
            hasher.put_u64(l.expiry_unix);
            hasher.put_u32(l.version);
        }

        // 39. Legacy states
        hasher.put_section(b"legacy_states", self.legacy_states.len());
        for (owner, st) in &self.legacy_states {
            hasher.update(owner.as_bytes());
            hasher.put_u64(st.last_active_epoch);
            hasher.put_opt_u64(st.claim_started_epoch);
            hasher.put_opt_u64(st.finalized_epoch);
            match &st.policy {
                None => hasher.put_u8(0),
                Some(policy) => {
                    hasher.put_u8(1);
                    hasher.update(policy.owner.as_bytes());
                    hasher.put_u64(policy.inactivity_epochs);
                    hasher.put_u64(policy.grace_epochs);
                    hasher.put_u8(policy.deeds_recipient_index);
                    hasher.update(policy.pool_owner_commitment.as_bytes());
                    hasher.put_u64(policy.allocations.len() as u64);
                    for a in &policy.allocations {
                        hasher.update(a.destination.as_bytes());
                        hasher.put_u16(a.share_bps);
                        hasher.update(&a.ephemeral_pub);
                        hasher.put_u8(a.view_tag);
                        hasher.put_bytes(&a.kem_ciphertext);
                        hasher.update(&a.sealed_note);
                    }
                }
            }
        }

        // 40. Estate escrows
        hasher.put_section(b"estate_escrows", self.estate_escrows.len());
        for (owner, e) in &self.estate_escrows {
            hasher.update(owner.as_bytes());
            hasher.put_u64(e.finalized_epoch);
            hasher.put_u64(e.claim_window_epochs);
            hasher.put_u8(u8::from(e.cascaded));
            hasher.put_u64(e.shares_bps.len() as u64);
            for ((&bps, &claimed), &paid) in e
                .shares_bps
                .iter()
                .zip(&e.claimed)
                .zip(&e.stealth_paid_bits)
            {
                hasher.put_u16(bps);
                hasher.put_u8(u8::from(claimed));
                hasher.put_u64(paid);
            }
        }

        // 41. Cancellable sends (pending)
        let pending_sends = self
            .cancellable_sends
            .values()
            .filter(|s| s.is_pending())
            .count();
        hasher.put_section(b"cancellable_sends", pending_sends);
        for s in self.cancellable_sends.values() {
            if s.is_pending() {
                hasher.update(s.send_id.as_bytes());
                hasher.update(s.sender.as_bytes());
                hasher.update(s.recipient.as_bytes());
                hasher.put_u64(s.amount.bits());
                hasher.put_u64(s.cancel_until_unix);
                hasher.put_opt_pubkey(s.copilot_at_creation.as_ref());
            }
        }

        // 42. Cancel co-pilots
        let active_copilots = self
            .cancel_copilots
            .values()
            .filter(|c| !c.is_empty())
            .count();
        hasher.put_section(b"cancel_copilots", active_copilots);
        for c in self.cancel_copilots.values() {
            if !c.is_empty() {
                hasher.update(c.owner.as_bytes());
                hasher.put_opt_pubkey(c.current.as_ref());
                match &c.pending {
                    None => hasher.put_u8(0),
                    Some((pk, at)) => {
                        hasher.put_u8(1);
                        hasher.put_opt_pubkey(pk.as_ref());
                        hasher.put_u64(*at);
                    }
                }
            }
        }

        // 43. Milestone pledges (live)
        let live_milestones = self
            .milestone_pledges
            .values()
            .filter(|p| p.is_live())
            .count();
        hasher.put_section(b"milestone_pledges", live_milestones);
        for p in self.milestone_pledges.values() {
            if p.is_live() {
                hasher.update(p.group_pledge_id.as_bytes());
                hasher.update(p.creator.as_bytes());
                hasher.update(p.beneficiary.as_bytes());
                hasher.put_bytes(p.title.as_bytes());
                hasher.put_u64(p.goal_amount.bits());
                hasher.put_u64(p.deadline_unix);
                hasher.put_u8(p.status);
                hasher.put_u64(p.tranches.len() as u64);
                for t in &p.tranches {
                    hasher.put_u16(t.share_bps);
                    hasher.put_u64(t.unlock_unix);
                }
                hasher.put_u8(p.released_tranches);
                hasher.put_u64(p.pledges.len() as u64);
                for (addr, amt) in &p.pledges {
                    hasher.update(addr.as_bytes());
                    hasher.put_u64(amt.bits());
                }
                hasher.put_u64(p.vetoes.len() as u64);
                for addr in &p.vetoes {
                    hasher.update(addr.as_bytes());
                }
                hasher.put_u64(p.owed.len() as u64);
                for (addr, amt) in &p.owed {
                    hasher.update(addr.as_bytes());
                    hasher.put_u64(amt.bits());
                }
                hasher.put_u64(p.closed_unix);
            }
        }

        // 44. Recurring mandates (open: !closed)
        let open_mandates = self
            .recurring_mandates
            .values()
            .filter(|m| !m.closed)
            .count();
        hasher.put_section(b"recurring_mandates", open_mandates);
        for m in self.recurring_mandates.values() {
            if !m.closed {
                hasher.update(m.mandate_id.as_bytes());
                hasher.update(m.payer.as_bytes());
                hasher.put_pubkey(&m.payer_pubkey);
                hasher.update(m.payee.as_bytes());
                hasher.put_u64(m.max_amount_per_period.bits());
                hasher.put_u64(m.period_secs);
                hasher.put_u64(m.created_unix);
                hasher.put_u64(m.expires_unix);
                hasher.put_u64(m.undo_window_secs);
                hasher.put_u64(m.deposit_bond.bits());
                hasher.put_opt_u64(m.last_pulled_period);
                match &m.escrowed_pull {
                    None => hasher.put_u8(0),
                    Some(pull) => {
                        hasher.put_u8(1);
                        hasher.update(pull.pull_id.as_bytes());
                        hasher.put_u64(pull.period_index);
                        hasher.put_u64(pull.amount.bits());
                        hasher.put_u64(pull.pulled_at_unix);
                    }
                }
            }
        }

        // 45. Cold-archive roots & stubs
        hasher.put_section(b"archive_roots", self.archive_roots.len());
        for (root, &outstanding) in &self.archive_roots {
            hasher.update(root.as_bytes());
            hasher.put_u32(outstanding);
        }
        hasher.put_section(b"archived_stubs", self.archived_stubs.len());
        for (addr, stub) in &self.archived_stubs {
            hasher.update(addr.as_bytes());
            hasher.put_u64(stub.nonce_floor);
            hasher.put_u32(stub.outstanding);
            hasher.put_u64(stub.archived_bits);
        }

        // 46. Release handover (summary + day compute)
        let has_handover_summary =
            self.release_handover.summary != crate::release_handover::HandoverSummary::default();
        hasher.put_section(
            b"release_handover_summary",
            usize::from(has_handover_summary),
        );
        if has_handover_summary {
            let s = &self.release_handover.summary;
            hasher.put_opt_u64(s.keys_retired_at_epoch);
            hasher.put_opt_u64(s.last_epoch);
            hasher.put_u64(s.day);
            hasher.put_u64(s.day_seals);
            hasher.put_u64(s.day_fee_bits);
            hasher.put_u64(s.qualifying_days);
            hasher.put_u64(s.fee_run_epochs);
            hasher.put_u64(s.fee_days.len() as u64);
            for &fee in &s.fee_days {
                hasher.put_u64(fee);
            }
        }
        hasher.put_section(
            b"release_handover_day_compute",
            self.release_handover.day_compute.len(),
        );
        for (author, &weight) in &self.release_handover.day_compute {
            hasher.update(author.as_bytes());
            hasher.put_u64(weight);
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
        assert_eq!(zero_wr_bytes.len(), 1 + 24);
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

        // SetForwardingPhi round-trips (exact 36-byte payload), rejects wrong lengths, and updates roots.
        let mut phi_bytes = [0u8; 36];
        for (i, b) in phi_bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let phi_rec = WalRecord::SetForwardingPhi { phi_bytes };
        let phi_tagged = phi_rec.to_tagged_bytes();
        assert_eq!(phi_tagged[0], TAG_SET_FORWARDING_PHI);
        assert_eq!(phi_tagged.len(), 1 + 36);
        assert_eq!(
            WalRecord::from_tagged_bytes(&phi_tagged),
            Some(phi_rec.clone())
        );
        assert!(WalRecord::decode(TAG_SET_FORWARDING_PHI, &[0u8; 35]).is_none());
        assert!(WalRecord::decode(TAG_SET_FORWARDING_PHI, &[0u8; 37]).is_none());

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
                phi_bytes: [0xAB; 36],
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

        // Cache invalidation works even when `update_acc = false` (tree root unchanged).
        let before_no_acc_384 = fresh.state_commitment(DigestWidth::Bits384);
        let before_no_acc_512 = fresh.state_commitment(DigestWidth::Bits512);
        fresh.apply_in_memory(
            WalRecord::SetForwardingPhi {
                phi_bytes: [0xCD; 36],
            },
            false,
        );
        assert_ne!(
            fresh.state_commitment(DigestWidth::Bits384),
            before_no_acc_384
        );
        assert_ne!(
            fresh.state_commitment(DigestWidth::Bits512),
            before_no_acc_512
        );
    }
}
