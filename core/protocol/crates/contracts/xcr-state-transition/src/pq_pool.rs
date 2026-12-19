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

//! **The quantum-safe shielded pool** (`docs/QUANTUM_READINESS.md` item 14, stage 5),
//! including **Cheat-Proof Branch-B Legacy Estate Sweeps** (`PoolTx::legacy_sweep`).
//!
//! `NodeRpcRequest::PqPoolTransact` runs one pool transaction ([`transact`]): it checks the
//! fee, the note-tree root it spends against, that no nullifier is spent twice, the deposit's
//! signature and the Account's daily limit, the recipient of a withdrawal, or for a legacy sweep
//! the finalized plan it pays, then that the pool can pay out what it moves (the turnstile),
//! that the proven balance is exactly what the public amounts move (E18), and the STARK
//! proof. `NodeRpcRequest::GetPqPoolNotes` and `NodeRpcRequest::CheckPqNullifiers` read
//! the pool ([`notes`], [`nullifier_status`]). The ledger checks the pool record again when it
//! appends it (`xcr_state::pq_pool_check`).
//!
//! A legacy sweep pays the estate out after the pool record. The node does that
//! ([`Transact::estate`]), because paying an estate also writes the heirs' stealth
//! announcements.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::keys::verify_address_sig_in;
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32, LegacySplitPolicy, ShardId};
use xcr_stark::{Fp, PROOF_SUITE_BACKUP_M31_SHAKE256_V1, StarkParams};
use xcr_stark_circuits::pool::{
    EmergencyExitOpening, EmergencyExitProof, EmergencyExitStatement, MAX_NOTE_TREE_DEPTH,
    MultiEraNoteForest, NoteFrontier, SunsetTrigger, TREE_DEPTH, TurnstileSunsetCondition,
    anchor_key, digest_bytes, digest_from_bytes, m31_digest_from_bytes, m31_digest_to_bytes,
    split_global_position, verify_emergency_exit, verify_emergency_exit_with_params,
};
use xcr_stark_circuits::pool_air::{
    EraMigrationRevivalProof, EraMigrationRevivalStatement, verify_era_migration_revival,
};
use xcr_stark_circuits::pool_tx::{PoolTx, note_bytes};
use xcr_state::state_leaves::pq_pool_note_acc_step;
use xcr_state::{
    ArchiveRecord, ArchivedAccountStub, LedgerState, MAX_RECENT_PQ_POOL_ROOTS, PqPoolFastState,
    StoredLegacyState, WalRecord, pq_nullifier_key,
};
use xcr_wire_protocol::rpc::{
    MAX_PQ_NULLIFIER_QUERY, NodeRpcRequest, NodeRpcResponse, PQ_POOL_NOTES_PER_PAGE,
    PQ_POOL_PAGE_BYTES,
};

use crate::staged_ledger::archive_stub_record;
use crate::{Change, Ctx, Outcome, charge_split};

/// The ledger's note-tree frontier does not decode: the ledger is corrupt, and no answer about
/// the pool can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorruptFrontier;

impl CorruptFrontier {
    /// What the node reports.
    pub const MESSAGE: &'static str = "corrupted pq_pool_frontier in ledger";
}

/// The estate a legacy sweep pays out once its pool record is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstatePayout {
    /// The pool transaction's id, which anchors the payout's records.
    pub tx_id: Hash32,
    /// The account whose plan finalized.
    pub deceased: Address,
    /// The finalized plan.
    pub policy: LegacySplitPolicy,
    /// What the sweep takes out of the pool for the heirs.
    pub amount: Amount,
}

/// What a pool transaction does: the outcome, and for a legacy sweep that writes, the estate
/// the node then pays out (before it replies, so the reply's state root includes the payout).
///
/// **Important (no double-crediting on legacy sweeps):** [`transact_decoded`] embeds inline heir
/// credits in `outcome`'s `Change.records` for standalone callers that do not run estate cascades.
/// Executors that route [`EstatePayout`] through [`crate::estate_cascade::pay_estate_records`]
/// MUST use [`strip_inline_estate_credits`] or [`expand_legacy_sweep_with_estate_cascade`] so
/// heirs are never credited twice.
#[derive(Debug)]
pub struct Transact {
    pub outcome: Outcome,
    pub estate: Option<EstatePayout>,
}

/// Strips inline heir credits (`UpsertPqPool::account_updates`, `KeepStealthRemainder`, and
/// `Archive`) emitted by [`transact_decoded`] for a legacy sweep so that calling
/// [`crate::estate_cascade::pay_estate_records`] afterward never double-credits heirs.
///
/// A legacy sweep never has a deposit or withdrawal (`PoolTx::value_balance`), so clearing
/// `account_updates` on `UpsertPqPool` leaves only the pool turnstile debit, nullifiers, notes,
/// roots, frontier, and `fee_burned`.
pub fn strip_inline_estate_credits(records: Vec<WalRecord>) -> Vec<WalRecord> {
    let mut out = Vec::with_capacity(records.len());
    for record in records {
        match record {
            WalRecord::UpsertPqPool {
                tx_id,
                nullifiers,
                notes,
                roots,
                frontier,
                new_pool_balance,
                fee_burned,
                ..
            } => {
                out.push(WalRecord::UpsertPqPool {
                    tx_id,
                    nullifiers,
                    notes,
                    roots,
                    frontier,
                    new_pool_balance,
                    account_updates: Vec::new(),
                    fee_burned,
                });
            }
            WalRecord::KeepStealthRemainder { .. } | WalRecord::Archive(..) => {}
            other => out.push(other),
        }
    }
    out
}

/// Replaces inline legacy-sweep heir credits in `records` with the canonical estate-cascade /
/// legacy-distribution records from [`crate::estate_cascade::pay_estate_records`], ensuring
/// zero double-crediting and returning all emitted stealth announcements.
pub fn expand_legacy_sweep_with_estate_cascade(
    records: Vec<WalRecord>,
    estate: &EstatePayout,
    state: &LedgerState,
) -> crate::estate_cascade::EstateCascadeOutput {
    let pool_records = strip_inline_estate_credits(records);
    let mut overlay = crate::estate_cascade::EstateOverlay::new(state);
    for rec in &pool_records {
        overlay.apply_record(rec);
    }
    let mut paid = crate::estate_cascade::pay_estate_records_in(
        estate.tx_id,
        estate.deceased,
        &estate.policy,
        estate.amount,
        &mut overlay,
    );
    let mut combined = Vec::with_capacity(pool_records.len() + paid.records.len());
    combined.extend(pool_records);
    combined.append(&mut paid.records);
    paid.records = combined;
    paid
}

/// Zero-clone lightweight overlay over [`LedgerState`] tracking only the shielded-pool fields,
/// spent nullifiers, fast-spend state, and touched account/stub balances mutated while applying a
/// batch of sealed pool spends (`O(touched)` instead of `O(|State|)`).
pub(crate) struct PqPoolOverlay<'a> {
    pub(crate) base: &'a LedgerState,
    pq_pool_balance: Amount,
    pq_pool_frontier: Option<Vec<u8>>,
    pq_pool_total_notes: u64,
    pq_pool_active_era: u32,
    spent_nullifiers: BTreeSet<Hash32>,
    revival_nullifiers: BTreeSet<[u8; 32]>,
    pq_pool_fast: Option<PqPoolFastState>,
    accounts: BTreeMap<Address, Amount>,
    archived_stubs: BTreeMap<Address, Option<ArchivedAccountStub>>,
    added_roots: BTreeSet<Hash32>,
    added_frozen_roots: BTreeSet<Hash32>,
    evicted_roots: BTreeSet<Hash32>,
    base_recent_promoted: BTreeSet<Hash32>,
    base_recent_cursor: usize,
    new_recent_roots: VecDeque<Hash32>,
    recent_len: usize,
}

impl<'a> PqPoolOverlay<'a> {
    #[inline]
    pub(crate) fn new(base: &'a LedgerState) -> Self {
        let base_total = base.pq_pool_total_notes.max(
            base.pq_pool_notes_window_start
                .saturating_add(base.pq_pool_notes.len() as u64),
        );
        Self {
            base,
            pq_pool_balance: base.pq_pool_balance,
            pq_pool_frontier: None,
            pq_pool_total_notes: base_total,
            pq_pool_active_era: base.pq_pool_active_era,
            spent_nullifiers: BTreeSet::new(),
            revival_nullifiers: BTreeSet::new(),
            pq_pool_fast: None,
            accounts: BTreeMap::new(),
            archived_stubs: BTreeMap::new(),
            added_roots: BTreeSet::new(),
            added_frozen_roots: BTreeSet::new(),
            evicted_roots: BTreeSet::new(),
            base_recent_promoted: BTreeSet::new(),
            base_recent_cursor: 0,
            new_recent_roots: VecDeque::new(),
            recent_len: base.pq_pool_recent_roots.len(),
        }
    }

    #[inline]
    pub(crate) fn pq_pool_balance(&self) -> Amount {
        self.pq_pool_balance
    }

    #[inline]
    pub(crate) fn pq_pool_total_notes(&self) -> u64 {
        self.pq_pool_total_notes
    }

    #[inline]
    pub(crate) fn pq_pool_active_era(&self) -> u32 {
        self.pq_pool_active_era
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn pq_pool_notes_len(&self) -> usize {
        usize::try_from(self.pq_pool_total_notes).unwrap_or(usize::MAX)
    }

    pub(crate) fn frontier(&self) -> Result<NoteFrontier, CorruptFrontier> {
        let bytes = self
            .pq_pool_frontier
            .as_deref()
            .unwrap_or(&self.base.pq_pool_frontier);
        if bytes.is_empty() {
            Ok(NoteFrontier::default())
        } else {
            NoteFrontier::from_bytes(bytes).ok_or(CorruptFrontier)
        }
    }

    #[inline]
    pub(crate) fn pq_pool_fast(&self) -> &PqPoolFastState {
        self.pq_pool_fast
            .as_ref()
            .unwrap_or(&self.base.pq_pool_fast)
    }

    #[inline]
    pub(crate) fn has_nullifier(&self, nf: &Hash32) -> bool {
        self.spent_nullifiers.contains(nf) || self.base.spent_nullifiers.contains(nf)
    }

    #[inline]
    fn is_frozen_root(&self, root: &Hash32) -> bool {
        self.added_frozen_roots.contains(root) || self.base.pq_pool_frozen_era_roots.contains(root)
    }

    #[inline]
    pub(crate) fn has_pq_pool_root(&self, root: &Hash32) -> bool {
        self.added_roots.contains(root)
            || (!self.evicted_roots.contains(root) && self.base.pq_pool_roots.contains(root))
    }

    #[inline]
    pub(crate) fn account_exists(&self, addr: &Address) -> bool {
        self.base.accounts.contains_key(addr)
    }

    #[inline]
    pub(crate) fn account_bal(&self, addr: &Address) -> Option<Amount> {
        self.accounts
            .get(addr)
            .copied()
            .or_else(|| self.base.accounts.get(addr).map(|p| p.state.balance))
    }

    #[inline]
    pub(crate) fn archived_stub(&self, addr: &Address) -> Option<ArchivedAccountStub> {
        match self.archived_stubs.get(addr) {
            Some(opt) => *opt,
            None => self.base.archived_stubs.get(addr).copied(),
        }
    }

    fn record_frozen_era_root(&mut self, root: Hash32) {
        let newly_frozen = !self.is_frozen_root(&root);
        if newly_frozen {
            self.added_frozen_roots.insert(root);
        }
        let newly_inserted = !self.has_pq_pool_root(&root);
        if newly_inserted {
            self.evicted_roots.remove(&root);
            self.added_roots.insert(root);
        }
        if newly_frozen && !newly_inserted {
            let mut removed = 0usize;
            let before_new = self.new_recent_roots.len();
            self.new_recent_roots.retain(|r| r != &root);
            removed += before_new - self.new_recent_roots.len();
            if !self.base_recent_promoted.contains(&root) {
                let base_hits = self
                    .base
                    .pq_pool_recent_roots
                    .iter()
                    .skip(self.base_recent_cursor)
                    .filter(|r| **r == root)
                    .count();
                if base_hits > 0 {
                    self.base_recent_promoted.insert(root);
                    removed += base_hits;
                }
            }
            self.recent_len = self.recent_len.saturating_sub(removed);
        }
    }

    fn pop_oldest_recent_root(&mut self) -> Option<Hash32> {
        while self.base_recent_cursor < self.base.pq_pool_recent_roots.len() {
            let r = self.base.pq_pool_recent_roots[self.base_recent_cursor];
            self.base_recent_cursor += 1;
            if !self.base_recent_promoted.contains(&r) {
                return Some(r);
            }
        }
        self.new_recent_roots.pop_front()
    }

    fn record_rolling_root(&mut self, root: Hash32) {
        if self.is_frozen_root(&root) {
            if !self.has_pq_pool_root(&root) {
                self.evicted_roots.remove(&root);
                self.added_roots.insert(root);
            }
            return;
        }
        if !self.has_pq_pool_root(&root) {
            self.evicted_roots.remove(&root);
            self.added_roots.insert(root);
            self.new_recent_roots.push_back(root);
            self.recent_len += 1;
            while self.recent_len > MAX_RECENT_PQ_POOL_ROOTS {
                let Some(evicted) = self.pop_oldest_recent_root() else {
                    break;
                };
                self.recent_len -= 1;
                if !self.is_frozen_root(&evicted) && self.has_pq_pool_root(&evicted) {
                    self.added_roots.remove(&evicted);
                    if self.base.pq_pool_roots.contains(&evicted) {
                        self.evicted_roots.insert(evicted);
                    }
                }
            }
        }
    }

    /// Applies the pool-relevant effects of `record` into this overlay, matching
    /// [`LedgerState::apply_in_memory`] without cloning `base`.
    pub(crate) fn apply_record(&mut self, record: &WalRecord) {
        match record {
            WalRecord::SetPqPoolFastState { anchors, frozen } => {
                let mut sorted_frozen = frozen.clone();
                sorted_frozen.sort_unstable();
                self.pq_pool_fast = Some(PqPoolFastState {
                    anchors: anchors.clone(),
                    frozen: sorted_frozen,
                });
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
                if self.has_nullifier(tx_id) {
                    return;
                }
                let mut after: BTreeMap<Address, Amount> = BTreeMap::new();
                for &(addr, bal) in account_updates {
                    if self.account_exists(&addr) {
                        after.insert(addr, bal);
                    }
                }
                let mut accounts_before = 0u128;
                for addr in after.keys() {
                    let bal = self.account_bal(addr).map_or(0, Amount::bits);
                    let Some(sum) = accounts_before.checked_add(bal) else {
                        return;
                    };
                    accounts_before = sum;
                }
                let mut accounts_after = 0u128;
                for bal in after.values() {
                    let Some(sum) = accounts_after.checked_add(bal.bits()) else {
                        return;
                    };
                    accounts_after = sum;
                }
                let Some(before_bits) = self.pq_pool_balance.bits().checked_add(accounts_before)
                else {
                    return;
                };
                let Some(after_bits) = new_pool_balance
                    .bits()
                    .checked_add(accounts_after)
                    .and_then(|v| v.checked_add(fee_burned.bits()))
                else {
                    return;
                };
                if after_bits > before_bits {
                    return;
                }
                if !frontier.is_empty() {
                    self.pq_pool_frontier = Some(frontier.clone());
                }
                for &nf in nullifiers {
                    self.spent_nullifiers.insert(nf);
                }
                self.pq_pool_total_notes =
                    self.pq_pool_total_notes.saturating_add(notes.len() as u64);
                let next_era =
                    LedgerState::active_pq_pool_era_for_total_notes(self.pq_pool_total_notes);
                if next_era > self.pq_pool_active_era {
                    self.pq_pool_active_era = next_era;
                }
                if roots.len() > 1 {
                    let last_idx = roots.len() - 1;
                    for &r in &roots[..last_idx] {
                        self.record_frozen_era_root(r);
                    }
                    self.record_rolling_root(roots[last_idx]);
                } else {
                    for &r in roots {
                        self.record_rolling_root(r);
                    }
                }
                self.pq_pool_balance = *new_pool_balance;
                for (addr, bal) in after {
                    self.accounts.insert(addr, bal);
                }
                self.spent_nullifiers.insert(*tx_id);
            }
            WalRecord::Archive(ArchiveRecord::Snapshot { stubs, .. }) => {
                for &(addr, stub) in stubs {
                    if stub.nonce_floor == 0 && stub.outstanding == 0 && stub.archived_bits == 0 {
                        self.archived_stubs.insert(addr, None);
                    } else {
                        self.archived_stubs.insert(addr, Some(stub));
                    }
                }
            }
            WalRecord::SetPqPoolMeta {
                total_notes,
                active_era,
                revival_nullifiers,
                ..
            } => {
                self.pq_pool_total_notes = *total_notes;
                self.pq_pool_active_era = *active_era;
                for nf in revival_nullifiers {
                    self.revival_nullifiers.insert(nf.0);
                }
            }
            WalRecord::RecordSpentNullifiers { nullifiers } => {
                for &nf in nullifiers {
                    self.spent_nullifiers.insert(nf);
                }
            }
            _ => {}
        }
    }
}

fn credit_account_or_archived_in(
    view: &PqPoolOverlay<'_>,
    accounts: &mut BTreeMap<Address, Amount>,
    archived_stubs: &mut BTreeMap<Address, ArchivedAccountStub>,
    addr: &Address,
    amt: Amount,
) -> Result<(), &'static str> {
    if amt.is_zero() {
        return Ok(());
    }
    if let Some(cur) = accounts
        .get(addr)
        .copied()
        .or_else(|| view.account_bal(addr))
    {
        let next = cur.checked_add(amt).ok_or("XCR balance overflow")?;
        accounts.insert(*addr, next);
        return Ok(());
    }
    if let Some(mut stub) = archived_stubs
        .get(addr)
        .copied()
        .or_else(|| view.archived_stub(addr))
    {
        stub.archived_bits = stub
            .archived_bits
            .checked_add(amt.bits())
            .ok_or("XCR balance overflow")?;
        archived_stubs.insert(*addr, stub);
        return Ok(());
    }
    Err("recipient Pocket not found")
}

fn receipt(
    state: &LedgerState,
    id: Hash32,
    accepted: bool,
    amount: Amount,
    msg: String,
) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount,
        new_state_root: state.state_merkle_root(),
        message: if accepted {
            msg
        } else {
            format!("rejected: {msg}")
        },
    }
}

/// The ledger's note-tree frontier.
pub fn frontier(state: &LedgerState) -> Result<NoteFrontier, CorruptFrontier> {
    if state.pq_pool_frontier.is_empty() {
        Ok(NoteFrontier::default())
    } else {
        NoteFrontier::from_bytes(&state.pq_pool_frontier).ok_or(CorruptFrontier)
    }
}

/// Answers a `NodeRpcRequest::GetPqPoolNotes`: a page of notes from `start_index`, at most
/// [`PQ_POOL_NOTES_PER_PAGE`] and about [`PQ_POOL_PAGE_BYTES`] (a page always holds its first
/// note), with the pool's balance, authoritative `u64` `total_notes`, and the note tree's root.
pub fn notes(start_index: u64, state: &LedgerState) -> Result<Outcome, CorruptFrontier> {
    let window_start = state.pq_pool_notes_window_start;
    let total_notes = state
        .pq_pool_total_notes
        .max(window_start.saturating_add(state.pq_pool_notes.len() as u64));
    let (resp_start, notes) = if start_index >= total_notes {
        (total_notes, Vec::new())
    } else {
        let effective_start = start_index.max(window_start);
        let rel = usize::try_from(effective_start.saturating_sub(window_start))
            .unwrap_or(usize::MAX)
            .min(state.pq_pool_notes.len());
        let mut bytes = 0usize;
        let page = state.pq_pool_notes[rel..]
            .iter()
            .take(PQ_POOL_NOTES_PER_PAGE)
            .take_while(|n| {
                bytes += n.len();
                bytes == n.len() || bytes <= PQ_POOL_PAGE_BYTES
            })
            .cloned()
            .collect();
        (window_start.saturating_add(rel as u64), page)
    };
    let frontier = frontier(state)?;
    Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes,
        start_index: resp_start,
        pool_balance: state.pq_pool_balance,
        root: digest_bytes(&frontier.root()),
        notes,
    }))
}

/// Answers a `NodeRpcRequest::CheckPqNullifiers`: whether each of the first
/// [`MAX_PQ_NULLIFIER_QUERY`] nullifiers is spent.
pub fn nullifier_status(nullifiers: &[[u8; 32]], state: &LedgerState) -> Outcome {
    Outcome::Answer(NodeRpcResponse::PqNullifierStatus {
        spent: nullifiers
            .iter()
            .take(MAX_PQ_NULLIFIER_QUERY)
            .map(|nf| state.spent_nullifiers.contains(&pq_nullifier_key(nf)))
            .collect(),
    })
}

/// Runs a `NodeRpcRequest::PqPoolTransact` of `tx_bytes`. A deposit is charged to its
/// Account's daily limit on the day of the seal it runs in.
pub fn transact(
    chain: &ChainDomain,
    tx_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
) -> Result<Transact, CorruptFrontier> {
    let Some(tx) = PoolTx::from_bytes(tx_bytes) else {
        return Ok(Transact {
            outcome: Outcome::Answer(receipt(
                state,
                Hash32::ZERO,
                false,
                Amount::ZERO,
                "malformed pool transaction".into(),
            )),
            estate: None,
        });
    };
    transact_decoded(chain, &tx, state, ctx, RootCheck::AnyKnown, false)
}

/// Which note-tree roots a pool transaction may prove against.
#[derive(Clone, Copy, Debug)]
pub enum RootCheck<'a> {
    /// Any root the tree has had, or its current root: a pool transaction run as a contract
    /// operation.
    AnyKnown,
    /// Only these anchors: a pool spend confirmed by committee vote, as the ledger stood before
    /// the seal that applies it (`docs/CONSENSUS_PONC.md` §4.3.1).
    Anchors(&'a [Hash32]),
}

/// [`transact`] for a decoded transaction on default shard `0`, with the roots `roots` allows.
/// `proof_verified` skips verifying the proof a second time when the caller has just verified it
/// against the same transaction. Every check of [`transact`] applies, the deposit gate included.
pub fn transact_decoded(
    chain: &ChainDomain,
    tx: &PoolTx,
    state: &LedgerState,
    ctx: &Ctx,
    roots: RootCheck<'_>,
    proof_verified: bool,
) -> Result<Transact, CorruptFrontier> {
    transact_decoded_on_shard(chain, 0, tx, state, ctx, roots, proof_verified)
}

/// [`transact_decoded`] enforcing explicit shard routing (`tx.pool_shard_id == expected_shard_id`).
pub fn transact_decoded_on_shard(
    chain: &ChainDomain,
    expected_shard_id: ShardId,
    tx: &PoolTx,
    state: &LedgerState,
    ctx: &Ctx,
    roots: RootCheck<'_>,
    proof_verified: bool,
) -> Result<Transact, CorruptFrontier> {
    let view = PqPoolOverlay::new(state);
    transact_decoded_in(
        chain,
        expected_shard_id,
        tx,
        &view,
        ctx,
        roots,
        proof_verified,
    )
}

/// Indexes every spend nullifier of `tx` under `tx.era` using both its raw 32-byte RPO digest
/// and keyed ledger nullifier ([`LedgerState::record_era_raw_nullifier`]) so
/// `EraCompactionPolicy` / `compact_retired_era_nullifiers_auto` derives the exact sorted
/// non-membership gap root for `EraMigrationRevivalProof` (`[E-05]`).
pub fn record_tx_era_nullifiers(state: &mut LedgerState, tx: &PoolTx, update_acc: bool) {
    for nf in &tx.nullifiers {
        state.record_era_raw_nullifier(tx.era, digest_bytes(nf), update_acc);
    }
}

/// Executes `tx` against `state` on `expected_shard_id`, applies all emitted WAL records in
/// memory, and indexes raw era-scoped spend nullifiers via [`record_tx_era_nullifiers`] (`[E-05]`).
pub fn apply_pool_tx_in_memory_on_shard(
    chain: &ChainDomain,
    expected_shard_id: ShardId,
    tx: &PoolTx,
    state: &mut LedgerState,
    ctx: &Ctx,
    roots: RootCheck<'_>,
    proof_verified: bool,
) -> Result<Transact, CorruptFrontier> {
    let transacted = transact_decoded_on_shard(
        chain,
        expected_shard_id,
        tx,
        state,
        ctx,
        roots,
        proof_verified,
    )?;
    if let Outcome::Write(ref change) = transacted.outcome {
        for rec in &change.records {
            state.apply_in_memory(rec.clone(), true);
        }
        record_tx_era_nullifiers(state, tx, true);
    }
    Ok(transacted)
}

/// Zero-clone internal core of [`transact_decoded`] reading through `view`.
pub(crate) fn transact_decoded_in(
    chain: &ChainDomain,
    expected_shard_id: ShardId,
    tx: &PoolTx,
    view: &PqPoolOverlay<'_>,
    ctx: &Ctx,
    roots: RootCheck<'_>,
    proof_verified: bool,
) -> Result<Transact, CorruptFrontier> {
    let state = view.base;
    let answer = |response| {
        Ok(Transact {
            outcome: Outcome::Answer(response),
            estate: None,
        })
    };
    let tx = tx.clone();
    // The id, the proof's statement and the deposit signature all commit to this network and
    // its genesis, so a pool transaction made for another network or run is refused here.
    let id = tx.tx_id(chain);
    let no = |msg: &str| answer(receipt(state, id, false, Amount::ZERO, msg.into()));
    if view.has_nullifier(&id) {
        return answer(receipt(
            state,
            id,
            true,
            Amount::ZERO,
            "pool transaction already recorded".into(),
        ));
    }
    // `[H-02]`: Native XCR shielded turnstile (`pq_pool_balance`) accepts ONLY `Hash32::ZERO`
    // native XCR notes; non-zero `asset_id` MUST NEVER mix into native XCR turnstile accounting
    // or enter the note tree (where `LegacySweepStatement` rejects non-zero `asset_id`).
    if tx.asset_id != Hash32::ZERO {
        return no("non-native shielded asset_id is rejected by the native XCR turnstile");
    }
    if tx.pool_shard_id != expected_shard_id {
        return no("pool_shard_id mismatch for this shard");
    }
    // Deposits wait for the rule that opens them (Mainnet: after the external audit); spends
    // and withdrawals of notes that exist are never gated.
    if tx.deposit.is_some() && !ctx.shielded_pool_deposits {
        return no(xcr_consensus::SHIELDED_DEPOSITS_CLOSED);
    }
    let Some(value_balance) = tx.value_balance() else {
        return no("amounts out of range");
    };
    if u128::from(tx.fee) < ctx.min_fee.bits() {
        return no("fee below the minimum");
    }

    let frontier = view.frontier()?;
    // `[E-05]`: Use authoritative `u64` `pq_pool_total_notes` and `u32` `pq_pool_active_era`
    // decoupled from the bounded hot `pq_pool_notes` ciphertext cache.
    let total_notes = view.pq_pool_total_notes();
    let active_era = view.pq_pool_active_era();
    if tx.nullifiers.is_empty() && tx.era != 0 {
        return no("a transaction without inputs has no note-tree era");
    }
    if !tx.nullifiers.is_empty() && state.is_era_compacted(tx.era) {
        return no("cannot spend directly from a compacted era; use SubmitEraMigrationRevival");
    }
    // The anchor must be a root of the era the transaction claims (its nullifiers are scoped by
    // that era), so an era-0 root never passes as an era-1 anchor, nor the other way round.
    // Every root a pool record makes is stored under its era's key; the current root is also
    // accepted as is while the pool is still in its first tree.
    let first_tree = active_era == 0 && total_notes == frontier.len();
    // The pool fast path accepts only the anchors of recent seals, keyed the same way
    // (`docs/CONSENSUS_PONC.md` §4.3.1).
    if !tx.nullifiers.is_empty() {
        let key = anchor_key(tx.era, &tx.root);
        let known = match roots {
            RootCheck::AnyKnown => {
                view.has_pq_pool_root(&key)
                    || (tx.era == 0 && first_tree && tx.root == frontier.root())
            }
            RootCheck::Anchors(anchors) => anchors.contains(&key),
        };
        if !known {
            return no("unknown note-tree root");
        }
    }
    let nf_keys: Vec<Hash32> = tx
        .nullifiers
        .iter()
        .map(|nf| pq_nullifier_key(&digest_bytes(nf)))
        .collect();
    let mut seen_nf = BTreeSet::new();
    if nf_keys
        .iter()
        .any(|k| !seen_nf.insert(*k) || view.has_nullifier(k))
    {
        return no("double spend: nullifier already used");
    }
    // A nullifier whose owner signed two competing spends waits for the certificate of one of
    // them (`docs/CONSENSUS_PONC.md` §4.3.1); nothing else may spend it.
    if nf_keys.iter().any(|k| view.pq_pool_fast().is_frozen(k)) {
        return no("nullifier frozen: its owner signed two competing spends");
    }
    let mut account_map: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stub_map: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let mut extra_records: Vec<WalRecord> = Vec::new();
    let deposit = tx.deposit.as_ref().map_or(0, |d| d.amount);
    if let Some(d) = &tx.deposit {
        if !verify_address_sig_in(state, &d.public_key, &d.from, &id, &d.signature) {
            return no("invalid deposit signature");
        }
        // A deposit of nothing would still reset the Account's daily spend without lowering its
        // balance, which is how a seal knows which Accounts an operation spends from.
        if d.amount == 0 {
            return no("a deposit must move an amount");
        }
        let Some(stored) = state.accounts.get(&d.from) else {
            return no("depositing Pocket not found");
        };
        // The ledger charges the deposit to the Account's daily limit on the seal's day.
        let mut dry = stored.state.clone();
        if let Some(bal) = view.account_bal(&d.from) {
            dry.balance = bal;
        }
        let day = state.seal_clock().map_or(dry.current_day, |c| c.day);
        if dry
            .debit_contract(Amount::from_bits(u128::from(d.amount)), day)
            .is_err()
        {
            return no("insufficient Pocket balance or exceeds daily spend limit for the deposit");
        }
        account_map.insert(d.from, dry.balance);
    }

    let mut estate = None;
    let withdrawn = if let Some(w) = tx.withdrawal {
        if account_map.contains_key(&w.to) {
            return no("deposit and withdrawal to the same Pocket");
        }
        if let Err(err) = credit_account_or_archived_in(
            view,
            &mut account_map,
            &mut stub_map,
            &w.to,
            Amount::from_bits(u128::from(w.amount)),
        ) {
            return no(err);
        }
        w.amount
    } else if let Some(ls) = tx.legacy_sweep {
        let Some(st) = state.legacy_states.get(&ls.account) else {
            return no("legacy sweep account has no LegacySplitPolicy");
        };
        if !StoredLegacyState::is_finalized(st) {
            return no("legacy sweep refused: owner's LegacySplitPolicy has not finalized");
        }
        let Some(pol) = st.policy.clone() else {
            return no("legacy sweep account has no active policy");
        };
        if pol.pool_owner_commitment == Hash32::ZERO
            || pol.pool_owner_commitment != ls.pool_owner_commitment()
        {
            return no("legacy sweep pool_owner_commitment does not match finalized policy");
        }
        if pol.allocations.is_empty() {
            return no("legacy sweep policy has no allocations");
        }
        // Apply estate payout account/stealth credits atomically inside `Change.records` so a
        // crash after applying `UpsertPqPool` can never silently drop swept heir funds.
        let total_bits = u128::from(ls.amount);
        let mut allocated = 0u128;
        let dust_idx = (pol.deeds_recipient_index as usize).min(pol.allocations.len() - 1);
        let mut shares: Vec<u128> = Vec::with_capacity(pol.allocations.len());
        for alloc in &pol.allocations {
            let s = total_bits.saturating_mul(u128::from(alloc.share_bps)) / 10_000;
            allocated = allocated.saturating_add(s);
            shares.push(s);
        }
        let rem = total_bits.saturating_sub(allocated);
        shares[dust_idx] = shares[dust_idx].saturating_add(rem);
        for (alloc, share_bits) in pol.allocations.iter().zip(shares) {
            if share_bits == 0 {
                continue;
            }
            let share = Amount::from_bits(share_bits);
            if view.account_bal(&alloc.destination).is_some()
                || view.archived_stub(&alloc.destination).is_some()
            {
                if let Err(err) = credit_account_or_archived_in(
                    view,
                    &mut account_map,
                    &mut stub_map,
                    &alloc.destination,
                    share,
                ) {
                    return no(err);
                }
            } else {
                extra_records.push(WalRecord::KeepStealthRemainder {
                    one_time_address: alloc.destination,
                    amount: share,
                });
            }
        }
        estate = Some(EstatePayout {
            tx_id: id,
            deceased: ls.account,
            policy: pol,
            amount: Amount::from_bits(u128::from(ls.amount)),
        });
        ls.amount
    } else {
        0
    };
    let account_updates: Vec<(Address, Amount)> = account_map.into_iter().collect();

    // Turnstile: the pool can never pay out more than it holds.
    let pool_before = view.pq_pool_balance().bits();
    let Some(new_pool) = (if value_balance >= 0 {
        pool_before.checked_sub(value_balance as u128)
    } else {
        pool_before.checked_add(u128::from(value_balance.unsigned_abs()))
    }) else {
        return no("turnstile: the pool doesn't hold that much");
    };
    // The proven balance must be exactly what the public amounts move: deposits in, withdrawals
    // (or a legacy sweep) and the fee out. Checked in every build, not only in debug builds
    // (E18); the ledger checks the same rule again when it appends the record.
    let expected_pool = pool_before
        .checked_add(u128::from(deposit))
        .and_then(|v| v.checked_sub(u128::from(withdrawn)))
        .and_then(|v| v.checked_sub(u128::from(tx.fee)));
    if Some(new_pool) != expected_pool {
        return no("pool balance does not add up");
    }

    // Verify STARK proof (`SpendAir` Branch A or `LegacySweepAir` Branch B).
    if !proof_verified && let Err(e) = tx.verify_proof(chain) {
        return no(&format!("invalid spend proof: {e}"));
    }

    // A full note tree starts a new era where the rules allow it (#17). The full era's root
    // is recorded as an anchor like any other, so the notes in it stay spendable.
    let mut forest = MultiEraNoteForest {
        active_era,
        active_frontier: frontier,
        ..MultiEraNoteForest::default()
    };
    for o in &tx.outputs {
        let fits = forest.active_frontier.clone().append(o.cm).is_some();
        if (!fits && !ctx.pool_note_eras) || forest.append(o.cm).is_none() {
            return no("note tree full");
        }
    }
    let frontier = forest.active_frontier;
    let new_root = frontier.root();
    // Each frozen tree's last root stays an anchor of its own era; the new root is the current
    // era's. Era 0 roots keep their old keys.
    let mut roots: Vec<Hash32> = (active_era..)
        .zip(&forest.frozen_era_roots)
        .map(|(era, r)| anchor_key(era, r))
        .collect();
    roots.push(anchor_key(forest.active_era, &new_root));
    let fs = charge_split(
        ctx.legacy_supply_floor_bps,
        Amount::from_bits(u128::from(tx.fee)),
    );
    let record = WalRecord::UpsertPqPool {
        tx_id: id,
        nullifiers: nf_keys,
        notes: tx.outputs.iter().map(note_bytes).collect(),
        roots,
        frontier: frontier.to_bytes(),
        new_pool_balance: Amount::from_bits(new_pool),
        account_updates,
        fee_burned: fs.burned,
    };
    let mut records =
        Vec::with_capacity(1 + extra_records.len() + usize::from(!stub_map.is_empty()));
    records.push(record);
    records.extend(extra_records);
    records.extend(archive_stub_record(stub_map));
    let kind = if tx.legacy_sweep.is_some() {
        "legacy estate split"
    } else {
        match (deposit > 0, withdrawn > 0) {
            (true, _) => "shielded",
            (_, true) => "unshielded",
            _ => "private transfer",
        }
    };
    Ok(Transact {
        outcome: Change::receipt(
            records,
            Some(fs),
            id,
            Amount::from_bits(u128::from(deposit.max(withdrawn))),
            format!(
                "quantum-safe pool {kind}: {} notes, pool={}",
                tx.outputs.len(),
                Amount::from_bits(new_pool).format_symbolic()
            ),
        ),
        estate,
    })
}

// ============================================================================================== //
// Era-Migration Revival (`SubmitEraMigrationRevival`, `[E-05]`)                                  //
// ============================================================================================== //

/// Canonical 32-byte transcript binding for [`NodeRpcRequest::SubmitEraMigrationRevival`].
#[allow(clippy::too_many_arguments)]
pub fn era_migration_revival_binding(
    chain: &ChainDomain,
    tx_id: &Hash32,
    source_era: u32,
    note_position: u64,
    nullifier: &Hash32,
    archive_root: &Hash32,
    new_encrypted_note: &[u8],
    fee: Amount,
) -> [u8; 32] {
    chain_domain_hash(
        "XCR.POOL.ERA_MIGRATION_REVIVAL.BINDING.V1",
        chain,
        &[
            tx_id.as_bytes(),
            &source_era.to_le_bytes(),
            &note_position.to_le_bytes(),
            nullifier.as_bytes(),
            archive_root.as_bytes(),
            new_encrypted_note,
            &fee.bits().to_le_bytes(),
        ],
    )
    .0
}

struct VerifiedEraRevival {
    source_era: u32,
    expected_retired_note_root: [u8; 32],
    expected_retired_nullifier_root: [u8; 32],
    revival_nullifier: [u8; 32],
    new_encrypted_note: Vec<u8>,
    roots: Vec<Hash32>,
    new_pool_root: Hash32,
    new_frontier_bytes: Vec<u8>,
    next_total_notes: u64,
    next_active_era: u32,
    next_note_acc: Hash32,
}

fn validate_era_migration_revival(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Result<Result<VerifiedEraRevival, &'static str>, CorruptFrontier> {
    let NodeRpcRequest::SubmitEraMigrationRevival {
        tx_id,
        source_era,
        note_position,
        nullifier,
        archive_root,
        revival_proof_bytes,
        new_encrypted_note,
        fee,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if !fee.is_zero() {
        return Ok(Err(
            "era migration revival preserves exact 1:1 shielded value and requires fee = 0",
        ));
    }
    if *source_era >= state.pq_pool_active_era {
        return Ok(Err("source_era must be strictly less than active era"));
    }
    if *nullifier == Hash32::ZERO {
        return Ok(Err("revival_nullifier must be non-zero"));
    }
    let keyed_nf = pq_nullifier_key(&nullifier.0);
    if state.revival_nullifiers.contains(&nullifier.0) || state.spent_nullifiers.contains(&keyed_nf)
    {
        return Ok(Err("revival_nullifier already spent"));
    }
    let Some(&expected_retired_note_root) = state.retired_era_note_roots.get(source_era) else {
        return Ok(Err("retired era note root not found"));
    };
    let Some(&expected_retired_nullifier_root) = state.retired_era_nullifier_roots.get(source_era)
    else {
        return Ok(Err("retired era nullifier root not found"));
    };
    if expected_retired_note_root == [0u8; 32] || expected_retired_nullifier_root == [0u8; 32] {
        return Ok(Err("retired era archive roots must be non-zero"));
    }
    if archive_root.0 != expected_retired_nullifier_root {
        return Ok(Err(
            "archive_root does not match retired_era_nullifier_roots",
        ));
    }
    let Some(retired_era_note_root) = digest_from_bytes(&expected_retired_note_root) else {
        return Ok(Err("malformed retired_era_note_root digest"));
    };
    let Some(retired_nullifier_root) = digest_from_bytes(&expected_retired_nullifier_root) else {
        return Ok(Err("malformed retired_era_nullifier_root digest"));
    };
    let Some(revival_nullifier) = digest_from_bytes(&nullifier.0) else {
        return Ok(Err("malformed revival_nullifier digest"));
    };
    let Some(new_cm_slice) = new_encrypted_note.get(..32) else {
        return Ok(Err("new_encrypted_note too short"));
    };
    let Some(new_commitment) = digest_from_bytes(new_cm_slice) else {
        return Ok(Err("malformed new_encrypted_note commitment digest"));
    };
    let Some(proof) = EraMigrationRevivalProof::from_bytes(revival_proof_bytes) else {
        return Ok(Err("malformed EraMigrationRevivalProof"));
    };
    let binding = era_migration_revival_binding(
        chain,
        tx_id,
        *source_era,
        *note_position,
        nullifier,
        archive_root,
        new_encrypted_note,
        *fee,
    );
    let statement = EraMigrationRevivalStatement {
        retired_era: u64::from(*source_era),
        active_era: u64::from(state.pq_pool_active_era),
        retired_era_note_root,
        retired_nullifier_root,
        asset_id: Hash32::ZERO,
        revival_nullifier,
        new_commitment,
        binding,
    };
    if verify_era_migration_revival(&statement, &proof).is_err() {
        return Ok(Err("invalid EraMigrationRevivalProof"));
    }
    let cur_frontier = frontier(state)?;
    let mut forest = MultiEraNoteForest {
        active_era: state.pq_pool_active_era,
        active_frontier: cur_frontier,
        ..MultiEraNoteForest::default()
    };
    let fits = forest
        .active_frontier
        .clone()
        .append(new_commitment)
        .is_some();
    if (!fits && !ctx.pool_note_eras) || forest.append(new_commitment).is_none() {
        return Ok(Err("note tree full"));
    }
    let new_frontier = forest.active_frontier;
    let new_root = new_frontier.root();
    let mut roots: Vec<Hash32> = (state.pq_pool_active_era..)
        .zip(&forest.frozen_era_roots)
        .map(|(era, r)| anchor_key(era, r))
        .collect();
    let new_pool_root = anchor_key(forest.active_era, &new_root);
    roots.push(new_pool_root);

    let note_idx = state.pq_pool_total_notes;
    let next_total_notes = note_idx.saturating_add(1);
    let next_active_era =
        LedgerState::active_pq_pool_era_for_total_notes(next_total_notes).max(forest.active_era);
    let next_note_acc =
        pq_pool_note_acc_step(&state.pq_pool_note_acc, note_idx, new_encrypted_note);

    Ok(Ok(VerifiedEraRevival {
        source_era: *source_era,
        expected_retired_note_root,
        expected_retired_nullifier_root,
        revival_nullifier: nullifier.0,
        new_encrypted_note: new_encrypted_note.clone(),
        roots,
        new_pool_root,
        new_frontier_bytes: new_frontier.to_bytes(),
        next_total_notes,
        next_active_era,
        next_note_acc,
    }))
}

/// Pure state-transition handler for [`NodeRpcRequest::SubmitEraMigrationRevival`] (`[E-05]`):
/// verifies [`verify_era_migration_revival`] against `state.retired_era_note_roots` and
/// `state.retired_era_nullifier_roots`, then emits atomic WAL records re-inserting the unspent
/// cold-storage note into `state.pq_pool_active_era` and recording its revival nullifier.
pub fn submit_era_migration_revival(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Result<Outcome, CorruptFrontier> {
    let NodeRpcRequest::SubmitEraMigrationRevival { tx_id, .. } = req else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(tx_id) {
        return Ok(Outcome::Answer(receipt(
            state,
            *tx_id,
            true,
            Amount::ZERO,
            "era migration revival already recorded".into(),
        )));
    }
    let verified = match validate_era_migration_revival(chain, req, state, ctx)? {
        Ok(v) => v,
        Err(msg) => {
            return Ok(Outcome::Answer(receipt(
                state,
                *tx_id,
                false,
                Amount::ZERO,
                msg.into(),
            )));
        }
    };
    let keyed_nf = pq_nullifier_key(&verified.revival_nullifier);
    let records = vec![
        WalRecord::UpsertPqPool {
            tx_id: *tx_id,
            nullifiers: vec![keyed_nf],
            notes: vec![verified.new_encrypted_note],
            roots: verified.roots,
            frontier: verified.new_frontier_bytes,
            new_pool_balance: state.pq_pool_balance,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::SetPqPoolMeta {
            total_notes: verified.next_total_notes,
            active_era: verified.next_active_era,
            note_acc: verified.next_note_acc,
            backup_root_384: state.pq_pool_backup_root_384,
            retired_era_note_roots: Vec::new(),
            retired_era_nullifier_roots: Vec::new(),
            revival_nullifiers: vec![Hash32(verified.revival_nullifier)],
        },
    ];
    Ok(Change::receipt(
        records,
        None,
        *tx_id,
        Amount::ZERO,
        format!(
            "revived unspent retired-era {} note into era {}",
            verified.source_era, verified.next_active_era
        ),
    ))
}

/// Verifies a [`NodeRpcRequest::SubmitEraMigrationRevival`] against `state` via
/// [`verify_era_migration_revival`] and applies it directly through
/// [`LedgerState::apply_era_migration_revival`] (`[E-05]`).
pub fn apply_era_migration_revival_request(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &mut LedgerState,
    ctx: &Ctx,
) -> Result<u64, &'static str> {
    let NodeRpcRequest::SubmitEraMigrationRevival { tx_id, .. } = req else {
        return Err("not a SubmitEraMigrationRevival request");
    };
    if state.spent_nullifiers.contains(tx_id) {
        return Err("era migration revival already recorded");
    }
    let verified = validate_era_migration_revival(chain, req, state, ctx)
        .map_err(|_| CorruptFrontier::MESSAGE)??;
    let note_idx = state.apply_era_migration_revival(
        verified.source_era,
        verified.expected_retired_note_root,
        verified.expected_retired_nullifier_root,
        verified.revival_nullifier,
        verified.new_encrypted_note,
        verified.new_pool_root,
        verified.new_frontier_bytes,
        None,
        true,
    )?;
    state.apply_in_memory(
        WalRecord::RecordSpentNullifiers {
            nullifiers: vec![*tx_id, pq_nullifier_key(&verified.revival_nullifier)],
        },
        true,
    );
    Ok(note_idx)
}

// ============================================================================================== //
// Suite `0x03` Emergency Pool Exit (`SubmitEmergencyPoolExit`, `[E-06]`)                         //
// ============================================================================================== //

/// Canonical 32-byte transcript binding for [`NodeRpcRequest::SubmitEmergencyPoolExit`].
#[allow(clippy::too_many_arguments)]
pub fn emergency_exit_binding(
    chain: &ChainDomain,
    tx_id: &Hash32,
    era: u32,
    note_position: u64,
    nullifier: &Hash32,
    recipient: &Address,
    amount: Amount,
    fee: Amount,
) -> [u8; 32] {
    chain_domain_hash(
        "XCR.POOL.EMERGENCY_EXIT.BINDING.V1",
        chain,
        &[
            tx_id.as_bytes(),
            &era.to_le_bytes(),
            &note_position.to_le_bytes(),
            nullifier.as_bytes(),
            recipient.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
    .0
}

/// Canonical wire encoding for `NodeRpcRequest::SubmitEmergencyPoolExit::exit_proof_bytes`
/// carrying both [`EmergencyExitStatement`] and its Suite-`0x03` [`EmergencyExitProof`].
pub fn encode_emergency_exit_payload(
    statement: &EmergencyExitStatement,
    proof: &EmergencyExitProof,
) -> Result<Vec<u8>, &'static str> {
    let proof_bytes = proof.to_bytes();
    let mut out = Vec::with_capacity(512 + proof_bytes.len());
    out.push(statement.sunset.trigger as u8);
    out.extend_from_slice(&statement.sunset.sunset_epoch.to_le_bytes());
    out.extend_from_slice(&statement.sunset.frozen_pool_balance.to_le_bytes());
    out.extend_from_slice(&statement.sunset.frozen_total_notes.to_le_bytes());
    out.extend_from_slice(&digest_bytes(&statement.sunset.frozen_rpo_root));
    out.extend_from_slice(&statement.sunset.frozen_backup_root);
    out.extend_from_slice(&statement.global_position.to_le_bytes());
    out.extend_from_slice(&statement.value.to_le_bytes());
    out.extend_from_slice(statement.asset_id.as_bytes());
    out.extend_from_slice(statement.recipient.as_bytes());
    out.extend_from_slice(&m31_digest_to_bytes(&statement.owner_m31));
    out.extend_from_slice(&m31_digest_to_bytes(&statement.exit_nullifier_m31));
    out.extend_from_slice(&statement.binding);
    match &statement.opening {
        EmergencyExitOpening::Suite03BackupRoot {
            backup_salt,
            backup_merkle_path,
        } => {
            if backup_merkle_path.is_empty() || backup_merkle_path.len() > MAX_NOTE_TREE_DEPTH {
                return Err("invalid backup_merkle_path length");
            }
            out.push(1);
            out.extend_from_slice(backup_salt);
            out.push(backup_merkle_path.len() as u8);
            for node in backup_merkle_path {
                out.extend_from_slice(node);
            }
        }
        EmergencyExitOpening::TransparentRpoSunsetOpening {
            ak_rpo,
            nkc_rpo,
            r_rpo,
            note_merkle_path,
            spend_nullifier_rpo,
        } => {
            if note_merkle_path.len() != TREE_DEPTH {
                return Err("invalid note_merkle_path length");
            }
            out.push(2);
            out.extend_from_slice(&digest_bytes(ak_rpo));
            out.extend_from_slice(&digest_bytes(nkc_rpo));
            for fp in r_rpo {
                out.extend_from_slice(&fp.value().to_le_bytes());
            }
            out.extend_from_slice(&digest_bytes(spend_nullifier_rpo));
            out.push(note_merkle_path.len() as u8);
            for node in note_merkle_path {
                out.extend_from_slice(&digest_bytes(node));
            }
        }
    }
    let proof_len =
        u32::try_from(proof_bytes.len()).map_err(|_| "emergency exit proof exceeds u32")?;
    out.extend_from_slice(&proof_len.to_le_bytes());
    out.extend_from_slice(&proof_bytes);
    Ok(out)
}

/// Decodes a canonical `exit_proof_bytes` payload produced by [`encode_emergency_exit_payload`].
pub fn decode_emergency_exit_payload(
    bytes: &[u8],
) -> Option<(EmergencyExitStatement, EmergencyExitProof)> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let slice = bytes.get(*pos..end)?;
        *pos = end;
        Some(slice)
    };
    let trigger = SunsetTrigger::from_u8(take(&mut pos, 1)?[0])?;
    let sunset_epoch = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
    let frozen_pool_balance = u128::from_le_bytes(take(&mut pos, 16)?.try_into().ok()?);
    let frozen_total_notes = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
    let frozen_rpo_root = digest_from_bytes(take(&mut pos, 32)?)?;
    let frozen_backup_root: [u8; 48] = take(&mut pos, 48)?.try_into().ok()?;
    let global_position = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
    let value = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
    let asset_id = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
    let recipient = Address::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
    let owner_m31 = m31_digest_from_bytes(take(&mut pos, 32)?)?;
    let exit_nullifier_m31 = m31_digest_from_bytes(take(&mut pos, 32)?)?;
    let binding: [u8; 32] = take(&mut pos, 32)?.try_into().ok()?;
    let opening_tag = take(&mut pos, 1)?[0];
    let opening = match opening_tag {
        1 => {
            let backup_salt: [u8; 32] = take(&mut pos, 32)?.try_into().ok()?;
            let path_len = usize::from(take(&mut pos, 1)?[0]);
            if path_len == 0 || path_len > MAX_NOTE_TREE_DEPTH {
                return None;
            }
            let mut backup_merkle_path = Vec::with_capacity(path_len);
            for _ in 0..path_len {
                let node: [u8; 48] = take(&mut pos, 48)?.try_into().ok()?;
                backup_merkle_path.push(node);
            }
            EmergencyExitOpening::Suite03BackupRoot {
                backup_salt,
                backup_merkle_path,
            }
        }
        2 => {
            let ak_rpo = digest_from_bytes(take(&mut pos, 32)?)?;
            let nkc_rpo = digest_from_bytes(take(&mut pos, 32)?)?;
            let mut r_rpo = [Fp::ZERO; 3];
            for slot in &mut r_rpo {
                let raw = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
                if raw >= xcr_stark::field::P {
                    return None;
                }
                *slot = Fp::new(raw);
            }
            let spend_nullifier_rpo = digest_from_bytes(take(&mut pos, 32)?)?;
            let path_len = usize::from(take(&mut pos, 1)?[0]);
            if path_len != TREE_DEPTH {
                return None;
            }
            let mut note_merkle_path = Vec::with_capacity(path_len);
            for _ in 0..path_len {
                note_merkle_path.push(digest_from_bytes(take(&mut pos, 32)?)?);
            }
            EmergencyExitOpening::TransparentRpoSunsetOpening {
                ak_rpo,
                nkc_rpo,
                r_rpo,
                note_merkle_path,
                spend_nullifier_rpo,
            }
        }
        _ => return None,
    };
    let proof_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
    let proof_slice = take(&mut pos, proof_len)?;
    if pos != bytes.len() {
        return None;
    }
    let proof = EmergencyExitProof::from_bytes(proof_slice)?;
    let statement = EmergencyExitStatement {
        sunset: TurnstileSunsetCondition {
            trigger,
            sunset_epoch,
            frozen_pool_balance,
            frozen_total_notes,
            frozen_rpo_root,
            frozen_backup_root,
        },
        global_position,
        value,
        asset_id,
        recipient,
        owner_m31,
        exit_nullifier_m31,
        opening,
        binding,
    };
    Some((statement, proof))
}

struct VerifiedEmergencyExit {
    exit_nullifier: [u8; 32],
    extra_rpo_nullifier_key: Option<Hash32>,
    recipient: Address,
    amount: Amount,
    fee: Amount,
    gross_exit: Amount,
    expected_backup_root_384: Option<[u8; 48]>,
}

fn validate_emergency_pool_exit(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    params: Option<&StarkParams>,
) -> Result<Result<VerifiedEmergencyExit, &'static str>, CorruptFrontier> {
    let NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id,
        proof_suite_id,
        era,
        note_position,
        nullifier,
        recipient,
        amount,
        fee,
        exit_proof_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if *proof_suite_id != PROOF_SUITE_BACKUP_M31_SHAKE256_V1 {
        return Ok(Err(
            "emergency pool exit requires Backup Proof Suite 0x03 (M31 + SHAKE256-384)",
        ));
    }
    if amount.is_zero() {
        return Ok(Err("emergency exit amount must be positive"));
    }
    if *nullifier == Hash32::ZERO {
        return Ok(Err("exit_nullifier must be non-zero"));
    }
    let keyed_nf = pq_nullifier_key(&nullifier.0);
    if state.revival_nullifiers.contains(&nullifier.0) || state.spent_nullifiers.contains(&keyed_nf)
    {
        return Ok(Err("emergency exit nullifier already spent"));
    }
    let Some(gross_exit) = amount.checked_add(*fee) else {
        return Ok(Err("emergency exit amount + fee overflow"));
    };
    if gross_exit > state.pq_pool_balance {
        return Ok(Err(
            "emergency exit exceeds shielded pool turnstile balance",
        ));
    }
    let Some((statement, proof)) = decode_emergency_exit_payload(exit_proof_bytes) else {
        return Ok(Err("malformed EmergencyExitProof payload"));
    };
    if statement.asset_id != Hash32::ZERO {
        return Ok(Err(
            "non-native shielded asset_id is rejected by the native XCR turnstile",
        ));
    }
    if statement.global_position != *note_position
        || !split_global_position(statement.global_position).is_some_and(|(e, _)| e == *era)
    {
        return Ok(Err("emergency exit era or note_position mismatch"));
    }
    if statement.recipient != *recipient {
        return Ok(Err("emergency exit recipient mismatch"));
    }
    if m31_digest_to_bytes(&statement.exit_nullifier_m31) != nullifier.0 {
        return Ok(Err("emergency exit nullifier mismatch"));
    }
    if u128::from(statement.value) != gross_exit.bits() {
        return Ok(Err(
            "emergency exit statement value does not match amount + fee",
        ));
    }
    let expected_binding = emergency_exit_binding(
        chain,
        tx_id,
        *era,
        *note_position,
        nullifier,
        recipient,
        *amount,
        *fee,
    );
    if statement.binding != expected_binding {
        return Ok(Err("emergency exit transcript binding mismatch"));
    }

    // Bind opening anchor strictly to on-chain `pq_pool_backup_root_384` or a known frozen RPO root.
    let (expected_backup_root_384, extra_rpo_nullifier_key) = match &statement.opening {
        EmergencyExitOpening::Suite03BackupRoot { .. } => {
            if state.pq_pool_backup_root_384 == [0u8; 48]
                || statement.sunset.frozen_backup_root != state.pq_pool_backup_root_384
            {
                return Ok(Err("pq_pool_backup_root_384 mismatch"));
            }
            (Some(state.pq_pool_backup_root_384), None)
        }
        EmergencyExitOpening::TransparentRpoSunsetOpening {
            spend_nullifier_rpo,
            ..
        } => {
            let rpo_nf_key = pq_nullifier_key(&digest_bytes(spend_nullifier_rpo));
            if state.spent_nullifiers.contains(&rpo_nf_key) {
                return Ok(Err("underlying RPO note nullifier already spent"));
            }
            let rpo_anchor = anchor_key(*era, &statement.sunset.frozen_rpo_root);
            let rpo_root_bytes = digest_bytes(&statement.sunset.frozen_rpo_root);
            let cur_frontier = frontier(state)?;
            let anchor_known = state.pq_pool_roots.contains(&rpo_anchor)
                || state.retired_era_note_roots.get(era) == Some(&rpo_root_bytes)
                || (*era == state.pq_pool_active_era
                    && cur_frontier.root() == statement.sunset.frozen_rpo_root);
            if !anchor_known {
                return Ok(Err("frozen RPO root is not a known shielded-pool anchor"));
            }
            (None, Some(rpo_nf_key))
        }
    };

    let verify_res = match params {
        Some(p) => verify_emergency_exit_with_params(&statement, &proof, p),
        None => verify_emergency_exit(&statement, &proof),
    };
    if verify_res.is_err() {
        return Ok(Err("invalid Suite-0x03 EmergencyExitProof"));
    }
    Ok(Ok(VerifiedEmergencyExit {
        exit_nullifier: nullifier.0,
        extra_rpo_nullifier_key,
        recipient: *recipient,
        amount: *amount,
        fee: *fee,
        gross_exit,
        expected_backup_root_384,
    }))
}

/// Pure state-transition handler for [`NodeRpcRequest::SubmitEmergencyPoolExit`] (`[E-06]`):
/// verifies [`verify_emergency_exit`] against `state.pq_pool_backup_root_384` (or a known frozen
/// RPO root), enforces the strict turnstile balance cap, and emits atomic WAL records debiting
/// `pq_pool_balance`, crediting `recipient`, and recording the exit nullifier.
pub fn submit_emergency_pool_exit(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Result<Outcome, CorruptFrontier> {
    submit_emergency_pool_exit_with_params(chain, req, state, ctx, None)
}

/// Like [`submit_emergency_pool_exit`], with optional explicit Suite-`0x03` `StarkParams` (uses
/// canonical [`verify_emergency_exit`] when `params` is `None`).
pub fn submit_emergency_pool_exit_with_params(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
    params: Option<&StarkParams>,
) -> Result<Outcome, CorruptFrontier> {
    let NodeRpcRequest::SubmitEmergencyPoolExit { tx_id, .. } = req else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(tx_id) {
        return Ok(Outcome::Answer(receipt(
            state,
            *tx_id,
            true,
            Amount::ZERO,
            "emergency pool exit already recorded".into(),
        )));
    }
    let verified = match validate_emergency_pool_exit(chain, req, state, params)? {
        Ok(v) => v,
        Err(msg) => {
            return Ok(Outcome::Answer(receipt(
                state,
                *tx_id,
                false,
                Amount::ZERO,
                msg.into(),
            )));
        }
    };
    let view = PqPoolOverlay::new(state);
    let mut account_map: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stub_map: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    if let Err(err) = credit_account_or_archived_in(
        &view,
        &mut account_map,
        &mut stub_map,
        &verified.recipient,
        verified.amount,
    ) {
        return Ok(Outcome::Answer(receipt(
            state,
            *tx_id,
            false,
            Amount::ZERO,
            err.into(),
        )));
    }
    let Some(next_pool_bal) = state.pq_pool_balance.checked_sub(verified.gross_exit) else {
        return Ok(Outcome::Answer(receipt(
            state,
            *tx_id,
            false,
            Amount::ZERO,
            "emergency exit exceeds shielded pool turnstile balance".into(),
        )));
    };
    let fs =
        (!verified.fee.is_zero()).then(|| charge_split(ctx.legacy_supply_floor_bps, verified.fee));
    let mut nullifiers = vec![pq_nullifier_key(&verified.exit_nullifier)];
    if let Some(rpo_nf) = verified.extra_rpo_nullifier_key {
        nullifiers.push(rpo_nf);
    }
    let mut records = vec![
        WalRecord::UpsertPqPool {
            tx_id: *tx_id,
            nullifiers,
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: next_pool_bal,
            account_updates: account_map.into_iter().collect(),
            fee_burned: fs.map_or(Amount::ZERO, |f| f.burned),
        },
        WalRecord::SetPqPoolMeta {
            total_notes: state.pq_pool_total_notes,
            active_era: state.pq_pool_active_era,
            note_acc: state.pq_pool_note_acc,
            backup_root_384: state.pq_pool_backup_root_384,
            retired_era_note_roots: Vec::new(),
            retired_era_nullifier_roots: Vec::new(),
            revival_nullifiers: vec![Hash32(verified.exit_nullifier)],
        },
    ];
    records.extend(archive_stub_record(stub_map));
    Ok(Change::receipt(
        records,
        fs,
        *tx_id,
        verified.amount,
        format!(
            "Suite-0x03 emergency pool exit settled: {} to {}",
            verified.amount.format_symbolic(),
            verified.recipient.short_hex()
        ),
    ))
}

/// Verifies a [`NodeRpcRequest::SubmitEmergencyPoolExit`] via [`verify_emergency_exit`] (against
/// `state.pq_pool_backup_root_384` or a known frozen RPO root) and applies it directly through
/// [`LedgerState::apply_emergency_pool_exit`] (`[E-06]`).
pub fn apply_emergency_pool_exit_request(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    recipient_pubkey: Option<PublicKey>,
    state: &mut LedgerState,
) -> Result<Amount, &'static str> {
    apply_emergency_pool_exit_request_with_params(chain, req, recipient_pubkey, state, None)
}

/// Like [`apply_emergency_pool_exit_request`], with optional explicit Suite-`0x03` `StarkParams`.
pub fn apply_emergency_pool_exit_request_with_params(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    recipient_pubkey: Option<PublicKey>,
    state: &mut LedgerState,
    params: Option<&StarkParams>,
) -> Result<Amount, &'static str> {
    let NodeRpcRequest::SubmitEmergencyPoolExit { tx_id, fee, .. } = req else {
        return Err("not a SubmitEmergencyPoolExit request");
    };
    if !fee.is_zero() {
        return Err("direct apply_emergency_pool_exit_request requires fee = 0");
    }
    if state.spent_nullifiers.contains(tx_id) {
        return Err("emergency pool exit already recorded");
    }
    let verified = validate_emergency_pool_exit(chain, req, state, params)
        .map_err(|_| CorruptFrontier::MESSAGE)??;
    let next_pool_bal = state.apply_emergency_pool_exit(
        verified.exit_nullifier,
        verified.recipient,
        recipient_pubkey,
        verified.amount,
        verified.expected_backup_root_384,
        true,
    )?;
    let mut nfs = vec![*tx_id, pq_nullifier_key(&verified.exit_nullifier)];
    if let Some(rpo_nf) = verified.extra_rpo_nullifier_key {
        nfs.push(rpo_nf);
    }
    state.apply_in_memory(WalRecord::RecordSpentNullifiers { nullifiers: nfs }, true);
    Ok(next_pool_bal)
}
