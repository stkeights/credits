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
use alloc::vec::Vec;

use xcr_contracts::keys::verify_address_sig_in;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32, LegacySplitPolicy};
use xcr_stark_circuits::pool::{MultiEraNoteForest, NoteFrontier, anchor_key, digest_bytes};
use xcr_stark_circuits::pool_tx::{PoolTx, note_bytes};
use xcr_state::{
    ArchiveRecord, ArchivedAccountStub, LedgerState, MAX_RECENT_PQ_POOL_ROOTS, PqPoolFastState,
    StoredLegacyState, WalRecord, pq_nullifier_key,
};
use xcr_wire_protocol::rpc::{
    MAX_PQ_NULLIFIER_QUERY, NodeRpcResponse, PQ_POOL_NOTES_PER_PAGE, PQ_POOL_PAGE_BYTES,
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
    pq_pool_notes_added: usize,
    spent_nullifiers: BTreeSet<Hash32>,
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
        Self {
            base,
            pq_pool_balance: base.pq_pool_balance,
            pq_pool_frontier: None,
            pq_pool_notes_added: 0,
            spent_nullifiers: BTreeSet::new(),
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
    pub(crate) fn pq_pool_notes_len(&self) -> usize {
        self.base
            .pq_pool_notes
            .len()
            .saturating_add(self.pq_pool_notes_added)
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
                self.pq_pool_notes_added = self.pq_pool_notes_added.saturating_add(notes.len());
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
/// note), with the pool's balance and the note tree's root.
pub fn notes(start_index: u64, state: &LedgerState) -> Result<Outcome, CorruptFrontier> {
    let start = usize::try_from(start_index)
        .unwrap_or(usize::MAX)
        .min(state.pq_pool_notes.len());
    let mut bytes = 0usize;
    let notes = state.pq_pool_notes[start..]
        .iter()
        .take(PQ_POOL_NOTES_PER_PAGE)
        .take_while(|n| {
            bytes += n.len();
            bytes == n.len() || bytes <= PQ_POOL_PAGE_BYTES
        })
        .cloned()
        .collect();
    let frontier = frontier(state)?;
    Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes: state.pq_pool_notes.len() as u64,
        start_index: start as u64,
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

/// [`transact`] for a decoded transaction, with the roots `roots` allows. `proof_verified`
/// skips verifying the proof a second time when the caller has just verified it against the
/// same transaction. Every check of [`transact`] applies, the deposit gate included.
pub fn transact_decoded(
    chain: &ChainDomain,
    tx: &PoolTx,
    state: &LedgerState,
    ctx: &Ctx,
    roots: RootCheck<'_>,
    proof_verified: bool,
) -> Result<Transact, CorruptFrontier> {
    let view = PqPoolOverlay::new(state);
    transact_decoded_in(chain, tx, &view, ctx, roots, proof_verified)
}

/// Zero-clone internal core of [`transact_decoded`] reading through `view`.
pub(crate) fn transact_decoded_in(
    chain: &ChainDomain,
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
    // The note-tree era being filled. Eras roll over only when full (2^32 notes each), so the
    // notes before the current tree's are a whole number of eras.
    let notes_len = view.pq_pool_notes_len() as u64;
    let active_era = notes_len.saturating_sub(frontier.len()) >> 32;
    let Ok(active_era) = u32::try_from(active_era) else {
        return no("note tree full");
    };
    if tx.nullifiers.is_empty() && tx.era != 0 {
        return no("a transaction without inputs has no note-tree era");
    }
    // The anchor must be a root of the era the transaction claims (its nullifiers are scoped by
    // that era), so an era-0 root never passes as an era-1 anchor, nor the other way round.
    // Every root a pool record makes is stored under its era's key; the current root is also
    // accepted as is while the pool is still in its first tree.
    let first_tree = notes_len == frontier.len();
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
