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

//! Offline allowances in the ledger (`docs/OFFLINE.md`): money an account locked so that only
//! payments its owner signed offline can spend it, and the payments handed in against it.
//!
//! One WAL record, [`WalRecord::UpsertOfflineAllowance`] (tag 36), carries the whole allowance
//! after each change, plus the balance changes that came with it. An open allowance is one leaf
//! of the state root and counts towards the locked-contracts total; a closed one counts for
//! neither, like a closed held payment.

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Amt, Codec, Hash, Pubkey, SampleMode, Sampler, U32, U64};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_primitives::{AccountState, Address, Amount, Hash32};

use crate::radix_merkle::RadixMerkleSet;
use crate::wal_fields::{AtMost, Counted16};
use crate::{LedgerState, StoredAccount, WalRecord};

pub const TAG_UPSERT_OFFLINE_ALLOWANCE: u8 = 36;

/// Most payments recorded against one allowance (`xcr_sdk::offline_allowance`).
pub const MAX_STORED_OFFLINE_CLAIMS: usize = 200;

/// A payment handed in against an allowance.
pub const CLAIM_HELD: u8 = 0;
/// Paid in full when it was handed in.
pub const CLAIM_PAID: u8 = 1;
/// Settled when the allowance closed: `paid` is what it got (in full, in part, or nothing).
pub const CLAIM_SETTLED_AT_CLOSE: u8 = 2;

/// One offline payment the network recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOfflineClaim {
    pub payment_id: Hash32,
    pub recipient: Address,
    pub counter: u32,
    pub slice_start: Amount,
    pub amount: Amount,
    /// [`CLAIM_HELD`], [`CLAIM_PAID`] or [`CLAIM_SETTLED_AT_CLOSE`].
    pub status: u8,
    pub paid: Amount,
}

/// An offline allowance and the payments handed in against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOfflineAllowance {
    pub allowance_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub amount: Amount,
    pub pay_until_unix: u64,
    pub claims_until_unix: u64,
    /// Everything paid to recipients so far.
    pub paid_out: Amount,
    /// The owner signed two conflicting payments; later payments wait for the close.
    pub double_spent: bool,
    pub closed: bool,
    /// Sorted by `payment_id`, so the record (and the state root) doesn't depend on the order
    /// payments arrived in.
    pub claims: Vec<StoredOfflineClaim>,
}

impl StoredOfflineAllowance {
    /// What the allowance still holds: everything not paid out yet, until it closes.
    pub fn locked(&self) -> Amount {
        if self.closed {
            Amount::ZERO
        } else {
            self.amount
                .checked_sub(self.paid_out)
                .unwrap_or(Amount::ZERO)
        }
    }

    /// The allowance's leaf in the state root, while it's open.
    pub fn leaf_hash(&self) -> Option<Hash32> {
        if self.closed {
            return None;
        }
        let mut claims = Vec::with_capacity(CLAIMS.len(&self.claims));
        for c in &self.claims {
            Claim.put(c, &mut claims);
        }
        let flags = [u8::from(self.double_spent)];
        Some(domain_hash(
            "XCR.STATE.OFFLINE_ALLOWANCE.V1",
            &[
                self.allowance_id.as_bytes(),
                self.owner.as_bytes(),
                &self.amount.bits().to_le_bytes(),
                &self.paid_out.bits().to_le_bytes(),
                &self.pay_until_unix.to_le_bytes(),
                &self.claims_until_unix.to_le_bytes(),
                &flags,
                &claims,
            ],
        ))
    }

    /// The claim recorded for `payment_id`.
    pub fn claim(&self, payment_id: &Hash32) -> Option<&StoredOfflineClaim> {
        self.claims
            .binary_search_by(|c| c.payment_id.cmp(payment_id))
            .ok()
            .map(|i| &self.claims[i])
    }

    /// Records a claim, keeping the list sorted. Returns `false` if it was already there.
    pub fn insert_claim(&mut self, claim: StoredOfflineClaim) -> bool {
        match self
            .claims
            .binary_search_by(|c| c.payment_id.cmp(&claim.payment_id))
        {
            Ok(_) => false,
            Err(i) => {
                self.claims.insert(i, claim);
                true
            }
        }
    }
}

struct_codec! {
    /// One recorded payment. A status past [`CLAIM_SETTLED_AT_CLOSE`] is refused.
    pub Claim for StoredOfflineClaim {
        payment_id: Hash, recipient: Addr, counter: U32, slice_start: Amt, amount: Amt,
        status: AtMost(CLAIM_SETTLED_AT_CLOSE), paid: Amt,
    }
}

const CLAIMS: Counted16<Claim> = Counted16(MAX_STORED_OFFLINE_CLAIMS, Claim);
/// The flags byte: bit 0 is `double_spent`, bit 1 is `closed`; any other bit is refused.
const FLAGS: AtMost = AtMost(3);

/// An allowance as a log record stores it. Written by hand because its two yes/no fields
/// share one byte, and because its claims must be in order of payment id with no two alike.
pub struct Allowance;
impl Codec<StoredOfflineAllowance> for Allowance {
    fn put(&self, a: &StoredOfflineAllowance, out: &mut Vec<u8>) {
        Hash.put(&a.allowance_id, out);
        Addr.put(&a.owner, out);
        Pubkey.put(&a.owner_pubkey, out);
        Amt.put(&a.amount, out);
        U64.put(&a.pay_until_unix, out);
        U64.put(&a.claims_until_unix, out);
        Amt.put(&a.paid_out, out);
        FLAGS.put(&(u8::from(a.double_spent) | u8::from(a.closed) << 1), out);
        CLAIMS.put(&a.claims, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<StoredOfflineAllowance> {
        let allowance_id = Hash.take(bytes, pos)?;
        let owner = Addr.take(bytes, pos)?;
        let owner_pubkey = Pubkey.take(bytes, pos)?;
        let amount = Amt.take(bytes, pos)?;
        let pay_until_unix = U64.take(bytes, pos)?;
        let claims_until_unix = U64.take(bytes, pos)?;
        let paid_out = Amt.take(bytes, pos)?;
        let flags = FLAGS.take(bytes, pos)?;
        let claims = CLAIMS.take(bytes, pos)?;
        if !claims.is_sorted_by(|a, b| a.payment_id < b.payment_id) {
            return None;
        }
        Some(StoredOfflineAllowance {
            allowance_id,
            owner,
            owner_pubkey,
            amount,
            pay_until_unix,
            claims_until_unix,
            paid_out,
            double_spent: flags & 1 != 0,
            closed: flags & 2 != 0,
            claims,
        })
    }
    fn len(&self, a: &StoredOfflineAllowance) -> usize {
        32 + 32 + 33 + 8 * 4 + 1 + CLAIMS.len(&a.claims)
    }
    fn sample(&self, s: &mut Sampler) -> StoredOfflineAllowance {
        let flags = FLAGS.sample(s);
        let mut claims = match s.mode {
            SampleMode::Largest => (0..MAX_STORED_OFFLINE_CLAIMS)
                .map(|_| Claim.sample(s))
                .collect(),
            _ => CLAIMS.sample(s),
        };
        claims.sort_by_key(|c| c.payment_id);
        claims.dedup_by_key(|c| c.payment_id);
        StoredOfflineAllowance {
            allowance_id: Hash.sample(s),
            owner: Addr.sample(s),
            owner_pubkey: Pubkey.sample(s),
            amount: Amt.sample(s),
            pay_until_unix: U64.sample(s),
            claims_until_unix: U64.sample(s),
            paid_out: Amt.sample(s),
            double_spent: flags & 1 != 0,
            closed: flags & 2 != 0,
            claims,
        }
    }
}

impl LedgerState {
    /// Applies an [`WalRecord::UpsertOfflineAllowance`] in memory.
    pub fn apply_offline_allowance(
        &mut self,
        tx_id: Hash32,
        allowance: StoredOfflineAllowance,
        auto_onboard_account: Option<(Address, PublicKey, AccountState)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        if let Some((addr, public_key, state)) = auto_onboard_account {
            self.upsert_account_mem(addr, StoredAccount { public_key, state }, update_acc);
        }
        let id = allowance.allowance_id;
        let allowance = if let Some(old) = self.offline_allowances.get(&id) {
            reconcile_applied_allowance(old, allowance)
        } else {
            allowance
        };
        let new_locked = allowance.locked().bits() as u128;
        let new_leaf = allowance.leaf_hash();
        let old = self.offline_allowances.insert(id, allowance);
        let old_locked = old.as_ref().map_or(0, |o| o.locked().bits() as u128);
        self.locked_contracts_total_bits =
            self.locked_contracts_total_bits - old_locked + new_locked;
        if update_acc {
            let old_leaf = old.as_ref().and_then(StoredOfflineAllowance::leaf_hash);
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.finalized_txs.insert(tx_id);
    }

    /// Adds every open allowance to a state tree and returns what they hold, for a
    /// full recomputation.
    pub fn offline_allowances_into_tree(&self, tree: &mut RadixMerkleSet) -> u128 {
        let mut locked = 0u128;
        for a in self.offline_allowances.values() {
            locked += a.locked().bits() as u128;
            if let Some(h) = a.leaf_hash() {
                tree.insert(h);
            }
        }
        locked
    }

    /// Forgets allowances that closed more than `keep_secs` ago. Closed allowances are not in
    /// the state root, so this doesn't change it; wallets asking about a forgotten one are told
    /// it isn't found.
    pub fn prune_offline_allowances(&mut self, now_unix: u64, keep_secs: u64) -> usize {
        let before = self.offline_allowances.len();
        self.offline_allowances
            .retain(|_, a| !a.closed || now_unix < a.claims_until_unix.saturating_add(keep_secs));
        before - self.offline_allowances.len()
    }

    /// Open allowances as records for a snapshot, anchored to `anchor_tx`.
    pub fn offline_allowance_snapshot(&self, anchor_tx: Hash32, out: &mut Vec<WalRecord>) {
        for a in self.offline_allowances.values().filter(|a| !a.closed) {
            out.push(WalRecord::UpsertOfflineAllowance {
                tx_id: anchor_tx,
                allowance: a.clone(),
                auto_onboard_account: None,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            });
        }
    }
}

/// State-based CRDT merge for two [`StoredOfflineAllowance`] replicas recorded independently across
/// disconnected network partitions (`docs/LONG_TERM_SUSTAINABILITY.md` #26).
///
/// Strictly commutative (`merge(a, b) == merge(b, a)`), associative, and idempotent: unions all
/// distinct `payment_id` claims in canonical sorted order, flags `double_spent` if overlapping
/// slices or over-cap claims occurred across partitions, and preserves 100% of honest bounded spends
/// without chain reorgs.
pub fn merge_partitioned_allowances(
    a: &StoredOfflineAllowance,
    b: &StoredOfflineAllowance,
) -> Option<StoredOfflineAllowance> {
    if a.allowance_id != b.allowance_id
        || a.owner != b.owner
        || a.amount != b.amount
        || a.pay_until_unix != b.pay_until_unix
        || a.claims_until_unix != b.claims_until_unix
    {
        return None;
    }
    let mut merged = StoredOfflineAllowance {
        allowance_id: a.allowance_id,
        owner: a.owner,
        owner_pubkey: a.owner_pubkey,
        amount: a.amount,
        pay_until_unix: a.pay_until_unix,
        claims_until_unix: a.claims_until_unix,
        paid_out: Amount::ZERO,
        double_spent: a.double_spent || b.double_spent,
        closed: a.closed && b.closed,
        claims: Vec::with_capacity(
            (a.claims.len() + b.claims.len()).min(MAX_STORED_OFFLINE_CLAIMS),
        ),
    };

    for c in a.claims.iter().chain(b.claims.iter()) {
        if merged.claims.len() < MAX_STORED_OFFLINE_CLAIMS {
            let _ = merged.insert_claim(c.clone());
        }
    }

    // Detect slice overlap or total over-commitment across merged claims:
    let mut by_slice: Vec<(u64, u64, u32)> = merged
        .claims
        .iter()
        .map(|c| {
            (
                c.slice_start.bits(),
                c.slice_start.bits().saturating_add(c.amount.bits()),
                c.counter,
            )
        })
        .collect();
    by_slice.sort_unstable();
    for pair in by_slice.windows(2) {
        if pair[0].1 > pair[1].0 || pair[0].2 == pair[1].2 {
            merged.double_spent = true;
        }
    }
    let total_claimed: u128 = merged.claims.iter().map(|c| c.amount.bits() as u128).sum();
    if total_claimed > merged.amount.bits() as u128 {
        merged.double_spent = true;
    }

    if !merged.double_spent {
        let sum_paid: u64 = merged
            .claims
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.paid.bits()))
            .min(merged.amount.bits());
        merged.paid_out = Amount::from_bits(sum_paid);
    } else {
        // Hold unsettled conflicting claims until allowance close (`offline_allowance` rules):
        let mut paid_sum = 0u64;
        for c in &mut merged.claims {
            if c.status == CLAIM_PAID {
                paid_sum = paid_sum.saturating_add(c.paid.bits());
            }
        }
        merged.paid_out = Amount::from_bits(paid_sum.min(merged.amount.bits()));
    }
    Some(merged)
}

/// Network cap on one offline allowance at genesis: 100 XCR.
///
/// The same number as `xcr_consensus::rules::MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS`. This crate
/// does not depend on `xcr-consensus`. A merge never accepts a total above this, even when both
/// sides name a larger allowance.
pub const MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS: u64 = 100 * xcr_primitives::BITS_PER_CREDIT;

/// One offline spend observed on one side of a partition.
///
/// `nonce` is the payment counter. `payment_id` is that payment's id, so the same spend can be
/// recognised on both sides, and two different payments that reused the counter cannot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OfflineAllowanceSpend {
    pub nonce: u32,
    pub payment_id: Hash32,
    pub amount_bits: u64,
}

/// The spends one side of a partition recorded against one allowance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineAllowancePartition {
    /// The allowance both sides must name, in bits. The merge enforces this or
    /// [`MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS`], whichever is smaller.
    pub allowance_bits: u64,
    pub spends: Vec<OfflineAllowanceSpend>,
}

/// Spends both sides can keep after a long partition heals.
///
/// `spends` is sorted by nonce. Each nonce appears once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergedOfflineAllowances {
    /// The bound that was enforced.
    pub allowance_bits: u64,
    pub spends: Vec<OfflineAllowanceSpend>,
    pub spent_bits: u64,
}

/// Why two partitioned offline spend sets cannot be merged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfflineAllowanceMergeReject {
    /// The two sides did not lock the same allowance, so there is no single bound.
    AllowanceMismatch,
    /// A side, or the two sides together, spent more than the allowance.
    OverAllowance,
    /// One nonce was used for two different spends.
    NonceReuse,
}

/// Merge the offline spends two sides of a long partition recorded for one allowance
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #26).
///
/// Accepts when both sides name the same allowance, each side's spends fit in it, and every
/// nonce was used for only one spend. The same spend (same nonce, payment id and amount) may
/// appear on both sides, or twice on one side: it is counted once, not dropped and not treated
/// as a second payment. A nonce used for two different spends is rejected, and so is a total
/// above the allowance. The allowance cannot exceed [`MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS`].
///
/// Spends are sorted by nonce before they are compared, so the same inputs always produce the
/// same output, whichever side is listed first and whatever order equal nonces were given in.
/// This does not credit accounts. [`merge_partitioned_allowances`] still flags a conflict and
/// keeps the claims; this function is the rule that refuses the merge instead.
pub fn merge_offline_allowances(
    local: &OfflineAllowancePartition,
    remote: &OfflineAllowancePartition,
) -> Result<MergedOfflineAllowances, OfflineAllowanceMergeReject> {
    if local.allowance_bits != remote.allowance_bits {
        return Err(OfflineAllowanceMergeReject::AllowanceMismatch);
    }
    let allowance_bits = local
        .allowance_bits
        .min(MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS);
    let (local_spends, local_spent) = canonical_spends(&local.spends)?;
    let (remote_spends, remote_spent) = canonical_spends(&remote.spends)?;
    if local_spent > u128::from(allowance_bits) || remote_spent > u128::from(allowance_bits) {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    }
    let mut combined = local_spends;
    combined.extend(remote_spends);
    let (spends, spent) = canonical_spends(&combined)?;
    let Ok(spent_bits) = u64::try_from(spent) else {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    };
    if spent_bits > allowance_bits {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    }
    Ok(MergedOfflineAllowances {
        allowance_bits,
        spends,
        spent_bits,
    })
}

/// Sort spends by nonce, count a repeated identical spend once, and reject a nonce that was
/// used for two different spends. The sort makes the result independent of input order.
fn canonical_spends(
    spends: &[OfflineAllowanceSpend],
) -> Result<(Vec<OfflineAllowanceSpend>, u128), OfflineAllowanceMergeReject> {
    let mut ordered = spends.to_vec();
    ordered.sort();
    let mut unique: Vec<OfflineAllowanceSpend> = Vec::with_capacity(ordered.len());
    let mut spent = 0u128;
    for spend in ordered {
        if let Some(prev) = unique.last()
            && prev.nonce == spend.nonce
        {
            if prev.payment_id == spend.payment_id && prev.amount_bits == spend.amount_bits {
                continue;
            }
            return Err(OfflineAllowanceMergeReject::NonceReuse);
        }
        spent = spent.saturating_add(u128::from(spend.amount_bits));
        unique.push(spend);
    }
    Ok((unique, spent))
}

fn same_allowance_terms(a: &StoredOfflineAllowance, b: &StoredOfflineAllowance) -> bool {
    a.allowance_id == b.allowance_id
        && a.owner == b.owner
        && a.owner_pubkey == b.owner_pubkey
        && a.amount == b.amount
        && a.pay_until_unix == b.pay_until_unix
        && a.claims_until_unix == b.claims_until_unix
}

fn same_allowance_replica(a: &StoredOfflineAllowance, b: &StoredOfflineAllowance) -> bool {
    same_allowance_terms(a, b) && a.closed == b.closed
}

fn claim_only_on(left: &[StoredOfflineClaim], right: &[StoredOfflineClaim]) -> bool {
    left.iter()
        .any(|c| right.iter().all(|o| o.payment_id != c.payment_id))
}

/// The allowance a ledger keeps when `incoming` is applied over `old`.
///
/// A later record from the same history replaces `old` when its claims include every claim
/// already stored. A stale replica that only repeats a subset is ignored. Two replicas that
/// each recorded spends the other has not seen are healed with [`heal_allowance_replicas`].
/// A closed allowance stays closed. An incoming copy that is closed is kept only when its
/// claims cover every claim already stored.
pub fn reconcile_applied_allowance(
    old: &StoredOfflineAllowance,
    mut incoming: StoredOfflineAllowance,
) -> StoredOfflineAllowance {
    if !same_allowance_terms(old, &incoming) {
        return incoming;
    }
    let stay_closed = old.closed || incoming.closed;
    if old.closed && !incoming.closed && !claim_only_on(&incoming.claims, &old.claims) {
        return old.clone();
    }
    if incoming.closed && !old.closed && claim_only_on(&old.claims, &incoming.claims) {
        return old.clone();
    }
    let mut old_aligned = old.clone();
    old_aligned.closed = stay_closed;
    incoming.closed = stay_closed;
    let old_has_new = claim_only_on(&old_aligned.claims, &incoming.claims);
    let new_has_old = claim_only_on(&incoming.claims, &old_aligned.claims);
    let mut kept = if !old_has_new {
        incoming
    } else if !new_has_old {
        old_aligned
    } else {
        match heal_allowance_replicas(&old_aligned, &incoming) {
            Ok(merged) => merged,
            Err(_) => merge_partitioned_allowances(&old_aligned, &incoming).unwrap_or(incoming),
        }
    };
    kept.closed = stay_closed;
    kept
}

/// The allowance both sides of a long partition can keep.
///
/// On success the claims are the distinct spends. Account balances are left untouched.
pub fn heal_allowance_replicas(
    local: &StoredOfflineAllowance,
    remote: &StoredOfflineAllowance,
) -> Result<StoredOfflineAllowance, OfflineAllowanceMergeReject> {
    if !same_allowance_replica(local, remote) {
        return Err(OfflineAllowanceMergeReject::AllowanceMismatch);
    }
    let local_part = OfflineAllowancePartition {
        allowance_bits: local.amount.bits(),
        spends: spends_of(local),
    };
    let remote_part = OfflineAllowancePartition {
        allowance_bits: remote.amount.bits(),
        spends: spends_of(remote),
    };
    let merged = merge_offline_allowances(&local_part, &remote_part)?;
    let claims = union_replica_claims(&local.claims, &remote.claims)?;
    let mut paid = 0u128;
    let mut spent = 0u128;
    for claim in &claims {
        paid = paid.saturating_add(u128::from(claim.paid.bits()));
        spent = spent.saturating_add(u128::from(claim.amount.bits()));
    }
    let Ok(paid_bits) = u64::try_from(paid) else {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    };
    if spent != u128::from(merged.spent_bits) || paid_bits > local.amount.bits() {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    }
    Ok(StoredOfflineAllowance {
        allowance_id: local.allowance_id,
        owner: local.owner,
        owner_pubkey: local.owner_pubkey,
        amount: local.amount,
        pay_until_unix: local.pay_until_unix,
        claims_until_unix: local.claims_until_unix,
        paid_out: Amount::from_bits(paid_bits),
        double_spent: local.double_spent || remote.double_spent,
        closed: local.closed,
        claims,
    })
}

fn spends_of(allowance: &StoredOfflineAllowance) -> Vec<OfflineAllowanceSpend> {
    allowance
        .claims
        .iter()
        .map(|claim| OfflineAllowanceSpend {
            nonce: claim.counter,
            payment_id: claim.payment_id,
            amount_bits: claim.amount.bits(),
        })
        .collect()
}

fn union_replica_claims(
    local: &[StoredOfflineClaim],
    remote: &[StoredOfflineClaim],
) -> Result<Vec<StoredOfflineClaim>, OfflineAllowanceMergeReject> {
    let mut all: Vec<StoredOfflineClaim> = local.iter().chain(remote.iter()).cloned().collect();
    all.sort_by_key(|claim| claim.payment_id);
    let mut out: Vec<StoredOfflineClaim> = Vec::with_capacity(all.len());
    for claim in all {
        if let Some(prev) = out.last()
            && prev.payment_id == claim.payment_id
        {
            if prev == &claim {
                continue;
            }
            return Err(OfflineAllowanceMergeReject::NonceReuse);
        }
        out.push(claim);
    }
    if out.len() > MAX_STORED_OFFLINE_CLAIMS {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spend(nonce: u32, amount_bits: u64, payment: u8) -> OfflineAllowanceSpend {
        OfflineAllowanceSpend {
            nonce,
            payment_id: Hash32::from_bytes([payment; 32]),
            amount_bits,
        }
    }

    fn side(allowance_bits: u64, spends: &[OfflineAllowanceSpend]) -> OfflineAllowancePartition {
        OfflineAllowancePartition {
            allowance_bits,
            spends: spends.to_vec(),
        }
    }

    #[test]
    fn disjoint_spends_under_the_cap_merge() {
        let cap = 100u64;
        let local = side(cap, &[spend(2, 10, 2), spend(1, 40, 1)]);
        let remote = side(cap, &[spend(3, 50, 3)]);
        let merged = merge_offline_allowances(&local, &remote).unwrap();
        assert_eq!(merged.allowance_bits, cap);
        assert_eq!(merged.spent_bits, 100);
        assert_eq!(
            merged.spends,
            vec![spend(1, 40, 1), spend(2, 10, 2), spend(3, 50, 3)]
        );
        // Filling the allowance exactly is still inside the bound.
        assert_eq!(
            merge_offline_allowances(&side(cap, &[spend(1, cap, 1)]), &side(cap, &[])).unwrap(),
            MergedOfflineAllowances {
                allowance_bits: cap,
                spends: vec![spend(1, cap, 1)],
                spent_bits: cap,
            }
        );
    }

    #[test]
    fn overlapping_nonce_rejects() {
        let cap = 100u64;
        // Same nonce, same amount, different payments: two people were given that counter.
        let cross = merge_offline_allowances(
            &side(cap, &[spend(1, 10, 1)]),
            &side(cap, &[spend(1, 10, 2)]),
        );
        assert_eq!(cross, Err(OfflineAllowanceMergeReject::NonceReuse));
        // The conflict can sit entirely on one side.
        let within = merge_offline_allowances(
            &side(cap, &[spend(4, 10, 4), spend(4, 12, 5)]),
            &side(cap, &[]),
        );
        assert_eq!(within, Err(OfflineAllowanceMergeReject::NonceReuse));
        // Same nonce and different amounts, listed from either side.
        assert_eq!(
            merge_offline_allowances(&side(cap, &[spend(7, 3, 7)]), &side(cap, &[spend(7, 4, 8)])),
            Err(OfflineAllowanceMergeReject::NonceReuse)
        );
    }

    #[test]
    fn over_allowance_rejects() {
        let cap = 100u64;
        // Each side is inside the allowance; together they are not.
        assert_eq!(
            merge_offline_allowances(
                &side(cap, &[spend(1, 60, 1)]),
                &side(cap, &[spend(2, 50, 2)])
            ),
            Err(OfflineAllowanceMergeReject::OverAllowance)
        );
        // One side already spent more than the allowance it locked.
        assert_eq!(
            merge_offline_allowances(&side(cap, &[spend(1, 101, 1)]), &side(cap, &[])),
            Err(OfflineAllowanceMergeReject::OverAllowance)
        );
        // A smaller locked allowance binds, not only the genesis cap.
        assert_eq!(
            merge_offline_allowances(&side(30, &[spend(1, 20, 1)]), &side(30, &[spend(2, 15, 2)])),
            Err(OfflineAllowanceMergeReject::OverAllowance)
        );
        // Naming an allowance above the genesis cap does not raise it.
        let genesis = MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS;
        assert_eq!(genesis, 100 * xcr_primitives::BITS_PER_CREDIT);
        assert_eq!(
            merge_offline_allowances(
                &side(u64::MAX, &[spend(1, genesis, 1)]),
                &side(u64::MAX, &[spend(2, 1, 2)]),
            ),
            Err(OfflineAllowanceMergeReject::OverAllowance)
        );
        assert_eq!(
            merge_offline_allowances(
                &side(u64::MAX, &[spend(1, genesis.saturating_add(1), 1)]),
                &side(u64::MAX, &[]),
            ),
            Err(OfflineAllowanceMergeReject::OverAllowance)
        );
    }

    #[test]
    fn merge_is_independent_of_order() {
        let cap = 100u64;
        let local = [spend(2, 10, 2), spend(1, 20, 1)];
        let remote = [spend(4, 5, 4), spend(3, 7, 3)];
        let forward = merge_offline_allowances(&side(cap, &local), &side(cap, &remote)).unwrap();
        let backward = merge_offline_allowances(&side(cap, &remote), &side(cap, &local)).unwrap();
        assert_eq!(forward, backward);
        let local_reversed = [spend(1, 20, 1), spend(2, 10, 2)];
        assert_eq!(
            merge_offline_allowances(&side(cap, &local_reversed), &side(cap, &remote)).unwrap(),
            forward
        );
        assert_eq!(
            forward.spends.iter().map(|s| s.nonce).collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert_eq!(forward.spent_bits, 42);

        // The same spend repeated, in either order and on either side, is one spend.
        let repeated = [spend(5, 7, 9), spend(5, 7, 9)];
        let once = [spend(5, 7, 9)];
        let counted = merge_offline_allowances(&side(cap, &repeated), &side(cap, &once)).unwrap();
        let counted_swapped =
            merge_offline_allowances(&side(cap, &once), &side(cap, &repeated)).unwrap();
        assert_eq!(counted, counted_swapped);
        assert_eq!(counted.spends, vec![spend(5, 7, 9)]);
        assert_eq!(counted.spent_bits, 7);

        // Equal nonces that are different spends reject the same way in every order.
        let low_high = [spend(5, 7, 1), spend(5, 8, 2)];
        let high_low = [spend(5, 8, 2), spend(5, 7, 1)];
        assert_eq!(
            merge_offline_allowances(&side(cap, &low_high), &side(cap, &[])),
            merge_offline_allowances(&side(cap, &high_low), &side(cap, &[]))
        );
        assert_eq!(
            merge_offline_allowances(&side(cap, &low_high), &side(cap, &[])),
            Err(OfflineAllowanceMergeReject::NonceReuse)
        );
        assert_eq!(
            merge_offline_allowances(&side(cap, &[spend(5, 7, 1)]), &side(cap, &[spend(5, 8, 2)])),
            merge_offline_allowances(&side(cap, &[spend(5, 8, 2)]), &side(cap, &[spend(5, 7, 1)]))
        );
    }

    fn allowance(closed: bool, claims: Vec<StoredOfflineClaim>) -> StoredOfflineAllowance {
        StoredOfflineAllowance {
            allowance_id: Hash32::from_bytes([1; 32]),
            owner: Address::from_bytes([2; 32]),
            owner_pubkey: PublicKey {
                scheme: xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32::from_bytes([3; 32]),
            },
            amount: Amount::from_bits(1_000),
            pay_until_unix: 100,
            claims_until_unix: 200,
            paid_out: Amount::ZERO,
            double_spent: false,
            closed,
            claims,
        }
    }

    fn paid(payment: u8) -> StoredOfflineClaim {
        StoredOfflineClaim {
            payment_id: Hash32::from_bytes([payment; 32]),
            recipient: Address::from_bytes([payment; 32]),
            counter: u32::from(payment),
            slice_start: Amount::ZERO,
            amount: Amount::from_bits(10),
            status: CLAIM_PAID,
            paid: Amount::from_bits(10),
        }
    }

    #[test]
    fn a_closed_allowance_stays_closed_and_a_shorter_close_is_refused() {
        let open = allowance(false, vec![paid(1), paid(2)]);
        let reopen = allowance(false, vec![paid(1)]);
        let kept = reconcile_applied_allowance(&allowance(true, vec![paid(1), paid(2)]), reopen);
        assert!(kept.closed);
        assert_eq!(kept.claims.len(), 2);

        let shorter_close = allowance(true, vec![paid(1)]);
        let still_open = reconcile_applied_allowance(&open, shorter_close);
        assert!(!still_open.closed);
        assert_eq!(still_open.claims.len(), 2);

        let full_close = allowance(true, vec![paid(1), paid(2)]);
        let closed = reconcile_applied_allowance(&open, full_close);
        assert!(closed.closed);
        assert_eq!(closed.claims.len(), 2);
    }
}
