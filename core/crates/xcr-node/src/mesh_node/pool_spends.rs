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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Private payments: shielded-pool spends confirmed by committee vote in one round trip and
//! settled at the epoch seal (`docs/CONSENSUS_PONC.md` §4.3.1).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure shielded-pool vote digests, anchor checks, write-before-send vote
//!   admission (`xcr_state_transition::tx_driver::admit_and_persist_pool_spend_vote`,
//!   `PoolSpendVoteState`), seal-list judging, and seal-ordered settlement delegate to
//!   `xcr-state-transition`; this module retains local spend/status caching and durable
//!   `DurableGuardSink` file I/O.
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `pool_spend_votes.bin` (`XCRPSV01`) encoding and decoding
//!   delegate to `xcr_state::disk_formats` and `PoolSpendVoteState`.
//!
//! A member locks a spend's nullifiers and votes for it; votes worth a quorum certify it, and
//! it is final. The seal of the epoch must list every spend its committee voted for: a member
//! prevotes only for a seal whose list names every spend it voted for itself, and votes for no
//! spend once it has begun voting on the seal. So a certified spend is always listed, and every
//! node applies the listed spends in the seal's order, checking each again. Two listed spends of
//! one nullifier freeze it until a certificate for one of them is shown.

use super::*;

use xcr_p2p::{MAX_SEAL_POOL_SPENDS, SealPoolSpendList};
use xcr_stark_circuits::pool_tx::note_bytes;
pub(super) use xcr_state::disk_formats::POOL_SPEND_VOTES_FILE;
use xcr_state::disk_formats::decode_pool_spend_votes;
#[cfg(test)]
pub(crate) use xcr_state_transition::pool_spends::{ListVerdict, POOL_ANCHOR_WINDOW};
pub(crate) use xcr_state_transition::pool_spends::{
    PoolSpend, PoolSpendOutcomes, is_fast_spend, member_vote_cap, pool_spend_vote_digest,
};
pub(crate) use xcr_state_transition::tx_driver::{
    DurableGuardSink, PersistedPoolSpendVote, PoolSpendAdmissionCtx, PoolSpendVoteError,
    PoolSpendVoteState, admit_and_persist_pool_spend_vote,
};
#[cfg(test)]
use xcr_wal_store::PqPoolFastState;

/// Request ids of pool-spend votes this node collects have this bit set, so a vote reply is
/// never taken for a payment's.
pub(super) const POOL_REQUEST_BIT: u64 = 1 << 63;
/// Most spends a node holds that no seal has applied yet.
const MAX_HELD_SPENDS: usize = 4 * MAX_SEAL_POOL_SPENDS;
/// Most statuses a node remembers for wallets asking about a spend.
const MAX_KEPT_STATUS: usize = 16_384;
/// Most settled spends whose encrypted outputs a node keeps for wallets asking after them.
const MAX_KEPT_OUTPUTS: usize = 4_096;
/// Most seal pool-spend lists a node keeps for the active epoch.
const MAX_KEPT_LISTS: usize = 16;
/// Most cached signed validator pool-spend votes retained per epoch for `O(1)` replay answers
/// (`DA-C3 F-03`).
const MAX_CACHED_POOL_VOTES: usize = 4_096;

/// Cached validator vote payload `(vote_digest, batch_proof, ml_dsa_signature)` served in `O(1)`
/// on duplicate/replayed `PoolSpendVoteRequest`s (`DA-C3 F-03`).
pub(crate) type CachedPoolVote = (Hash32, xcr_consensus::InclusionProof, Vec<u8>);

/// The note-tree root as the ledger holds it now.
#[cfg(test)]
pub(crate) fn current_note_root(ledger: &PersistentLedger) -> Option<Hash32> {
    xcr_state_transition::pool_spends::current_note_root(ledger)
}

/// Promotes any cold-evicted withdrawal destination or legacy-sweep account referenced by `spend`
/// back into hot RAM before `check_spend` / `admit_and_persist_vote` / `build_list` (`RC-CORE-2-08`).
pub(super) fn promote_pool_spend_cold_accounts(
    ledger: &mut PersistentLedger,
    spend: &PoolSpend,
) -> io::Result<()> {
    if !ledger.has_cold_evicted_accounts() {
        return Ok(());
    }
    if let Some(w) = &spend.tx.withdrawal {
        let _ = ledger.promote_cold_account_if_needed(&w.to)?;
    }
    if let Some(ls) = &spend.tx.legacy_sweep {
        let _ = ledger.promote_cold_account_if_needed(&ls.account)?;
    }
    Ok(())
}

/// The checks a member makes before it votes, and every node again when a seal applies the
/// spend, against the ledger as the seal that opened the epoch left it.
pub(crate) fn check_spend(
    chain: &ChainDomain,
    spend: &PoolSpend,
    ledger: &PersistentLedger,
    min_fee_bits: u128,
    anchors: &[Hash32],
    verify_proof: bool,
) -> Result<(), &'static str> {
    xcr_state_transition::pool_spends::check_spend(
        chain,
        spend,
        ledger,
        min_fee_bits,
        anchors,
        verify_proof,
    )
}

/// Thin local [`DurableGuardSink`] writing & `fsync`ing `<data_dir>/pool_spend_votes.bin`
/// (`XCRPSV01`) BEFORE [`admit_and_persist_pool_spend_vote`] signs any validator vote.
struct PoolSpendVoteFileSink<'a>(Option<&'a Path>);

impl DurableGuardSink for PoolSpendVoteFileSink<'_> {
    type Error = io::Error;

    fn append_and_fsync(&mut self, encoded_entry: &[u8]) -> Result<(), Self::Error> {
        let Some(dir) = self.0 else {
            return Ok(());
        };
        xcr_durable_fs::replace_file_durably(&dir.join(POOL_SPEND_VOTES_FILE), encoded_entry)
    }
}

/// What a node knows of pool spends: the spends it holds, their certificates, this member's own
/// votes, and the lists seals name.
#[derive(Default)]
pub(crate) struct PoolSpendBook {
    /// Spends held and not yet applied, with the epoch they were first seen in.
    pub(crate) held: BTreeMap<Hash32, (PoolSpend, EpochId)>,
    /// Certificates of held spends.
    pub(crate) certs: BTreeMap<Hash32, QuorumCertificate>,
    /// Per-epoch anti-equivocation vote book backed by `XCRPSV01` (`pool_spend_votes.bin`).
    pub(crate) vote_state: PoolSpendVoteState,
    /// What happened to recent spends, for wallets: `(state, epoch)`.
    pub(crate) status: BTreeMap<Hash32, (u8, u64)>,
    status_order: VecDeque<Hash32>,
    /// Seal pool-spend lists by digest.
    pub(crate) lists: BTreeMap<Hash32, SealPoolSpendList>,
    /// FIFO arrival order for `lists` so active seal bodies are never evicted by lexicographic
    /// `pop_first()` flooding (`DA-C3 F-04`).
    list_order: VecDeque<Hash32>,
    /// Bounded per-epoch cache of this validator's signed pool-spend votes keyed by
    /// `(epoch, spend_id)` so duplicate/replayed vote requests reply in `O(1)` with ZERO STARK
    /// re-verification, ZERO `fsync`, and ZERO ML-DSA-65 re-signing (`DA-C3 F-03`).
    pub(crate) cached_signed_votes: BTreeMap<(EpochId, Hash32), CachedPoolVote>,
    cached_vote_order: VecDeque<(EpochId, Hash32)>,
    /// The encrypted outputs of recently settled spends, so a recipient that asks after the
    /// seal still learns what it was paid.
    pub(crate) settled_outputs: BTreeMap<Hash32, Vec<Vec<u8>>>,
    settled_order: VecDeque<Hash32>,
    data_dir: Option<PathBuf>,
}

impl PoolSpendBook {
    /// The book of a node whose data directory is `data_dir`, with the votes it recorded before
    /// it last stopped.
    ///
    /// H-5: Fails CLOSED (`Err`) on any corrupt or unreadable existing `pool_spend_votes.bin`;
    /// only `ErrorKind::NotFound` is treated as fresh state.
    pub(crate) fn open(data_dir: &Path) -> io::Result<Self> {
        let mut book = Self {
            data_dir: Some(data_dir.to_path_buf()),
            ..Self::default()
        };
        let bytes = match fs::read(data_dir.join(POOL_SPEND_VOTES_FILE)) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(book),
            Err(e) => return Err(e),
        };
        let Some(recorded) = decode_pool_spend_votes(&bytes) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt {POOL_SPEND_VOTES_FILE} validator safety file"),
            ));
        };
        book.vote_state = PoolSpendVoteState::from_recorded(recorded);
        Ok(book)
    }

    /// Moves this member's record to `epoch`: votes of an earlier epoch no longer bind once its
    /// seal is applied.
    #[cfg(test)]
    fn roll_to(&mut self, epoch: EpochId) {
        if self.vote_state.votes_epoch != epoch {
            self.vote_state.votes_epoch = epoch;
            self.vote_state.my_votes.clear();
            self.vote_state.seal_began = false;
        }
    }

    /// Whether this member may vote for `spend` in `epoch`: it has not begun voting on the
    /// epoch's seal, has room for another vote, and has locked none of the spend's nullifiers to
    /// another spend. Voting again for a spend it already voted for is allowed.
    #[cfg(test)]
    pub(crate) fn may_vote(
        &self,
        epoch: EpochId,
        spend: &PoolSpend,
        cap: usize,
    ) -> Result<(), &'static str> {
        xcr_state_transition::pool_spends::may_vote_pool_spend(
            self.vote_state.votes_epoch,
            &self.vote_state.my_votes,
            self.vote_state.seal_began,
            epoch,
            spend,
            cap,
        )
    }

    /// Records a vote for `spend` in `epoch`, on disk before the caller signs it.
    #[cfg(test)]
    pub(crate) fn record_vote(&mut self, epoch: EpochId, spend: &PoolSpend) -> io::Result<()> {
        self.roll_to(epoch);
        if self
            .vote_state
            .my_votes
            .insert(spend.id, spend.nullifiers.clone())
            .is_none()
        {
            let encoded = self.vote_state.encode_xcrpsv01();
            PoolSpendVoteFileSink(self.data_dir.as_deref()).append_and_fsync(&encoded)?;
        }
        Ok(())
    }

    /// Admits `spend` and durably persists & `fsync`s `XCRPSV01` BEFORE invoking `sign_vote`,
    /// minting a sealed [`PersistedPoolSpendVote`].
    pub(crate) fn admit_and_persist_vote<V>(
        &mut self,
        ctx: &PoolSpendAdmissionCtx<'_>,
        spend: &PoolSpend,
        sign_vote: impl FnOnce(&Hash32) -> V,
    ) -> Result<PersistedPoolSpendVote<V>, PoolSpendVoteError<io::Error>> {
        let mut sink = PoolSpendVoteFileSink(self.data_dir.as_deref());
        admit_and_persist_pool_spend_vote(ctx, spend, &mut self.vote_state, &mut sink, sign_vote)
    }

    /// Records, on disk, that this member has begun voting on the seal of `epoch`: it votes for
    /// no more spends of that epoch. Called before any seal vote is decided on.
    ///
    /// [RC-CORE-2-09]: Clears `cached_signed_votes` and `cached_vote_order` once `seal_began` is
    /// recorded so no cached vote reply can ever bypass the `seal_began` cutoff!
    pub(crate) fn begin_seal(&mut self, epoch: EpochId) -> io::Result<()> {
        if self.vote_state.votes_epoch == epoch && self.vote_state.seal_began {
            self.cached_signed_votes.clear();
            self.cached_vote_order.clear();
            return Ok(());
        }
        let mut sink = PoolSpendVoteFileSink(self.data_dir.as_deref());
        self.vote_state.begin_seal_and_persist(epoch, &mut sink)?;
        self.cached_signed_votes.clear();
        self.cached_vote_order.clear();
        Ok(())
    }

    /// Keeps a spend this node has checked. `false` if it was held already or there is no room.
    pub(crate) fn hold(&mut self, spend: PoolSpend, epoch: EpochId) -> bool {
        if self.held.contains_key(&spend.id) || self.held.len() >= MAX_HELD_SPENDS {
            return false;
        }
        self.note_status(spend.id, xcr_p2p::POOL_SPEND_VOTING, epoch.0);
        self.held.insert(spend.id, (spend, epoch));
        true
    }

    /// Keeps a spend's certificate (already verified). `false` if one was kept already.
    /// Whether another spend this node holds a certificate for uses one of `spend`'s nullifiers.
    /// Such a spend can never be certified in the same epoch, so the wallet is told at once.
    pub(crate) fn conflicts_with_final(&self, spend: &PoolSpend) -> bool {
        self.certs.keys().any(|id| {
            *id != spend.id
                && self.held.get(id).is_some_and(|(other, _)| {
                    other
                        .nullifiers
                        .iter()
                        .any(|nf| spend.nullifiers.contains(nf))
                })
        })
    }

    pub(crate) fn certify(&mut self, id: Hash32, certificate: QuorumCertificate) -> bool {
        if self.certs.contains_key(&id) {
            return false;
        }
        let epoch = certificate.epoch.0;
        self.certs.insert(id, certificate);
        if self
            .status
            .get(&id)
            .is_none_or(|(state, _)| *state == xcr_p2p::POOL_SPEND_VOTING)
        {
            self.note_status(id, xcr_p2p::POOL_SPEND_FINAL, epoch);
        }
        true
    }

    /// Returns this validator's already-signed cached pool-spend vote for `(epoch, spend_id)` in
    /// `O(1)` (`DA-C3 F-03`), strictly enforcing the `seal_began` cutoff (`RC-CORE-2-09`).
    pub(crate) fn cached_signed_vote(
        &self,
        epoch: EpochId,
        spend_id: &Hash32,
    ) -> Option<&CachedPoolVote> {
        if self.vote_state.votes_epoch == epoch && self.vote_state.seal_began {
            return None;
        }
        self.cached_signed_votes.get(&(epoch, *spend_id))
    }

    /// Caches this validator's signed vote for `(epoch, spend_id)` under a strict FIFO cap
    /// (`MAX_CACHED_POOL_VOTES`), clearing stale entries from earlier epochs (`DA-C3 F-03`) and
    /// refusing to populate entries after `begin_seal(epoch)` (`RC-CORE-2-09`).
    pub(crate) fn cache_signed_vote(
        &mut self,
        epoch: EpochId,
        spend_id: Hash32,
        vote: CachedPoolVote,
    ) {
        if self.vote_state.votes_epoch == epoch && self.vote_state.seal_began {
            return;
        }
        if self
            .cached_vote_order
            .front()
            .is_some_and(|&(cached_ep, _)| cached_ep != epoch)
        {
            self.cached_signed_votes.retain(|&(ep, _), _| ep == epoch);
            self.cached_vote_order.retain(|&(ep, _)| ep == epoch);
        }
        let key = (epoch, spend_id);
        if self.cached_signed_votes.contains_key(&key) {
            return;
        }
        while self.cached_signed_votes.len() >= MAX_CACHED_POOL_VOTES {
            let Some(old) = self.cached_vote_order.pop_front() else {
                break;
            };
            self.cached_signed_votes.remove(&old);
        }
        self.cached_signed_votes.insert(key, vote);
        self.cached_vote_order.push_back(key);
    }

    /// Records what a seal did to a spend, replacing what was known before without pushing
    /// duplicate entries into `status_order` (`DA-C3 F-13`).
    pub(crate) fn note_status_now(&mut self, id: Hash32, state: u8, epoch: u64) {
        if let Some(existing) = self.status.get_mut(&id) {
            *existing = (state, epoch);
            return;
        }
        self.note_status(id, state, epoch);
    }

    pub(crate) fn note_status(&mut self, id: Hash32, state: u8, epoch: u64) {
        if self.status.insert(id, (state, epoch)).is_none() {
            self.status_order.push_back(id);
            while self.status_order.len() > MAX_KEPT_STATUS {
                if let Some(old) = self.status_order.pop_front() {
                    self.status.remove(&old);
                }
            }
        }
    }

    /// Keeps a seal's pool-spend list using FIFO eviction (`VecDeque`) that strictly protects
    /// digests referenced by active `state.bodies` (`DA-C3 F-04`).
    pub(crate) fn keep_list_protecting(
        &mut self,
        list: SealPoolSpendList,
        protected_digests: &BTreeSet<Hash32>,
    ) -> bool {
        if !list.is_well_formed() || list.is_empty() {
            return false;
        }
        let digest = list.digest();
        if self.lists.contains_key(&digest) {
            return false;
        }
        while self.lists.len() >= MAX_KEPT_LISTS {
            let victim_pos = self
                .list_order
                .iter()
                .position(|d| !protected_digests.contains(d));
            let Some(pos) = victim_pos else {
                // Every held slot is pinned by an active seal body: allow inserting only if
                // `digest` itself is referenced by an active seal body; refuse unsolicited spam!
                if !protected_digests.contains(&digest) {
                    return false;
                }
                break;
            };
            if let Some(old) = self.list_order.remove(pos) {
                self.lists.remove(&old);
            }
        }
        self.lists.insert(digest, list);
        self.list_order.push_back(digest);
        true
    }

    /// The list a proposer puts in its seal for `epoch`: every held spend that still passes its
    /// checks (this member's own votes first, then certified ones, then the rest, up to the
    /// limit), and every frozen spend it holds a certificate for from the epoch it was frozen
    /// in.
    pub(crate) fn build_list(
        &self,
        chain: &ChainDomain,
        epoch: EpochId,
        ledger: &PersistentLedger,
        min_fee_bits: u128,
    ) -> SealPoolSpendList {
        xcr_state_transition::pool_spends::build_seal_pool_spend_list(
            chain,
            epoch,
            ledger,
            min_fee_bits,
            self.vote_state.votes_epoch,
            &self.vote_state.my_votes,
            self.held.values().map(|(spend, _)| spend),
            &self.certs,
            |id| self.held.get(id).map(|(spend, _)| spend),
        )
    }

    /// A member's verdict on the pool-spend list of a seal for `epoch`: it must name every spend
    /// the member voted for in that epoch, and the member must hold every listed transaction
    /// and a certificate for every release.
    #[cfg(test)]
    pub(crate) fn judge_list(
        &self,
        epoch: EpochId,
        list: &SealPoolSpendList,
        frozen: &PqPoolFastState,
    ) -> ListVerdict {
        xcr_state_transition::pool_spends::judge_pool_spend_list(
            self.vote_state.votes_epoch,
            &self.vote_state.my_votes,
            epoch,
            list,
            frozen,
            |id| self.held.get(id).map(|(spend, _)| spend),
            |id| self.certs.get(id),
        )
    }

    /// The listed transactions this node does not hold.
    pub(crate) fn missing(&self, list: &SealPoolSpendList) -> Vec<Hash32> {
        list.spends
            .iter()
            .chain(&list.releases)
            .filter(|id| !self.held.contains_key(*id))
            .copied()
            .collect()
    }

    /// After a seal: forgets the spends it applied or that can no longer apply, except frozen
    /// ones still waiting for a certificate, and the seal's lists.
    pub(crate) fn after_seal(&mut self, ledger: &PersistentLedger, sealed: EpochId) {
        let fast = &ledger.pq_pool_fast;
        let mut settled = Vec::new();
        self.held.retain(|id, (spend, seen)| {
            let done = ledger.spent_nullifiers.contains(id)
                || spend
                    .nullifiers
                    .iter()
                    .any(|nf| ledger.spent_nullifiers.contains(nf));
            let waits_for_certificate = spend.nullifiers.iter().any(|nf| {
                fast.frozen_candidates(nf)
                    .is_some_and(|(_, candidates)| candidates.contains(id))
            });
            if ledger.spent_nullifiers.contains(id) {
                settled.push((
                    *id,
                    spend.tx.outputs.iter().map(note_bytes).collect::<Vec<_>>(),
                ));
            }
            !done && (waits_for_certificate || seen.0 + 1 >= sealed.0)
        });
        for (id, outputs) in settled {
            if self.settled_outputs.insert(id, outputs).is_none() {
                self.settled_order.push_back(id);
            }
            while self.settled_order.len() > MAX_KEPT_OUTPUTS {
                if let Some(old) = self.settled_order.pop_front() {
                    self.settled_outputs.remove(&old);
                }
            }
        }
        let held = &self.held;
        self.certs.retain(|id, _| held.contains_key(id));
        self.lists.clear();
        self.list_order.clear();
        self.cached_signed_votes.clear();
        self.cached_vote_order.clear();
    }
}

/// Applies the pool spends a seal for `epoch` lists, before its contract operations, through
/// `xcr-protocol`'s sole §3.4 pool-spend WAL driver
/// [`xcr_state_transition::tx_driver::apply_sealed_pool_spends_into_wal`] (`BI-H07`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_seal_pool_spends(
    chain: &ChainDomain,
    epoch: EpochId,
    list: &SealPoolSpendList,
    lookup: &dyn Fn(&Hash32) -> Option<PoolSpend>,
    ledger: &mut PersistentLedger,
    _stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    _data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
) -> io::Result<PoolSpendOutcomes> {
    // [DA-C3 F-01D]: Promote every cold-evicted withdrawal destination (and legacy sweep target)
    // referenced by `list` BEFORE invoking `apply_sealed_pool_spends_into_wal` so withdrawals into
    // cold-evicted accounts credit their existing balance cleanly instead of failing or diverging.
    if ledger.has_cold_evicted_accounts() {
        for id in list.spends.iter().chain(&list.releases) {
            if let Some(spend) = lookup(id) {
                if let Some(w) = &spend.tx.withdrawal {
                    let _ = ledger.promote_cold_account_if_needed(&w.to)?;
                }
                if let Some(ls) = &spend.tx.legacy_sweep {
                    let _ = ledger.promote_cold_account_if_needed(&ls.account)?;
                }
            }
        }
    }
    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        let res = ledger.with_engine_and_sink(|engine, sink| {
            xcr_state_transition::tx_driver::apply_sealed_pool_spends_into_wal(
                engine, sink, chain, epoch, list, lookup, rules, false,
            )
        });
        let applied = match res {
            Ok(committed) => committed,
            Err(xcr_state_transition::tx_driver::SealedPoolSpendApplyError::CorruptFrontier(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupted pq_pool_frontier in ledger",
                ));
            }
            Err(xcr_state_transition::tx_driver::SealedPoolSpendApplyError::Wal(err)) => {
                return Err(ledger.map_wal_engine_error_with_hint(err, None));
            }
        };
        for split in applied.fees {
            crate::add_unsettled_fee(unsettled_fee_bits, &split);
        }
        Ok(applied.outcomes)
    })
}

/// After a seal, records the note-tree root as the newest anchor and drops the oldest beyond
/// [`POOL_ANCHOR_WINDOW`].
#[cfg(test)]
pub(crate) fn record_seal_anchor(ledger: &mut PersistentLedger) -> io::Result<()> {
    let rec = xcr_state_transition::pool_spends::record_seal_anchor(ledger).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted pq_pool_frontier in ledger",
        )
    })?;
    ledger.append_nosync(rec)?;
    Ok(())
}
