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

//! Live three-round pipelined BFT DAG ordering for shared contract state (`CLAIM-CONS-01`).
//!
//! Design invariants:
//! 1. **Zero overhead when idle**: When an epoch has no pending eligible contract operations and
//!    no peer has started a DAG round for the epoch, no vertices are authored, no signatures are
//!    computed, no P2P messages are gossiped, and `dag_votes.bin` is not touched.
//! 2. **Durable anti-equivocation (`dag_votes.bin`)**: Before signing any [`DagVertex`] for
//!    `(epoch, round)` or any [`DagOrderVote`] for `(epoch, wave)`, [`DagSafetyState`] is persisted
//!    durably via `xcr_durable_fs::replace_file_durably`. Corrupt existing files fail closed.
//! 3. **Sub-second quorum certification**: Once an eligible contract op arrives, committee members
//!    pipeline rounds `0 -> 1 -> 2` (and subsequent waves `3w -> 3w+1 -> 3w+2` while uncertified
//!    ops remain), linearize committed anchors via [`BftDagEngine::linearize_committed_wave`],
//!    exchange [`DagOrderVote`]s, assemble `>= 2f+1` [`DagOrderCertificate`]s, and gossip
//!    [`P2pMessage::BftDagOrderCommit`].
//! 4. **XCR-02 safety & strict seal binding**: Certified DAG waves fix the canonical execution
//!    prefix (`SealDagOrderRef` in `SealReserves::dag_batches`) while actual execution remains
//!    atomic inside `apply_seal` under `OpenSeal`, `PaymentGuards`, and `restrict_debited_accounts`.
//!    Honest validators reject any `SealProposal` that omits, alters, or reorders a certified wave.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use xcr_consensus::{
    BftDagEngine, CommittedDagWave, DagOrderCertificate, DagOrderVote, DagSafetyState, DagVertex,
    MAX_DAG_VERTEX_PARENTS, QuorumCommittee, compute_batch_digest, dag_order_vote_message,
};
use xcr_epoch_kernel::seal::Verdict;
use xcr_p2p::p2p::{MAX_SEAL_OPS, SealDagOrderRef};

use super::*;

/// Durable validator anti-equivocation file beside `seal_votes.bin` (`CLAIM-CONS-01`).
pub(super) const DAG_VOTES_FILE: &str = "dag_votes.bin";
/// Maximum number of pipelined BFT DAG waves permitted in one epoch (24 rounds = 8 waves).
pub(super) const MAX_DAG_WAVES_PER_EPOCH: u64 = 8;
/// Maximum BFT DAG round authored in one epoch (`3 * MAX_DAG_WAVES_PER_EPOCH`).
pub(super) const MAX_DAG_ROUNDS_PER_EPOCH: u64 = MAX_DAG_WAVES_PER_EPOCH * 3;
/// Maximum out-of-order verified vertices buffered while awaiting missing parent vertices.
const MAX_ORPHAN_VERTICES: usize = 256;
/// Maximum seen vertex IDs tracked per epoch for gossip deduplication.
const MAX_SEEN_VERTICES: usize = 4_096;
/// Maximum distinct `(wave, anchor_id, batch_digest)` vote buckets tracked per epoch.
const MAX_VOTE_BUCKETS: usize = 64;
/// Recent sealed epochs whose certified DAG wave commits are retained for catch-up requests.
const RETAINED_SEAL_DAG_EPOCHS: usize = 8;
/// Shortest interval between `RequestBftDagBatch` retries for the same `(epoch, wave, digest)`.
const DAG_BATCH_REQUEST_COOLDOWN: Duration = Duration::from_millis(200);
/// Periodic vertex/vote re-gossip interval while an uncertified BFT DAG wave is in progress.
const DAG_REGOSSIP_INTERVAL: Duration = Duration::from_millis(200);
/// Grace period after round `3w + 2` reaches `>= 2f + 1` vertices before starting wave `w + 1`
/// when wave `w` has not yet linearized (gives at least two re-gossip cycles before assuming
/// wave `w`'s leader is offline).
const WAVE_ADVANCE_GRACE: Duration = Duration::from_millis(500);
/// Maximum relay fanout per hop on partial/wide meshes.
const DAG_RELAY_FANOUT: usize = 3;

/// Persists `state` durably to `<data_dir>/dag_votes.bin` BEFORE signing any vertex or vote.
pub(super) fn save_dag_safety_state(data_dir: &Path, state: &DagSafetyState) -> io::Result<()> {
    xcr_durable_fs::replace_file_durably(&data_dir.join(DAG_VOTES_FILE), &state.encode())
}

/// Loads persisted [`DagSafetyState`] from `<data_dir>/dag_votes.bin`.
///
/// Fails closed (`Err`) on any corrupt or unreadable existing file so a restarted validator can
/// never forget prior authored rounds or wave order votes and equivocate; only
/// `ErrorKind::NotFound` is treated as fresh state.
pub(super) fn load_dag_safety_state(data_dir: &Path) -> io::Result<Option<DagSafetyState>> {
    let bytes = match fs::read(data_dir.join(DAG_VOTES_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    DagSafetyState::decode(&bytes).map(Some).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupt {DAG_VOTES_FILE} validator safety file"),
        )
    })
}

/// Computes the canonical [`SealDagOrderRef`] committing to all non-empty certified waves in
/// ascending `wave` order (`CLAIM-CONS-01`). Returns `None` when no non-empty certified waves exist.
pub(super) fn compute_dag_order_ref(
    epoch: EpochId,
    certified_waves: &BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)>,
) -> Option<SealDagOrderRef> {
    let mut wave_count = 0u32;
    let mut unique_ops = BTreeSet::new();
    let mut payload = Vec::new();
    for (&wave, (cert, ordered_ops)) in certified_waves {
        if ordered_ops.is_empty() {
            continue;
        }
        wave_count = wave_count.saturating_add(1);
        for &op_id in ordered_ops {
            if unique_ops.len() < MAX_SEAL_OPS {
                unique_ops.insert(op_id);
            }
        }
        payload.extend_from_slice(&wave.to_le_bytes());
        payload.extend_from_slice(cert.anchor_id.as_bytes());
        payload.extend_from_slice(cert.batch_digest.as_bytes());
    }
    if wave_count == 0 {
        return None;
    }
    let op_count = unique_ops.len() as u32;
    let digest = domain_hash(
        "XCR.SEAL.BFTDAG.ORDER.V1",
        &[
            &epoch.0.to_le_bytes(),
            &wave_count.to_le_bytes(),
            &op_count.to_le_bytes(),
            &payload,
        ],
    );
    Some(SealDagOrderRef {
        digest,
        wave_count,
        op_count,
    })
}

/// Flattens certified wave operations in strict `(wave asc, position asc)` order, deduplicated and
/// capped at [`MAX_SEAL_OPS`].
pub(super) fn flatten_certified_ops(
    certified_waves: &BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)>,
) -> Vec<Hash32> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (_, ordered_ops) in certified_waves.values() {
        for &op_id in ordered_ops {
            if out.len() >= MAX_SEAL_OPS {
                return out;
            }
            if seen.insert(op_id) {
                out.push(op_id);
            }
        }
    }
    out
}

/// Validates that `proposed_ops` respects `certified_ops` (`CLAIM-CONS-01`):
/// 1. No uncertified op appears before any certified op (prefix property).
/// 2. All certified ops present in `proposed_ops` appear in their exact certified relative order
///    (anti-reordering property).
/// 3. No op in `runnable_certified_ops` is omitted unless `proposed_ops.len() >= MAX_SEAL_OPS`
///    (anti-omission property).
pub(super) fn verify_certified_op_order(
    proposed_ops: &[Hash32],
    certified_ops: &[Hash32],
    runnable_certified_ops: &BTreeSet<Hash32>,
) -> bool {
    if certified_ops.is_empty() {
        return true;
    }
    let cert_pos: BTreeMap<Hash32, usize> = certified_ops
        .iter()
        .enumerate()
        .map(|(idx, &id)| (id, idx))
        .collect();

    let mut seen_uncertified = false;
    let mut last_cert_idx: Option<usize> = None;
    let mut present_certified = BTreeSet::new();

    for &op_id in proposed_ops {
        match cert_pos.get(&op_id) {
            Some(&idx) => {
                if seen_uncertified {
                    return false;
                }
                if last_cert_idx.is_some_and(|prev| idx <= prev) {
                    return false;
                }
                last_cert_idx = Some(idx);
                present_certified.insert(op_id);
            }
            None => {
                seen_uncertified = true;
            }
        }
    }

    if proposed_ops.len() < MAX_SEAL_OPS {
        for op_id in runnable_certified_ops {
            if !present_certified.contains(op_id) {
                return false;
            }
        }
    }
    true
}

/// One quorum-certified BFT DAG wave commit together with its linearized op IDs.
type CertifiedDagBatch = (DagOrderCertificate, Vec<Hash32>);

/// Coordinator for one node's live BFT DAG ordering engine, durable safety file, and certified
/// waves (`CLAIM-CONS-01`).
pub(super) struct BftDagCoordinator {
    data_dir: PathBuf,
    epoch: EpochId,
    engine: Option<BftDagEngine>,
    safety: DagSafetyState,
    /// Authenticated vertices for `epoch` whose parent vertices have not all arrived yet.
    orphan_vertices: BTreeMap<Hash32, DagVertex>,
    /// Linearized committed waves awaiting quorum `DagOrderVote`s: `(wave, anchor_id, batch_digest) -> ordered_ops`.
    linearized_waves: BTreeMap<(u64, Hash32, Hash32), Vec<Hash32>>,
    /// Collected verified order votes per `(wave, anchor_id, batch_digest)`.
    pending_order_votes: BTreeMap<(u64, Hash32, Hash32), BTreeMap<Address, Vec<u8>>>,
    /// Certified waves for `epoch`: `wave -> (DagOrderCertificate, ordered_ops)`.
    pub(super) certified_waves: BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)>,
    /// Fast membership set of op IDs already ordered in `certified_waves`.
    certified_op_set: BTreeSet<Hash32>,
    /// Freezes new vertex/vote authoring once seal voting opens for `epoch`.
    pub(super) seal_voting_started: bool,
    /// Seen vertex IDs in `epoch` for gossip deduplication.
    seen_vertices: BTreeSet<Hash32>,
    /// Highest vertex round observed in `epoch` (if any vertex has been admitted).
    max_round_seen: Option<u64>,
    /// Highest round this node has authored in `epoch`.
    last_authored_round: Option<u64>,
    /// Vertices authored by this node in `epoch` (kept for periodic re-gossip under packet loss).
    own_vertices: Vec<DagVertex>,
    /// Votes signed by this node in `epoch` (kept for periodic re-gossip under packet loss).
    own_votes: Vec<DagOrderVote>,
    last_regossip: Instant,
    /// First instant round `3w + 2` reached `>= 2f + 1` weight for each wave `w`.
    wave_r2_quorum_since: BTreeMap<u64, Instant>,
    /// Rotating peer cursor for bounded-fanout partial-mesh DAG relays.
    relay_cursor: usize,
    /// Recent sealed epochs' certified waves indexed by `(epoch, seal_dag_digest)`.
    seal_dag_batches: BTreeMap<(EpochId, Hash32), Vec<CertifiedDagBatch>>,
    seal_dag_order: VecDeque<(EpochId, Hash32)>,
    /// Cooldown for `RequestBftDagBatch` per `(epoch, wave, digest)`.
    last_requested: BTreeMap<(EpochId, u64, Hash32), Instant>,
}

impl BftDagCoordinator {
    /// Opens the coordinator for `active_epoch`, restoring `dag_votes.bin` if it matches
    /// `active_epoch` (and failing closed if `dag_votes.bin` is corrupt).
    pub(super) fn load(data_dir: &Path, active_epoch: EpochId) -> io::Result<Self> {
        let safety = match load_dag_safety_state(data_dir)? {
            Some(saved) if saved.epoch == active_epoch => saved,
            _ => DagSafetyState::new(active_epoch),
        };
        let last_authored_round = safety
            .authored_rounds
            .keys()
            .next_back()
            .map(|&r| u64::from(r));
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            epoch: active_epoch,
            engine: None,
            safety,
            orphan_vertices: BTreeMap::new(),
            linearized_waves: BTreeMap::new(),
            pending_order_votes: BTreeMap::new(),
            certified_waves: BTreeMap::new(),
            certified_op_set: BTreeSet::new(),
            seal_voting_started: false,
            seen_vertices: BTreeSet::new(),
            max_round_seen: None,
            last_authored_round,
            own_vertices: Vec::new(),
            own_votes: Vec::new(),
            last_regossip: Instant::now(),
            wave_r2_quorum_since: BTreeMap::new(),
            relay_cursor: 0,
            seal_dag_batches: BTreeMap::new(),
            seal_dag_order: VecDeque::new(),
            last_requested: BTreeMap::new(),
        })
    }

    /// Resets epoch-scoped DAG state when advancing to `new_epoch`.
    pub(super) fn reset_for_epoch(&mut self, new_epoch: EpochId) {
        if self.epoch == new_epoch {
            return;
        }
        // Preserve recent certified waves under their canonical digest for catching-up peers.
        if let Some(dag_ref) = compute_dag_order_ref(self.epoch, &self.certified_waves) {
            let commits: Vec<(DagOrderCertificate, Vec<Hash32>)> = self
                .certified_waves
                .values()
                .filter(|(_, ops)| !ops.is_empty())
                .cloned()
                .collect();
            self.remember_seal_batches(self.epoch, dag_ref.digest, commits);
        }
        self.epoch = new_epoch;
        self.engine = None;
        if self.safety.epoch != new_epoch {
            self.safety = DagSafetyState::new(new_epoch);
        }
        self.orphan_vertices.clear();
        self.linearized_waves.clear();
        self.pending_order_votes.clear();
        self.certified_waves.clear();
        self.certified_op_set.clear();
        self.seal_voting_started = false;
        self.seen_vertices.clear();
        self.max_round_seen = None;
        self.last_authored_round = None;
        self.own_vertices.clear();
        self.own_votes.clear();
        self.wave_r2_quorum_since.clear();
        self.last_requested.clear();
    }

    /// Freezes new DAG vertex & vote authoring once seal voting opens for `self.epoch`.
    /// Existing certified waves remain readable, and incoming `BftDagOrderCommit`s are still
    /// accepted so lagging validators can catch up to certified waves named by a `SealProposal`.
    pub(super) fn begin_seal(&mut self, epoch: EpochId) {
        if self.epoch == epoch {
            self.seal_voting_started = true;
        }
    }

    pub(super) fn has_active_dag(&self) -> bool {
        self.max_round_seen.is_some()
            || !self.orphan_vertices.is_empty()
            || !self.certified_waves.is_empty()
    }

    pub(super) fn attach_key_bundle(&mut self, bundle: &HybridKeyBundle) {
        if let Some(engine) = &mut self.engine {
            engine.attach_key_bundle(bundle);
        }
    }

    fn ensure_engine(
        &mut self,
        chain: ChainDomain,
        committee: &QuorumCommittee,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> &mut BftDagEngine {
        let needs_new = self
            .engine
            .as_ref()
            .is_none_or(|e| e.committee().epoch != committee.epoch);
        if needs_new {
            let mut comm = committee.clone();
            for member in comm.members_missing_key_bundles() {
                if let Some(b) = bundles.get(&member) {
                    comm.attach_key_bundle(b);
                }
            }
            self.engine = Some(BftDagEngine::new(comm, chain));
        } else if let Some(e) = &mut self.engine {
            for member in e.committee().members_missing_key_bundles() {
                if let Some(b) = bundles.get(&member) {
                    e.attach_key_bundle(b);
                }
            }
        }
        self.engine.as_mut().expect("engine initialized")
    }

    /// Records a verified `(cert, ordered_ops)` wave commit. Returns `true` if newly added.
    pub(super) fn record_certified_wave(
        &mut self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        cert: DagOrderCertificate,
        ordered_ops: Vec<Hash32>,
    ) -> bool {
        if cert.epoch != self.epoch
            || cert.wave >= MAX_DAG_WAVES_PER_EPOCH
            || ordered_ops.len() > MAX_SEAL_OPS
            || self.certified_waves.contains_key(&cert.wave)
        {
            return false;
        }
        if compute_batch_digest(cert.epoch, cert.wave, cert.anchor_id, &ordered_ops)
            != cert.batch_digest
        {
            return false;
        }
        if !cert.verify(chain, committee) {
            return false;
        }
        for &op_id in &ordered_ops {
            self.certified_op_set.insert(op_id);
        }
        self.certified_waves.insert(cert.wave, (cert, ordered_ops));
        true
    }

    /// Inserts a verified [`DagVertex`] into `engine` (or buffers it in `orphan_vertices` if
    /// parents are missing), then drains any newly unblocked orphans and returns all newly
    /// linearized [`CommittedDagWave`]s plus any waves whose pending `DagOrderVote`s already
    /// reached quorum before the vertex arrived.
    fn ingest_vertex_and_linearize(
        &mut self,
        chain: ChainDomain,
        committee: &QuorumCommittee,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        epoch_seed: Hash32,
        vertex: DagVertex,
    ) -> (bool, Vec<CommittedDagWave>, Vec<CertifiedDagBatch>) {
        if vertex.epoch != self.epoch || vertex.round >= MAX_DAG_ROUNDS_PER_EPOCH {
            return (false, Vec::new(), Vec::new());
        }
        if self.seen_vertices.contains(&vertex.id) {
            return (false, Vec::new(), Vec::new());
        }
        let engine = self.ensure_engine(chain, committee, bundles);
        if !vertex.verify(&chain, engine.committee()) {
            return (false, Vec::new(), Vec::new());
        }
        let vid = vertex.id;
        let vround = vertex.round;
        let missing_parent =
            vround > 0 && vertex.parents.iter().any(|p| engine.vertex(p).is_none());
        if missing_parent {
            if self.orphan_vertices.len() < MAX_ORPHAN_VERTICES {
                self.orphan_vertices.insert(vid, vertex);
            }
            return (false, Vec::new(), Vec::new());
        }
        if !engine.insert_vertex(vertex) {
            return (false, Vec::new(), Vec::new());
        }
        if self.seen_vertices.len() < MAX_SEEN_VERTICES {
            self.seen_vertices.insert(vid);
        }
        self.max_round_seen = Some(self.max_round_seen.map_or(vround, |m| m.max(vround)));

        // Drain any buffered orphans whose parents are now present.
        loop {
            let ready: Vec<Hash32> = self
                .orphan_vertices
                .iter()
                .filter(|(_, ov)| {
                    let Some(eng) = self.engine.as_ref() else {
                        return false;
                    };
                    ov.parents.iter().all(|p| eng.vertex(p).is_some())
                })
                .map(|(&id, _)| id)
                .collect();
            if ready.is_empty() {
                break;
            }
            let mut progressed = false;
            for oid in ready {
                if let Some(ov) = self.orphan_vertices.remove(&oid) {
                    let oround = ov.round;
                    if let Some(eng) = self.engine.as_mut()
                        && eng.insert_vertex(ov)
                    {
                        if self.seen_vertices.len() < MAX_SEEN_VERTICES {
                            self.seen_vertices.insert(oid);
                        }
                        self.max_round_seen =
                            Some(self.max_round_seen.map_or(oround, |m| m.max(oround)));
                        progressed = true;
                    }
                }
            }
            if !progressed {
                break;
            }
        }

        // Linearize any newly 3-round-committed waves in ascending wave order.
        let mut newly_committed = Vec::new();
        let mut newly_certified = Vec::new();
        if let Some(max_r) = self.max_round_seen
            && max_r >= 2
        {
            let max_wave = ((max_r - 2) / 3).min(MAX_DAG_WAVES_PER_EPOCH - 1);
            let mut newly_linearized_keys = Vec::new();
            if let Some(eng) = self.engine.as_mut() {
                for wave in 0..=max_wave {
                    if eng.is_wave_committed(wave) {
                        continue;
                    }
                    if let Some(committed) =
                        eng.linearize_committed_wave(epoch_seed, wave, MAX_SEAL_OPS)
                    {
                        let key = (committed.wave, committed.anchor_id, committed.batch_digest);
                        self.linearized_waves
                            .insert(key, committed.ordered_ops.clone());
                        newly_linearized_keys.push(key);
                        newly_committed.push(committed);
                    }
                }
            }
            if let Some(eng_comm) = self.engine.as_ref().map(|e| e.committee().clone()) {
                for key in newly_linearized_keys {
                    if let Some(batch) = self.try_assemble_certified_wave(&chain, &eng_comm, key) {
                        newly_certified.push(batch);
                    }
                }
            }
        }

        (true, newly_committed, newly_certified)
    }

    /// Computes the next `(round, parents)` this validator may author right now, if any.
    fn next_authorable_round(
        &mut self,
        local_address: Address,
        has_uncertified_ops: bool,
        now: Instant,
    ) -> Option<(u64, Vec<Hash32>)> {
        if self.seal_voting_started {
            return None;
        }
        let next_r = match self.last_authored_round {
            None => 0,
            Some(r) => r.saturating_add(1),
        };
        if next_r >= MAX_DAG_ROUNDS_PER_EPOCH {
            return None;
        }
        let next_wave = next_r / 3;
        if self.certified_waves.contains_key(&next_wave) {
            return None;
        }
        if next_r == 0 {
            return (has_uncertified_ops || self.max_round_seen.is_some())
                .then_some((0, Vec::new()));
        }

        let engine = self.engine.as_ref()?;
        let prev_round = next_r - 1;
        let prev_ids = engine.round_vertices(prev_round);
        if prev_ids.is_empty() {
            return None;
        }
        let committee = engine.committee();
        let mut authors = BTreeSet::new();
        let mut weight: u128 = 0;
        let mut parents = Vec::new();
        for &pid in prev_ids {
            if let Some(pv) = engine.vertex(&pid)
                && let Some(m) = committee.get_member(&pv.author)
                && authors.insert(pv.author)
            {
                weight += u128::from(m.weight);
                if parents.len() < MAX_DAG_VERTEX_PARENTS {
                    parents.push(pid);
                }
            }
        }
        let _ = local_address;
        if weight < u128::from(committee.quorum_threshold()) {
            return None;
        }

        if next_r % 3 == 0 {
            // Starting a new wave `next_wave` after `prev_wave = next_wave - 1`:
            let prev_wave = next_wave - 1;
            let peers_entered_next_wave = self.max_round_seen.is_some_and(|m| m >= next_r);
            if !has_uncertified_ops {
                if !peers_entered_next_wave {
                    return None;
                }
            } else if !self.certified_waves.contains_key(&prev_wave) && !peers_entered_next_wave {
                // If `prev_wave` already linearized locally, its leader is online and we are only
                // waiting for `>= 2f+1` order votes — do not spin a redundant next wave!
                let prev_linearized = self.linearized_waves.keys().any(|&(w, ..)| w == prev_wave);
                if prev_linearized {
                    return None;
                }
                // Otherwise wait briefly for missing vertices of `prev_wave`; if `prev_wave`'s
                // leader is truly offline, advance to `next_wave` after `WAVE_ADVANCE_GRACE`.
                let since = *self.wave_r2_quorum_since.entry(prev_wave).or_insert(now);
                if now.saturating_duration_since(since) < WAVE_ADVANCE_GRACE {
                    return None;
                }
            }
        } else if !has_uncertified_ops {
            let max_seen = self.max_round_seen?;
            let target_wave = max_seen / 3;
            let wave_end_round = target_wave.saturating_mul(3).saturating_add(2);
            if next_r > wave_end_round || self.certified_waves.contains_key(&target_wave) {
                return None;
            }
        }

        Some((next_r, parents))
    }

    /// Authors, durably persists in `dag_votes.bin`, signs, and admits one [`DagVertex`] for
    /// `(round, parents, shared_tx_ids)`. Returns `None` if safety refuses equivocation or disk
    /// persistence fails.
    #[allow(clippy::too_many_arguments)]
    fn author_vertex(
        &mut self,
        chain: ChainDomain,
        committee: &QuorumCommittee,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        epoch_seed: Hash32,
        round: u64,
        parents: Vec<Hash32>,
        shared_tx_ids: Vec<Hash32>,
        keypair: &mut Keypair,
    ) -> Option<(DagVertex, Vec<CommittedDagWave>, Vec<CertifiedDagBatch>)> {
        let round_u32 = u32::try_from(round).ok()?;
        let author = keypair.address();
        let id =
            DagVertex::compute_id(&chain, self.epoch, round, &author, &parents, &shared_tx_ids)?;
        if !self.safety.record_authored_round(round_u32, id) {
            return None;
        }
        if let Err(e) = save_dag_safety_state(&self.data_dir, &self.safety) {
            eprintln!(
                "[bft-dag] refusing to author vertex at epoch {} round {}: could not save {DAG_VOTES_FILE} ({e})",
                self.epoch.0, round
            );
            return None;
        }
        let vertex = DagVertex::sign(chain, self.epoch, round, keypair, parents, shared_tx_ids)?;
        self.last_authored_round = Some(round);
        self.own_vertices.push(vertex.clone());
        let (_added, committed, certified) =
            self.ingest_vertex_and_linearize(chain, committee, bundles, epoch_seed, vertex.clone());
        Some((vertex, committed, certified))
    }

    /// Durably persists in `dag_votes.bin` and signs a [`DagOrderVote`] for `wave`, then records
    /// it locally and returns `(vote, maybe_cert)`.
    fn sign_order_vote(
        &mut self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        wave: &CommittedDagWave,
        keypair: &mut Keypair,
    ) -> Option<(DagOrderVote, Option<CertifiedDagBatch>)> {
        if self.seal_voting_started
            || wave.epoch != self.epoch
            || self.certified_waves.contains_key(&wave.wave)
        {
            return None;
        }
        if !self
            .safety
            .record_order_vote(wave.wave, wave.anchor_id, wave.batch_digest)
        {
            return None;
        }
        if let Err(e) = save_dag_safety_state(&self.data_dir, &self.safety) {
            eprintln!(
                "[bft-dag] refusing to sign order vote at epoch {} wave {}: could not save {DAG_VOTES_FILE} ({e})",
                self.epoch.0, wave.wave
            );
            return None;
        }
        let msg = dag_order_vote_message(
            chain,
            wave.epoch,
            wave.wave,
            wave.anchor_id,
            wave.batch_digest,
        );
        let signature = keypair.sign(msg.as_bytes()).to_bytes();
        let vote = DagOrderVote {
            epoch: wave.epoch,
            wave: wave.wave,
            anchor_id: wave.anchor_id,
            batch_digest: wave.batch_digest,
            validator: keypair.address(),
            signature,
        };
        self.own_votes.push(vote.clone());
        let maybe_cert = self
            .ingest_order_vote(chain, committee, vote.clone())
            .and_then(|(_, c)| c);
        Some((vote, maybe_cert))
    }

    /// Attempts to assemble and record a verified [`DagOrderCertificate`] for `key` if both
    /// `>= quorum_threshold` votes and the linearized `ordered_ops` are present.
    fn try_assemble_certified_wave(
        &mut self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        key: (u64, Hash32, Hash32),
    ) -> Option<CertifiedDagBatch> {
        let (wave, anchor_id, batch_digest) = key;
        if self.certified_waves.contains_key(&wave) {
            return None;
        }
        let ordered_ops = self.linearized_waves.get(&key)?.clone();
        let bucket = self.pending_order_votes.get(&key)?;
        let total_weight: u128 = bucket
            .keys()
            .filter_map(|addr| committee.get_member(addr).map(|m| u128::from(m.weight)))
            .sum();
        if total_weight < u128::from(committee.quorum_threshold()) {
            return None;
        }
        let cert = DagOrderCertificate {
            epoch: self.epoch,
            wave,
            anchor_id,
            batch_digest,
            votes: bucket.iter().map(|(a, s)| (*a, s.clone())).collect(),
        };
        if !self.record_certified_wave(chain, committee, cert.clone(), ordered_ops.clone()) {
            return None;
        }
        Some((cert, ordered_ops))
    }

    /// Verifies and records a [`DagOrderVote`]. Returns `Some((newly_added, maybe_completed_cert))`
    /// when valid.
    fn ingest_order_vote(
        &mut self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        vote: DagOrderVote,
    ) -> Option<(bool, Option<CertifiedDagBatch>)> {
        if vote.epoch != self.epoch || vote.wave >= MAX_DAG_WAVES_PER_EPOCH {
            return None;
        }
        vote.verify(chain, committee)?;
        let key = (vote.wave, vote.anchor_id, vote.batch_digest);
        if self.certified_waves.contains_key(&vote.wave) {
            return Some((false, None));
        }
        if !self.pending_order_votes.contains_key(&key)
            && self.pending_order_votes.len() >= MAX_VOTE_BUCKETS
        {
            return None;
        }
        let bucket = self.pending_order_votes.entry(key).or_default();
        let newly_added = !bucket.contains_key(&vote.validator);
        if !newly_added {
            return Some((false, None));
        }
        bucket.insert(vote.validator, vote.signature);
        let maybe_cert = self.try_assemble_certified_wave(chain, committee, key);
        Some((true, maybe_cert))
    }

    fn remember_seal_batches(
        &mut self,
        epoch: EpochId,
        digest: Hash32,
        commits: Vec<(DagOrderCertificate, Vec<Hash32>)>,
    ) {
        if commits.is_empty() {
            return;
        }
        let key = (epoch, digest);
        if self.seal_dag_batches.insert(key, commits).is_none() {
            self.seal_dag_order.push_back(key);
            while self.seal_dag_order.len() > RETAINED_SEAL_DAG_EPOCHS * 4 {
                if let Some(old) = self.seal_dag_order.pop_front() {
                    self.seal_dag_batches.remove(&old);
                }
            }
        }
    }
}

impl NodeState {
    /// Whether `ProtocolRules::certified_bft_dag_ordering` is active in `self.active_epoch`.
    pub(super) fn bft_dag_active(&self) -> bool {
        self.rules
            .rules_at(self.active_epoch)
            .certified_bft_dag_ordering
    }

    /// Eligible pending contract op IDs not yet certified in `self.bft_dag.certified_waves`.
    fn uncertified_eligible_ops(&self) -> Vec<Hash32> {
        self.contract_ops
            .wanted_in_order()
            .into_iter()
            .filter(|id| !self.bft_dag.certified_op_set.contains(id))
            .take(MAX_SEAL_OPS)
            .collect()
    }

    /// Advances the local BFT DAG rounds and signs any newly committed waves when eligible
    /// contract operations are pending (zero-overhead no-op when idle!).
    pub(super) fn drive_bft_dag(&mut self) {
        if self.standby_locked
            || self.awaiting_initial_sync
            || self.wan_sync.peer.is_some()
            || !self.bft_dag_active()
            || self.bft_dag.seal_voting_started
        {
            return;
        }
        let Some(committee) = self
            .committee
            .as_ref()
            .filter(|c| c.epoch == self.active_epoch && c.get_member(&self.local_address).is_some())
            .cloned()
        else {
            return;
        };
        let uncertified = self.uncertified_eligible_ops();
        if uncertified.is_empty() && !self.bft_dag.has_active_dag() {
            return;
        }

        let bundles = self.known_receiver_bundles();
        let chain = self.chain;
        let epoch_seed = self.active_epoch_seed;
        self.bft_dag.ensure_engine(chain, &committee, &bundles);

        // Advance as many consecutive rounds as parents already support (sub-second 3-round commit).
        let now = Instant::now();
        let mut new_vertices = Vec::new();
        let mut new_waves = Vec::new();
        let mut new_certs = Vec::new();
        for _ in 0..4 {
            let uncertified_now = self.uncertified_eligible_ops();
            let Some((round, parents)) = self.bft_dag.next_authorable_round(
                self.local_address,
                !uncertified_now.is_empty(),
                now,
            ) else {
                break;
            };
            let shared_tx_ids = uncertified_now;
            let Some((vertex, committed, certified)) = self.bft_dag.author_vertex(
                chain,
                &committee,
                &bundles,
                epoch_seed,
                round,
                parents,
                shared_tx_ids,
                self.identity.validator_keypair_mut(),
            ) else {
                break;
            };
            new_vertices.push(vertex);
            new_waves.extend(committed);
            new_certs.extend(certified);
        }

        for vertex in new_vertices {
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                None,
                &P2pMessage::BftDagVertex { vertex },
            );
        }
        self.handle_assembled_dag_certs(&committee, new_certs);
        self.process_newly_committed_dag_waves(&committee, new_waves);

        // Under jitter/packet loss, periodically re-gossip the LOWEST uncertified wave's
        // vertices (at most 3) and vote (at most 1), staying strictly under
        // `MAX_PENDING_PER_PEER = 8` per peer while repairing any missing Round-0/1/2 parent.
        if self.bft_dag.has_active_dag()
            && now.saturating_duration_since(self.bft_dag.last_regossip) >= DAG_REGOSSIP_INTERVAL
        {
            self.bft_dag.last_regossip = now;
            let repair_wave = self
                .bft_dag
                .own_vertices
                .iter()
                .map(|v| v.round / 3)
                .filter(|w| !self.bft_dag.certified_waves.contains_key(w))
                .min();
            let vertices: Vec<DagVertex> = match repair_wave {
                Some(target_w) => self
                    .bft_dag
                    .own_vertices
                    .iter()
                    .filter(|v| v.round / 3 == target_w)
                    .cloned()
                    .collect(),
                None => Vec::new(),
            };
            let votes: Vec<DagOrderVote> = match repair_wave {
                Some(target_w) => self
                    .bft_dag
                    .own_votes
                    .iter()
                    .filter(|v| v.wave == target_w)
                    .take(1)
                    .cloned()
                    .collect(),
                None => self
                    .bft_dag
                    .own_votes
                    .iter()
                    .filter(|v| !self.bft_dag.certified_waves.contains_key(&v.wave))
                    .take(1)
                    .cloned()
                    .collect(),
            };
            for vertex in vertices {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::BftDagVertex { vertex },
                );
            }
            for vote in votes {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::BftDagOrderVote { vote },
                );
            }
        }
    }

    /// Whether this node has established sessions directly covering every other member of
    /// `committee` (full committee mesh, so origin broadcasts already reach every validator).
    fn has_full_committee_mesh(&self, committee: &QuorumCommittee) -> bool {
        let needed = committee
            .members()
            .iter()
            .filter(|m| m.address != self.local_address)
            .count();
        if needed == 0 {
            return true;
        }
        let connected = committee
            .members()
            .iter()
            .filter(|m| {
                m.address != self.local_address
                    && self
                        .sessions
                        .values()
                        .any(|p| p.hello.is_some() && p.address == m.address)
            })
            .count();
        connected >= needed
    }

    /// Selects bounded-fanout relay targets for an incoming BFT DAG message.
    /// In a full committee mesh where `src` is the message's direct originator, skips redundant
    /// `O(N^3)` re-broadcasting; on partial/multi-hop meshes forwards to at most `max_fanout`
    /// peers via a rotating cursor.
    fn dag_relay_targets(
        &mut self,
        committee: &QuorumCommittee,
        src: SocketAddr,
        origin_author: Option<Address>,
        max_fanout: usize,
    ) -> Vec<SocketAddr> {
        let src_addr = self.sessions.get(&src).map(|p| p.address);
        if self.has_full_committee_mesh(committee)
            && (origin_author.is_none() || src_addr == origin_author)
        {
            return Vec::new();
        }
        let mut peers: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|&(&sock, p)| {
                sock != src && p.hello.is_some() && Some(p.address) != origin_author
            })
            .map(|(&sock, _)| sock)
            .collect();
        if peers.len() <= max_fanout {
            return peers;
        }
        peers.sort_unstable();
        let n = peers.len();
        let start = self.bft_dag.relay_cursor % n;
        self.bft_dag.relay_cursor = start.wrapping_add(max_fanout);
        (0..max_fanout).map(|i| peers[(start + i) % n]).collect()
    }

    /// Handles locally assembled [`DagOrderCertificate`]s: fetches any missing op bodies, and
    /// broadcasts `BftDagOrderCommit` from the wave leader (avoiding `N` simultaneous `~17 KiB`
    /// full-mesh broadcasts while still allowing peers to fetch on demand via `RequestBftDagBatch`
    /// and the seal proposer to broadcast via `prepare_seal_dag_order_ref`).
    fn handle_assembled_dag_certs(
        &mut self,
        committee: &QuorumCommittee,
        certs: Vec<CertifiedDagBatch>,
    ) {
        for (cert, ordered_ops) in certs {
            self.request_missing_ops(&ordered_ops, None);
            let is_wave_leader =
                xcr_consensus::wave_leader(committee, self.active_epoch_seed, cert.wave)
                    == Some(self.local_address);
            if is_wave_leader {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::BftDagOrderCommit { cert, ordered_ops },
                );
            }
        }
    }

    fn process_newly_committed_dag_waves(
        &mut self,
        committee: &QuorumCommittee,
        committed: Vec<CommittedDagWave>,
    ) {
        if committed.is_empty() {
            return;
        }
        let chain = self.chain;
        let mut to_broadcast_votes = Vec::new();
        let mut to_broadcast_commits = Vec::new();
        for wave in committed {
            if let Some((vote, maybe_cert)) = self.bft_dag.sign_order_vote(
                &chain,
                committee,
                &wave,
                self.identity.validator_keypair_mut(),
            ) {
                to_broadcast_votes.push(vote);
                if let Some(commit) = maybe_cert {
                    to_broadcast_commits.push(commit);
                }
            }
        }
        for vote in to_broadcast_votes {
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                None,
                &P2pMessage::BftDagOrderVote { vote },
            );
        }
        self.handle_assembled_dag_certs(committee, to_broadcast_commits);
    }

    /// Handles an incoming [`P2pMessage::BftDagVertex`].
    pub(super) fn on_bft_dag_vertex(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::BftDagVertex { vertex } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked
            || self.wan_sync.peer.is_some()
            || !self.bft_dag_active()
            || vertex.epoch != self.active_epoch
        {
            return Ok(Flow::Continue);
        }
        let Some(committee) = self
            .committee
            .as_ref()
            .filter(|c| c.epoch == self.active_epoch)
            .cloned()
        else {
            return Ok(Flow::Continue);
        };
        let bundles = self.known_receiver_bundles();
        let (admitted, committed, certified) = self.bft_dag.ingest_vertex_and_linearize(
            self.chain,
            &committee,
            &bundles,
            self.active_epoch_seed,
            vertex.clone(),
        );
        if admitted {
            self.request_missing_ops(&vertex.shared_tx_ids, Some(src));
            if !self
                .bft_dag
                .certified_waves
                .contains_key(&(vertex.round / 3))
            {
                let targets =
                    self.dag_relay_targets(&committee, src, Some(vertex.author), DAG_RELAY_FANOUT);
                if !targets.is_empty() {
                    let relay_msg = P2pMessage::BftDagVertex { vertex };
                    for peer in targets {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            peer,
                            &relay_msg,
                        );
                    }
                }
            }
            self.handle_assembled_dag_certs(&committee, certified);
            if committee.get_member(&self.local_address).is_some() {
                self.process_newly_committed_dag_waves(&committee, committed);
                self.drive_bft_dag();
            }
        }
        Ok(Flow::Continue)
    }

    /// Handles an incoming [`P2pMessage::BftDagOrderVote`].
    pub(super) fn on_bft_dag_order_vote(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::BftDagOrderVote { vote } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked
            || self.wan_sync.peer.is_some()
            || !self.bft_dag_active()
            || vote.epoch != self.active_epoch
        {
            return Ok(Flow::Continue);
        }
        let Some(mut committee) = self
            .committee
            .as_ref()
            .filter(|c| c.epoch == self.active_epoch)
            .cloned()
        else {
            return Ok(Flow::Continue);
        };
        for member in committee.members_missing_key_bundles() {
            if let Some(b) = self.validator_bundles.get(&member) {
                committee.attach_key_bundle(b);
            }
        }
        let Some((newly_added, maybe_cert)) =
            self.bft_dag
                .ingest_order_vote(&self.chain, &committee, vote.clone())
        else {
            return Ok(Flow::Continue);
        };
        if newly_added && maybe_cert.is_none() {
            let targets =
                self.dag_relay_targets(&committee, src, Some(vote.validator), DAG_RELAY_FANOUT);
            if !targets.is_empty() {
                let relay_msg = P2pMessage::BftDagOrderVote { vote };
                for peer in targets {
                    let _ =
                        send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &relay_msg);
                }
            }
        }
        if let Some(cert_and_ops) = maybe_cert {
            self.handle_assembled_dag_certs(&committee, vec![cert_and_ops]);
        }
        Ok(Flow::Continue)
    }

    /// Handles an incoming [`P2pMessage::BftDagOrderCommit`].
    /// Accepted even after `seal_voting_started` so lagging validators can fetch and verify
    /// certified waves referenced by a `SealProposal`.
    pub(super) fn on_bft_dag_order_commit(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::BftDagOrderCommit { cert, ordered_ops } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked
            || self.wan_sync.peer.is_some()
            || !self.rules.rules_at(cert.epoch).certified_bft_dag_ordering
            || cert.epoch != self.active_epoch
        {
            return Ok(Flow::Continue);
        }
        let Some(mut committee) = self
            .committee
            .as_ref()
            .filter(|c| c.epoch == cert.epoch)
            .cloned()
        else {
            return Ok(Flow::Continue);
        };
        for member in committee.members_missing_key_bundles() {
            if let Some(b) = self.validator_bundles.get(&member) {
                committee.attach_key_bundle(b);
            }
        }
        if self.bft_dag.record_certified_wave(
            &self.chain,
            &committee,
            cert.clone(),
            ordered_ops.clone(),
        ) {
            self.request_missing_ops(&ordered_ops, Some(src));
            let targets = self.dag_relay_targets(&committee, src, None, 2);
            if !targets.is_empty() {
                let relay_msg = P2pMessage::BftDagOrderCommit { cert, ordered_ops };
                for peer in targets {
                    let _ =
                        send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &relay_msg);
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Handles an incoming [`P2pMessage::RequestBftDagBatch`], answering with matching certified
    /// wave commit(s).
    pub(super) fn on_request_bft_dag_batch(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestBftDagBatch {
            epoch,
            wave,
            batch_digest,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked || !self.rules.rules_at(epoch).certified_bft_dag_ordering {
            return Ok(Flow::Continue);
        }
        let replies: Vec<(DagOrderCertificate, Vec<Hash32>)> =
            if let Some(saved) = self.bft_dag.seal_dag_batches.get(&(epoch, batch_digest)) {
                saved.clone()
            } else if epoch == self.active_epoch {
                if wave == u64::MAX {
                    self.bft_dag
                        .certified_waves
                        .values()
                        .filter(|(_, ops)| !ops.is_empty())
                        .cloned()
                        .collect()
                } else if let Some((cert, ops)) = self.bft_dag.certified_waves.get(&wave)
                    && (batch_digest == Hash32::ZERO || cert.batch_digest == batch_digest)
                {
                    vec![(cert.clone(), ops.clone())]
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
        for (cert, ordered_ops) in replies {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::BftDagOrderCommit { cert, ordered_ops },
            );
        }
        Ok(Flow::Continue)
    }

    /// Broadcasts all non-empty certified waves held for `self.active_epoch`.
    pub(super) fn broadcast_certified_dag_waves(&mut self) {
        let commits: Vec<(DagOrderCertificate, Vec<Hash32>)> = self
            .bft_dag
            .certified_waves
            .values()
            .filter(|(_, ops)| !ops.is_empty())
            .cloned()
            .collect();
        for (cert, ordered_ops) in commits {
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                None,
                &P2pMessage::BftDagOrderCommit { cert, ordered_ops },
            );
        }
    }

    /// Requests missing certified DAG waves for `(epoch, dag_ref)` with cooldown.
    fn request_missing_dag_batches(
        &mut self,
        epoch: EpochId,
        dag_ref: &SealDagOrderRef,
        from: Option<SocketAddr>,
    ) {
        let now = Instant::now();
        let key = (epoch, u64::MAX, dag_ref.digest);
        if self
            .bft_dag
            .last_requested
            .get(&key)
            .is_some_and(|t| now.saturating_duration_since(*t) < DAG_BATCH_REQUEST_COOLDOWN)
        {
            return;
        }
        self.bft_dag.last_requested.insert(key, now);
        let req = P2pMessage::RequestBftDagBatch {
            epoch,
            wave: u64::MAX,
            batch_digest: dag_ref.digest,
        };
        match from {
            Some(peer) => {
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &req);
            }
            None => broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &req),
        }
    }

    /// Computes and remembers the proposer's [`SealDagOrderRef`] for `epoch`, broadcasting
    /// certified wave commits so peers have them when judging the seal.
    pub(super) fn prepare_seal_dag_order_ref(&mut self, epoch: EpochId) -> Option<SealDagOrderRef> {
        if !self.rules.rules_at(epoch).certified_bft_dag_ordering {
            return None;
        }
        let dag_ref = compute_dag_order_ref(epoch, &self.bft_dag.certified_waves)?;
        let commits: Vec<(DagOrderCertificate, Vec<Hash32>)> = self
            .bft_dag
            .certified_waves
            .values()
            .filter(|(_, ops)| !ops.is_empty())
            .cloned()
            .collect();
        self.bft_dag
            .remember_seal_batches(epoch, dag_ref.digest, commits);
        self.broadcast_certified_dag_waves();
        Some(dag_ref)
    }

    /// Judges a proposed seal's `ops` and `reserves.dag_batches` against all certified BFT DAG
    /// waves held by this validator (`CLAIM-CONS-01`).
    ///
    /// Returns `None` if valid, `Some(Verdict::AwaitingOps)` if the proposal names a `SealDagOrderRef`
    /// whose certified waves are still being fetched, or `Some(Verdict::Invalid)` if the proposal
    /// omits, alters, or reorders any certified wave.
    pub(super) fn judge_seal_dag_order(
        &mut self,
        epoch: EpochId,
        proposed_ops: &[Hash32],
        reserves: &SealReserves,
        seal_time_unix: u64,
        from: Option<SocketAddr>,
    ) -> Option<Verdict> {
        if !self.rules.rules_at(epoch).certified_bft_dag_ordering {
            return reserves.dag_batches.is_some().then_some(Verdict::Invalid);
        }

        let local_ref = compute_dag_order_ref(epoch, &self.bft_dag.certified_waves);

        // If the proposal declares certified DAG batches, validate bounds and fetch any waves we
        // do not yet hold before making a final decision.
        if let Some(claimed_ref) = reserves.dag_batches {
            if claimed_ref.wave_count == 0
                || u64::from(claimed_ref.wave_count) > MAX_DAG_WAVES_PER_EPOCH
                || claimed_ref.op_count as usize > MAX_SEAL_OPS
            {
                return Some(Verdict::Invalid);
            }
            if local_ref != Some(claimed_ref) {
                let local_waves = local_ref.map_or(0, |r| r.wave_count);
                if local_waves < claimed_ref.wave_count {
                    self.request_missing_dag_batches(epoch, &claimed_ref, from);
                    return Some(Verdict::AwaitingOps);
                }
                // We hold at least as many certified waves as claimed, yet the digest differs:
                // request any wave the proposer knows that we missed, share our certified waves,
                // and reject the mismatched proposal so the next round converges on the union.
                self.request_missing_dag_batches(epoch, &claimed_ref, from);
                self.broadcast_certified_dag_waves();
                return Some(Verdict::Invalid);
            }
        }

        // Enforce anti-omission, prefix, and exact-order invariants for every certified wave we hold.
        let certified_ops = flatten_certified_ops(&self.bft_dag.certified_waves);
        if certified_ops.is_empty() {
            return None;
        }
        if reserves.dag_batches.is_none() {
            // Proposer omitted our certified wave commitment entirely.
            self.broadcast_certified_dag_waves();
            return Some(Verdict::Invalid);
        }

        // Check which certified ops are genuinely runnable and reservable on this validator's ledger.
        let mut runnable_certified = BTreeSet::new();
        for &op_id in &certified_ops {
            let Some((encoded_len, req)) = self
                .contract_ops
                .body(&op_id)
                .and_then(|enc| decode_contract_op_for_dag(enc).map(|r| (enc.len(), r)))
            else {
                // Ask for missing certified op body before judging.
                self.request_missing_ops(&[op_id], from);
                return Some(Verdict::AwaitingOps);
            };
            if let Ok(contract_ops::OpCheck::WouldRun { spenders }) =
                self.check_contract_op_at(&req, encoded_len, seal_time_unix)
            {
                let blocked = spenders.iter().any(|acc| {
                    self.ledger.accounts.get(acc).is_none_or(|sp| {
                        self.unapplied_payment_vote(*acc, sp.state.nonce).is_some()
                    })
                });
                if !blocked {
                    runnable_certified.insert(op_id);
                }
            }
        }

        if !verify_certified_op_order(proposed_ops, &certified_ops, &runnable_certified) {
            self.broadcast_certified_dag_waves();
            return Some(Verdict::Invalid);
        }
        None
    }
}

fn decode_contract_op_for_dag(encoded: &[u8]) -> Option<NodeRpcRequest> {
    NodeRpcRequest::decode(encoded).filter(is_contract_operation)
}

/// Deterministic release-suite probe for `mesh.bft_dag_ordering`.
pub(super) fn release_probe_line() -> String {
    let op_a = Hash32([0x11; 32]);
    let op_b = Hash32([0x22; 32]);
    let op_c = Hash32([0x33; 32]);
    let cert_ops = vec![op_a, op_b];
    let runnable: BTreeSet<Hash32> = [op_a, op_b].into_iter().collect();
    let good = verify_certified_op_order(&[op_a, op_b, op_c], &cert_ops, &runnable);
    let reordered = verify_certified_op_order(&[op_b, op_a, op_c], &cert_ops, &runnable);
    let omitted = verify_certified_op_order(&[op_a, op_c], &cert_ops, &runnable);
    let pref_violated = verify_certified_op_order(&[op_c, op_a, op_b], &cert_ops, &runnable);
    format!(
        "mesh.bft_dag_ordering good={good} reordered={reordered} omitted={omitted} prefix_bad={pref_violated}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::QuorumMember;

    fn test_committee(
        epoch: EpochId,
        n: usize,
    ) -> (
        Vec<PeerIdentity>,
        QuorumCommittee,
        BTreeMap<Address, HybridKeyBundle>,
    ) {
        let ids: Vec<PeerIdentity> = (0..n)
            .map(|i| PeerIdentity::from_seed([0x30 + i as u8; 32]))
            .collect();
        let members: Vec<QuorumMember> = ids
            .iter()
            .map(|id| QuorumMember {
                address: id.address(),
                public_key: id.validator_public_key(),
                weight: 100,
                wan_rtt_ms: 0,
            })
            .collect();
        let mut comm = QuorumCommittee::new(epoch, members);
        let mut bundles = BTreeMap::new();
        for id in &ids {
            let b = id.validator_key_bundle().clone();
            comm.attach_key_bundle(&b);
            bundles.insert(id.address(), b);
        }
        (ids, comm, bundles)
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xcr_bft_dag_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Proves CLAIM-CONS-01:
    /// 1. Uncertified DAG batches (missing `>= 2f+1` `DagOrderCertificate`) are never accepted.
    /// 2. Equivocating validator vertices in the same `(round, author)` are rejected and recorded.
    /// 3. A `SealProposal` omitting, reordering, or prefix-breaking a certified DAG wave is rejected.
    /// 4. Validator restart preserves `dag_votes.bin`, preventing self-equivocation on both vertices
    ///    and wave order votes.
    #[test]
    fn bft_dag_enforces_quorum_certs_rejects_equivocation_reordering_omission_and_persists_safety()
    {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(2);
        let epoch_seed = Hash32([0x77; 32]);
        let (mut ids, comm, bundles) = test_committee(epoch, 4);
        let dir0 = temp_dir("v0");
        let dir1 = temp_dir("v1");

        let op_a = Hash32([0xa1; 32]);
        let op_b = Hash32([0xb2; 32]);
        let op_c = Hash32([0xc3; 32]);

        let mut coord0 = BftDagCoordinator::load(&dir0, epoch).unwrap();
        let mut coord1 = BftDagCoordinator::load(&dir1, epoch).unwrap();

        // --- 1. Uncertified batch (< 2f+1 votes) is rejected ---
        // Total weight = 400, quorum_threshold = 267 (needs >= 3 of 4 validators).
        let fake_anchor = Hash32([0x55; 32]);
        let fake_ops = vec![op_a, op_b];
        let fake_digest = compute_batch_digest(epoch, 0, fake_anchor, &fake_ops);
        let msg = dag_order_vote_message(&chain, epoch, 0, fake_anchor, fake_digest);
        let under_quorum_cert = DagOrderCertificate {
            epoch,
            wave: 0,
            anchor_id: fake_anchor,
            batch_digest: fake_digest,
            votes: vec![
                (
                    ids[0].address(),
                    ids[0]
                        .validator_keypair_mut()
                        .sign(msg.as_bytes())
                        .to_bytes(),
                ),
                (
                    ids[1].address(),
                    ids[1]
                        .validator_keypair_mut()
                        .sign(msg.as_bytes())
                        .to_bytes(),
                ),
            ],
        };
        assert!(
            !coord1.record_certified_wave(&chain, &comm, under_quorum_cert, fake_ops.clone()),
            "2-of-4 (<2f+1) DagOrderCertificate must never be accepted"
        );
        assert!(coord1.certified_waves.is_empty());

        // --- 2. Equivocating validator vertex in same (round, author) is rejected & recorded ---
        let v0_honest = DagVertex::sign(
            chain,
            epoch,
            0,
            ids[0].validator_keypair_mut(),
            vec![],
            vec![op_a, op_b],
        )
        .unwrap();
        let v0_equiv = DagVertex::sign(
            chain,
            epoch,
            0,
            ids[0].validator_keypair_mut(),
            vec![],
            vec![op_b, op_a],
        )
        .unwrap();
        assert_ne!(v0_honest.id, v0_equiv.id);
        let (admitted_first, _, _) = coord1.ingest_vertex_and_linearize(
            chain,
            &comm,
            &bundles,
            epoch_seed,
            v0_honest.clone(),
        );
        assert!(admitted_first);
        let (admitted_equiv, _, _) =
            coord1.ingest_vertex_and_linearize(chain, &comm, &bundles, epoch_seed, v0_equiv);
        assert!(
            !admitted_equiv,
            "conflicting second vertex must be rejected"
        );
        assert!(
            coord1
                .engine
                .as_ref()
                .unwrap()
                .equivocators()
                .contains(&(0, ids[0].address())),
            "equivocating validator must be recorded"
        );

        // --- 3. 3-round pipelined commit -> quorum DagOrderCertificate -> strict seal check ---
        // Author round 0 for validators 1, 2, 3 (validator 0 already has v0_honest in coord1).
        let mut r0_vertices = vec![v0_honest];
        for id in &mut ids[1..4] {
            let v = DagVertex::sign(
                chain,
                epoch,
                0,
                id.validator_keypair_mut(),
                vec![],
                vec![op_a, op_b],
            )
            .unwrap();
            let (ok, _, _) =
                coord1.ingest_vertex_and_linearize(chain, &comm, &bundles, epoch_seed, v.clone());
            assert!(ok);
            r0_vertices.push(v);
        }
        let r0_ids: Vec<Hash32> = r0_vertices.iter().map(|v| v.id).collect();

        // Round 1 referencing all 4 round-0 vertices.
        let mut r1_ids = Vec::new();
        for id in &mut ids {
            let v = DagVertex::sign(
                chain,
                epoch,
                1,
                id.validator_keypair_mut(),
                r0_ids.clone(),
                vec![],
            )
            .unwrap();
            let (ok, _, _) =
                coord1.ingest_vertex_and_linearize(chain, &comm, &bundles, epoch_seed, v.clone());
            assert!(ok);
            r1_ids.push(v.id);
        }

        // Round 2 referencing all 4 round-1 vertices -> commits wave 0!
        let mut committed_waves = Vec::new();
        for id in &mut ids {
            let v = DagVertex::sign(
                chain,
                epoch,
                2,
                id.validator_keypair_mut(),
                r1_ids.clone(),
                vec![],
            )
            .unwrap();
            let (ok, waves, _) =
                coord1.ingest_vertex_and_linearize(chain, &comm, &bundles, epoch_seed, v);
            assert!(ok);
            committed_waves.extend(waves);
        }
        assert_eq!(committed_waves.len(), 1, "wave 0 must commit in 3 rounds");
        let wave0 = &committed_waves[0];
        assert_eq!(wave0.wave, 0);
        assert!(!wave0.ordered_ops.is_empty());

        // Sign order votes from 3 of 4 validators -> reaches quorum certificate!
        let vote_msg = dag_order_vote_message(
            &chain,
            epoch,
            wave0.wave,
            wave0.anchor_id,
            wave0.batch_digest,
        );
        let mut produced_cert = None;
        for id in &mut ids[0..3] {
            let vote = DagOrderVote {
                epoch,
                wave: wave0.wave,
                anchor_id: wave0.anchor_id,
                batch_digest: wave0.batch_digest,
                validator: id.address(),
                signature: id
                    .validator_keypair_mut()
                    .sign(vote_msg.as_bytes())
                    .to_bytes(),
            };
            if let Some((_, Some(cert_and_ops))) = coord1.ingest_order_vote(&chain, &comm, vote) {
                produced_cert = Some(cert_and_ops);
            }
        }
        let (cert, ordered_ops) =
            produced_cert.expect("3-of-4 votes must assemble DagOrderCertificate");
        assert!(cert.verify(&chain, &comm));
        assert!(compute_dag_order_ref(epoch, &coord1.certified_waves).is_some());

        // Verify SealProposal anti-omission, anti-reordering, and prefix rules:
        let runnable: BTreeSet<Hash32> = ordered_ops.iter().copied().collect();
        let mut valid_proposal = ordered_ops.clone();
        valid_proposal.push(op_c);
        assert!(verify_certified_op_order(
            &valid_proposal,
            &ordered_ops,
            &runnable
        ));
        // Omission rejected:
        assert!(!verify_certified_op_order(&[op_c], &ordered_ops, &runnable));
        // Prefix violation (uncertified op placed ahead of certified wave) rejected:
        let mut prefix_broken = vec![op_c];
        prefix_broken.extend_from_slice(&ordered_ops);
        assert!(!verify_certified_op_order(
            &prefix_broken,
            &ordered_ops,
            &runnable
        ));
        // Reordering rejected:
        assert_eq!(ordered_ops.len(), 2);
        let mut reordered = ordered_ops.clone();
        reordered.swap(0, 1);
        assert!(!verify_certified_op_order(
            &reordered,
            &ordered_ops,
            &runnable
        ));

        // --- 4. Restart preserves `dag_votes.bin`, preventing self-equivocation ---
        let authored = coord0.author_vertex(
            chain,
            &comm,
            &bundles,
            epoch_seed,
            0,
            vec![],
            vec![op_a],
            ids[0].validator_keypair_mut(),
        );
        assert!(authored.is_some());
        let signed_vote =
            coord0.sign_order_vote(&chain, &comm, wave0, ids[0].validator_keypair_mut());
        assert!(signed_vote.is_some());
        assert!(dir0.join(DAG_VOTES_FILE).exists());

        // Reload fresh coordinator from disk (simulating crash & restart mid-epoch):
        let mut restarted = BftDagCoordinator::load(&dir0, epoch).unwrap();
        assert!(
            restarted
                .author_vertex(
                    chain,
                    &comm,
                    &bundles,
                    epoch_seed,
                    0,
                    vec![],
                    vec![op_b], // conflicting op for round 0!
                    ids[0].validator_keypair_mut(),
                )
                .is_none(),
            "restarted validator must refuse to author a conflicting vertex for round 0"
        );
        let conflicting_wave = CommittedDagWave {
            epoch,
            wave: 0,
            anchor_id: wave0.anchor_id,
            ordered_ops: vec![op_b],
            batch_digest: compute_batch_digest(epoch, 0, wave0.anchor_id, &[op_b]),
        };
        assert!(
            restarted
                .sign_order_vote(
                    &chain,
                    &comm,
                    &conflicting_wave,
                    ids[0].validator_keypair_mut(),
                )
                .is_none(),
            "restarted validator must refuse to sign a conflicting order vote for wave 0"
        );

        let _ = fs::remove_dir_all(&dir0);
        let _ = fs::remove_dir_all(&dir1);
    }
}
