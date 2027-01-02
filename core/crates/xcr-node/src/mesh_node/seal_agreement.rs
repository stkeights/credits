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

//! How the mesh node seals an epoch.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Epoch-seal BFT voting, write-before-send anti-equivocation
//!   (`xcr_epoch_kernel::vote_safety::SealVoteSafetyGuard`), and pre-vote proposal judgment
//!   (`xcr_epoch_kernel::consensus_driver::judge_proposed_seal_step`) are consensus-critical;
//!   this module retains live timers, socket gossip, and `seal_votes.bin` durability orchestration.
//! - `[CUSTODY-STORAGE-FROZEN]`: `seal_votes.bin` uses the frozen [`SealSafetyState`] format via
//!   `SealVoteSafetyGuard` and fails closed on corruption.
//!
//! Every epoch after the first is sealed only by its committee. One member proposes a seal
//! (the time the epoch closes, the contract operations it runs, the fees it settles and the
//! shares it pays); the members vote on
//! it in two steps ([`xcr_consensus::SealEngine`]); and a node applies a seal only when it holds
//! precommits for it from members with more than two thirds of the committee's weight. There is
//! no other way to close an epoch: a committee that cannot reach that quorum waits, and nobody
//! outside the committee can seal in its place.
//!
//! Epoch 0 is the exception, because no committee exists before it. It is valid by work alone:
//! a seal for it must carry shares from at least the configured number of distinct authors.
//!
//! What a member checks before it votes for a proposed seal:
//!
//! - the proposal is signed by the member whose turn it is, and names exactly these contents;
//! - every share verifies for this epoch and its seed, and pays the key its miner chose;
//! - the seal's time is not earlier than the previous seal's and, when first proposed, is close
//!   to the member's own clock;
//! - the seal credits every author the member has itself known about for a while with at least
//!   the work it knows of, so a proposer cannot leave miners out to tilt the rewards or the
//!   next committee (an author may be left out only when the seal had no room for it);
//! - the fees it settles are fees the member has itself seen paid;
//! - the member holds every contract operation the seal lists, so the committee never decides
//!   on a seal whose operations nobody can produce;
//! - the Accounts and stealth outputs the seal reserves for those operations stand on the
//!   member's own ledger exactly as the seal says, and the member has voted for no payment from
//!   those Accounts that it has not seen applied (`payment_guards`).

use super::*;
#[cfg(test)]
use xcr_consensus::SealSafetyState;
use xcr_consensus::{
    SealAction, SealCertificate, SealEngine, SealProposal, SealStep, SealTimeouts, SealVoteKind,
};
#[cfg(test)]
use xcr_p2p::MAX_SEAL_SHARES_WIRE_BYTES;

#[cfg(test)]
use xcr_epoch_kernel::seal::SEAL_TIME_MAX_BEHIND_SECS;
#[cfg(test)]
pub(crate) use xcr_epoch_kernel::seal::seal_body_digest;
pub(crate) use xcr_epoch_kernel::seal::seal_header_id;
use xcr_epoch_kernel::seal::{SEAL_TIME_MAX_AHEAD_SECS, SealShares};
use xcr_epoch_kernel::vote_safety::{
    DurableVoteJournal, SealProposalRequest, SealVoteRequest, SealVoteSafetyGuard,
};

/// Where a validator keeps what it has voted for in the epoch being sealed.
const SEAL_VOTES_FILE: &str = "seal_votes.bin";
/// Durable write-before-broadcast record of this node's active round proposal (`[MED-2]`).
use xcr_state::disk_formats::{PROPOSED_SEAL_FILE, decode_proposed_seal, encode_proposed_seal};
/// Decided seals kept for peers that missed them.
pub(super) const DECIDED_SEALS_KEPT: usize = 8;
/// Shortest gap between repeated catch-up sync attempts triggered by detected state divergence (`C1`).
const DIVERGENCE_SYNC_COOLDOWN: Duration = Duration::from_millis(500);
/// Proposed seals a node keeps the contents of in one epoch.
const MAX_SEAL_BODIES: usize = 32;
/// Proposals a validator holds at once while it waits to see the fees they settle.
const MAX_AWAITING_FEES: usize = 16;
/// How long a node that has fallen behind asks for the seals it missed before it syncs.
const CATCH_UP_PATIENCE: Duration = Duration::from_secs(3);
/// The shortest gap between two requests to one peer for the seal this node is missing.
const CATCH_UP_REQUEST_EVERY: Duration = Duration::from_millis(500);
/// Peers a node remembers asking for a missed seal.
const CATCH_UP_ASKED_KEPT: usize = 64;
/// The shortest gap between two answers to one peer's requests for a seal.
const SEAL_REPLY_EVERY: Duration = Duration::from_millis(200);
/// Maximum `GossipShare`s pushed per `reconcile_missing_known_work` / `broadcast_settled_shares`
/// pass so multi-fragment share bursts stay strictly below `xcr-p2p`'s `MAX_PENDING_PER_PEER = 8`
/// reassembly queue alongside `SealProposal`, `SealVote`, `SealBody`, and `BftDag` frames.
pub(super) const MAX_RECONCILE_SHARES_PER_PROPOSAL: usize = 2;
/// Per-`(epoch, share_id)` cooldown preventing back-to-back share re-sends across rejecting
/// validators.
pub(super) const RECONCILE_SHARE_COOLDOWN: Duration = Duration::from_secs(2);
/// Hard cap on tracked per-share reconcile cooldown entries.
const MAX_RECONCILE_COOLDOWN_ENTRIES: usize = 1_024;

/// Committees no bigger than this keep the short timeouts of a small epoch, and a mesh no bigger
/// than this still hands every seal vote straight to every peer. Mainnet committees are capped
/// at 21, so every live committee stays on direct delivery.
const SEAL_DIRECT_MESH: usize = 21;
/// Peers one relay reaches on a wider mesh before the window moves on.
const SEAL_RELAY_FANOUT: usize = 6;
/// Extra round time per committee member past [`SEAL_TIMEOUT_FREE_MEMBERS`].
/// One hybrid vote check on a debug build that is sharing the machine with the rest of the
/// committee, plus passing that vote on.
const SEAL_TIMEOUT_PER_MEMBER_MS: u64 = 2_000;
/// Where that extra wait stops, so a large committee still replaces a silent proposer.
const SEAL_TIMEOUT_MEMBER_CAP_MS: u64 = 8_000;
/// Members at or below this add no extra wait. Four is the mesh a small epoch already serves.
const SEAL_TIMEOUT_FREE_MEMBERS: usize = 4;

/// The round timeouts for an epoch of length `epoch_interval` and a committee of `members`.
///
/// They only matter when a round fails (a proposer is offline, say): a round that goes well
/// moves on as soon as the votes are in. A committee of a few members keeps the short timeouts
/// a small epoch already uses. Each further member adds a little time, because checking that
/// member's post-quantum vote and passing it on takes real time when the whole committee shares
/// one machine, and the addition stops at [`SEAL_TIMEOUT_MEMBER_CAP_MS`].
fn seal_timeouts(epoch_interval: Duration, members: usize) -> SealTimeouts {
    let ms = epoch_interval.as_millis().min(u128::from(u64::MAX)) as u64;
    let vote_ms = (ms / 60).clamp(150, 1_000);
    let propose_ms = (ms / 20).clamp(400, 3_000);
    let extra_members =
        u64::try_from(members.saturating_sub(SEAL_TIMEOUT_FREE_MEMBERS)).unwrap_or(u64::MAX);
    let extra = extra_members
        .saturating_mul(SEAL_TIMEOUT_PER_MEMBER_MS)
        .min(SEAL_TIMEOUT_MEMBER_CAP_MS);
    let vote_ms = vote_ms.saturating_add(extra);
    let propose_ms = propose_ms.saturating_add(extra);
    SealTimeouts {
        propose_ms,
        prevote_ms: vote_ms,
        precommit_ms: vote_ms,
        round_delta_ms: vote_ms / 2,
    }
}

/// Relay hops for a committee of `members` when each hop reaches [`SEAL_RELAY_FANOUT`] new peers.
fn relay_hops(members: usize) -> u64 {
    let fan = SEAL_RELAY_FANOUT as u64;
    let need = members as u64;
    let mut covered = 1u64;
    let mut hops = 0u64;
    while covered < need && hops < 8 {
        covered = covered.saturating_add(covered.saturating_mul(fan.saturating_sub(1)).max(fan));
        hops += 1;
    }
    hops.max(1)
}

mod catch_up;
mod driving;
mod genesis;
mod judging;
mod known_work;
mod messages;
mod own_votes;

/// The grace a seal gives gossip, for the release suite. A short epoch uses a quarter of
/// itself. A long epoch stops at the cap, so a quiet author is not credited hours late.
pub(super) fn release_known_work_grace() -> (u64, u64) {
    (
        known_work::known_work_grace(std::time::Duration::from_secs(4)).as_secs(),
        known_work::known_work_grace(std::time::Duration::from_secs(3_600)).as_secs(),
    )
}

pub(in crate::mesh_node) use catch_up::detect_seal_state_divergence;
#[cfg(test)]
pub(in crate::mesh_node) use judging::SealBody;
pub(in crate::mesh_node) use judging::{SealPlace, epoch_interval_ms, header_of};
use judging::{Verdict, *};
use known_work::*;

/// The agreement on the active epoch's seal.
pub(in crate::mesh_node) struct SealRound {
    pub(in crate::mesh_node) engine: SealEngine,
    /// Pure Sans-I/O write-before-send anti-equivocation guard backing `seal_votes.bin`.
    pub(in crate::mesh_node) vote_guard: SealVoteSafetyGuard,
    /// Whether this node has begun voting (its own epoch timer has run out).
    pub(in crate::mesh_node) started: bool,
    pub(in crate::mesh_node) bodies: BTreeMap<Hash32, SealBody>,
    /// Seals whose shares did not verify.
    pub(in crate::mesh_node) rejected: BTreeSet<Hash32>,
    /// Proposals held until this node has seen the fees they settle, holds the contract
    /// operations they list, and has applied the payments their reserves count.
    awaiting_fees: Vec<SealProposal>,
    /// Proposals (round and seal) already checked and passed on to peers.
    pub(in crate::mesh_node) relayed: BTreeSet<(u32, Hash32)>,
    timers: Vec<(Instant, u32, SealStep)>,
    /// While datagrams are waiting unread, a due timer is held until this instant instead of
    /// firing. The packet read happens after this pass, so firing immediately would time out a
    /// round whose votes are already in the socket (`CLAIM-NET-07`).
    timeout_hold_until: Option<Instant>,
    /// Start of the next relay window on a wide mesh. Each relay covers a few peers, then the
    /// window moves, so a seal vote still reaches every peer without a copy for every peer.
    relay_cursor: usize,
    /// Rotating cursor into `engine.gossip_messages().1` so each periodic repair pass emits at
    /// most `MAX_GOSSIP_VOTES_PER_PASS` multi-fragment votes per peer (strictly under
    /// `MAX_PENDING_PER_PEER = 8` in `xcr-p2p` under jitter).
    vote_gossip_cursor: usize,
    last_gossip: Instant,
    /// The committee's decision, held until the seal it names, and every contract operation
    /// that seal lists, has arrived.
    certificate: Option<SealCertificate>,
    /// Decided seals this node has already reported it cannot run.
    complained: BTreeSet<Hash32>,
    /// Signed leader proposals received before this validator's epoch seal window opened or for a
    /// future round (`NODE-02`), buffered without side effects (`<= 1` per round).
    pub(in crate::mesh_node) deferred_proposals: BTreeMap<u32, (SocketAddr, P2pMessage)>,
}

impl SealRound {
    /// Returns every pool-spend list digest currently referenced by active verified seal bodies
    /// or deferred proposals in this round (`DA-C3 F-04`).
    pub(in crate::mesh_node) fn active_pool_list_digests(&self) -> BTreeSet<Hash32> {
        let mut protected = BTreeSet::new();
        for body in self.bodies.values() {
            if let Some(r) = body.reserves.pool {
                protected.insert(r.digest);
            }
        }
        for (_, msg) in self.deferred_proposals.values() {
            if let P2pMessage::SealProposal { reserves, .. } = msg
                && let Some(r) = reserves.pool
            {
                protected.insert(r.digest);
            }
        }
        protected
    }

    /// Returns `(active_roots, min_keep_round)` covering every `EdgeRelay` `(relay_node, root)`
    /// pair referenced by locked, valid, decided, current-round, or near-current deferred
    /// proposals so abandoned earlier rounds can be unpinned cleanly.
    pub(in crate::mesh_node) fn active_relay_roots(&self) -> (BTreeSet<(Address, Hash32)>, u32) {
        let cur_round = self.engine.round();
        let min_keep_round = cur_round.saturating_sub(1);
        let mut active_roots: BTreeSet<(Address, Hash32)> = BTreeSet::new();
        let mut collect_body = |seal_id: Hash32| {
            if let Some(body) = self.bodies.get(&seal_id) {
                for (relay_node, _, root) in body.verified.dag.edge_relay_commitments() {
                    active_roots.insert((relay_node, root));
                }
            }
        };
        if let Some((_, lid)) = self.engine.locked() {
            collect_body(lid);
        }
        if let Some((_, vid)) = self.engine.valid() {
            collect_body(vid);
        }
        if let Some(cert) = self.certificate.as_ref() {
            collect_body(cert.seal_id);
        }
        if let Some(prop) = self.engine.proposal(cur_round) {
            collect_body(prop.seal_id);
        }
        for (&def_round, (_, msg)) in &self.deferred_proposals {
            if def_round >= min_keep_round
                && let P2pMessage::SealProposal { shares, .. } = msg
            {
                for (sh, _, _) in shares {
                    if let WorkProof::EdgeRelay { receipt_root, .. } = sh.work
                        && receipt_root != Hash32::ZERO
                    {
                        active_roots.insert((sh.author, receipt_root));
                    }
                }
            }
        }
        (active_roots, min_keep_round)
    }
}

/// A seal this node applied, kept for peers that missed it.
struct DecidedSeal {
    epoch: EpochId,
    seal_id: Hash32,
    body: P2pMessage,
    commit: Option<P2pMessage>,
}

/// Detected state divergence against a verified committee `SealCertificate` for the active epoch:
/// more than one third of the committee attested a different post-opening-seal commitment than
/// this node holds, so this node halts local seal votes and syncs the canonical state (`C1`).
pub(super) struct StateDivergence {
    pub(super) epoch: EpochId,
    pub(super) canonical_commitment: xcr_primitives::StateCommitment,
    pub(super) detected_at: Instant,
    pub(super) prover: Option<SocketAddr>,
}

/// Everything the node keeps about sealing: the vote on the active epoch's seal, the work it
/// expects that seal to credit, and the last few seals for peers that missed them.
pub(crate) struct SealAgreement {
    pub(in crate::mesh_node) round: Option<SealRound>,
    known_work: KnownWork,
    /// The time carried by the last seal this node applied (0 if it has applied none).
    pub(crate) last_seal_time_unix: u64,
    /// Committee-weighted median-time-past extracted from the previous certified seal's
    /// precommits (`CLAIM-SAFE-10b`), `None` before any certified clock-sampled seal.
    pub(crate) prev_cert_mtp_unix: Option<u64>,
    decided: VecDeque<DecidedSeal>,
    behind_since: Option<Instant>,
    /// When each peer was last asked for the seal this node is missing.
    catch_up_asked: BTreeMap<SocketAddr, Instant>,
    /// Proof, checked against this node's own chain of seals, that the network has sealed an
    /// epoch this node has not: the epoch and the peer that proved it. A node syncs the whole
    /// state only with such proof (a share from a later epoch proves nothing).
    proven_behind: Option<(EpochId, SocketAddr)>,
    /// Active state divergence proven by `> 1/3` committee weight in a verified `SealCertificate`,
    /// halting local seal voting until certified state sync heals it (`C1`).
    pub(super) state_diverged: Option<StateDivergence>,
    /// Cooldown timestamp for periodic catch-up sync retries while `state_diverged` is active.
    last_divergence_sync_try: Option<Instant>,
    /// Cooldown timestamp for periodic fallback state-sync retries while `proven_behind` is active.
    last_catch_up_sync_try: Option<Instant>,
    /// Monotonic rotation cursor for `ValidatorKeyBundle` attachments in `on_request_seal`.
    bundle_reply_cursor: usize,
    /// Persistent rotating cursor into `share_dag.shares()` so repeated
    /// `reconcile_missing_known_work` passes cover every under-credited author fairly without
    /// starving miners past index 16.
    pub(super) reconcile_share_cursor: usize,
    /// Per-`(epoch, share_id)` send cooldown preventing back-to-back reconcile floods.
    pub(super) reconcile_share_cooldown: BTreeMap<(EpochId, Hash32), Instant>,
    /// Persistent peer rotation cursor for `drive_proven_behind_catch_up`.
    pub(super) catch_up_peer_cursor: usize,
    last_reply: BTreeMap<SocketAddr, Instant>,
    /// Monotonic instant when Epoch 0 first reached `min_quorum_peers` settled authors so
    /// `rank > 0` founders always observe the full `genesis_turn_delay_secs(rank)` spacing even
    /// after slow startup handshakes (e.g. `SLH-DSA-256s` V4, `C3`).
    pub(super) genesis_quorum_ready_at: Option<Instant>,
}

impl SealAgreement {
    #[cfg(test)]
    pub(super) fn refresh_known_work_for_test(
        &mut self,
        epoch: EpochId,
        dag: &EpochShareDag,
        meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
        now: Instant,
        grace: Duration,
    ) {
        self.known_work.refresh(epoch, dag, meta, now, grace);
    }

    pub(crate) fn new(last_seal_time_unix: u64) -> Self {
        Self {
            round: None,
            known_work: KnownWork::default(),
            last_seal_time_unix,
            prev_cert_mtp_unix: None,
            decided: VecDeque::new(),
            behind_since: None,
            catch_up_asked: BTreeMap::new(),
            proven_behind: None,
            state_diverged: None,
            last_divergence_sync_try: None,
            last_catch_up_sync_try: None,
            bundle_reply_cursor: 0,
            reconcile_share_cursor: 0,
            reconcile_share_cooldown: BTreeMap::new(),
            catch_up_peer_cursor: 0,
            last_reply: BTreeMap::new(),
            genesis_quorum_ready_at: None,
        }
    }

    /// Resets per-epoch reconciliation cursors and cooldown maps on epoch rollover or sync.
    pub(in crate::mesh_node) fn clear_epoch_reconcile_state(&mut self) {
        self.reconcile_share_cursor = 0;
        self.reconcile_share_cooldown.clear();
        self.catch_up_peer_cursor = 0;
    }

    /// Forgets the vote in progress after the node adopted a peer's state by sync.
    pub(crate) fn reset_after_sync(&mut self, seal_time_unix: u64) {
        self.round = None;
        self.last_seal_time_unix = seal_time_unix;
        self.prev_cert_mtp_unix = None;
        self.behind_since = None;
        self.catch_up_asked.clear();
        self.proven_behind = None;
        self.state_diverged = None;
        self.last_divergence_sync_try = None;
        self.last_catch_up_sync_try = None;
        self.genesis_quorum_ready_at = None;
        self.clear_epoch_reconcile_state();
    }

    fn remember(&mut self, seal: DecidedSeal) {
        self.decided.push_back(seal);
        while self.decided.len() > DECIDED_SEALS_KEPT {
            self.decided.pop_front();
        }
    }
}

impl NodeState {
    /// The epoch length that bounds how far the active epoch's seal may move consensus time,
    /// where the rules turn that on (`ProtocolRules::seal_time_cap`, §4.2.5).
    pub(in crate::mesh_node) fn seal_time_cap_epoch(&self) -> Option<Duration> {
        self.config
            .rules
            .rules_at(self.consensus.active_epoch)
            .seal_time_cap
            .then_some(self.config.cfg.epoch_interval)
    }

    /// Where a seal for the active epoch sits, computing `proven_miners` strictly over the
    /// verified seal directory (`O(|verified|)`, zero full `miner_balances` scan).
    pub(in crate::mesh_node) fn seal_place_for_verified(
        &self,
        verified: &VerifiedSeal,
    ) -> SealPlace<'_> {
        SealPlace {
            chain: self.config.chain,
            shard_id: self.consensus.active_shard_id,
            rules: &self.config.rules,
            epoch: self.consensus.active_epoch,
            epoch_seed: self.consensus.active_epoch_seed,
            prev_seal_id: self.durability.seal_chain.last_seal_id(&self.config.chain),
            prev_cumulative_ponc_work: self
                .durability
                .seal_chain
                .last()
                .map_or(0, |link| link.header.cumulative_ponc_work),
            endurance: self.consensus.endurance_pool,
            supply: supply_before_seal(&self.durability.ledger),
            current_committee: self.consensus.committee.as_ref(),
            proven_miners: proven_miners_for_seal(&self.durability.ledger, verified),
        }
    }

    /// Test-only helper constructing a [`SealPlace`] without an explicit [`VerifiedSeal`].
    #[cfg(test)]
    pub(in crate::mesh_node) fn seal_place(&self) -> SealPlace<'_> {
        SealPlace {
            chain: self.config.chain,
            shard_id: self.consensus.active_shard_id,
            rules: &self.config.rules,
            epoch: self.consensus.active_epoch,
            epoch_seed: self.consensus.active_epoch_seed,
            prev_seal_id: self.durability.seal_chain.last_seal_id(&self.config.chain),
            prev_cumulative_ponc_work: self
                .durability
                .seal_chain
                .last()
                .map_or(0, |link| link.header.cumulative_ponc_work),
            endurance: self.consensus.endurance_pool,
            supply: supply_before_seal(&self.durability.ledger),
            current_committee: self.consensus.committee.as_ref(),
            proven_miners: proven_miners_for_candidates(
                &self.durability.ledger,
                self.durability.ledger.miner_balances.keys(),
            ),
        }
    }
}

/// Durably persists this validator's proposed `(epoch, round, seal_id)` to `proposed_seal.bin`
/// BEFORE broadcasting `SealProposal` (`[MED-2]`, delegated to `xcr_state::disk_formats`).
pub(super) fn persist_proposed_seal(
    data_dir: &Path,
    epoch: EpochId,
    round: u32,
    seal_id: Hash32,
) -> io::Result<()> {
    let buf = encode_proposed_seal(epoch, round, seal_id);
    xcr_durable_fs::replace_file_durably(&data_dir.join(PROPOSED_SEAL_FILE), &buf)
}

/// Reads the durably persisted active proposal record, if present and well-formed (`[MED-2]`).
#[allow(dead_code)]
pub(super) fn load_proposed_seal(data_dir: &Path) -> Option<(EpochId, u32, Hash32)> {
    let raw = fs::read(data_dir.join(PROPOSED_SEAL_FILE)).ok()?;
    decode_proposed_seal(&raw).ok()
}

/// Removes any persisted proposal record after the epoch closes or syncs forward.
pub(super) fn clear_proposed_seal(data_dir: &Path) {
    let _ = fs::remove_file(data_dir.join(PROPOSED_SEAL_FILE));
}

/// Thin local [`DurableVoteJournal`] writing & `fsync`ing `<data_dir>/seal_votes.bin` BEFORE
/// [`SealVoteSafetyGuard`] signs any validator epoch-seal vote.
pub(super) struct SealVoteFileJournal<'a>(pub(super) &'a Path);

impl DurableVoteJournal for SealVoteFileJournal<'_> {
    type Error = io::Error;

    fn persist_and_fsync(&mut self, encoded_state: &[u8]) -> Result<(), Self::Error> {
        xcr_durable_fs::replace_file_durably(&self.0.join(SEAL_VOTES_FILE), encoded_state)
    }
}

/// Writes `state` so that it is on disk before the vote it records is sent.
#[cfg(test)]
fn save_seal_safety_state(data_dir: &Path, state: &SealSafetyState) -> io::Result<()> {
    SealVoteFileJournal(data_dir).persist_and_fsync(&state.encode())
}

/// Loads this validator's persisted [`SealVoteSafetyGuard`] from `seal_votes.bin`.
///
/// H-5: Fails CLOSED (`Err`) on any corrupt or unreadable existing file so a validator never
/// forgets prior votes and equivocates; only `ErrorKind::NotFound` is treated as fresh state.
fn load_seal_safety_guard(data_dir: &Path) -> io::Result<Option<SealVoteSafetyGuard>> {
    let bytes = match fs::read(data_dir.join(SEAL_VOTES_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    SealVoteSafetyGuard::from_persisted_bytes(&bytes)
        .map(Some)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt {SEAL_VOTES_FILE} validator safety file"),
            )
        })
}

/// Loads this validator's persisted seal-voting safety record (`seal_votes.bin`).
#[cfg(test)]
fn load_seal_safety_state(data_dir: &Path) -> io::Result<Option<SealSafetyState>> {
    Ok(load_seal_safety_guard(data_dir)?.map(|guard| guard.safety_state().clone()))
}

#[cfg(test)]
mod tests;
