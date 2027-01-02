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

//! Live verified forwarding / relay rewards (`CLAIM-MINE-02`, `docs/CONSENSUS_PONC.md` §2.3).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure `SealRelayRef` bundle digests, packet digest derivation, bundle
//!   verification, selection, and seal judgment delegate to `xcr_epoch_kernel::relay_bundle`; this
//!   module retains live P2P ack/bundle gossip, caching, and request-retry orchestration.
//!
//! When `ProtocolRules::edge_relay_rewards` is active for an epoch:
//! - Eligible receiver nodes issue signed [`SignedRelayReceipt`] acknowledgements back to the
//!   established peer that forwarded valid sender-motivated traffic (`FastPayment`, `PoolSpend`,
//!   `ContractOp`, `SealConsensus`), deduplicated per packet and bounded per peer per epoch.
//! - Relay nodes collect verified receipts across distinct receivers, publish an `EdgeRelay`
//!   commitment share whose `receipt_root` commits to their canonical receipt bundle, and gossip
//!   their `RelayReceiptBundle` (sized to fit safely inside `MAX_FRAGMENTED_PACKET_BYTES`).
//! - Seal proposers and validators bind the epoch's verified relay bundles and observed median
//!   confirmation latency (`confirm_ms`) into `SealReserves::relay` ([`SealRelayRef`]), verify
//!   that every `EdgeRelay` commitment in the seal has matching verified receipts locally (fetching
//!   missing bundles via `RequestRelayReceipts`), and settle rewards via
//!   `seal_outcome_with_relay_context` + `WalRecord::SetForwardingPhi`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_epoch_kernel::relay_bundle::{
    RelayBundleVerifyError, build_relay_seal_context, build_seal_relay_ref,
    collect_receipts_for_commitments, judge_seal_relay_commitments, median_confirm_ms,
    verify_relay_receipt_bundle,
};
pub(super) use xcr_epoch_kernel::relay_bundle::{
    compute_seal_relay_bundle_digest, min_distinct_relay_peers, relay_packet_digest,
    select_publishable_bundle,
};
use xcr_epoch_kernel::seal::{RelaySealContext, Verdict};
use xcr_p2p::p2p::SealRelayRef;
use xcr_ponc::{
    ComputeShare, EpochShareDag, MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
    MAX_RELAY_RECEIPTS_PER_BUNDLE, RelayTrafficKind, SignedRelayReceipt, TARGET_MAX_MS, WorkProof,
    compute_receipt_root,
};

use super::*;

/// Maximum verified relay bundles cached per epoch across distinct `(relay_node, receipt_root)`.
const MAX_BUNDLES_PER_EPOCH: usize = 256;
/// Maximum verified bundles cached simultaneously per individual relay author (`11 HIGH-02`).
const MAX_BUNDLES_PER_RELAY: usize = 2;
/// Maximum unverified bundles buffered while waiting for receiver `ValidatorKeyBundle`s.
const MAX_PENDING_BUNDLES: usize = 32;
/// Maximum confirmation latency samples kept per epoch for median `confirm_ms`.
const MAX_CONFIRM_SAMPLES_PER_EPOCH: usize = 512;
/// Maximum distinct `(peer, kind, digest)` inbound packet acks tracked per epoch.
const MAX_SEEN_INBOUND_PACKETS: usize = 8_192;
/// Recent sealed epochs whose relay bundles are retained to answer `RequestRelayReceipts`.
const RETAINED_SEAL_BUNDLE_EPOCHS: usize = 8;
/// Shortest interval between `RequestRelayReceipts` retries for the same digest.
const RELAY_REQUEST_COOLDOWN: Duration = Duration::from_millis(250);
/// Minimum interval between local `RelayReceiptBundle` / `EdgeRelay` share re-publications.
const RELAY_PUBLISH_INTERVAL: Duration = Duration::from_millis(350);
/// Maximum `RelayReceiptBundle`s pushed synchronously in `prepare_seal_relay_ref` per proposal
/// (each 24-receipt bundle is ~73 UDP fragments; 2 bundles = ~146 frags << 512 queue cap and
/// leaves >= 6 of `MAX_PENDING_PER_PEER = 8` reassembly slots for `SealProposal` / `SealVote`s).
const MAX_SEAL_RELAY_PUSH_PER_PROPOSAL: usize = 2;
/// Maximum `RelayReceiptBundle`s sent per `on_request_relay_receipts` reply (~146 frags << 512).
const MAX_RELAY_BUNDLES_PER_REPLY: usize = 2;
/// Maximum receiver `ValidatorKeyBundle`s attached per `on_request_relay_receipts` reply.
const MAX_RELAY_KEY_BUNDLES_PER_REPLY: usize = 3;
/// Bounded size of per-`(peer, epoch, digest)` reply rotation cursor table.
const MAX_REPLY_CURSORS: usize = 512;
/// Bounded size of per-`(peer, receiver)` key-bundle send cache (avoids resending same keys).
const MAX_SENT_RECEIVER_KEYS: usize = 2_048;
/// Cooldown before re-sending the same receiver `ValidatorKeyBundle` to the same peer.
const RELAY_KEY_BUNDLE_RESEND_COOLDOWN: Duration = Duration::from_secs(30);
/// Bounded size of per-`(peer, root)` bundle verification dedup cache.
const MAX_CHECKED_BUNDLES: usize = 2_048;
/// Cooldown before re-verifying a `(peer, root)` bundle that previously returned `Ok(None)` or `Err(false)`.
const CHECKED_BUNDLE_COOLDOWN: Duration = Duration::from_secs(2);
/// Maximum committee peers queried per `RequestRelayReceipts` retry tick when `from == None`.
const MAX_RELAY_REQUEST_PEERS_PER_TICK: usize = 4;

/// Canonical share-author address derived from a share's public key (used solely to identify
/// `EdgeRelay` share authors and match `keys_named`, never to authorize account spends).
#[inline]
fn relay_author_address(pubkey: &PublicKey) -> Address {
    pubkey.to_address()
}

/// One relay node's verified forwarding receipt bundle.
type RelayBundleEntry = (Address, Vec<SignedRelayReceipt>);

/// Epoch-scoped relay forwarding book held on [`NodeState`].
pub(super) struct RelayBook {
    pub(super) epoch: EpochId,
    /// Verified receipts earned by THIS node (`receipt.relay_node == local_relay_addr`) in `epoch`.
    pub(super) earned_receipts: Vec<SignedRelayReceipt>,
    /// Deduplication keys for `earned_receipts`: `(receiver_node, traffic_kind, packet_digest)`.
    earned_keys: BTreeSet<(Address, RelayTrafficKind, Hash32)>,
    /// Verified bundles heard for `epoch`, indexed by `(relay_node, receipt_root)`.
    bundles_by_root: BTreeMap<(Address, Hash32), Vec<SignedRelayReceipt>>,
    /// `(relay_node, receipt_root)` pairs referenced by a pending/active seal proposal that MUST
    /// NEVER be evicted under bundle flood (`11 HIGH-02`).
    seal_referenced_roots: BTreeSet<(Address, Hash32)>,
    /// Highest BFT round that referenced each pinned `(relay_node, receipt_root)` so stale
    /// abandoned rounds can be pruned and evicted under `MAX_BUNDLES_PER_EPOCH`.
    seal_referenced_round: BTreeMap<(Address, Hash32), u32>,
    /// Highest round recorded in `seal_referenced_round` for legacy `mark_seal_referenced` calls.
    highest_referenced_round: u32,
    /// `(relay_node, receipt_root)` pairs already relayed to peers in `epoch`, preventing
    /// eviction-induced ping-pong amplification storms across the mesh.
    relayed_roots: BTreeSet<(Address, Hash32)>,
    /// Latest verified bundle root heard per `relay_node` in `epoch`.
    latest_root_by_relay: BTreeMap<Address, Hash32>,
    /// Unverified bundles waiting for a missing receiver `ValidatorKeyBundle`.
    pending_bundles: VecDeque<(EpochId, Address, Vec<SignedRelayReceipt>)>,
    /// Inbound packets we already issued a `RelayAckReceipt` for in `epoch`:
    /// `(peer_relay_addr, traffic_kind_u8, packet_digest)`.
    seen_inbound_packets: BTreeSet<(Address, u8, Hash32)>,
    /// Number of `RelayAckReceipt`s we have signed per `peer_relay_addr` in `epoch`
    /// (bounded to `MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH` to prevent ML-DSA signing DoS).
    outbound_ack_counts: BTreeMap<Address, u64>,
    /// Observed confirmation latencies (ms) recorded during `epoch`.
    confirm_samples_ms: Vec<u64>,
    /// Maps a peer's validator address (`session.address`) -> its reward address (`rew_pk.to_address()`),
    /// populated from `GossipShare` and `last_seal_shares` with bounded LRU eviction (`[S3-11]`).
    peer_reward_addrs: BTreeMap<Address, Address>,
    /// LRU access order for `peer_reward_addrs` (eliminates permanent saturation at 4,096 peers).
    peer_reward_lru: VecDeque<Address>,
    /// Accepted `EdgeRelay` share `(author -> author_pubkey)` in `epoch`, bounded with LRU order.
    relay_share_keys: BTreeMap<Address, PublicKey>,
    relay_share_key_order: VecDeque<Address>,
    /// Last `receipt_root` published locally as an `EdgeRelay` share & `RelayReceiptBundle` in `epoch`.
    last_published_root: Option<Hash32>,
    /// Receipt count of `last_published_root` (stops equal-count / post-24 churn).
    last_published_receipts: usize,
    /// Last time this node published/re-gossiped its local relay bundle in `epoch`.
    last_published_at: Option<Instant>,
    /// Recent sealed epochs' relay bundles keyed by `(epoch, receipt_bundle_digest)` for catch-up.
    seal_bundles: BTreeMap<(EpochId, Hash32), Vec<RelayBundleEntry>>,
    seal_bundle_order: VecDeque<(EpochId, Hash32)>,
    /// Last time we sent `RequestRelayReceipts` for `(epoch, digest)`.
    last_requested: BTreeMap<(EpochId, Hash32), Instant>,
    /// Rotating reply cursor per `(canonical_peer, epoch, receipt_bundle_digest)`.
    reply_cursors: BTreeMap<(SocketAddr, EpochId, Hash32), usize>,
    /// Recently sent receiver `ValidatorKeyBundle`s per `(canonical_peer, receiver_addr)`.
    sent_receiver_keys: BTreeMap<(SocketAddr, Address), Instant>,
    /// Per-`(canonical_peer, receipt_root)` dedup cache preventing repeated ML-DSA-65 storms
    /// when an incoming bundle was recently rejected or skipped at capacity.
    recently_checked: BTreeMap<(SocketAddr, Hash32), Instant>,
    /// Rotating peer cursor for `request_missing_relay_receipts(..., None)`.
    request_peer_cursor: usize,
}

impl RelayBook {
    pub(super) fn new(epoch: EpochId) -> Self {
        Self {
            epoch,
            earned_receipts: Vec::new(),
            earned_keys: BTreeSet::new(),
            bundles_by_root: BTreeMap::new(),
            seal_referenced_roots: BTreeSet::new(),
            seal_referenced_round: BTreeMap::new(),
            highest_referenced_round: 0,
            relayed_roots: BTreeSet::new(),
            latest_root_by_relay: BTreeMap::new(),
            pending_bundles: VecDeque::new(),
            seen_inbound_packets: BTreeSet::new(),
            outbound_ack_counts: BTreeMap::new(),
            confirm_samples_ms: Vec::new(),
            peer_reward_addrs: BTreeMap::new(),
            peer_reward_lru: VecDeque::new(),
            relay_share_keys: BTreeMap::new(),
            relay_share_key_order: VecDeque::new(),
            last_published_root: None,
            last_published_receipts: 0,
            last_published_at: None,
            seal_bundles: BTreeMap::new(),
            seal_bundle_order: VecDeque::new(),
            last_requested: BTreeMap::new(),
            reply_cursors: BTreeMap::new(),
            sent_receiver_keys: BTreeMap::new(),
            recently_checked: BTreeMap::new(),
            request_peer_cursor: 0,
        }
    }

    /// Number of distinct verified relays active in this epoch's relay book.
    pub(super) fn active_relay_count(&self) -> usize {
        self.latest_root_by_relay
            .len()
            .max(self.relay_share_keys.len())
    }

    /// Whether `addr` has verified relay activity in this epoch's relay book.
    pub(super) fn is_known_relay(&self, addr: &Address) -> bool {
        self.latest_root_by_relay.contains_key(addr) || self.relay_share_keys.contains_key(addr)
    }

    /// Resets epoch-scoped relay state when advancing to `new_epoch`, retaining `peer_reward_addrs`
    /// and recent `seal_bundles` (for peers catching up to the previous seal).
    pub(super) fn reset_for_epoch(&mut self, new_epoch: EpochId) {
        self.epoch = new_epoch;
        self.earned_receipts.clear();
        self.earned_keys.clear();
        self.bundles_by_root.clear();
        self.seal_referenced_roots.clear();
        self.seal_referenced_round.clear();
        self.highest_referenced_round = 0;
        self.relayed_roots.clear();
        self.latest_root_by_relay.clear();
        self.pending_bundles.clear();
        self.seen_inbound_packets.clear();
        self.outbound_ack_counts.clear();
        self.confirm_samples_ms.clear();
        self.relay_share_keys.clear();
        self.relay_share_key_order.clear();
        self.last_published_root = None;
        self.last_published_receipts = 0;
        self.last_published_at = None;
        self.last_requested.clear();
        self.reply_cursors.clear();
        self.sent_receiver_keys.clear();
        self.recently_checked.clear();
        self.request_peer_cursor = 0;
    }

    /// Seeds `peer_reward_addrs` from a seal's share list (`last_seal_shares`).
    pub(super) fn seed_peer_reward_addrs(
        &mut self,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
    ) {
        for (share, _, reward_pk) in shares {
            if !matches!(share.work, WorkProof::EdgeRelay { .. }) {
                self.note_peer_reward_addr(share.author, *reward_pk);
            }
        }
    }

    /// Records a peer's validator -> reward address mapping from a verified non-relay share,
    /// using bounded LRU eviction (`4,096` cap) so the map never permanently saturates (`[S3-11]`).
    pub(super) fn note_peer_reward_addr(&mut self, author: Address, reward_pk: PublicKey) {
        const MAX_PEER_REWARD_ADDRS: usize = 4_096;
        let rew = relay_author_address(&reward_pk);
        if let std::collections::btree_map::Entry::Occupied(mut e) =
            self.peer_reward_addrs.entry(author)
        {
            e.insert(rew);
            if let Some(pos) = self.peer_reward_lru.iter().position(|a| *a == author) {
                self.peer_reward_lru.remove(pos);
            }
            self.peer_reward_lru.push_back(author);
            return;
        }
        while self.peer_reward_addrs.len() >= MAX_PEER_REWARD_ADDRS {
            if let Some(oldest) = self.peer_reward_lru.pop_front() {
                self.peer_reward_addrs.remove(&oldest);
            } else if let Some(&first) = self.peer_reward_addrs.keys().next() {
                self.peer_reward_addrs.remove(&first);
            } else {
                break;
            }
        }
        self.peer_reward_addrs.insert(author, rew);
        self.peer_reward_lru.push_back(author);
    }

    /// Records an accepted `EdgeRelay` share's `(author, author_pubkey)` for `self.epoch` with
    /// FIFO/LRU replacement so high-volume relays are never blocked by early saturation (`[S3-11]`).
    pub(super) fn note_relay_share_key(&mut self, author: Address, author_pk: PublicKey) {
        if let std::collections::btree_map::Entry::Occupied(mut e) =
            self.relay_share_keys.entry(author)
        {
            e.insert(author_pk);
            return;
        }
        while self.relay_share_keys.len() >= MAX_BUNDLES_PER_EPOCH {
            if let Some(oldest) = self.relay_share_key_order.pop_front() {
                self.relay_share_keys.remove(&oldest);
            } else if let Some(&first) = self.relay_share_keys.keys().next() {
                self.relay_share_keys.remove(&first);
            } else {
                break;
            }
        }
        self.relay_share_keys.insert(author, author_pk);
        self.relay_share_key_order.push_back(author);
    }

    /// Re-inserts active `EdgeRelay` authors into `share_meta` after `take_peer_share` (which
    /// prunes zero-weight authors when a CPU share sharing the same beneficiary arrives).
    pub(super) fn restore_relay_share_meta(
        &self,
        share_dag: &EpochShareDag,
        share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    ) {
        for (author, _, _) in share_dag.edge_relay_commitments() {
            if let Some(&pk) = self.relay_share_keys.get(&author) {
                share_meta.entry(author).or_insert((pk, pk));
            }
        }
    }

    /// Records one measured confirmation latency sample (in ms) for `self.epoch`.
    pub(super) fn record_confirm_ms(&mut self, latency_ms: u64) {
        if self.confirm_samples_ms.len() < MAX_CONFIRM_SAMPLES_PER_EPOCH {
            self.confirm_samples_ms
                .push(latency_ms.clamp(1, TARGET_MAX_MS));
        }
    }

    /// Canonical median confirmation latency (ms) observed during `self.epoch`, defaulting to
    /// `TARGET_GENESIS_MS` (`1_000`) when no samples were recorded, clamped to `[1, TARGET_MAX_MS]`.
    pub(super) fn epoch_confirm_ms(&self) -> u64 {
        median_confirm_ms(&self.confirm_samples_ms)
    }

    /// Locally observed median confirmation latency (ms), or `None` when this validator did not
    /// coordinate any fast-pay / pool-spend confirmation during `self.epoch`.
    pub(super) fn observed_confirm_ms(&self) -> Option<u64> {
        (!self.confirm_samples_ms.is_empty()).then(|| self.epoch_confirm_ms())
    }

    /// Proposed `confirm_ms` for `SealRelayRef`, clamped to `[TARGET_GENESIS_MS / 4,
    /// TARGET_GENESIS_MS * 4]` (`[250, 4_000] ms`) so mixed-version unpatched validators with
    /// zero local samples (which default to `1,000 ms` ± 4x) never reject valid proposals.
    pub(super) fn proposed_confirm_ms(&self) -> u64 {
        let min_compat = (xcr_ponc::TARGET_GENESIS_MS / 4).max(1);
        let max_compat = xcr_ponc::TARGET_GENESIS_MS
            .saturating_mul(4)
            .min(TARGET_MAX_MS);
        self.epoch_confirm_ms().clamp(min_compat, max_compat)
    }

    /// Checks and marks whether we may sign a new `RelayAckReceipt` for `(peer_relay_addr, kind, packet_digest)`.
    pub(super) fn claim_outbound_ack_slot(
        &mut self,
        peer_relay_addr: Address,
        traffic_kind: RelayTrafficKind,
        packet_digest: Hash32,
    ) -> bool {
        let count = self
            .outbound_ack_counts
            .get(&peer_relay_addr)
            .copied()
            .unwrap_or(0);
        if count >= MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH {
            return false;
        }
        if self.seen_inbound_packets.len() >= MAX_SEEN_INBOUND_PACKETS {
            return false;
        }
        let key = (peer_relay_addr, traffic_kind.as_u8(), packet_digest);
        if !self.seen_inbound_packets.insert(key) {
            return false;
        }
        self.outbound_ack_counts.insert(peer_relay_addr, count + 1);
        true
    }

    /// Inserts an already-verified [`SignedRelayReceipt`] earned by this node in `self.epoch`.
    pub(super) fn record_earned_receipt(&mut self, receipt: SignedRelayReceipt) -> bool {
        if receipt.epoch != self.epoch
            || receipt.relay_node == receipt.receiver_node
            || self.earned_receipts.len() >= MAX_RELAY_RECEIPTS_PER_BUNDLE
        {
            return false;
        }
        let key = (
            receipt.receiver_node,
            receipt.traffic_kind,
            receipt.packet_digest,
        );
        if !self.earned_keys.insert(key) {
            return false;
        }
        self.earned_receipts.push(receipt);
        true
    }

    /// Marks `(relay_node, receipt_root)` entries referenced by an active/proposed seal so they
    /// are strictly protected from eviction under bundle flood (`11 HIGH-02`).
    #[cfg(test)]
    pub(super) fn mark_seal_referenced(&mut self, entries: &[(Address, u32, Hash32)]) {
        self.mark_seal_referenced_for_round(self.highest_referenced_round, entries);
    }

    /// Marks `(relay_node, receipt_root)` entries pinned for BFT `round`, recording the highest
    /// round that referenced each root so abandoned earlier rounds can be pruned/evicted.
    pub(super) fn mark_seal_referenced_for_round(
        &mut self,
        round: u32,
        entries: &[(Address, u32, Hash32)],
    ) {
        self.highest_referenced_round = self.highest_referenced_round.max(round);
        for &(relay_node, _, root) in entries {
            let key = (relay_node, root);
            self.seal_referenced_roots.insert(key);
            let entry = self.seal_referenced_round.entry(key).or_insert(round);
            if round > *entry {
                *entry = round;
            }
        }
    }

    /// Retains pinned roots referenced by `active_roots` (current/locked/valid/decided/deferred
    /// seal bodies) or rounds `>= min_keep_round`, unpinning abandoned earlier rounds so
    /// `MAX_BUNDLES_PER_EPOCH = 256` can never deadlock across multi-round stalls.
    pub(super) fn prune_seal_referenced(
        &mut self,
        active_roots: &BTreeSet<(Address, Hash32)>,
        min_keep_round: u32,
    ) {
        let rounds = &mut self.seal_referenced_round;
        self.seal_referenced_roots.retain(|key| {
            let keep = active_roots.contains(key)
                || rounds.get(key).is_some_and(|&r| r >= min_keep_round);
            if !keep {
                rounds.remove(key);
            }
            keep
        });
    }

    /// Returns `true` if `(peer, root)` was recently checked and skipped/rejected within
    /// [`CHECKED_BUNDLE_COOLDOWN`], preventing repeated main-loop ML-DSA-65 verification storms.
    pub(super) fn was_recently_checked(
        &mut self,
        peer: SocketAddr,
        root: Hash32,
        now: Instant,
    ) -> bool {
        let canon = xcr_p2p::canonical_peer_addr(peer);
        self.recently_checked
            .get(&(canon, root))
            .is_some_and(|at| now.saturating_duration_since(*at) < CHECKED_BUNDLE_COOLDOWN)
    }

    /// Records that `(peer, root)` was checked at `now` and returned `Ok(None)` or `Err(false)`.
    pub(super) fn note_checked(&mut self, peer: SocketAddr, root: Hash32, now: Instant) {
        let canon = xcr_p2p::canonical_peer_addr(peer);
        if !self.recently_checked.contains_key(&(canon, root))
            && self.recently_checked.len() >= MAX_CHECKED_BUNDLES
        {
            self.recently_checked
                .retain(|_, at| now.saturating_duration_since(*at) < CHECKED_BUNDLE_COOLDOWN);
            if self.recently_checked.len() >= MAX_CHECKED_BUNDLES
                && let Some(oldest) = self
                    .recently_checked
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(&k, _)| k)
            {
                self.recently_checked.remove(&oldest);
            }
        }
        self.recently_checked.insert((canon, root), now);
    }

    /// Enforces `MAX_BUNDLES_PER_RELAY` and `MAX_BUNDLES_PER_EPOCH` before inserting a verified
    /// bundle `(relay_node, root)` of `receipt_len` receipts. Returns `true` when space is ready.
    fn make_room_for_bundle(
        &mut self,
        relay_node: Address,
        root: Hash32,
        receipt_len: usize,
    ) -> bool {
        let is_seal_referenced = self.seal_referenced_roots.contains(&(relay_node, root));
        // Per-relay author cap (`11 HIGH-02`): keep at most `MAX_BUNDLES_PER_RELAY` (`2`) cached
        // bundles per relay author, NEVER evicting seal-referenced roots, and only displacing an
        // existing unprotected bundle when the incoming bundle is strictly stronger (or explicitly
        // referenced by a live seal) so equal-size bundles never thrash and amplify across peers.
        let author_keys: Vec<(Address, Hash32)> = self
            .bundles_by_root
            .keys()
            .filter(|(addr, _)| *addr == relay_node)
            .copied()
            .collect();
        if author_keys.len() >= MAX_BUNDLES_PER_RELAY {
            let victim = author_keys
                .iter()
                .filter(|k| !self.seal_referenced_roots.contains(*k))
                .map(|&k| (k, self.bundles_by_root.get(&k).map_or(0, Vec::len)))
                .min_by_key(|&(_, len)| len);
            match victim {
                Some((victim_key, victim_len))
                    if is_seal_referenced || receipt_len > victim_len =>
                {
                    self.bundles_by_root.remove(&victim_key);
                    if self.latest_root_by_relay.get(&victim_key.0) == Some(&victim_key.1) {
                        self.latest_root_by_relay.remove(&victim_key.0);
                    }
                }
                // Allow explicitly seal-referenced bundles from verified committee proposals to
                // coexist across rounds even when `MAX_BUNDLES_PER_RELAY` slots are already
                // occupied by earlier seal-referenced roots (still bounded by `MAX_BUNDLES_PER_EPOCH`).
                None if is_seal_referenced => {}
                _ => return false,
            }
        }
        if self.bundles_by_root.len() >= MAX_BUNDLES_PER_EPOCH {
            // Evict the weakest UNPROTECTED bundle if this verified bundle carries strictly more
            // receipts (or is seal-referenced), preventing permanent low-volume saturation
            // (`[S3-11]`, `11 HIGH-02`) without falsely penalizing honest peers at capacity.
            let weakest = self
                .bundles_by_root
                .iter()
                .filter(|(k, _)| !self.seal_referenced_roots.contains(*k))
                .min_by_key(|(_, recs)| recs.len())
                .map(|(&(addr, r), recs)| ((addr, r), recs.len()));
            match weakest {
                Some((victim_key, victim_len))
                    if is_seal_referenced || receipt_len > victim_len =>
                {
                    self.bundles_by_root.remove(&victim_key);
                    if self.latest_root_by_relay.get(&victim_key.0) == Some(&victim_key.1) {
                        self.latest_root_by_relay.remove(&victim_key.0);
                    }
                }
                None if is_seal_referenced => {
                    // Deadlock breaker: if all 256 slots are pinned by older rounds, evict the
                    // oldest-round pinned entry strictly older than `incoming_round` so a newer
                    // round's seal-referenced bundle can NEVER be permanently dropped.
                    let incoming_round = self
                        .seal_referenced_round
                        .get(&(relay_node, root))
                        .copied()
                        .unwrap_or(self.highest_referenced_round);
                    let stale_pinned = self
                        .bundles_by_root
                        .iter()
                        .filter(|&(&k, _)| k != (relay_node, root))
                        .filter_map(|(&k, recs)| {
                            let vr = self.seal_referenced_round.get(&k).copied().unwrap_or(0);
                            (vr < incoming_round).then_some((k, vr, recs.len()))
                        })
                        .min_by_key(|&(_, vr, len)| (vr, len))
                        .map(|(k, _, _)| k);
                    let Some(victim_key) = stale_pinned else {
                        return false;
                    };
                    self.bundles_by_root.remove(&victim_key);
                    self.seal_referenced_roots.remove(&victim_key);
                    self.seal_referenced_round.remove(&victim_key);
                    if self.latest_root_by_relay.get(&victim_key.0) == Some(&victim_key.1) {
                        self.latest_root_by_relay.remove(&victim_key.0);
                    }
                }
                _ => return false,
            }
        }
        true
    }

    /// Inserts a locally constructed & verified relay bundle through the exact same
    /// `MAX_BUNDLES_PER_RELAY` / `MAX_BUNDLES_PER_EPOCH` bounds as remote bundles so a proposer
    /// never publishes a cap-bypassed bundle that peers cannot store.
    pub(super) fn insert_local_verified_bundle(
        &mut self,
        relay_node: Address,
        root: Hash32,
        receipts: Vec<SignedRelayReceipt>,
    ) -> bool {
        if self.bundles_by_root.contains_key(&(relay_node, root)) {
            self.latest_root_by_relay.insert(relay_node, root);
            return true;
        }
        if !self.make_room_for_bundle(relay_node, root, receipts.len()) {
            return false;
        }
        self.bundles_by_root.insert((relay_node, root), receipts);
        self.latest_root_by_relay.insert(relay_node, root);
        true
    }

    /// Returns `true` the first time `(relay_node, root)` is relayed in `self.epoch` (bounded to
    /// `MAX_SEEN_INBOUND_PACKETS`), preventing any eviction/re-ingress loop from re-broadcasting
    /// the same bundle more than once per epoch.
    pub(super) fn mark_relayed(&mut self, relay_node: Address, root: Hash32) -> bool {
        let key = (relay_node, root);
        if self.relayed_roots.contains(&key) {
            return false;
        }
        if self.relayed_roots.len() >= MAX_SEEN_INBOUND_PACKETS {
            return false;
        }
        self.relayed_roots.insert(key)
    }

    /// Verifies and stores a `RelayReceiptBundle` for `(epoch, relay_node)` using `bundles` to
    /// authenticate every `receiver_node`.
    ///
    /// Returns:
    /// - `Ok(Some(root))` if newly stored (new `(relay_node, root)`),
    /// - `Ok(None)` if valid and already stored or skipped at cache capacity,
    /// - `Err(true)` if at least one receipt's `receiver_node` bundle is missing (caller may queue
    ///   for retry once `ValidatorKeyBundle` arrives),
    /// - `Err(false)` if invalid (forged, self-signed, wrong epoch/chain/relay, or empty/over cap).
    pub(super) fn ingest_verified_bundle(
        &mut self,
        chain: &ChainDomain,
        epoch: EpochId,
        relay_node: Address,
        receipts: Vec<SignedRelayReceipt>,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Result<Option<Hash32>, bool> {
        if epoch != self.epoch {
            return Err(false);
        }
        let root = verify_relay_receipt_bundle(chain, epoch, relay_node, &receipts, bundles)
            .map_err(|err| matches!(err, RelayBundleVerifyError::MissingReceiverBundle(_)))?;
        if self.bundles_by_root.contains_key(&(relay_node, root)) {
            return Ok(None);
        }
        if !self.make_room_for_bundle(relay_node, root, receipts.len()) {
            return Ok(None);
        }
        self.bundles_by_root.insert((relay_node, root), receipts);
        self.latest_root_by_relay.insert(relay_node, root);
        Ok(Some(root))
    }

    /// Buffers a bundle that could not yet be verified because a receiver's key bundle is missing.
    pub(super) fn buffer_pending_bundle(
        &mut self,
        epoch: EpochId,
        relay_node: Address,
        receipts: Vec<SignedRelayReceipt>,
    ) {
        if epoch != self.epoch || receipts.is_empty() {
            return;
        }
        if self.pending_bundles.len() >= MAX_PENDING_BUNDLES {
            self.pending_bundles.pop_front();
        }
        self.pending_bundles
            .push_back((epoch, relay_node, receipts));
    }

    /// Returns the verified receipts matching `(relay_node, receipt_root)` in `self.epoch`, if held.
    pub(super) fn bundle_for(
        &self,
        relay_node: Address,
        receipt_root: Hash32,
    ) -> Option<&[SignedRelayReceipt]> {
        self.bundles_by_root
            .get(&(relay_node, receipt_root))
            .map(Vec::as_slice)
    }

    /// Read-only view of verified relay receipt bundles keyed by `(relay_node, receipt_root)`.
    pub(super) fn bundles_by_root(&self) -> &BTreeMap<(Address, Hash32), Vec<SignedRelayReceipt>> {
        &self.bundles_by_root
    }

    #[cfg(test)]
    pub(super) fn insert_bundle_for_test(
        &mut self,
        relay: Address,
        root: Hash32,
        receipts: Vec<SignedRelayReceipt>,
    ) {
        self.bundles_by_root.insert((relay, root), receipts);
    }

    /// Collects all verified receipts required by `commitments` (`(relay_node, packets, root)`).
    /// Returns `None` if any commitment's verified bundle is not currently held locally.
    pub(super) fn collect_receipts_for_commitments(
        &self,
        commitments: &[(Address, u32, Hash32)],
    ) -> Option<Vec<SignedRelayReceipt>> {
        collect_receipts_for_commitments(commitments, &self.bundles_by_root)
    }

    /// Stores the exact relay bundles for `(epoch, digest)` so peers catching up can fetch them
    /// via `RequestRelayReceipts`.
    pub(super) fn remember_seal_bundles(
        &mut self,
        epoch: EpochId,
        digest: Hash32,
        bundles: Vec<(Address, Vec<SignedRelayReceipt>)>,
    ) {
        if digest == Hash32::ZERO || bundles.is_empty() {
            return;
        }
        let key = (epoch, digest);
        if self.seal_bundles.insert(key, bundles).is_none() {
            self.seal_bundle_order.push_back(key);
            while self.seal_bundle_order.len() > RETAINED_SEAL_BUNDLE_EPOCHS * 4 {
                if let Some(old) = self.seal_bundle_order.pop_front() {
                    self.seal_bundles.remove(&old);
                }
            }
        }
    }
}

impl NodeState {
    /// Whether `ProtocolRules::edge_relay_rewards` is active in `self.consensus.active_epoch`.
    pub(super) fn edge_relay_rewards_active(&self) -> bool {
        self.config
            .rules
            .rules_at(self.consensus.active_epoch)
            .edge_relay_rewards
    }

    /// This node's canonical `EdgeRelay` share author & public key (`(author, author_pk)`).
    ///
    /// Uses `local_reward_pk` when it differs from `local_val_pk` so the node's `EdgeRelay` share
    /// (`reward: None`, `author_pk == reward_pk`) never collides with its CPU share
    /// (`author = local_address`, `reward_pk = local_reward_pk`) in `keys_named`, while both
    /// payouts land in the same `local_reward_pk.to_address()` reward account.
    pub(super) fn local_relay_identity(&self) -> (Address, PublicKey) {
        if self.identity.local_reward_pk != self.identity.local_val_pk {
            (
                relay_author_address(&self.identity.local_reward_pk),
                self.identity.local_reward_pk,
            )
        } else {
            (self.identity.local_address, self.identity.local_val_pk)
        }
    }

    /// Resolves the `EdgeRelay` author address for established peer `src` (`peer_val_addr`).
    fn resolve_peer_relay_addr(&self, peer_val_addr: Address) -> Address {
        if let Some(&(_, rew_pk)) = self.consensus.share_meta.get(&peer_val_addr) {
            return relay_author_address(&rew_pk);
        }
        if let Some(&rew_addr) = self
            .consensus
            .relay_book
            .peer_reward_addrs
            .get(&peer_val_addr)
        {
            return rew_addr;
        }
        if let Some((_, _, rew_pk)) = self
            .consensus
            .last_seal_shares
            .iter()
            .find(|(sh, _, _)| sh.author == peer_val_addr)
        {
            return relay_author_address(rew_pk);
        }
        peer_val_addr
    }

    /// Looks up a validator's [`HybridKeyBundle`] across live `validator_bundles`, `committee`,
    /// `committee_history`, and `seal_chain`.
    fn lookup_receiver_bundle(&self, receiver: &Address) -> Option<HybridKeyBundle> {
        if let Some(b) = self.consensus.validator_bundles.get(receiver) {
            return Some(b.clone());
        }
        if let Some(b) = self
            .consensus
            .committee
            .as_ref()
            .and_then(|c| c.key_bundle(receiver))
        {
            return Some(b.clone());
        }
        for c in &self.consensus.committee_history {
            if let Some(b) = c.key_bundle(receiver) {
                return Some(b.clone());
            }
        }
        self.durability.seal_chain.get_bundle(receiver)
    }

    /// Collects ONLY the receiver `HybridKeyBundle`s referenced by `receipts` (avoiding `O(|all
    /// validators|)` whole-map `validator_bundles.clone()` on every incoming bundle, `[S2-HIGH-2]`).
    fn receiver_bundles_for_receipts(
        &self,
        receipts: &[SignedRelayReceipt],
    ) -> BTreeMap<Address, HybridKeyBundle> {
        let mut out = BTreeMap::new();
        for r in receipts {
            if !out.contains_key(&r.receiver_node)
                && let Some(bundle) = self.lookup_receiver_bundle(&r.receiver_node)
            {
                out.insert(r.receiver_node, bundle);
            }
        }
        out
    }

    /// Collects ONLY the receiver `HybridKeyBundle`s needed by `commitments` for
    /// [`RelaySealContext`], eliminating full `validator_bundles` cloning (`[S2-HIGH-2]`).
    fn receiver_bundles_for_commitments(
        &self,
        commitments: &[(Address, u32, Hash32)],
    ) -> BTreeMap<Address, HybridKeyBundle> {
        let mut out = BTreeMap::new();
        for &(relay_node, _, receipt_root) in commitments {
            if let Some(receipts) = self
                .consensus
                .relay_book
                .bundle_for(relay_node, receipt_root)
            {
                for r in receipts {
                    if !out.contains_key(&r.receiver_node)
                        && let Some(bundle) = self.lookup_receiver_bundle(&r.receiver_node)
                    {
                        out.insert(r.receiver_node, bundle);
                    }
                }
            }
        }
        out
    }

    /// Collects ONLY the receiver `HybridKeyBundle`s needed by missing members of `committee`
    /// (`MD-16`), eliminating `~8 MiB` full `validator_bundles` clones on every BFT DAG tick and
    /// inbound vertex!
    pub(super) fn receiver_bundles_for_committee_missing(
        &self,
        committee: &QuorumCommittee,
    ) -> BTreeMap<Address, HybridKeyBundle> {
        let mut out = BTreeMap::new();
        for addr in committee.members_missing_key_bundles() {
            if let Some(bundle) = self.lookup_receiver_bundle(&addr) {
                out.insert(addr, bundle);
            }
        }
        out
    }

    /// Builds a merged map of all known receiver `HybridKeyBundle`s.
    #[allow(dead_code)]
    pub(super) fn known_receiver_bundles(&self) -> BTreeMap<Address, HybridKeyBundle> {
        let mut out = self.consensus.validator_bundles.clone();
        for (addr, bundle) in &self.durability.seal_chain.bundles {
            out.entry(*addr).or_insert_with(|| bundle.clone());
        }
        if let Some(c) = &self.consensus.committee {
            for m in c.members() {
                if let Some(b) = c.key_bundle(&m.address) {
                    out.entry(m.address).or_insert_with(|| b.clone());
                }
            }
        }
        out
    }

    /// Signs and sends a [`P2pMessage::RelayAckReceipt`] back to `src` after this node verified
    /// an eligible sender-motivated packet forwarded by `src`.
    pub(super) fn maybe_issue_relay_ack(
        &mut self,
        src: SocketAddr,
        traffic_kind: RelayTrafficKind,
        tag_byte: u8,
        item_digest: &Hash32,
    ) {
        if self.consensus.standby_locked
            || self.consensus.active_epoch == EpochId(0)
            || !self.edge_relay_rewards_active()
        {
            return;
        }
        let Some(comm) = &self.consensus.committee else {
            return;
        };
        if comm.get_member(&self.identity.local_address).is_none() {
            return;
        }
        let Some(peer_val_addr) = self
            .peers
            .sessions
            .get(&src)
            .filter(|p| p.hello.is_some())
            .map(|p| self.effective_peer_validator_addr(src, p))
        else {
            return;
        };
        if peer_val_addr == self.identity.local_address {
            return;
        }
        let peer_relay_addr = self.resolve_peer_relay_addr(peer_val_addr);
        let (local_relay_addr, _) = self.local_relay_identity();
        if peer_relay_addr == self.identity.local_address || peer_relay_addr == local_relay_addr {
            return;
        }
        let packet_digest = relay_packet_digest(tag_byte, item_digest);
        if !self.consensus.relay_book.claim_outbound_ack_slot(
            peer_relay_addr,
            traffic_kind,
            packet_digest,
        ) {
            return;
        }
        let chain = self.config.chain;
        let epoch = self.consensus.active_epoch;
        let Some(receipt) = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            peer_relay_addr,
            traffic_kind,
            packet_digest,
            self.identity.identity.validator_keypair_mut(),
        ) else {
            return;
        };
        let _ = send_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            src,
            &P2pMessage::RelayAckReceipt { receipt },
        );
    }

    /// Handles an incoming [`P2pMessage::RelayAckReceipt`] from a receiver node we forwarded
    /// traffic to.
    pub(super) fn on_relay_ack_receipt(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RelayAckReceipt { receipt } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked
            || self.consensus.active_epoch == EpochId(0)
            || !self.edge_relay_rewards_active()
            || receipt.epoch != self.consensus.active_epoch
            || !self.peers.p2p_request_budget.allow_request(src, now)
        {
            return Ok(Flow::Continue);
        }
        let (local_relay_addr, _) = self.local_relay_identity();
        if receipt.relay_node != local_relay_addr || receipt.receiver_node == local_relay_addr {
            return Ok(Flow::Continue);
        }
        // Only credit receipts from current committee members (guaranteed eligible PoNC receivers
        // on every validator, preventing non-mining Sybils from poisoning our `receipt_root`).
        let is_eligible_receiver = self
            .consensus
            .committee
            .as_ref()
            .is_some_and(|c| c.get_member(&receipt.receiver_node).is_some());
        if !is_eligible_receiver {
            return Ok(Flow::Continue);
        }
        let Some(bundle) = self.lookup_receiver_bundle(&receipt.receiver_node) else {
            return Ok(Flow::Continue);
        };
        if !receipt.verify_with_bundle(&self.config.chain, self.consensus.active_epoch, &bundle) {
            self.record_peer_misbehavior(src, 2);
            return Ok(Flow::Continue);
        }
        if self.consensus.relay_book.record_earned_receipt(receipt) {
            self.maybe_publish_local_relay_bundle(false);
        }
        Ok(Flow::Continue)
    }

    /// Handles an incoming [`P2pMessage::RelayReceiptBundle`] from a peer, verifies every receipt
    /// signature against known receiver [`HybridKeyBundle`]s, caches it by `(relay_node, root)`,
    /// and re-gossips newly accepted bundles once.
    pub(super) fn on_relay_receipt_bundle(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RelayReceiptBundle {
            epoch,
            relay_node,
            receipts,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked
            || !self.config.rules.rules_at(epoch).edge_relay_rewards
            || epoch != self.consensus.active_epoch
            || receipts.is_empty()
            || receipts.len() > MAX_RELAY_RECEIPTS_PER_BUNDLE
        {
            return Ok(Flow::Continue);
        }
        // Drop duplicate/already-relayed non-seal bundles BEFORE consuming the shared per-peer
        // request budget so an unpatched peer flooding duplicate bundles cannot starve its own
        // `SealVote`s. Always admit missing bundles explicitly referenced by an active seal
        // proposal even if they were previously seen/evicted or the peer's request budget is busy.
        let fast_root = compute_receipt_root(epoch, relay_node, &receipts);
        let is_seal_ref = self
            .consensus
            .relay_book
            .seal_referenced_roots
            .contains(&(relay_node, fast_root));
        if self
            .consensus
            .relay_book
            .bundles_by_root
            .contains_key(&(relay_node, fast_root))
            || (!is_seal_ref
                && self
                    .consensus
                    .relay_book
                    .relayed_roots
                    .contains(&(relay_node, fast_root)))
        {
            return Ok(Flow::Continue);
        }
        if self
            .consensus
            .relay_book
            .was_recently_checked(src, fast_root, now)
        {
            return Ok(Flow::Continue);
        }
        let allowed = if is_seal_ref {
            self.peers.p2p_request_budget.allow_consensus_request(src, now)
        } else {
            self.peers.p2p_request_budget.allow_gossip_request(src, now)
        };
        if !allowed {
            return Ok(Flow::Continue);
        }
        let bundles = self.receiver_bundles_for_receipts(&receipts);
        match self.consensus.relay_book.ingest_verified_bundle(
            &self.config.chain,
            epoch,
            relay_node,
            receipts.clone(),
            &bundles,
        ) {
            Ok(Some(root)) => {
                self.register_verified_relay_bundle_if_better(
                    relay_node,
                    root,
                    receipts.len() as u32,
                );
                if self.consensus.relay_book.mark_relayed(relay_node, root) {
                    let msg = P2pMessage::RelayReceiptBundle {
                        epoch,
                        relay_node,
                        receipts,
                    };
                    if is_seal_ref {
                        self.broadcast_to_committee(Some(src), &msg);
                    } else {
                        broadcast_encrypted(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            Some(src),
                            &msg,
                        );
                    }
                }
            }
            Ok(None) => {
                self.consensus
                    .relay_book
                    .note_checked(src, fast_root, now);
            }
            Err(true) => {
                self.consensus
                    .relay_book
                    .buffer_pending_bundle(epoch, relay_node, receipts);
            }
            Err(false) => {
                self.consensus
                    .relay_book
                    .note_checked(src, fast_root, now);
                self.record_peer_misbehavior(src, 2);
            }
        }
        Ok(Flow::Continue)
    }

    /// Registers `(relay_node, receipt_root, receipt_count)` on `share_dag` ONLY when it
    /// strictly improves over any already-held verified `EdgeRelay` commitment for `relay_node`
    /// (preventing `epoch_dag`'s single-slot overwrite from churning equal/post-24 roots).
    pub(super) fn register_verified_relay_bundle_if_better(
        &mut self,
        relay_node: Address,
        receipt_root: Hash32,
        receipt_count: u32,
    ) {
        let already_at_or_better = self
            .consensus
            .share_dag
            .edge_relay_commitments()
            .into_iter()
            .find(|(addr, _, _)| *addr == relay_node)
            .is_some_and(|(_, cur_pkts, cur_root)| {
                self.consensus
                    .relay_book
                    .bundle_for(relay_node, cur_root)
                    .is_some()
                    && (cur_pkts as usize >= xcr_epoch_kernel::relay_bundle::MAX_LOCAL_RELAY_BUNDLE_RECEIPTS
                        || receipt_count <= cur_pkts)
            });
        if !already_at_or_better {
            self.consensus.share_dag.register_verified_relay_bundle(
                relay_node,
                receipt_root,
                receipt_count,
            );
        }
    }

    /// Unpins `seal_referenced_roots` from abandoned earlier BFT rounds while keeping every root
    /// referenced by locked, valid, decided, current-round, or near-current deferred proposals.
    pub(super) fn prune_stale_seal_referenced_relay_roots(&mut self) {
        let Some((active_roots, min_keep_round)) = self
            .consensus
            .seal
            .round
            .as_ref()
            .map(seal_agreement::SealRound::active_relay_roots)
        else {
            return;
        };
        self.consensus
            .relay_book
            .prune_seal_referenced(&active_roots, min_keep_round);
    }

    /// Handles an incoming [`P2pMessage::RequestRelayReceipts`], sending up to
    /// [`MAX_RELAY_BUNDLES_PER_REPLY`] rotating cached `RelayReceiptBundle`s (preceded by up to
    /// [`MAX_RELAY_KEY_BUNDLES_PER_REPLY`] needed receiver `ValidatorKeyBundle`s) so replies stay
    /// safely below `MAX_COMMITTEE_QUEUED_PER_PEER = 512` and `MAX_PENDING_PER_PEER = 8`.
    pub(super) fn on_request_relay_receipts(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestRelayReceipts {
            epoch,
            receipt_bundle_digest,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked
            || !self.config.rules.rules_at(epoch).edge_relay_rewards
        {
            return Ok(Flow::Continue);
        }
        let is_exact_seal = self
            .consensus
            .relay_book
            .seal_bundles
            .contains_key(&(epoch, receipt_bundle_digest));
        let is_active_seal_ref = epoch == self.consensus.active_epoch
            && receipt_bundle_digest != Hash32::ZERO
            && !self.consensus.relay_book.seal_referenced_roots.is_empty();
        let is_priority = is_exact_seal || is_active_seal_ref;
        let allowed = if is_priority {
            self.peers.p2p_request_budget.allow_consensus_request(src, now)
        } else {
            self.peers.p2p_request_budget.allow_gossip_request(src, now)
        };
        if !allowed {
            return Ok(Flow::Continue);
        }
        let to_send: Vec<(Address, Vec<SignedRelayReceipt>)> = if let Some(saved) = self
            .consensus
            .relay_book
            .seal_bundles
            .get(&(epoch, receipt_bundle_digest))
        {
            saved.clone()
        } else if epoch == self.consensus.active_epoch {
            let mut entries = Vec::new();
            let mut seen_keys: BTreeSet<(Address, Hash32)> = BTreeSet::new();
            for &(relay_node, root) in &self.consensus.relay_book.seal_referenced_roots {
                if let Some(recs) = self
                    .consensus
                    .relay_book
                    .bundles_by_root
                    .get(&(relay_node, root))
                    && seen_keys.insert((relay_node, root))
                {
                    entries.push((relay_node, recs.clone()));
                }
            }
            for (&relay_node, &root) in &self.consensus.relay_book.latest_root_by_relay {
                if seen_keys.insert((relay_node, root))
                    && let Some(recs) = self
                        .consensus
                        .relay_book
                        .bundles_by_root
                        .get(&(relay_node, root))
                {
                    entries.push((relay_node, recs.clone()));
                }
            }
            entries
        } else {
            Vec::new()
        };
        if to_send.is_empty() {
            return Ok(Flow::Continue);
        }
        let total = to_send.len();
        let canon_src = xcr_p2p::canonical_peer_addr(src);
        let cursor_key = (canon_src, epoch, receipt_bundle_digest);
        let start = self
            .consensus
            .relay_book
            .reply_cursors
            .get(&cursor_key)
            .copied()
            .unwrap_or(0)
            % total;
        let take_count = total.min(MAX_RELAY_BUNDLES_PER_REPLY);
        let mut selected = Vec::with_capacity(take_count);
        for i in 0..take_count {
            selected.push(to_send[(start + i) % total].clone());
        }
        if !self
            .consensus
            .relay_book
            .reply_cursors
            .contains_key(&cursor_key)
            && self.consensus.relay_book.reply_cursors.len() >= MAX_REPLY_CURSORS
            && let Some(first) = self.consensus.relay_book.reply_cursors.keys().next().copied()
        {
            self.consensus.relay_book.reply_cursors.remove(&first);
        }
        self.consensus
            .relay_book
            .reply_cursors
            .insert(cursor_key, (start + take_count) % total);

        let mut sent_receivers = BTreeSet::new();
        let mut keys_sent = 0usize;
        'keys: for (_, receipts) in &selected {
            for r in receipts {
                if keys_sent >= MAX_RELAY_KEY_BUNDLES_PER_REPLY {
                    break 'keys;
                }
                if !sent_receivers.insert(r.receiver_node) {
                    continue;
                }
                let recently_sent = self
                    .consensus
                    .relay_book
                    .sent_receiver_keys
                    .get(&(canon_src, r.receiver_node))
                    .is_some_and(|at| {
                        now.saturating_duration_since(*at) < RELAY_KEY_BUNDLE_RESEND_COOLDOWN
                    });
                if recently_sent {
                    continue;
                }
                if let Some(bundle) = self.lookup_receiver_bundle(&r.receiver_node) {
                    let msg = P2pMessage::ValidatorKeyBundle { bundle };
                    if !self.peers.p2p_request_budget.allow_response_bytes(
                        src,
                        msg.encoded_size_hint(),
                        is_priority,
                        now,
                    ) {
                        break 'keys;
                    }
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        src,
                        &msg,
                    );
                    if !self
                        .consensus
                        .relay_book
                        .sent_receiver_keys
                        .contains_key(&(canon_src, r.receiver_node))
                        && self.consensus.relay_book.sent_receiver_keys.len()
                            >= MAX_SENT_RECEIVER_KEYS
                    {
                        self.consensus.relay_book.sent_receiver_keys.retain(|_, at| {
                            now.saturating_duration_since(*at) < RELAY_KEY_BUNDLE_RESEND_COOLDOWN
                        });
                        if self.consensus.relay_book.sent_receiver_keys.len()
                            >= MAX_SENT_RECEIVER_KEYS
                            && let Some(oldest) = self
                                .consensus
                                .relay_book
                                .sent_receiver_keys
                                .iter()
                                .min_by_key(|(_, at)| **at)
                                .map(|(&k, _)| k)
                        {
                            self.consensus.relay_book.sent_receiver_keys.remove(&oldest);
                        }
                    }
                    self.consensus
                        .relay_book
                        .sent_receiver_keys
                        .insert((canon_src, r.receiver_node), now);
                    keys_sent += 1;
                }
            }
        }
        for (relay_node, receipts) in selected {
            let msg = P2pMessage::RelayReceiptBundle {
                epoch,
                relay_node,
                receipts,
            };
            if !self.peers.p2p_request_budget.allow_response_bytes(
                src,
                msg.encoded_size_hint(),
                is_priority,
                now,
            ) {
                break;
            }
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                src,
                &msg,
            );
        }
        Ok(Flow::Continue)
    }

    /// Re-checks any pending `RelayReceiptBundle`s that were waiting on receiver `ValidatorKeyBundle`s.
    pub(super) fn retry_pending_relay_bundles(&mut self) {
        if self.consensus.relay_book.pending_bundles.is_empty() || !self.edge_relay_rewards_active()
        {
            return;
        }
        let pending = std::mem::take(&mut self.consensus.relay_book.pending_bundles);
        let mut still_pending = VecDeque::new();
        for (epoch, relay_node, receipts) in pending {
            if epoch != self.consensus.active_epoch {
                continue;
            }
            let bundles = self.receiver_bundles_for_receipts(&receipts);
            match self.consensus.relay_book.ingest_verified_bundle(
                &self.config.chain,
                epoch,
                relay_node,
                receipts.clone(),
                &bundles,
            ) {
                Ok(Some(root)) => {
                    self.register_verified_relay_bundle_if_better(
                        relay_node,
                        root,
                        receipts.len() as u32,
                    );
                    if self.consensus.relay_book.mark_relayed(relay_node, root) {
                        broadcast_encrypted(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            None,
                            &P2pMessage::RelayReceiptBundle {
                                epoch,
                                relay_node,
                                receipts,
                            },
                        );
                    }
                }
                Ok(None) | Err(false) => {}
                Err(true) => still_pending.push_back((epoch, relay_node, receipts)),
            }
        }
        self.consensus.relay_book.pending_bundles = still_pending;
    }

    /// Publishes (or updates) this node's local `EdgeRelay` share and gossips its matching
    /// `RelayReceiptBundle` once it has verified receipts from at least `min_distinct_relay_peers`.
    pub(super) fn maybe_publish_local_relay_bundle(&mut self, force: bool) {
        if self.consensus.standby_locked
            || self.peers.awaiting_initial_sync
            || self.peers.wan_sync.peer.is_some()
            || self.consensus.active_epoch == EpochId(0)
            || !self.edge_relay_rewards_active()
            || self.consensus.committee.is_none()
            || self.consensus.relay_book.earned_receipts.is_empty()
        {
            return;
        }
        // Freeze local EdgeRelay root upgrades once seal voting opens (allow first-ever publish
        // on `force == true` only if this node has not published any bundle yet this epoch).
        if self.is_seal_voting_frozen()
            && (!force || self.consensus.relay_book.last_published_root.is_some())
        {
            return;
        }
        if self.consensus.relay_book.last_published_root.is_some()
            && self.consensus.relay_book.last_published_receipts
                >= xcr_epoch_kernel::relay_bundle::MAX_LOCAL_RELAY_BUNDLE_RECEIPTS
        {
            return;
        }
        let now = Instant::now();
        if !force
            && self
                .consensus
                .relay_book
                .last_published_at
                .is_some_and(|t| now.saturating_duration_since(t) < RELAY_PUBLISH_INTERVAL)
        {
            return;
        }
        let epoch = self.consensus.active_epoch;
        let (local_relay_addr, local_relay_pk) = self.local_relay_identity();
        let selected = select_publishable_bundle(
            epoch,
            local_relay_addr,
            &self.consensus.relay_book.earned_receipts,
        );
        if selected.is_empty() {
            return;
        }
        let distinct_receivers: BTreeSet<Address> =
            selected.iter().map(|r| r.receiver_node).collect();
        if distinct_receivers.len() < min_distinct_relay_peers(self.config.cfg.network) {
            return;
        }
        let receipt_root = compute_receipt_root(epoch, local_relay_addr, &selected);
        if receipt_root == Hash32::ZERO {
            return;
        }
        if self.consensus.relay_book.last_published_root == Some(receipt_root)
            || (self.consensus.relay_book.last_published_root.is_some()
                && selected.len() <= self.consensus.relay_book.last_published_receipts)
        {
            return;
        }
        let pow_bits = self.consensus.share_dag.effective_edge_relay_pow_bits();
        let Some(relay_share) = ComputeShare::mine_edge_relay_share(
            epoch,
            &self.consensus.active_epoch_seed,
            local_relay_addr,
            Vec::new(),
            selected.len() as u32,
            receipt_root,
            pow_bits,
        ) else {
            return;
        };
        if !self.consensus.relay_book.insert_local_verified_bundle(
            local_relay_addr,
            receipt_root,
            selected.clone(),
        ) {
            return;
        }
        // Register the verified local receipt commitment and relay reward address on `share_dag`
        // BEFORE admission so `check_edge_relay_auth` accepts nodes whose `node.wallet` reward
        // address differs from their validator CPU share author (`CLAIM-MINE-02`).
        self.register_verified_relay_bundle_if_better(
            local_relay_addr,
            receipt_root,
            selected.len() as u32,
        );
        self.consensus
            .share_dag
            .add_eligible_edge_relay(local_relay_addr);
        if self
            .consensus
            .share_dag
            .upsert_best_edge_relay_share(relay_share.clone())
            != Ok(true)
        {
            return;
        }
        self.consensus
            .relay_book
            .note_relay_share_key(local_relay_addr, local_relay_pk);
        self.consensus
            .share_meta
            .insert(local_relay_addr, (local_relay_pk, local_relay_pk));
        self.consensus
            .relay_book
            .mark_relayed(local_relay_addr, receipt_root);
        self.consensus.relay_book.last_published_root = Some(receipt_root);
        self.consensus.relay_book.last_published_receipts = selected.len();
        self.consensus.relay_book.last_published_at = Some(now);

        // Broadcast bundle FIRST so peers hold the receipts when the share & seal arrive.
        broadcast_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            None,
            &P2pMessage::RelayReceiptBundle {
                epoch,
                relay_node: local_relay_addr,
                receipts: selected,
            },
        );
        self.broadcast_share_gossip(
            None,
            &P2pMessage::GossipShare {
                share: relay_share,
                author_pubkey: local_relay_pk,
                reward_pubkey: local_relay_pk,
            },
        );
    }

    /// Periodic maintenance hook for relay rewards (called from `NodeState::maintenance`).
    pub(super) fn tend_relay_rewards(&mut self) {
        if !self.edge_relay_rewards_active() {
            return;
        }
        self.retry_pending_relay_bundles();
        self.maybe_publish_local_relay_bundle(false);
    }

    /// Prepares the relay portion of a newly proposed seal:
    /// 1. Filters out any `EdgeRelay` share whose verified bundle is not held locally OR whose
    ///    author is not consensus-eligible (`DA-P3-1`: active committee / `eligible_relays` or
    ///    backed by a `CpuVm`/`RecursiveZkState` share author/reward in `shares`).
    /// 2. Computes `SealRelayRef` (`receipt_bundle_digest`, `confirm_ms`, `relay_count`).
    /// 3. Remembers all included bundles for `RequestRelayReceipts` and pushes at most
    ///    [`MAX_SEAL_RELAY_PUSH_PER_PROPOSAL`] un-relayed bundles to committee peers.
    pub(super) fn prepare_seal_relay_ref(
        &mut self,
        epoch: EpochId,
        shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    ) -> SealRelayRef {
        self.maybe_publish_local_relay_bundle(true);
        self.consensus
            .relay_book
            .restore_relay_share_meta(&self.consensus.share_dag, &mut self.consensus.share_meta);
        let mut eligible_relays = self
            .eligible_edge_relays_for_epoch(epoch)
            .unwrap_or_default();
        for (sh, _, _) in shares.iter() {
            if matches!(
                sh.work,
                WorkProof::CpuVm { .. } | WorkProof::RecursiveZkState { .. }
            ) {
                eligible_relays.insert(sh.author);
                if let Some(rew_addr) = sh.reward {
                    eligible_relays.insert(rew_addr);
                }
            }
        }
        shares.retain(|(sh, _, _)| match sh.work {
            WorkProof::EdgeRelay { receipt_root, .. } => {
                receipt_root != Hash32::ZERO
                    && eligible_relays.contains(&sh.author)
                    && self
                        .consensus
                        .relay_book
                        .bundle_for(sh.author, receipt_root)
                        .is_some()
            }
            _ => true,
        });
        let commitments: Vec<(Address, u32, Hash32)> = shares
            .iter()
            .filter_map(|(sh, _, _)| match sh.work {
                WorkProof::EdgeRelay {
                    relayed_packets,
                    receipt_root,
                } => Some((sh.author, relayed_packets, receipt_root)),
                _ => None,
            })
            .collect();
        let cur_round = self
            .consensus
            .seal
            .round
            .as_ref()
            .map_or(0, |r| r.engine.round());
        self.consensus
            .relay_book
            .mark_seal_referenced_for_round(cur_round, &commitments);
        let relay_ref = build_seal_relay_ref(
            epoch,
            &commitments,
            self.consensus.relay_book.proposed_confirm_ms(),
        );
        let mut to_broadcast = Vec::with_capacity(commitments.len());
        for &(relay_node, _, receipt_root) in &commitments {
            if let Some(receipts) = self
                .consensus
                .relay_book
                .bundle_for(relay_node, receipt_root)
            {
                to_broadcast.push((relay_node, receipts.to_vec()));
            }
        }
        if !to_broadcast.is_empty() {
            self.consensus.relay_book.remember_seal_bundles(
                epoch,
                relay_ref.receipt_bundle_digest,
                to_broadcast.clone(),
            );
            let mut pushed = 0usize;
            for (relay_node, receipts) in to_broadcast {
                if pushed >= MAX_SEAL_RELAY_PUSH_PER_PROPOSAL {
                    break;
                }
                let root = compute_receipt_root(epoch, relay_node, &receipts);
                if self.consensus.relay_book.mark_relayed(relay_node, root) {
                    self.broadcast_to_committee(
                        None,
                        &P2pMessage::RelayReceiptBundle {
                            epoch,
                            relay_node,
                            receipts,
                        },
                    );
                    pushed += 1;
                }
            }
        }
        relay_ref
    }

    /// Requests missing relay receipt bundles for `(epoch, digest)` with cooldown.
    pub(super) fn request_missing_relay_receipts(
        &mut self,
        epoch: EpochId,
        receipt_bundle_digest: Hash32,
        from: Option<SocketAddr>,
    ) {
        let now = Instant::now();
        let key = (epoch, receipt_bundle_digest);
        if self
            .consensus
            .relay_book
            .last_requested
            .get(&key)
            .is_some_and(|t| now.saturating_duration_since(*t) < RELAY_REQUEST_COOLDOWN)
        {
            return;
        }
        self.consensus.relay_book.last_requested.insert(key, now);
        let req = P2pMessage::RequestRelayReceipts {
            epoch,
            receipt_bundle_digest,
        };
        match from {
            Some(peer) => {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    peer,
                    &req,
                );
            }
            None => {
                let targets = self.committee_or_mesh_targets(None);
                if targets.is_empty() {
                    broadcast_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        None,
                        &req,
                    );
                } else {
                    let n = targets.len();
                    let start = self.consensus.relay_book.request_peer_cursor % n;
                    let take = n.min(MAX_RELAY_REQUEST_PEERS_PER_TICK);
                    self.consensus.relay_book.request_peer_cursor = (start + take) % n;
                    for i in 0..take {
                        let peer = targets[(start + i) % n];
                        let _ = send_encrypted(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            peer,
                            &req,
                        );
                    }
                }
            }
        }
    }

    /// Judges a proposed seal's `reserves.relay` field against `commitments` (`EdgeRelay` shares
    /// inside `verified.dag.edge_relay_commitments()`).
    ///
    /// Returns `None` when valid and all required receipt bundles are held locally; otherwise returns
    /// `Some(Verdict::Invalid)` or `Some(Verdict::AwaitingOps)` (after requesting missing bundles).
    pub(super) fn judge_seal_relay_commitments(
        &mut self,
        epoch: EpochId,
        commitments: &[(Address, u32, Hash32)],
        reserves: &SealReserves,
        from: Option<SocketAddr>,
    ) -> Option<Verdict> {
        let active = self.config.rules.rules_at(epoch).edge_relay_rewards;
        let mut verdict = judge_seal_relay_commitments(
            active,
            epoch,
            commitments,
            reserves,
            &self.consensus.relay_book.bundles_by_root,
        );
        if verdict == Some(Verdict::AwaitingOps) {
            self.retry_pending_relay_bundles();
            verdict = judge_seal_relay_commitments(
                active,
                epoch,
                commitments,
                reserves,
                &self.consensus.relay_book.bundles_by_root,
            );
            if verdict == Some(Verdict::AwaitingOps)
                && let Some(relay_ref) = reserves.relay
            {
                self.request_missing_relay_receipts(epoch, relay_ref.receipt_bundle_digest, from);
            }
        }
        verdict
    }

    /// Ensures all relay bundles for a decided seal are held locally before applying it; returns
    /// `true` if the seal must be held back while fetching missing bundles.
    pub(super) fn need_relay_bundles_for_decided_seal(
        &mut self,
        epoch: EpochId,
        verified: &VerifiedSeal,
        reserves: &SealReserves,
        from: Option<SocketAddr>,
    ) -> bool {
        if !self.config.rules.rules_at(epoch).edge_relay_rewards {
            return false;
        }
        let Some(relay_ref) = reserves.relay else {
            return false;
        };
        let commitments = verified.dag.edge_relay_commitments();
        if commitments.is_empty() {
            return false;
        }
        self.retry_pending_relay_bundles();
        if self
            .consensus
            .relay_book
            .collect_receipts_for_commitments(&commitments)
            .is_some()
        {
            return false;
        }
        self.request_missing_relay_receipts(epoch, relay_ref.receipt_bundle_digest, from);
        true
    }

    /// Builds the [`RelaySealContext`] for applying `epoch`'s seal, and records its bundles in
    /// `seal_bundles` so lagging peers can fetch them via `RequestRelayReceipts`.
    pub(super) fn build_relay_seal_context(
        &mut self,
        epoch: EpochId,
        verified: &VerifiedSeal,
        reserves: &SealReserves,
    ) -> Option<RelaySealContext> {
        let active = self.config.rules.rules_at(epoch).edge_relay_rewards;
        let commitments = verified.dag.edge_relay_commitments();
        let receiver_bundles = self.receiver_bundles_for_commitments(&commitments);
        let ctx = build_relay_seal_context(
            active,
            self.config.chain,
            verified,
            reserves,
            &self.consensus.relay_book.bundles_by_root,
            receiver_bundles,
        )?;
        if let Some(relay_ref) = reserves.relay {
            let commitments = verified.dag.edge_relay_commitments();
            if !commitments.is_empty() {
                let mut bundles = Vec::with_capacity(commitments.len());
                for &(relay_node, _, receipt_root) in &commitments {
                    if let Some(r) = self
                        .consensus
                        .relay_book
                        .bundle_for(relay_node, receipt_root)
                    {
                        bundles.push((relay_node, r.to_vec()));
                    }
                }
                self.consensus.relay_book.remember_seal_bundles(
                    epoch,
                    relay_ref.receipt_bundle_digest,
                    bundles,
                );
            }
        }
        Some(ctx)
    }
}

/// Deterministic release-suite probe for `mesh.relay_rewards`.
pub(super) fn release_probe_line() -> String {
    let empty_digest = compute_seal_relay_bundle_digest(EpochId(1), &[]);
    let sample_digest = compute_seal_relay_bundle_digest(
        EpochId(1),
        &[(Address::from_bytes([0x11; 32]), 3, Hash32([0x22; 32]))],
    );
    let mut book = RelayBook::new(EpochId(1));
    let default_ms = book.epoch_confirm_ms();
    book.record_confirm_ms(120);
    book.record_confirm_ms(400);
    book.record_confirm_ms(200);
    let median_ms = book.epoch_confirm_ms();
    format!(
        "mesh.relay_rewards empty_zero={} non_empty={} default_ms={default_ms} median_ms={median_ms}",
        empty_digest == Hash32::ZERO,
        sample_digest != Hash32::ZERO,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_ponc::TARGET_GENESIS_MS;

    fn hybrid_identity(seed: [u8; 32]) -> (PeerIdentity, HybridKeyBundle) {
        let id = PeerIdentity::from_seed(seed);
        let bundle = id.validator_key_bundle().clone();
        (id, bundle)
    }

    /// Proves CLAIM-MINE-02: forged, tampered, wrong-epoch, wrong-chain, unknown-Sybil, and
    /// self-signed relay receipt bundles are rejected by `RelayBook`, while genuine receipts from
    /// distinct eligible receivers are accepted, bounded, and hashed deterministically.
    #[test]
    fn relay_book_rejects_forged_self_and_sybil_bundles_and_accepts_genuine() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let other_chain = NetworkProfile::Mainnet.chain_domain();
        let epoch = EpochId(3);
        let relay = Address::from_bytes([0xaa; 32]);

        let (mut r1_id, r1_bundle) = hybrid_identity([1u8; 32]);
        let (mut r2_id, r2_bundle) = hybrid_identity([2u8; 32]);
        let (mut sybil_id, _sybil_bundle) = hybrid_identity([3u8; 32]);

        let mut known_bundles = BTreeMap::new();
        known_bundles.insert(r1_id.address(), r1_bundle);
        known_bundles.insert(r2_id.address(), r2_bundle);

        let pkt1 = relay_packet_digest(1, &Hash32([0x10; 32]));
        let pkt2 = relay_packet_digest(2, &Hash32([0x20; 32]));
        let good1 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::FastPayment,
            pkt1,
            r1_id.validator_keypair_mut(),
        )
        .expect("signed by r1");
        let good2 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::ContractOp,
            pkt2,
            r2_id.validator_keypair_mut(),
        )
        .expect("signed by r2");

        let mut book = RelayBook::new(epoch);

        // 1. Forged signature rejected.
        let mut forged = good1.clone();
        forged.signature[10] ^= 0xff;
        assert_eq!(
            book.ingest_verified_bundle(&chain, epoch, relay, vec![forged], &known_bundles),
            Err(false)
        );

        // 2. Wrong epoch rejected.
        assert_eq!(
            book.ingest_verified_bundle(
                &chain,
                EpochId(epoch.0 + 1),
                relay,
                vec![good1.clone()],
                &known_bundles,
            ),
            Err(false)
        );

        // 3. Wrong chain rejected.
        let wrong_chain_receipt = SignedRelayReceipt::sign_with_hybrid(
            other_chain,
            epoch,
            relay,
            RelayTrafficKind::FastPayment,
            pkt1,
            r1_id.validator_keypair_mut(),
        )
        .expect("signed on mainnet chain");
        assert_eq!(
            book.ingest_verified_bundle(
                &chain,
                epoch,
                relay,
                vec![wrong_chain_receipt],
                &known_bundles,
            ),
            Err(false)
        );

        // 4. Self-receipt rejected even if fabricated manually.
        let mut self_receipt = good1.clone();
        self_receipt.relay_node = self_receipt.receiver_node;
        assert_eq!(
            book.ingest_verified_bundle(
                &chain,
                epoch,
                self_receipt.relay_node,
                vec![self_receipt],
                &known_bundles,
            ),
            Err(false)
        );

        // 5. Unknown/Sybil receiver missing from `known_bundles` is not admitted (Err(true) -> pending).
        let sybil_receipt = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::FastPayment,
            pkt1,
            sybil_id.validator_keypair_mut(),
        )
        .expect("signed by sybil");
        assert_eq!(
            book.ingest_verified_bundle(&chain, epoch, relay, vec![sybil_receipt], &known_bundles),
            Err(true)
        );

        // 6. Genuine 2-peer bundle is accepted and indexed by exact canonical receipt_root.
        let expected_root = compute_receipt_root(epoch, relay, &[good1.clone(), good2.clone()]);
        assert_eq!(
            book.ingest_verified_bundle(
                &chain,
                epoch,
                relay,
                vec![good1.clone(), good2.clone()],
                &known_bundles,
            ),
            Ok(Some(expected_root))
        );
        // Duplicate bundle is idempotent (`Ok(None)`).
        assert_eq!(
            book.ingest_verified_bundle(&chain, epoch, relay, vec![good1, good2], &known_bundles,),
            Ok(None)
        );
        assert_eq!(
            book.bundle_for(relay, expected_root).map(<[_]>::len),
            Some(2)
        );
    }

    /// Proves CLAIM-MINE-02: outbound relay acknowledgements are deduplicated per packet and
    /// strictly capped at `MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH` (`16`) per peer per epoch, and
    /// `epoch_confirm_ms` computes the clamped median.
    #[test]
    fn relay_book_caps_outbound_acks_and_computes_median_confirm_ms() {
        let mut book = RelayBook::new(EpochId(5));
        let peer = Address::from_bytes([0x55; 32]);
        let same_pkt = Hash32([0x99; 32]);

        assert!(book.claim_outbound_ack_slot(peer, RelayTrafficKind::FastPayment, same_pkt));
        assert!(
            !book.claim_outbound_ack_slot(peer, RelayTrafficKind::FastPayment, same_pkt),
            "duplicate packet must not be acked twice"
        );
        for i in 1..MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&i.to_le_bytes());
            assert!(book.claim_outbound_ack_slot(peer, RelayTrafficKind::FastPayment, Hash32(b)));
        }
        assert!(
            !book.claim_outbound_ack_slot(peer, RelayTrafficKind::FastPayment, Hash32([0xff; 32])),
            "outbound acks per peer must stop at MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH"
        );

        assert_eq!(book.epoch_confirm_ms(), TARGET_GENESIS_MS);
        book.record_confirm_ms(0); // clamped to 1
        book.record_confirm_ms(500);
        book.record_confirm_ms(u64::MAX); // clamped to TARGET_MAX_MS
        assert_eq!(book.epoch_confirm_ms(), 500);
    }

    /// Proves Boundary Audit P0.3: `header_of(..., Some(&relay_ctx))` and
    /// `apply_verified_seal_with_relay(..., Some(&relay_ctx), ...)` both pass through
    /// `seal_header_v2_with_relay_context` with the exact same `RelaySealContext`, agreeing on
    /// `relay_context_digest`, `payout_root`, and `EdgeRelay` reward payouts (whereas passing
    /// `None` would diverge!).
    #[test]
    fn header_of_and_apply_verified_seal_agree_on_edge_relay_context_and_payouts() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_edge_relay_header_apply_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.edge_relay_rewards = true;
                r.dynamic_ponc_difficulty = false;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .unwrap();
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(1);
        let seed = Hash32::from_bytes([0x6c; 32]);
        let r1 = *rules.rules_at(epoch);

        let worker_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let relay_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let (mut rcv1, rcv1_bundle) = hybrid_identity([0x33; 32]);
        let (mut rcv2, rcv2_bundle) = hybrid_identity([0x44; 32]);

        let worker_addr = worker_kp.address();
        let worker_pk = worker_kp.public_key();
        let relay_addr = relay_kp.address();
        let relay_pk = relay_kp.public_key();

        let mut known_bundles = BTreeMap::new();
        known_bundles.insert(rcv1.address(), rcv1_bundle.clone());
        known_bundles.insert(rcv2.address(), rcv2_bundle.clone());
        let mut active_comm = QuorumCommittee::new(
            epoch,
            vec![
                QuorumMember {
                    address: rcv1.address(),
                    public_key: rcv1.validator_public_key(),
                    weight: 100,
                    wan_rtt_ms: 20,
                },
                QuorumMember {
                    address: rcv2.address(),
                    public_key: rcv2.validator_public_key(),
                    weight: 100,
                    wan_rtt_ms: 20,
                },
            ],
        );
        active_comm.attach_key_bundle(&rcv1_bundle);
        active_comm.attach_key_bundle(&rcv2_bundle);

        let rec1 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_addr,
            RelayTrafficKind::FastPayment,
            relay_packet_digest(1, &Hash32([0x51; 32])),
            rcv1.validator_keypair_mut(),
        )
        .unwrap();
        let rec2 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_addr,
            RelayTrafficKind::ContractOp,
            relay_packet_digest(2, &Hash32([0x52; 32])),
            rcv2.validator_keypair_mut(),
        )
        .unwrap();
        let receipts = vec![rec1, rec2];
        let receipt_root = compute_receipt_root(epoch, relay_addr, &receipts);
        let mut book = RelayBook::new(epoch);
        assert_eq!(
            book.ingest_verified_bundle(
                &chain,
                epoch,
                relay_addr,
                receipts.clone(),
                &known_bundles
            ),
            Ok(Some(receipt_root))
        );

        let cpu_share = ComputeShare::mine_cpu_share_with_signals(
            epoch,
            &seed,
            worker_addr,
            own_share_reward(&r1, &worker_pk),
            Vec::new(),
            0,
            0,
            1,
            &r1.ponc_vm,
        );
        // Relays must be PoNC-backed (`eligible_relays`) to prevent free non-mining Sybils.
        let cpu_relay = ComputeShare::mine_cpu_share_with_signals(
            epoch,
            &seed,
            relay_addr,
            own_share_reward(&r1, &relay_pk),
            Vec::new(),
            0,
            0,
            1,
            &r1.ponc_vm,
        );
        let relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay_addr,
            vec![cpu_share.id],
            receipts.len() as u32,
            receipt_root,
            xcr_ponc::EDGE_RELAY_POW_MIN_ZERO_BITS,
        )
        .expect("valid authenticated edge relay share");

        let shares = vec![
            (cpu_share, worker_pk, worker_pk),
            (cpu_relay, relay_pk, relay_pk),
            (relay_share, relay_pk, relay_pk),
        ];
        let verified =
            verify_seal_shares(&rules, epoch, &seed, &[], &shares).expect("shares verify");

        let commitments = verified.dag.edge_relay_commitments();
        let seal_relay_ref = build_seal_relay_ref(epoch, &commitments, book.epoch_confirm_ms());
        let reserves = SealReserves {
            relay: Some(seal_relay_ref),
            ..Default::default()
        };
        let relay_ctx = build_relay_seal_context(
            true,
            chain,
            &verified,
            &reserves,
            &book.bundles_by_root,
            known_bundles.clone(),
        )
        .expect("relay context built");

        let ledger_path = dir.join("credit.wal");
        let mut ledger = PersistentLedger::open(&ledger_path).unwrap();
        let supply = seal_apply::supply_before_seal(&ledger);
        let endurance = SecurityEndurancePool::new();
        let seal_time = 1_700_000_060;
        let settled_fees = Amount::from_bits(1_000);

        let place = seal_agreement::SealPlace {
            chain,
            shard_id: 0,
            rules: &rules,
            epoch,
            epoch_seed: seed,
            prev_seal_id: Hash32::ZERO,
            prev_cumulative_ponc_work: 0,
            endurance,
            supply,
            current_committee: Some(&active_comm),
            proven_miners: BTreeSet::new(),
        };
        let (header_with_relay, committee_with_relay) = seal_agreement::header_of(
            &place,
            seal_time,
            &[],
            &reserves,
            settled_fees,
            &shares,
            &verified,
            Some(&relay_ctx),
        );
        let (header_without_relay, _) = seal_agreement::header_of(
            &place,
            seal_time,
            &[],
            &reserves,
            settled_fees,
            &shares,
            &verified,
            None,
        );
        assert_ne!(
            header_with_relay.relay_context_digest,
            Hash32::ZERO,
            "header_of with relay_ctx must commit to non-zero relay_context_digest"
        );
        assert_ne!(
            header_with_relay.relay_context_digest, header_without_relay.relay_context_digest,
            "passing relay_ctx must change relay_context_digest vs None"
        );
        assert_ne!(
            header_with_relay.payout_root, header_without_relay.payout_root,
            "passing relay_ctx must also bind EdgeRelay payouts into header.payout_root"
        );

        // Compare directly against the exact `seal_header_v2_with_relay_context` call in `seal_apply.rs`:
        let proven_miners = BTreeSet::new();
        let apply_ctx = xcr_epoch_kernel::seal::SealHeaderContext {
            chain,
            shard_id: 0,
            rules: &rules,
            epoch,
            epoch_seed: seed,
            prev_seal_id: Hash32::ZERO,
            state_root: Hash32::ZERO,
            prev_cumulative_ponc_work: 0,
            endurance_before: endurance,
            supply,
            current_committee: Some(&active_comm),
            proven_miners: Some(&proven_miners),
        };
        let (apply_header, apply_outcome) =
            xcr_epoch_kernel::seal::seal_header_v2_with_relay_context(
                &apply_ctx,
                seal_time,
                &[],
                &reserves,
                settled_fees,
                &shares,
                &verified,
                Some(&relay_ctx),
            );
        assert_eq!(header_with_relay.payout_root, apply_header.payout_root);
        assert_eq!(
            header_with_relay.relay_context_digest,
            apply_header.relay_context_digest
        );
        assert_eq!(
            committee_with_relay.members(),
            apply_outcome.next_committee.members()
        );
        assert!(
            apply_outcome
                .settlement
                .payouts
                .iter()
                .any(|(addr, amt, _)| *addr == relay_addr && !amt.is_zero()),
            "EdgeRelay author must receive a non-zero payout when relay_ctx is unified"
        );

        // Also run `apply_verified_seal_with_relay` end-to-end and verify relay balance is credited!
        let mut active_epoch = epoch;
        let mut active_epoch_seed = seed;
        let mut share_dag = new_share_dag(&rules, epoch, seed);
        let mut share_meta = BTreeMap::new();
        let mut unsettled_fee_bits: i128 = settled_fees.bits() as i128;
        let mut endurance_pool = endurance;
        let mut stealth_anns = BTreeMap::new();
        let mut committee = Some(active_comm);
        let mut last_seal_shares = Vec::new();
        let mut epoch_started_at = Instant::now();
        let mut has_mined = true;
        seal_apply::apply_verified_seal_with_relay(
            &mut rules,
            epoch,
            settled_fees,
            supply,
            seal_time,
            &shares,
            &verified,
            &reserves,
            Some(&relay_ctx),
            &mut active_epoch,
            &mut active_epoch_seed,
            &mut share_dag,
            &mut share_meta,
            &mut unsettled_fee_bits,
            &mut endurance_pool,
            &mut ledger,
            &mut stealth_anns,
            Some(&dir),
            &mut committee,
            &mut last_seal_shares,
            &mut epoch_started_at,
            &mut has_mined,
        )
        .expect("apply_verified_seal_with_relay succeeds");
        assert_eq!(active_epoch, EpochId(epoch.0 + 1));
        assert!(
            ledger
                .miner_balances
                .get(&relay_addr)
                .is_some_and(|amt| !amt.is_zero()),
            "EdgeRelay author must be credited in ledger after seal application"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn relay_book_prunes_stale_rounds_and_evicts_to_unblock_256_slot_pinning() {
        let (mut r1_id, r1_bundle) = hybrid_identity([0x31; 32]);
        let chain = ChainDomain::new("xcr-test-256pin", Hash32::ZERO);
        let epoch = EpochId(285);
        let mut known_bundles = BTreeMap::new();
        known_bundles.insert(r1_id.address(), r1_bundle);

        let mut book = RelayBook::new(epoch);
        // Fill all 256 slots with round-0 pinned roots across distinct relay addresses.
        for i in 0..MAX_BUNDLES_PER_EPOCH {
            let mut relay_bytes = [0u8; 32];
            relay_bytes[..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            let relay = Address::from_bytes(relay_bytes);
            let mut pkt = [0u8; 32];
            pkt[..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            let rec = SignedRelayReceipt::sign_with_hybrid(
                chain,
                epoch,
                relay,
                RelayTrafficKind::SealConsensus,
                Hash32::from_bytes(pkt),
                r1_id.validator_keypair_mut(),
            )
            .expect("sign receipt");
            let root = compute_receipt_root(epoch, relay, std::slice::from_ref(&rec));
            book.mark_seal_referenced_for_round(0, &[(relay, 1, root)]);
            assert_eq!(
                book.ingest_verified_bundle(&chain, epoch, relay, vec![rec], &known_bundles),
                Ok(Some(root))
            );
        }
        assert_eq!(book.bundles_by_root.len(), MAX_BUNDLES_PER_EPOCH);

        // A round-2 seal-referenced bundle MUST evict a stale round-0 entry rather than deadlock!
        let new_relay = Address::from_bytes([0xee; 32]);
        let new_rec = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            new_relay,
            RelayTrafficKind::SealConsensus,
            Hash32::from_bytes([0xee; 32]),
            r1_id.validator_keypair_mut(),
        )
        .expect("sign round-2 receipt");
        let new_root = compute_receipt_root(epoch, new_relay, std::slice::from_ref(&new_rec));
        book.mark_seal_referenced_for_round(2, &[(new_relay, 1, new_root)]);
        assert_eq!(
            book.ingest_verified_bundle(&chain, epoch, new_relay, vec![new_rec], &known_bundles),
            Ok(Some(new_root)),
            "round-2 seal-referenced bundle must evict stale round-0 pinned entry"
        );
        assert_eq!(book.bundles_by_root.len(), MAX_BUNDLES_PER_EPOCH);

        // Local insert must ALSO stay bounded to MAX_BUNDLES_PER_EPOCH (never bypassing cap!):
        // an equal-size (1-receipt) unprotected local bundle does NOT thrash an existing 1-receipt
        // bundle, whereas a strictly stronger (2-receipt) local bundle evicts a stale unpinned
        // round-0 bundle and succeeds within MAX_BUNDLES_PER_EPOCH.
        let (mut r2_id, _) = hybrid_identity([0x32; 32]);
        let local_relay = Address::from_bytes([0xdd; 32]);
        let local_rec1 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            local_relay,
            RelayTrafficKind::SealConsensus,
            Hash32::from_bytes([0xdd; 32]),
            r1_id.validator_keypair_mut(),
        )
        .expect("sign local receipt 1");
        let local_rec2 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            local_relay,
            RelayTrafficKind::SealConsensus,
            Hash32::from_bytes([0xdc; 32]),
            r2_id.validator_keypair_mut(),
        )
        .expect("sign local receipt 2");
        let local_root1 =
            compute_receipt_root(epoch, local_relay, std::slice::from_ref(&local_rec1));
        let local_root2 =
            compute_receipt_root(epoch, local_relay, &[local_rec1.clone(), local_rec2.clone()]);
        book.prune_seal_referenced(&BTreeSet::from([(new_relay, new_root)]), 2);
        assert!(
            !book.insert_local_verified_bundle(local_relay, local_root1, vec![local_rec1.clone()]),
            "equal-size unprotected local insert must not bypass MAX_BUNDLES_PER_EPOCH"
        );
        assert!(
            book.insert_local_verified_bundle(local_relay, local_root2, vec![local_rec1, local_rec2]),
            "strictly stronger local insert must succeed after stale round-0 pins are pruned"
        );
        assert!(book.bundles_by_root.len() <= MAX_BUNDLES_PER_EPOCH);
    }

    #[test]
    fn relay_book_freezes_local_publish_after_voting_opens_and_at_24_receipts() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_relay_freeze_pub_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.edge_relay_rewards = true;
            })
            .unwrap();
        let mut node = build_mesh_node_state(
            MeshPeerConfig {
                network: NetworkProfile::LocalDevnet,
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                data_dir: dir.clone(),
                seed_peers: Vec::new(),
                min_quorum_peers: 1,
                epoch_interval: Duration::from_secs(60),
                rules: Some(rules),
            },
            None,
        )
        .unwrap();
        node.consensus.standby_locked = false;
        node.peers.awaiting_initial_sync = false;
        node.consensus.active_epoch = EpochId(1);
        node.consensus.share_dag = new_share_dag(
            &node.config.rules,
            EpochId(1),
            node.consensus.active_epoch_seed,
        );
        node.consensus.relay_book.reset_for_epoch(EpochId(1));
        node.consensus.committee = Some(QuorumCommittee::new(
            EpochId(1),
            vec![xcr_consensus::QuorumMember {
                address: node.identity.local_address,
                public_key: node.identity.local_val_pk,
                weight: 100,
                wan_rtt_ms: 0,
            }],
        ));
        node.ensure_seal_round();

        let (local_relay, _) = node.local_relay_identity();
        let (mut r1, _) = hybrid_identity([0x41; 32]);
        let (mut r2, _) = hybrid_identity([0x42; 32]);
        let (mut r3, _) = hybrid_identity([0x43; 32]);
        let chain = node.config.chain;

        for (i, peer) in [&mut r1, &mut r2, &mut r3].into_iter().enumerate() {
            let rec = SignedRelayReceipt::sign_with_hybrid(
                chain,
                EpochId(1),
                local_relay,
                RelayTrafficKind::SealConsensus,
                Hash32::from_bytes([i as u8 + 1; 32]),
                peer.validator_keypair_mut(),
            )
            .unwrap();
            assert!(node.consensus.relay_book.record_earned_receipt(rec));
        }

        // Initial publish before seal voting starts succeeds.
        node.maybe_publish_local_relay_bundle(true);
        let first_root = node
            .consensus
            .relay_book
            .last_published_root
            .expect("initial publish must succeed");
        assert_eq!(node.consensus.relay_book.last_published_receipts, 3);

        // Open seal voting: even adding another receipt and calling `force = true` MUST freeze!
        node.consensus.seal.round.as_mut().unwrap().started = true;
        let rec4 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            EpochId(1),
            local_relay,
            RelayTrafficKind::SealConsensus,
            Hash32::from_bytes([0x44; 32]),
            r1.validator_keypair_mut(),
        )
        .unwrap();
        assert!(node.consensus.relay_book.record_earned_receipt(rec4));
        node.maybe_publish_local_relay_bundle(true);
        assert_eq!(
            node.consensus.relay_book.last_published_root,
            Some(first_root),
            "local EdgeRelay root must remain frozen once seal voting opens"
        );

        // Even before voting starts, once at MAX_LOCAL_RELAY_BUNDLE_RECEIPTS (24), additional
        // earned receipts must NOT churn `last_published_root`.
        node.consensus.seal.round.as_mut().unwrap().started = false;
        for j in 4u8..28u8 {
            let peer = match j % 3 {
                0 => &mut r1,
                1 => &mut r2,
                _ => &mut r3,
            };
            let rec = SignedRelayReceipt::sign_with_hybrid(
                chain,
                EpochId(1),
                local_relay,
                RelayTrafficKind::SealConsensus,
                Hash32::from_bytes([j; 32]),
                peer.validator_keypair_mut(),
            )
            .unwrap();
            let _ = node.consensus.relay_book.record_earned_receipt(rec);
        }
        node.maybe_publish_local_relay_bundle(true);
        let cap_root = node
            .consensus
            .relay_book
            .last_published_root
            .expect("24-receipt publish must succeed");
        assert_eq!(
            node.consensus.relay_book.last_published_receipts,
            xcr_epoch_kernel::relay_bundle::MAX_LOCAL_RELAY_BUNDLE_RECEIPTS
        );
        let rec29 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            EpochId(1),
            local_relay,
            RelayTrafficKind::SealConsensus,
            Hash32::from_bytes([0x99; 32]),
            r2.validator_keypair_mut(),
        )
        .unwrap();
        let _ = node.consensus.relay_book.record_earned_receipt(rec29);
        node.maybe_publish_local_relay_bundle(true);
        assert_eq!(
            node.consensus.relay_book.last_published_root,
            Some(cap_root),
            "24-receipt EdgeRelay root must not churn on additional earned receipts"
        );

        drop(node);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn relay_book_does_not_overwrite_epoch_dag_commitment_at_equal_or_24_receipts() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_relay_no_overwrite_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.edge_relay_rewards = true;
            })
            .unwrap();
        let mut node = build_mesh_node_state(
            MeshPeerConfig {
                network: NetworkProfile::LocalDevnet,
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                data_dir: dir.clone(),
                seed_peers: Vec::new(),
                min_quorum_peers: 1,
                epoch_interval: Duration::from_secs(60),
                rules: Some(rules),
            },
            None,
        )
        .unwrap();
        let epoch = EpochId(1);
        node.consensus.active_epoch = epoch;
        node.consensus.share_dag =
            new_share_dag(&node.config.rules, epoch, node.consensus.active_epoch_seed);
        node.consensus.relay_book.reset_for_epoch(epoch);

        let relay = Address::from_bytes([0xaa; 32]);
        let root_a = Hash32::from_bytes([0x11; 32]);
        let root_b = Hash32::from_bytes([0x22; 32]);
        let cap = xcr_epoch_kernel::relay_bundle::MAX_LOCAL_RELAY_BUNDLE_RECEIPTS as u32;
        node.consensus
            .relay_book
            .insert_bundle_for_test(relay, root_a, Vec::new());
        node.consensus.share_dag.add_eligible_edge_relay(relay);
        node.register_verified_relay_bundle_if_better(relay, root_a, cap);
        let share_a = ComputeShare::mine_edge_relay_share(
            epoch,
            &node.consensus.active_epoch_seed,
            relay,
            Vec::new(),
            cap,
            root_a,
            node.consensus.share_dag.effective_edge_relay_pow_bits(),
        )
        .unwrap();
        assert_eq!(
            node.consensus
                .share_dag
                .upsert_best_edge_relay_share(share_a),
            Ok(true)
        );

        // Registering a second 24-receipt root for the same relay must NOT overwrite `root_a`!
        node.register_verified_relay_bundle_if_better(relay, root_b, cap);
        let share_b = ComputeShare::mine_edge_relay_share(
            epoch,
            &node.consensus.active_epoch_seed,
            relay,
            Vec::new(),
            cap,
            root_b,
            node.consensus.share_dag.effective_edge_relay_pow_bits(),
        )
        .unwrap();
        assert_eq!(
            node.consensus
                .share_dag
                .upsert_best_edge_relay_share(share_b),
            Ok(false),
            "equal-count 24-receipt bundle must not overwrite verified EdgeRelay commitment"
        );
        let commitments = node.consensus.share_dag.edge_relay_commitments();
        assert_eq!(commitments, vec![(relay, cap, root_a)]);

        drop(node);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn on_request_relay_receipts_rotates_cursor_caps_at_2_bundles_and_uses_priority_on_non_proposer()
    {
        let dir = std::env::temp_dir().join(format!(
            "xcr_relay_cursor_priority_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.edge_relay_rewards = true;
            })
            .unwrap();
        let mut node = build_mesh_node_state(
            MeshPeerConfig {
                network: NetworkProfile::LocalDevnet,
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                data_dir: dir.clone(),
                seed_peers: Vec::new(),
                min_quorum_peers: 1,
                epoch_interval: Duration::from_secs(60),
                rules: Some(rules),
            },
            None,
        )
        .unwrap();
        node.consensus.standby_locked = false;
        let epoch = EpochId(1);
        node.consensus.active_epoch = epoch;
        node.consensus.relay_book.reset_for_epoch(epoch);

        let (mut r1, r1_bundle) = hybrid_identity([0x51; 32]);
        let chain = node.config.chain;
        let mut known_bundles = BTreeMap::new();
        known_bundles.insert(r1.address(), r1_bundle);

        // Seed 15 active-epoch seal-referenced bundles on a NON-proposer (`seal_bundles` empty).
        for i in 0u8..15 {
            let relay = Address::from_bytes([i + 10; 32]);
            let rec = SignedRelayReceipt::sign_with_hybrid(
                chain,
                epoch,
                relay,
                RelayTrafficKind::SealConsensus,
                Hash32::from_bytes([i + 10; 32]),
                r1.validator_keypair_mut(),
            )
            .unwrap();
            let root = compute_receipt_root(epoch, relay, std::slice::from_ref(&rec));
            node.consensus
                .relay_book
                .mark_seal_referenced_for_round(0, &[(relay, 1, root)]);
            assert_eq!(
                node.consensus.relay_book.ingest_verified_bundle(
                    &chain,
                    epoch,
                    relay,
                    vec![rec],
                    &known_bundles,
                ),
                Ok(Some(root))
            );
        }
        assert!(node.consensus.relay_book.seal_bundles.is_empty());

        // Exhaust peer A's gossip request bucket completely to 0!
        let peer_a: SocketAddr = "127.0.0.1:49111".parse().unwrap();
        let now = Instant::now();
        while node.peers.p2p_request_budget.allow_gossip_request(peer_a, now) {}
        assert!(!node.peers.p2p_request_budget.allow_gossip_request(peer_a, now));

        // Send 8 `RequestRelayReceipts` with a non-zero seal digest -> non-proposer MUST serve
        // via consensus/priority bucket and rotate cursor by 2 each reply across all 15 bundles.
        let digest = Hash32::from_bytes([0xab; 32]);
        let canon = xcr_p2p::canonical_peer_addr(peer_a);
        let expected_cursors = [2usize, 4, 6, 8, 10, 12, 14, 1];
        for expected_next in expected_cursors {
            node.on_request_relay_receipts(
                peer_a,
                P2pMessage::RequestRelayReceipts {
                    epoch,
                    receipt_bundle_digest: digest,
                },
            )
            .unwrap();
            assert_eq!(
                node.consensus
                    .relay_book
                    .reply_cursors
                    .get(&(canon, epoch, digest))
                    .copied(),
                Some(expected_next),
                "cursor must advance by MAX_RELAY_BUNDLES_PER_REPLY (2) even with gossip bucket at 0"
            );
        }

        drop(node);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn on_relay_receipt_bundle_dedups_repeated_checked_bundles_per_peer_root() {
        let mut book = RelayBook::new(EpochId(285));
        let peer_a: SocketAddr = "127.0.0.1:49222".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.1:49223".parse().unwrap();
        let root = Hash32::from_bytes([0x77; 32]);
        let t0 = Instant::now();

        assert!(!book.was_recently_checked(peer_a, root, t0));
        book.note_checked(peer_a, root, t0);
        assert!(book.was_recently_checked(peer_a, root, t0 + Duration::from_secs(1)));
        assert!(
            !book.was_recently_checked(peer_b, root, t0 + Duration::from_secs(1)),
            "dedup must be scoped per peer so another peer can still deliver"
        );
        assert!(
            !book.was_recently_checked(
                peer_a,
                root,
                t0 + CHECKED_BUNDLE_COOLDOWN + Duration::from_millis(10)
            ),
            "dedup entry must expire after CHECKED_BUNDLE_COOLDOWN"
        );
    }
}
